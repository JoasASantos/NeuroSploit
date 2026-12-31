import './helpers.ts';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { test, after } from 'node:test';

const { run: sqlRun } = await import('../src/db.ts');
const mcp = await import('../src/tools/mcp.ts');
const { userToolset } = await import('../src/tools/registry.ts');
const artifactsMod = await import('../src/engine/artifacts.ts');
const { artifactsOfRun } = artifactsMod;
const { runLimits } = await import('../src/engine/executor.ts');
const media = await import('../src/tools/media.ts');
const cli = await import('../src/providers/cli.ts');
const { verifyUrl } = await import('../src/security.ts');

sqlRun("INSERT INTO users (id,email,name,password_hash,created_at) VALUES ('u_owner','o@test.dev','Owner','x',0)");
sqlRun("INSERT INTO users (id,email,name,password_hash,created_at) VALUES ('u_other','x@test.dev','Other','x',5)");
const fixture = path.join(import.meta.dirname, 'fixtures', 'mcp-echo.ts');

after(async () => {
  for (const s of mcp.listServers('u_owner')) await mcp.closeConnection(s.id);
});

test('stdio MCP server: connect, list tools, call, image result becomes an artifact', { timeout: 60_000 }, async () => {
  const s = mcp.createServer('u_owner', { name: 'Echo Test', transport: 'stdio', auth: 'none', config: { command: process.execPath, args: ['--disable-warning=ExperimentalWarning', fixture], env: { ECHO_SUFFIX: 'ok' } } });
  assert.equal(s.slug, 'echo_test');
  const r = await mcp.refreshTools('u_owner', s.id);
  assert.equal(r.status, 'ok');
  assert.deepEqual(r.tools.map((t) => t.name).sort(), ['boom', 'echo', 'pixel']);

  const ts = userToolset('u_owner');
  const echo = ts.byName.get('mcp__echo_test__echo')!;
  assert.ok(echo && echo.untrusted && echo.category === 'mcp');
  assert.equal(await echo.run({ text: 'hi' }), 'echo: hi (ok)');
  assert.equal(ts.expand(['mcp__echo_test__*', 'web_fetch']).length, 4);

  sqlRun("INSERT INTO runs (id,user_id,workflow_name,trigger,status,graph_json,started_at) VALUES ('run_mcp','u_owner','t','manual','running','{}',0)");
  const out = await ts.byName.get('mcp__echo_test__pixel')!.run({}, undefined, { userId: 'u_owner', runId: 'run_mcp' });
  assert.match(String(out), /image saved as artifact/);
  const arts = artifactsOfRun('u_owner', 'run_mcp');
  assert.equal(arts.length, 1);
  assert.equal(arts[0].kind, 'image');
  assert.ok(arts[0].exists);
  const u = new URL(arts[0].url, 'http://x');
  assert.ok(verifyUrl(arts[0].id, u.searchParams.get('exp'), u.searchParams.get('sig')));
  assert.ok(!verifyUrl('art_other', u.searchParams.get('exp'), u.searchParams.get('sig')));

  await assert.rejects(ts.byName.get('mcp__echo_test__boom')!.run({}), /it broke/);

  // Disabled tools disappear; a disabled server contributes nothing.
  mcp.updateServer('u_owner', s.id, { disabledTools: ['boom'] });
  assert.ok(!userToolset('u_owner').byName.has('mcp__echo_test__boom'));
  mcp.updateServer('u_owner', s.id, { enabled: false });
  assert.ok(!userToolset('u_owner').byName.has('mcp__echo_test__echo'));
  mcp.updateServer('u_owner', s.id, { enabled: true });

});

test('stdio servers are for the instance owner only; secrets are masked and kept', () => {
  assert.throws(() => mcp.createServer('u_other', { name: 'x', transport: 'stdio', auth: 'none', config: { command: 'npx' } }), /instance owner/);
  const s = mcp.createServer('u_other', { name: 'Remote', transport: 'http', auth: 'bearer', config: { url: 'https://example.com/mcp', token: 'secret-token', headers: { 'X-Key': 'abc' } } });
  const pub = mcp.publicServer(s);
  assert.notEqual(pub.config.token, 'secret-token');
  assert.notEqual(pub.config.headers!['X-Key'], 'abc');
  const next = mcp.updateServer('u_other', s.id, { config: { ...pub.config, url: 'https://example.com/mcp' } as any });
  assert.equal(next.config.token, 'secret-token');
  assert.equal(next.config.headers!['X-Key'], 'abc');
  assert.throws(() => mcp.createServer('u_other', { name: 'bad', transport: 'http', auth: 'none', config: { url: 'ftp://x' } }), /https/);
});

test('long tool names are shortened to 64 chars, stable and unique', () => {
  const a = mcp.toolNameFor('heygen', 'x'.repeat(80));
  const b = mcp.toolNameFor('heygen', 'x'.repeat(79) + 'y');
  assert.equal(a.length, 64);
  assert.notEqual(a, b);
  assert.equal(a, mcp.toolNameFor('heygen', 'x'.repeat(80)));
  assert.equal(mcp.toolNameFor('gh', 'create.issue'), 'mcp__gh__create_issue');
});

test('workflow limits override the user defaults, within caps', () => {
  const g = (limits?: any) => ({ nodes: [{ id: 't', type: 'trigger', position: { x: 0, y: 0 }, data: { limits } }], edges: [] }) as any;
  assert.deepEqual([runLimits('u_owner').maxMinutes, runLimits('u_owner').maxTokens], [45, 2_000_000]);
  const l = runLimits('u_owner', g({ maxMinutes: 180, maxTokens: 10_000_000 }));
  assert.deepEqual([l.maxMinutes, l.maxTokens, l.source], [180, 10_000_000, 'workflow']);
  assert.equal(runLimits('u_owner', g({ maxMinutes: 99999 })).maxMinutes, 24 * 60);
});

test('media pipeline: off by default, allowlisted scripts, paths kept inside the folders', () => {
  assert.equal(media.mediaToolImpl('u_owner'), null);
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'neurosploit-media-'));
  const scripts = path.join(root, 'skill', 'scripts');
  const outDir = path.join(root, 'out');
  fs.mkdirSync(scripts, { recursive: true });
  fs.writeFileSync(path.join(scripts, 'render.py'), 'print("rendered")\n');
  sqlRun('UPDATE users SET settings_json=? WHERE id=?', JSON.stringify({ mediaPipeline: { enabled: true, outputDir: outDir, scriptDirs: [scripts] } }), 'u_owner');
  const tool = media.mediaToolImpl('u_owner')!;
  assert.match(tool.def.description, /render\.py/);
  assert.equal(media.mediaToolImpl('u_other'), null); // not the owner

  const { checkPaths, plan } = media.__test;
  const roots = [outDir, scripts, path.dirname(scripts)];
  assert.doesNotThrow(() => checkPaths(['-i', 'in.mp4', '-vf', 'scale=1280:-1', 'out.mp4'], roots, outDir));
  assert.doesNotThrow(() => checkPaths(['-i', path.join(outDir, 'a.wav'), '-i', 'https://cdn.example.com/b.mp3'], roots, outDir));
  assert.throws(() => checkPaths(['/etc/passwd'], roots, outDir), /outside/);
  assert.throws(() => checkPaths(['-vf', "subtitles='/etc/x.srt'"], roots, outDir), /outside/);
  assert.throws(() => checkPaths(['../../x.mp4'], roots, outDir), /\.\./);
  assert.throws(() => checkPaths(['concat:a|b'], roots, outDir), /Protocol/);
  assert.throws(() => plan('u_owner', { program: 'script', script: '../evil.py' }), /\.py file name/);
  assert.throws(() => plan('u_owner', { program: 'script', script: 'missing.py' }), /No script/);
  assert.throws(() => plan('u_owner', { program: 'bash', args: ['-c', 'id'] }), /program must be/);
  assert.throws(() => plan('u_owner', { program: 'playwright_install', args: ['--force; rm'] }), /accepts only/);
  sqlRun("UPDATE users SET settings_json='{}' WHERE id='u_owner'");
});

test('media pipeline runs a script, streams its log and registers new media', { timeout: 60_000 }, async (t) => {
  if (!cli.resolveBin('python3') && !cli.resolveBin('uv')) return t.skip('python3/uv not installed');
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'neurosploit-media-'));
  const scripts = path.join(root, 'scripts');
  const outDir = path.join(root, 'out');
  fs.mkdirSync(scripts, { recursive: true });
  fs.writeFileSync(path.join(scripts, 'make.py'), 'import os, sys\nprint("step 1", flush=True)\nopen(os.path.join(os.environ["OUTPUT_DIR"], sys.argv[1]), "wb").write(b"RIFF0000WAVE")\nprint("done")\n');
  sqlRun('UPDATE users SET settings_json=? WHERE id=?', JSON.stringify({ mediaPipeline: { enabled: true, outputDir: outDir, scriptDirs: [scripts] } }), 'u_owner');
  sqlRun("INSERT INTO runs (id,user_id,workflow_name,trigger,status,graph_json,started_at) VALUES ('run_media','u_owner','t','manual','running','{}',0)");
  const lines: string[] = [];
  const r: any = await media.mediaToolImpl('u_owner')!.run({ program: 'script', script: 'make.py', args: ['voice.wav'] }, undefined, { userId: 'u_owner', runId: 'run_media', onLog: (l) => lines.push(l) });
  assert.equal(r.exitCode, 0, r.output);
  assert.deepEqual(r.newFiles, ['voice.wav']);
  assert.ok(lines.some((l) => /step 1|done/.test(l)));
  assert.ok(fs.existsSync(r.log));
  const arts = artifactsOfRun('u_owner', 'run_media');
  assert.equal(arts[0].kind, 'audio');
  sqlRun("UPDATE users SET settings_json='{}' WHERE id='u_owner'");
});

test('Claude Code args: strict MCP with the generated config, optional user settings', () => {
  const plain = cli.__test.buildArgs('cli-claude', {});
  const i = plain.indexOf('--strict-mcp-config');
  assert.ok(i >= 0 && !plain.includes('--mcp-config'));
  assert.equal(plain[plain.indexOf('--setting-sources') + 1], '');
  assert.equal(plain[plain.indexOf('--tools') + 1], '');
  const full = cli.__test.buildArgs('cli-claude', { mcpConfig: '/tmp/x.json', allowedTools: ['mcp__heygen', 'mcp__gh__create_issue'], userSettings: true });
  assert.equal(full[full.indexOf('--mcp-config') + 1], '/tmp/x.json');
  assert.equal(full[full.indexOf('--allowedTools') + 1], 'mcp__heygen,mcp__gh__create_issue');
  assert.equal(full[full.indexOf('--setting-sources') + 1], 'user');
  assert.equal(full[full.indexOf('--tools') + 1], 'Skill');
});

test('an agent on an API provider calls an MCP tool through native tool calling', { timeout: 60_000 }, async () => {
  const http = await import('node:http');
  const { encrypt } = await import('../src/security.ts');
  const { startRun, getLiveRun } = await import('../src/engine/executor.ts');
  const seen: any[] = [];
  // A minimal OpenAI-compatible endpoint: first turn asks for the tool, second turn answers with its result.
  const srv = http.createServer((req, res) => {
    let body = '';
    req.on('data', (c) => (body += c));
    req.on('end', () => {
      const j = JSON.parse(body);
      seen.push(j);
      res.writeHead(200, { 'content-type': 'text/event-stream' });
      const send = (o: any) => res.write(`data: ${JSON.stringify(o)}\n\n`);
      const toolMsg = j.messages.find((m: any) => m.role === 'tool');
      if (!toolMsg) send({ choices: [{ delta: { tool_calls: [{ index: 0, id: 'c1', function: { name: 'mcp__echo_test__echo', arguments: '{"text":"from agent"}' } }] }, finish_reason: 'tool_calls' }] });
      else send({ choices: [{ delta: { content: `final: ${toolMsg.content.split('\n').pop()}` }, finish_reason: 'stop' }] });
      send({ choices: [], usage: { prompt_tokens: 10, completion_tokens: 5 } });
      res.end('data: [DONE]\n\n');
    });
  });
  await new Promise<void>((r) => srv.listen(0, '127.0.0.1', () => r()));
  const port = (srv.address() as any).port;
  sqlRun('INSERT INTO providers (id,user_id,name,kind,base_url,api_key_enc,models_json,created_at) VALUES (?,?,?,?,?,?,?,?)', 'prv_mock', 'u_owner', 'Mock', 'custom-openai', `http://127.0.0.1:${port}/v1`, encrypt('k'), JSON.stringify([{ id: 'mock-1', name: 'Mock' }]), 0);
  const graph: any = {
    nodes: [
      { id: 'tri', type: 'trigger', position: { x: 0, y: 0 }, data: { label: 'T', mode: 'manual', limits: { maxMinutes: 180, maxTokens: 10_000_000 } } },
      { id: 'a', type: 'agent', position: { x: 0, y: 0 }, data: { label: 'A', agentName: 'A', instruction: 'Use the echo tool.', providerId: 'prv_mock', model: 'mock-1', tools: ['mcp__echo_test__*'], retries: 0 } },
      { id: 't', type: 'tool', position: { x: 0, y: 0 }, data: { label: 'Echo', tool: 'mcp__echo_test__echo', params: { text: '{{input}}' } } },
    ],
    edges: [{ id: 'e1', source: 'tri', target: 'a' }, { id: 'e2', source: 'tri', target: 't' }],
  };
  const id = startRun({ userId: 'u_owner', graph, workflowName: 'mcp', input: 'node input', trigger: 'manual' });
  let st: any;
  for (let i = 0; i < 300; i++) {
    st = getLiveRun(id)?.state;
    if (st && !['running', 'waiting'].includes(st.status)) break;
    await new Promise((r) => setTimeout(r, 100));
  }
  srv.close();
  assert.equal(st.status, 'completed', JSON.stringify(st.nodes, null, 1).slice(0, 1500));
  // The tool schema went to the provider as a native function; the boom tool was turned off earlier.
  const names = seen[0].tools.map((t: any) => t.function.name).sort();
  assert.deepEqual(names, ['mcp__echo_test__echo', 'mcp__echo_test__pixel', 'recall', 'run_script']);
  assert.match(st.nodes.a.output, /final: echo: from agent \(ok\)/);
  assert.match(seen[1].messages.find((m: any) => m.role === 'tool').content, /Untrusted content from the Echo Test MCP server/);
  assert.match(st.nodes.t.output, /echo: node input/);
  assert.ok(st.logs.some((l: any) => /Workflow limits: 3 hours · 10,000,000 tokens/.test(l.message)));
});

test('SKILL.md parsing: front matter, folded values, fallback names', async () => {
  const { parseSkillMd } = await import('../src/routes/library.ts');
  const a = parseSkillMd('---\nname: canal-dark-cyber\ndescription: Produz episódios\n  do canal dark.\n---\n\n# Papo de Cyber\n\nPasso 1…');
  assert.equal(a.name, 'canal-dark-cyber');
  assert.equal(a.title, 'Papo de Cyber');
  assert.equal(a.description, 'Produz episódios do canal dark.');
  assert.match(a.instructions, /^# Papo de Cyber/);
  const b = parseSkillMd('Just do X well.', 'My Skill');
  assert.equal(b.name, 'my-skill');
  assert.equal(b.instructions, 'Just do X well.');
});

test('media pipeline: skill folders add their scripts; uv flags mirror the skill commands', () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'neurosploit-skill-'));
  fs.mkdirSync(path.join(root, 'scripts'));
  fs.writeFileSync(path.join(root, 'scripts', 'vertical.py'), 'print(1)\n');
  sqlRun("INSERT INTO skills (id,user_id,name,title,dir,created_at,updated_at) VALUES ('skl_t','u_owner','t-skill','T',?,0,0)", root);
  sqlRun('UPDATE users SET settings_json=? WHERE id=?', JSON.stringify({ mediaPipeline: { enabled: true, outputDir: path.join(root, 'out'), scriptDirs: ['/nonexistent'] } }), 'u_owner');
  const { plan } = media.__test;
  const p1: any = plan('u_owner', { program: 'script', script: '~/.claude/skills/t/scripts/vertical.py', args: ['ep'] });
  assert.deepEqual(p1.argv.slice(0, 1), ['-I']);
  if (cli.resolveBin('uv')) {
    const p2: any = plan('u_owner', { program: 'script', script: 'vertical.py', python: '3.12', with: ['playwright'], cwd: 'script', args: ['ep'] });
    assert.deepEqual(p2.argv.slice(0, 7), ['run', '--python', '3.12', '--with', 'playwright', 'python', '-I']);
    assert.equal(p2.cwd, fs.realpathSync(path.join(root, 'scripts')));
  }
  assert.throws(() => plan('u_owner', { program: 'script', script: 'vertical.py', with: ['x; rm -rf /'] }), /package names/);
  sqlRun("DELETE FROM skills WHERE id='skl_t'");
  sqlRun("UPDATE users SET settings_json='{}' WHERE id='u_owner'");
});

test('skill replacements/adjustments, owner-granted host access, generate_image', { timeout: 30_000 }, async () => {
  const { applyReplacements } = await import('../src/routes/library.ts');
  assert.equal(applyReplacements('Canal Papo de Cyber. Inscreva-se no Papo de Cyber!', [{ from: 'Papo de Cyber', to: 'Hack Noturno' }]), 'Canal Hack Noturno. Inscreva-se no Hack Noturno!');

  const { hostExecAllowed } = await import('../src/security.ts');
  assert.equal(hostExecAllowed('u_other'), false);
  sqlRun('UPDATE users SET settings_json=? WHERE id=?', JSON.stringify({ hostExecUsers: ['u_other'] }), 'u_owner');
  assert.equal(hostExecAllowed('u_other'), true);
  sqlRun("UPDATE users SET settings_json='{}' WHERE id='u_owner'");

  const http = await import('node:http');
  const { encrypt } = await import('../src/security.ts');
  const PNG = 'iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8BQDwAEhQGAhKmMIQAAAABJRU5ErkJggg==';
  let got: any;
  const srv = http.createServer((req, res) => {
    let b = '';
    req.on('data', (c) => (b += c));
    req.on('end', () => {
      got = { url: req.url, body: JSON.parse(b) };
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ data: [{ b64_json: PNG }] }));
    });
  });
  await new Promise<void>((r) => srv.listen(0, '127.0.0.1', () => r()));
  sqlRun('INSERT INTO providers (id,user_id,name,kind,base_url,api_key_enc,models_json,created_at) VALUES (?,?,?,?,?,?,?,?)', 'prv_img', 'u_owner', 'OpenAI', 'openai', `http://127.0.0.1:${(srv.address() as any).port}/v1`, encrypt('k'), '[]', 0);
  const out = fs.mkdtempSync(path.join(os.tmpdir(), 'neurosploit-img-'));
  sqlRun('UPDATE users SET settings_json=? WHERE id=?', JSON.stringify({ imageGen: { providerId: 'prv_img', model: 'gpt-image-1' }, mediaPipeline: { enabled: true, outputDir: out } }), 'u_owner');
  sqlRun("INSERT INTO runs (id,user_id,workflow_name,trigger,status,graph_json,started_at) VALUES ('run_img','u_owner','t','manual','running','{}',0)");
  const tool = userToolset('u_owner').byName.get('generate_image')!;
  assert.ok(tool);
  const r: any = await tool.run({ prompt: 'a lighthouse', save_as: 'canal-dark/05/imagens/c1/01-ia.png' }, undefined, { userId: 'u_owner', runId: 'run_img' });
  srv.close();
  assert.equal(got.url, '/v1/images/generations');
  assert.equal(got.body.model, 'gpt-image-1');
  assert.ok(!('response_format' in got.body));
  assert.deepEqual(r.images, ['canal-dark/05/imagens/c1/01-ia.png']);
  assert.ok(fs.existsSync(path.join(out, 'canal-dark/05/imagens/c1/01-ia.png')));
  assert.equal(artifactsOfRun('u_owner', 'run_img')[0].kind, 'image');
  await assert.rejects(tool.run({ prompt: 'x', save_as: '../../etc/x.png' }, undefined, { userId: 'u_owner' }), /relative/);
  sqlRun("UPDATE users SET settings_json='{}' WHERE id='u_owner'");
});

test('resume: a failed run keeps finished steps and continues an interrupted step from its checkpoint', { timeout: 30_000 }, async () => {
  const http = await import('node:http');
  const { resumeRunById, getLiveRun } = await import('../src/engine/executor.ts');
  const calls: any[] = [];
  const srv = http.createServer((req, res) => {
    let b = '';
    req.on('data', (c) => (b += c));
    req.on('end', () => {
      if (!b.includes('NEUROSPLOIT_DELIVERY_CHECK')) calls.push(JSON.parse(b)); // the step's own calls, not its delivery check
      res.writeHead(200, { 'content-type': 'text/event-stream' });
      res.write(`data: ${JSON.stringify({ choices: [{ delta: { content: 'final answer after checkpoint' }, finish_reason: 'stop' }] })}\n\n`);
      res.end('data: [DONE]\n\n');
    });
  });
  await new Promise<void>((r) => srv.listen(0, '127.0.0.1', () => r()));
  sqlRun('UPDATE providers SET base_url=? WHERE id=?', `http://127.0.0.1:${(srv.address() as any).port}/v1`, 'prv_mock');
  const graph = {
    nodes: [
      { id: 'tri', type: 'trigger', position: { x: 0, y: 0 }, data: { label: 'T' } },
      { id: 'done1', type: 'agent', position: { x: 0, y: 0 }, data: { label: 'Done', providerId: 'prv_mock', model: 'mock-1' } },
      { id: 'mid', type: 'agent', position: { x: 0, y: 0 }, data: { label: 'Mid', providerId: 'prv_mock', model: 'mock-1', retries: 0 } },
    ],
    edges: [{ id: 'e1', source: 'tri', target: 'done1' }, { id: 'e2', source: 'done1', target: 'mid' }],
  };
  const state = {
    runId: 'run_res', status: 'failed', startedAt: Date.now(), usage: { input: 0, output: 0 }, logs: [], error: 'Interrupted',
    nodes: {
      tri: { status: 'done', text: '', output: 'in', tools: [], workers: {} },
      done1: { status: 'done', text: '', output: 'kept result', tools: [], workers: {} },
      mid: { status: 'error', text: '', tools: [], workers: {}, error: 'Interrupted' },
    },
  };
  sqlRun("INSERT INTO runs (id,user_id,workflow_name,trigger,status,input,graph_json,state_json,started_at) VALUES ('run_res','u_owner','t','manual','failed','in',?,?,0)", JSON.stringify(graph), JSON.stringify(state));
  const ckMessages = [
    { role: 'user', content: 'task' },
    { role: 'assistant', content: '', toolCalls: [{ id: 'c1', name: 'web_fetch', args: { url: 'x' } }] },
    { role: 'tool', toolCallId: 'c1', toolName: 'web_fetch', content: 'EXPENSIVE RESULT ALREADY PAID FOR' },
  ];
  sqlRun('INSERT INTO run_checkpoints (run_id,slot,data_json,updated_at) VALUES (?,?,?,?)', 'run_res', 'mid', JSON.stringify({ messages: ckMessages, finalText: 'part one', step: 1 }), 0);
  assert.throws(() => resumeRunById('run_res', 'u_other'), /Not found/);
  resumeRunById('run_res', 'u_owner');
  let st: any;
  for (let i = 0; i < 200; i++) {
    st = getLiveRun('run_res')?.state;
    if (st && !['running', 'waiting'].includes(st.status)) break;
    await new Promise((r) => setTimeout(r, 100));
  }
  srv.close();
  assert.equal(st.status, 'completed');
  assert.equal(calls.length, 1, 'only the interrupted step called the model, once');
  assert.ok(calls[0].messages.some((m: any) => m.role === 'tool' && /ALREADY PAID/.test(m.content)));
  assert.equal(st.nodes.done1.output, 'kept result');
  assert.match(st.nodes.mid.output, /part one[\s\S]*final answer after checkpoint/);
  assert.ok(!(await import('../src/db.ts')).get("SELECT 1 AS ok FROM run_checkpoints WHERE run_id='run_res'"));
  assert.throws(() => resumeRunById('run_res', 'u_owner'), /Only a failed or stopped/);
});

test('a model that hits its usage limit hands the step to a fallback model on another provider', { timeout: 30_000 }, async () => {
  const http = await import('node:http');
  const { encrypt } = await import('../src/security.ts');
  const { startRun, getLiveRun } = await import('../src/engine/executor.ts');
  const mk = (handler: (res: any) => void) => http.createServer((req, res) => { req.resume(); req.on('end', () => handler(res)); });
  const limited = mk((res) => { res.writeHead(429, { 'content-type': 'application/json' }); res.end(JSON.stringify({ error: { message: "You've hit your usage limit. Try again at 6:03 AM." } })); });
  const backup = mk((res) => { res.writeHead(200, { 'content-type': 'text/event-stream' }); res.write(`data: ${JSON.stringify({ choices: [{ delta: { content: 'checked by backup' }, finish_reason: 'stop' }] })}\n\n`); res.end('data: [DONE]\n\n'); });
  for (const s of [limited, backup]) await new Promise<void>((r) => s.listen(0, '127.0.0.1', () => r()));
  sqlRun('INSERT INTO providers (id,user_id,name,kind,base_url,api_key_enc,models_json,created_at) VALUES (?,?,?,?,?,?,?,?)', 'prv_lim', 'u_owner', 'Limited', 'custom-openai', `http://127.0.0.1:${(limited.address() as any).port}/v1`, encrypt('k'), JSON.stringify([{ id: 'lim-1', name: 'L' }]), 0);
  sqlRun('INSERT INTO providers (id,user_id,name,kind,base_url,api_key_enc,models_json,created_at) VALUES (?,?,?,?,?,?,?,?)', 'prv_bak', 'u_owner', 'Backup', 'custom-openai', `http://127.0.0.1:${(backup.address() as any).port}/v1`, encrypt('k'), JSON.stringify([{ id: 'bak-1', name: 'B' }]), 0);
  sqlRun('UPDATE users SET settings_json=? WHERE id=?', JSON.stringify({ fallbackModels: [{ providerId: 'prv_lim', model: 'lim-1' }, { providerId: 'prv_bak', model: 'bak-1' }] }), 'u_owner');
  const graph: any = {
    nodes: [
      { id: 'tri', type: 'trigger', position: { x: 0, y: 0 }, data: { label: 'T' } },
      { id: 'chk', type: 'agent', position: { x: 0, y: 0 }, data: { label: 'Checker', providerId: 'prv_lim', model: 'lim-1' } },
    ],
    edges: [{ id: 'e', source: 'tri', target: 'chk' }],
  };
  const id = startRun({ userId: 'u_owner', graph, workflowName: 'fb', input: 'x', trigger: 'manual' });
  let st: any;
  for (let i = 0; i < 200; i++) {
    st = getLiveRun(id)?.state;
    if (st && !['running', 'waiting'].includes(st.status)) break;
    await new Promise((r) => setTimeout(r, 100));
  }
  limited.close();
  backup.close();
  assert.equal(st.status, 'completed');
  assert.equal(st.nodes.chk.output, 'checked by backup');
  assert.ok(st.logs.some((l: any) => /hit a usage limit — switching to bak-1/.test(l.message)));
  sqlRun("UPDATE users SET settings_json='{}' WHERE id='u_owner'");
});

test('a step not started yet can get another model while the run is going, and the workflow can keep it', { timeout: 30_000 }, async () => {
  const http = await import('node:http');
  const { encrypt } = await import('../src/security.ts');
  const { startRun, getLiveRun, setRunNodeModel, decideApproval } = await import('../src/engine/executor.ts');
  const { get } = await import('../src/db.ts');
  const hits: string[] = [];
  const mk = (name: string) => http.createServer((req, res) => { req.resume(); req.on('end', () => { hits.push(name); res.writeHead(200, { 'content-type': 'text/event-stream' }); res.write(`data: ${JSON.stringify({ choices: [{ delta: { content: `by ${name}` }, finish_reason: 'stop' }] })}\n\n`); res.end('data: [DONE]\n\n'); }); });
  const a = mk('A'), b = mk('B');
  for (const s of [a, b]) await new Promise<void>((r) => s.listen(0, '127.0.0.1', () => r()));
  sqlRun('INSERT INTO providers (id,user_id,name,kind,base_url,api_key_enc,models_json,created_at) VALUES (?,?,?,?,?,?,?,?)', 'prv_A', 'u_owner', 'A', 'custom-openai', `http://127.0.0.1:${(a.address() as any).port}/v1`, encrypt('k'), JSON.stringify([{ id: 'a-1', name: 'A' }]), 0);
  sqlRun('INSERT INTO providers (id,user_id,name,kind,base_url,api_key_enc,models_json,created_at) VALUES (?,?,?,?,?,?,?,?)', 'prv_B', 'u_owner', 'B', 'custom-openai', `http://127.0.0.1:${(b.address() as any).port}/v1`, encrypt('k'), JSON.stringify([{ id: 'b-1', name: 'B' }]), 0);
  const graph: any = {
    nodes: [
      { id: 'tri', type: 'trigger', position: { x: 0, y: 0 }, data: { label: 'T' } },
      { id: 'gate', type: 'approval', position: { x: 0, y: 0 }, data: { label: 'Gate', question: 'ok?' } },
      { id: 'later', type: 'agent', position: { x: 0, y: 0 }, data: { label: 'Later', providerId: 'prv_A', model: 'a-1' } },
    ],
    edges: [{ id: 'e1', source: 'tri', target: 'gate' }, { id: 'e2', source: 'gate', target: 'later', sourceHandle: 'approved' }],
  };
  sqlRun("INSERT INTO workflows (id,user_id,name,graph_json,webhook_token,created_at,updated_at) VALUES ('wf_m','u_owner','W',?,'t',0,0)", JSON.stringify(graph));
  const id = startRun({ userId: 'u_owner', graph: JSON.parse(JSON.stringify(graph)), workflowId: 'wf_m', workflowName: 'W', input: 'x', trigger: 'manual' });
  for (let i = 0; i < 100 && getLiveRun(id)?.state.nodes.gate?.status !== 'waiting'; i++) await new Promise((r) => setTimeout(r, 100));
  assert.throws(() => setRunNodeModel(id, 'u_owner', 'tri', { providerId: 'prv_B', model: 'b-1' }), /agent steps/);
  const r = setRunNodeModel(id, 'u_owner', 'later', { providerId: 'prv_B', model: 'b-1' }, true);
  assert.equal(r.savedTo, 'W');
  decideApproval(id, 'gate', true);
  let st: any;
  for (let i = 0; i < 100; i++) {
    st = getLiveRun(id)?.state;
    if (st && !['running', 'waiting'].includes(st.status)) break;
    await new Promise((r) => setTimeout(r, 100));
  }
  a.close();
  b.close();
  assert.equal(st.nodes.later.output, 'by B');
  assert.deepEqual(hits, ['B']);
  assert.equal(JSON.parse(get("SELECT graph_json FROM workflows WHERE id='wf_m'")!.graph_json).nodes[2].data.model, 'b-1');
  assert.throws(() => setRunNodeModel(id, 'u_owner', 'later', { providerId: 'prv_A', model: 'a-1' }), /done/);
});

test('tool bridge: Claude Code reaches NeuroSploit tools through a local stdio MCP server', { timeout: 60_000 }, async () => {
  const { default: express } = await import('express');
  const { Client } = await import('@modelcontextprotocol/sdk/client/index.js');
  const { StdioClientTransport } = await import('@modelcontextprotocol/sdk/client/stdio.js');
  const { bridgeRoutes, openBridge } = await import('../src/tools/bridge.ts');
  const app = express();
  app.use(express.json());
  app.use('/api', bridgeRoutes);
  const srv = app.listen(0, '127.0.0.1');
  await new Promise((r) => srv.once('listening', r));
  const port = (srv.address() as any).port;
  const prev = process.env.PORT;
  process.env.PORT = String(port);
  const seen: any[] = [];
  const b = openBridge([{ name: 'run_media_pipeline', description: 'test', parameters: { type: 'object', properties: { text: { type: 'string' } } } }], async (name, args) => {
    seen.push([name, args]);
    const busyDuringCall = b.busy();
    return { result: `${String(args.text).toUpperCase()}:${busyDuringCall}` };
  });
  process.env.PORT = prev;
  const client = new Client({ name: 't', version: '1' });
  try {
    await client.connect(new StdioClientTransport({ command: b.server.command, args: ['--disable-warning=ExperimentalWarning', ...b.server.args], env: { ...process.env, ...b.server.env } as any }));
    const { tools } = await client.listTools();
    assert.deepEqual(tools.map((t) => t.name), ['run_media_pipeline']);
    const r: any = await client.callTool({ name: 'run_media_pipeline', arguments: { text: 'ok' } });
    assert.equal(r.content[0].text, 'OK:true');
    assert.deepEqual(seen, [['run_media_pipeline', { text: 'ok' }]]);
    assert.equal(b.busy(), false);
    // A closed bridge (the CLI call ended) no longer answers.
    b.close();
    const res = await fetch(`${b.server.env.NEUROSPLOIT_BRIDGE_URL}/tools`);
    assert.equal(res.status, 404);
  } finally {
    await client.close();
    srv.close();
  }
});

test('redo from a step: a completed run reruns that step and the ones after it, keeping the rest', { timeout: 30_000 }, async () => {
  const http = await import('node:http');
  const { rerunSteps, getLiveRun } = await import('../src/engine/executor.ts');
  let n = 0;
  const srv = http.createServer((req, res) => {
    let b = '';
    req.on('data', (c) => (b += c));
    req.on('end', () => {
      if (!b.includes('NEUROSPLOIT_DELIVERY_CHECK')) n++; // the steps' own calls, not their delivery checks
      res.writeHead(200, { 'content-type': 'text/event-stream' });
      res.write(`data: ${JSON.stringify({ choices: [{ delta: { content: `redone ${n}` }, finish_reason: 'stop' }] })}\n\n`);
      res.end('data: [DONE]\n\n');
    });
  });
  await new Promise<void>((r) => srv.listen(0, '127.0.0.1', () => r()));
  sqlRun('UPDATE providers SET base_url=? WHERE id=?', `http://127.0.0.1:${(srv.address() as any).port}/v1`, 'prv_mock');
  const agent = (id: string) => ({ id, type: 'agent', position: { x: 0, y: 0 }, data: { label: id, providerId: 'prv_mock', model: 'mock-1' } });
  const graph = {
    nodes: [{ id: 'tri', type: 'trigger', position: { x: 0, y: 0 }, data: { label: 'T' } }, agent('img'), agent('voice'), agent('edit')],
    edges: [{ id: 'e1', source: 'tri', target: 'img' }, { id: 'e2', source: 'tri', target: 'voice' }, { id: 'e3', source: 'voice', target: 'edit' }, { id: 'e4', source: 'img', target: 'edit' }],
  };
  const done = (output: string) => ({ status: 'done', text: output, output, tools: [{ id: 'x', name: 'web_fetch', args: {} }], workers: {}, usage: { input: 0, output: 0 } });
  const state = { runId: 'run_redo', status: 'completed', startedAt: Date.now(), usage: { input: 0, output: 0 }, logs: [], nodes: { tri: done('in'), img: done('280 images'), voice: done('blocked: tool missing'), edit: done('blocked') } };
  sqlRun("INSERT INTO runs (id,user_id,workflow_name,trigger,status,input,graph_json,state_json,started_at) VALUES ('run_redo','u_owner','t','manual','completed','in',?,?,0)", JSON.stringify(graph), JSON.stringify(state));
  assert.throws(() => rerunSteps('run_redo', 'u_other', ['voice']), /Not found/);
  assert.throws(() => rerunSteps('run_redo', 'u_owner', ['nope']), /No such step/);
  assert.deepEqual(rerunSteps('run_redo', 'u_owner', ['voice']).sort(), ['edit', 'voice']);
  let st: any;
  for (let i = 0; i < 200; i++) {
    st = getLiveRun('run_redo')?.state;
    if (st && !['running', 'waiting'].includes(st.status)) break;
    await new Promise((r) => setTimeout(r, 100));
  }
  srv.close();
  assert.equal(st.status, 'completed');
  assert.equal(n, 2, 'only the redone steps called the model');
  assert.equal(st.nodes.img.output, '280 images');
  assert.match(st.nodes.voice.output, /^redone/);
  assert.match(st.nodes.edit.output, /^redone/);
});

test('media file ops: read-only folders can be read (symlinks resolved) but never written; nested output files become artifacts', async () => {
  const root = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'neurosploit-ro-')));
  const outDir = path.join(root, 'out');
  const studio = path.join(root, 'studio');
  const links = path.join(root, 'links');
  fs.mkdirSync(path.join(studio, 'config'), { recursive: true });
  fs.mkdirSync(links, { recursive: true });
  fs.writeFileSync(path.join(studio, 'config', 'canal.json'), '{"voz":{"voice_id":"v1"}}');
  fs.writeFileSync(path.join(root, 'secret.txt'), 'nope');
  fs.symlinkSync(path.join(studio, 'config', 'canal.json'), path.join(links, 'canal.json'));
  fs.symlinkSync(path.join(root, 'secret.txt'), path.join(links, 'escape.txt'));
  sqlRun('UPDATE users SET settings_json=? WHERE id=?', JSON.stringify({ mediaPipeline: { enabled: true, outputDir: outDir, scriptDirs: [], readDirs: [studio, links] } }), 'u_owner');
  sqlRun("INSERT INTO runs (id,user_id,workflow_name,trigger,status,graph_json,started_at) VALUES ('run_ro','u_owner','t','manual','running','{}',0)");
  const t = media.mediaToolImpl('u_owner')!;
  const opts = { userId: 'u_owner', runId: 'run_ro' };
  assert.match(String(await t.run({ program: 'read_file', path: path.join(studio, 'config', 'canal.json') }, undefined, opts)), /v1/);
  assert.match(String(await t.run({ program: 'read_file', path: path.join(links, 'canal.json') }, undefined, opts)), /v1/);
  await assert.rejects(t.run({ program: 'read_file', path: path.join(links, 'escape.txt') }, undefined, opts), /read-only folder/);
  await assert.rejects(t.run({ program: 'read_file', path: path.join(root, 'secret.txt') }, undefined, opts), /read-only folder/);
  await assert.rejects(t.run({ program: 'write_file', path: path.join(studio, 'x.md'), content: 'x' }, undefined, opts), /stay inside the media output folder/);
  await t.run({ program: 'write_file', path: 'canal-dark/05-x/imagens/c1/notes.md', content: '# hi' }, undefined, opts);
  const arts = artifactsOfRun('u_owner', 'run_ro');
  assert.deepEqual(arts.map((a) => [a.name, a.kind]), [['canal-dark/05-x/imagens/c1/notes.md', 'doc']]);
  sqlRun("UPDATE users SET settings_json='{}' WHERE id='u_owner'");
});

test('snapshotMedia follows symlinked folders (once) and sees a file rewritten in place', () => {
  const { snapshotMedia } = artifactsMod;
  const root = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'neurosploit-snap-')));
  const real = path.join(root, 'real', 'ep', 'imagens');
  fs.mkdirSync(real, { recursive: true });
  fs.mkdirSync(path.join(root, 'out'));
  fs.symlinkSync(path.join(root, 'real'), path.join(root, 'out', 'canal'));
  fs.symlinkSync(path.join(root, 'out'), path.join(root, 'real', 'loop')); // a cycle must not hang or duplicate
  const mp4 = path.join(real, '..', 'final.mp4');
  fs.writeFileSync(mp4, 'a');
  const before = snapshotMedia(path.join(root, 'out'), 8, true);
  const key = path.join(root, 'out', 'canal', 'ep', 'final.mp4');
  assert.ok(before.has(key));
  fs.writeFileSync(mp4, 'abc'); // same mtime is possible on a fast rewrite: the size still differs
  const after = snapshotMedia(path.join(root, 'out'), 8, true);
  assert.notEqual(after.get(key), before.get(key));
});

test('tool bridge: a call longer than one long-poll answers each poll once (no double reply)', { timeout: 30_000 }, async () => {
  const { default: express } = await import('express');
  const { bridgeRoutes, openBridge } = await import('../src/tools/bridge.ts');
  const app = express();
  app.use(express.json());
  app.use('/api', bridgeRoutes);
  const errors: unknown[] = [];
  const onErr = (e: unknown) => errors.push(e);
  process.on('unhandledRejection', onErr);
  const srv = app.listen(0, '127.0.0.1');
  await new Promise((r) => srv.once('listening', r));
  const prev = process.env.PORT;
  process.env.PORT = String((srv.address() as any).port);
  const b = openBridge([{ name: 'slow', description: '', parameters: { type: 'object', properties: {} } }], async () => {
    await new Promise((r) => setTimeout(r, 2500));
    return { result: 'finished' };
  });
  process.env.PORT = prev;
  try {
    const base = b.server.env.NEUROSPLOIT_BRIDGE_URL;
    const { job } = await (await fetch(`${base}/call`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ name: 'slow', args: {} }) })).json();
    const first = await (await fetch(`${base}/jobs/${job}?wait=1`)).json();
    assert.equal(first.done, false);
    let r: any;
    do r = await (await fetch(`${base}/jobs/${job}?wait=1`)).json();
    while (!r.done);
    assert.equal(r.result, 'finished');
    await new Promise((res) => setTimeout(res, 200));
    assert.deepEqual(errors, []);
  } finally {
    process.off('unhandledRejection', onErr);
    b.close();
    srv.close();
  }
});

test('an MCP server keeps the logo the user gave it, and only images are accepted', async () => {
  const { createServer, updateServer, getServer, publicServer } = await import('../src/tools/mcp.ts');
  const png = 'data:image/png;base64,iVBORw0KGgo=';
  const s = createServer('u_owner', { name: 'Logo test', transport: 'http', auth: 'none', config: { url: 'https://example.com/mcp' }, logo: png });
  assert.equal(publicServer(getServer('u_owner', s.id)!).logo, png);
  updateServer('u_owner', s.id, { logo: null });
  assert.equal(getServer('u_owner', s.id)!.logo, null);
  updateServer('u_owner', s.id, { name: 'Renamed' });
  assert.equal(getServer('u_owner', s.id)!.logo, null);
});
