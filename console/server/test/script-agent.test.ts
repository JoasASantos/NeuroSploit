import './helpers.ts';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { after, before, test } from 'node:test';

const { run: q } = await import('../src/db.ts');
const { encrypt } = await import('../src/security.ts');
const { briefArgs, getLiveRun, resumeRunById, scriptLane, startRun, lastCommandFailed } = await import('../src/engine/executor.ts');

/** An OpenAI-compatible model that follows `turn`: what to answer given the messages so far. */
let delivered = true;
let turn: (messages: any[], tools: string[]) => { text?: string; script?: Record<string, unknown> };
const requests: any[] = [];
const srv = http.createServer((req, res) => {
  let body = '';
  req.on('data', (c) => (body += c));
  req.on('end', () => {
    const j = JSON.parse(body);
    res.writeHead(200, { 'content-type': 'text/event-stream' });
    const send = (o: any) => res.write(`data: ${JSON.stringify(o)}\n\n`);
    if (/NEUROSPLOIT_DELIVERY_CHECK/.test(j.messages[0].content)) send({ choices: [{ delta: { content: JSON.stringify(delivered ? { delivered } : { delivered, missing: 'a file' }) }, finish_reason: 'stop' }] });
    else {
      requests.push(j);
      const t = turn(j.messages, (j.tools || []).map((x: any) => x.function.name));
      if (t.script) send({ choices: [{ delta: { tool_calls: [{ index: 0, id: `c${requests.length}`, function: { name: 'run_script', arguments: JSON.stringify(t.script) } }] }, finish_reason: 'tool_calls' }] });
      else send({ choices: [{ delta: { content: t.text }, finish_reason: 'stop' }] });
    }
    send({ choices: [], usage: { prompt_tokens: 10, completion_tokens: 5 } });
    res.end('data: [DONE]\n\n');
  });
});
const out = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'syn-script-out-')));
const scripts = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'syn-script-py-')));
const settings = { mediaPipeline: { enabled: true, outputDir: out, scriptDirs: [scripts] } };
const setUser = (extra: any = {}) => q("UPDATE users SET settings_json=? WHERE id='u_scr'", JSON.stringify({ ...settings, defaultModel: { providerId: 'prv_scr', model: 'm' }, ...extra }));
const prevExec = process.env.NEUROSPLOIT_HOST_EXEC;

before(async () => {
  process.env.NEUROSPLOIT_HOST_EXEC = 'all';
  await new Promise<void>((r) => srv.listen(0, '127.0.0.1', () => r()));
  fs.writeFileSync(path.join(scripts, 'render.py'), 'import sys\nopen(sys.argv[1], "a").write("x")\nprint("rendered")\n');
  fs.writeFileSync(path.join(scripts, 'fails.py'), 'import sys\nprint("boom")\nsys.exit(3)\n');
  q("INSERT INTO users (id,email,name,password_hash,created_at) VALUES ('u_scr','s@t','S','x',0)");
  q("INSERT INTO providers (id,user_id,name,kind,base_url,api_key_enc,models_json,created_at) VALUES ('prv_scr','u_scr','Mock','custom-openai',?,?,?,0)", `http://127.0.0.1:${(srv.address() as any).port}/v1`, encrypt('k'), JSON.stringify([{ id: 'm', name: 'M' }]));
  setUser();
});
after(() => {
  srv.close();
  if (prevExec === undefined) delete process.env.NEUROSPLOIT_HOST_EXEC; else process.env.NEUROSPLOIT_HOST_EXEC = prevExec;
});

const finish = async (id: string) => {
  for (let i = 0; i < 400; i++) {
    const st = getLiveRun(id)?.state;
    if (st && !['running', 'waiting'].includes(st.status)) return st as any;
    await new Promise((r) => setTimeout(r, 50));
  }
  throw new Error('run did not finish');
};
const start = (data: any = {}, graphExtra: any = {}) => startRun({
  userId: 'u_scr', workflowName: 'script', input: '', trigger: 'manual', ...graphExtra,
  graph: {
    nodes: [
      { id: 'tri', type: 'trigger', position: { x: 0, y: 0 }, data: { label: 'T', mode: 'manual' } },
      { id: 'a', type: 'agent', position: { x: 0, y: 0 }, data: { label: 'A', agentName: 'A', instruction: 'Do it.', providerId: 'prv_scr', model: 'm', tools: ['run_media_pipeline'], retries: 0, ...data } },
    ],
    edges: [{ id: 'e1', source: 'tri', target: 'a' }],
  } as any,
});
const toolText = (messages: any[]) => messages.filter((m) => m.role === 'tool').at(-1)?.content || '';

test('an agent does many tool calls in one script: real files, nested records, only the result comes back', { timeout: 60_000 }, async () => {
  requests.length = 0;
  turn = (m, tools) => {
    assert.ok(tools.includes('run_script') && tools.includes('run_media_pipeline'));
    return toolText(m) ? { text: `Done. ${toolText(m).split('\n')[0]}` } : { script: { title: 'Write notes', code: `
      await parallel([1, 2, 3, 4, 5], (i) => tools.run_media_pipeline({ program: 'write_file', path: 'ep/n' + i + '.md', content: 'note ' + i + 'y'.repeat(5000) }));
      const files = (await tools.run_media_pipeline({ program: 'list_dir', path: 'ep' })).entries.map((e) => e.split(' ')[0]);
      let total = 0;
      for (const f of files) total += (await tools.run_media_pipeline({ program: 'read_file', path: f.includes('/') ? f : 'ep/' + f })).length;
      return files.length + ' files, ' + total + ' characters';` } };
  };
  const st = await finish(start());
  assert.equal(st.status, 'completed', JSON.stringify(st.nodes.a).slice(0, 3000));
  assert.match(st.nodes.a.output, /5 files, 25030 characters/);
  assert.equal(fs.readdirSync(path.join(out, 'ep')).length, 5);
  const tools = st.nodes.a.tools;
  const outer = tools.find((t: any) => t.name === 'run_script');
  const inner = tools.filter((t: any) => t.parentId);
  assert.equal(inner.length, 11);
  assert.ok(inner.every((t: any) => t.parentId === outer.id && t.status === 'done'));
  assert.ok(inner.every((t: any) => t.result.length < 2200), 'the run does not store every file a script read');
  assert.match(outer.result, /11 tool calls: run_media_pipeline ×11/);
  assert.equal(requests.length, 2, 'two model requests, not twelve');
  assert.ok(toolText(requests[1].messages).length < 500);
  assert.ok(st.logs.some((l: any) => /ran a script \(Write notes\): 11 tool call/.test(l.message)));
});

test('a script cannot reach a tool the step does not have, nor start another script', { timeout: 60_000 }, async () => {
  turn = (m) => toolText(m) ? { text: 'ok' } : { script: { code: `
    const tries = [];
    for (const [n, a] of [['web_fetch', { url: 'http://x.test' }], ['run_script', { code: 'return 1' }], ['run_command', { command: 'id' }]])
      try { await call(n, a); tries.push('RAN ' + n); } catch (e) { tries.push(e.message.slice(0, 30)); }
    return tries;` } };
  const st = await finish(start());
  const outer = st.nodes.a.tools.find((t: any) => t.name === 'run_script');
  assert.doesNotMatch(outer.result, /RAN/);
  assert.equal((outer.result.match(/No tool/g) || []).length, 3);
});

test('a hidden failure is still reported to the model', { timeout: 60_000 }, async () => {
  turn = (m) => toolText(m) ? { text: 'BLOCKED: it fails' } : { script: { code: "await tools.run_media_pipeline({ program: 'script', script: 'fails.py', args: [] }); return 'all good'" } };
  requests.length = 0;
  await finish(start({ continueOnError: true }));
  assert.match(toolText(requests[1].messages), /all good[\s\S]*1 failed[\s\S]*exit code 3: boom/);
});

test('resume: running the same script again reuses its finished renders', { timeout: 60_000 }, async () => {
  const marker = path.join(out, 'count.txt');
  let give = 'BLOCKED: waiting for a file';
  // The script is cut short after the render, as when the server stops: its render is done, the script is not.
  turn = (m) => toolText(m) ? { text: give } : { script: { code: `const r = await tools.run_media_pipeline({ program: 'script', script: 'render.py', args: [${JSON.stringify(marker)}] }); return 'exit ' + r.exitCode` } };
  delivered = false;
  const id = start();
  assert.equal((await finish(id)).status, 'failed');
  delivered = true;
  const ran = fs.readFileSync(marker, 'utf8').length;
  give = 'All rendered.';
  requests.length = 0;
  q('DELETE FROM run_checkpoints WHERE run_id=?', id);
  resumeRunById(id, 'u_scr');
  const st = await finish(id);
  assert.equal(st.status, 'completed', st.error);
  assert.equal(fs.readFileSync(marker, 'utf8').length, ran, 'not rendered again');
  assert.match(toolText(requests.at(-1).messages), /exit 0[\s\S]*1 reused from before/);
});

test('stopping the run stops a script that is waiting', { timeout: 30_000 }, async () => {
  const { cancelRun } = await import('../src/engine/executor.ts');
  turn = () => ({ script: { code: 'await sleep(60000)' } });
  const id = start();
  while (!getLiveRun(id)?.state.nodes.a?.tools?.length) await new Promise((r) => setTimeout(r, 20));
  const t = Date.now();
  cancelRun(id);
  assert.equal((await finish(id)).status, 'cancelled');
  assert.ok(Date.now() - t < 5000);
});

test('the setting turns scripts off; lanes keep heavy work apart; a probe in a script is not a failed render', { timeout: 60_000 }, async () => {
  setUser({ scriptMode: false });
  let offered: string[] = [];
  turn = (_, tools) => ((offered = tools), { text: 'hi' });
  await finish(start());
  setUser();
  assert.deepEqual(offered, ['run_media_pipeline', 'recall'], 'without scripts nothing changes');
  assert.equal(scriptLane('run_command', {}).max, 1);
  assert.equal(scriptLane('run_media_pipeline', { program: 'ffmpeg' }).max, 2);
  assert.equal(scriptLane('run_media_pipeline', { program: 'read_file' }).max, 6);
  const bad = { name: 'run_media_pipeline', status: 'done', result: '{"exitCode": 1, "output": "x"}' };
  assert.equal(lastCommandFailed([{ ...bad, parentId: 's', args: { program: 'ffprobe' } }]), null);
  assert.ok(lastCommandFailed([{ ...bad, parentId: 's', args: { program: 'ffmpeg' } }]));
});

test('the delivery check sees that a long file was saved whole, not a cut argument', () => {
  const text = briefArgs({ program: 'write_file', path: 'a.md', content: 'x'.repeat(5000), args: Array.from({ length: 40 }, (_, i) => i) });
  assert.match(text, /"path":"a\.md"/);
  assert.match(text, /5000 characters in all/);
  assert.match(text, /40 items in all/);
  assert.doesNotThrow(() => JSON.parse(text));
  assert.ok(text.length < 400);
});
