import './helpers.ts';
import assert from 'node:assert/strict';
import { test } from 'node:test';

const { __test } = await import('../src/providers/cli.ts');
const { isPrivateAddress, TOOLS } = await import('../src/tools/index.ts');
const { applyEditTool, runProjectTool } = await import('../src/engine/project.ts');
const { parseToolCalls, visible } = __test;

// Build XML-style tool calls piece by piece (as models emit them).
const lt = '<';
const tag = (ns: string, name: string, attrs: string, body: string) => `${lt}${ns}${name}${attrs}>${body}${lt}/${ns}${name}>`;
const call = (ns: string, tool: string, params: Record<string, string>) =>
  tag(ns, 'invoke', ` name="${tool}"`, Object.entries(params).map(([k, v]) => tag(ns, 'parameter', ` name="${k}"`, v)).join(''));

test('tool calls: JSON protocol', () => {
  const r = parseToolCalls('Looking. <tool_call>{"name":"dns_lookup","arguments":{"host":"example.com"}}</tool_call>');
  assert.equal(r.text, 'Looking.');
  assert.deepEqual(r.calls.map((c) => [c.name, c.args]), [['dns_lookup', { host: 'example.com' }]]);
});
test('tool calls: XML invoke, plain and namespaced inside a wrapper', () => {
  const a = parseToolCalls('Reading.' + call('', 'read_file', { path: 'a.js', start: '1' }));
  assert.deepEqual(a.calls.map((c) => [c.name, c.args]), [['read_file', { path: 'a.js', start: 1 }]]);
  const b = parseToolCalls('Go.' + tag('fn:', 'function_calls', '', call('fn:', 'list_files', { dir: 'src' })));
  assert.equal(b.text, 'Go.');
  assert.deepEqual(b.calls.map((c) => c.name), ['list_files']);
});
test('tool calls: ordinary HTML is not a call', () => {
  assert.equal(parseToolCalls('a <b>bold</b> answer').calls.length, 0);
});
test('streaming hides partial call markers', () => {
  assert.equal(visible('Hello <inv'), 'Hello ');
  assert.equal(visible('Hello <fn:inv'), 'Hello ');
  assert.equal(visible('Hello <tool_c'), 'Hello ');
  assert.equal(visible('a < b and <b>x</b>'), 'a < b and <b>x</b>');
});

test('network guard: private and metadata addresses are blocked', () => {
  for (const ip of ['127.0.0.1', '10.0.0.5', '172.20.1.1', '192.168.0.1', '169.254.169.254', '100.64.0.1', '::1', 'fd00::1', 'fe80::1', '::ffff:127.0.0.1']) assert.ok(isPrivateAddress(ip), ip);
  for (const ip of ['8.8.8.8', '1.1.1.1', '2606:4700::1111']) assert.ok(!isPrivateAddress(ip), ip);
});
test('network guard: tools refuse internal targets', async () => {
  const run = (n: string, a: any) => TOOLS.find((t) => t.def.name === n)!.run(a, undefined, {});
  await assert.rejects(run('web_fetch', { url: 'http://127.0.0.1:1/' }), /Blocked/);
  await assert.rejects(run('http_request', { url: 'http://localhost:1/' }), /Blocked/);
  await assert.rejects(run('port_scan', { host: '10.0.0.1', ports: '22' }), /Blocked/);
});

test('edit_file: exact, unique replacements', () => {
  const files = new Map([['src/a.js', 'const a = 1;\nconst b = 1;\n']]);
  assert.equal(applyEditTool(files, 'edit_file', { path: 'src/a.js', old_string: 'const a = 1;', new_string: 'const a = 2;' }).content, 'const a = 2;\nconst b = 1;\n');
  assert.throws(() => applyEditTool(files, 'edit_file', { path: 'src/a.js', old_string: '= 1;', new_string: '= 3;' }), /occurs 2 times/);
  assert.equal(applyEditTool(files, 'edit_file', { path: 'src/a.js', old_string: '= 1;', new_string: '= 3;', replace_all: true }).content, 'const a = 3;\nconst b = 3;\n');
  assert.throws(() => applyEditTool(files, 'edit_file', { path: 'src/a.js', old_string: 'nope', new_string: 'x' }), /not found/);
  assert.throws(() => applyEditTool(files, 'write_file', { path: '../escape.js', content: 'x' }), /relative path/);
});
test('project tools: read with line numbers, search, helpful misses', () => {
  const files = new Map([['src/server.js', 'line one\nline two'], ['README.md', 'Two lines']]);
  assert.match(runProjectTool(files, 'read_file', { path: 'src/server.js' }), /\s1 {2}line one/);
  assert.match(runProjectTool(files, 'search_files', { query: 'two' }), /src\/server\.js:2/);
  assert.throws(() => runProjectTool(files, 'read_file', { path: 'server.js' }), /Did you mean: src\/server\.js/);
});

test('download saves a direct file with the run, refuses internal addresses and never overwrites', async () => {
  const http = await import('node:http');
  const fsm = await import('node:fs');
  const { downloadToolImpl } = await import('../src/tools/download.ts');
  const srv = http.createServer((_q, r) => { r.writeHead(200, { 'content-type': 'application/pdf' }); r.end('%PDF-1.4 test'); }).listen(0, '127.0.0.1');
  await new Promise((r) => srv.once('listening', r));
  try {
    const url = `http://127.0.0.1:${(srv.address() as any).port}/files/report`;
    const tool = downloadToolImpl('u_dl');
    await assert.rejects(tool.run({ url }, undefined, { runId: 'run_dl' }), /private|internal/i);
    const a: any = await tool.run({ url }, undefined, { runId: 'run_dl', allowPrivate: true });
    assert.match(a.saved, /run_dl[\\/]downloads[\\/]report\.pdf$/);
    assert.equal(fsm.readFileSync(a.saved, 'utf8'), '%PDF-1.4 test');
    const b: any = await tool.run({ url }, undefined, { runId: 'run_dl', allowPrivate: true });
    assert.match(b.saved, /report-2\.pdf$/);
    await assert.rejects(tool.run({ url, save_as: '../x.pdf' }, undefined, { runId: 'run_dl', allowPrivate: true }), /relative path/);
  } finally {
    srv.close();
  }
});

test('effort reaches Claude Code and Codex as their own flags', async () => {
  const { __test } = await import('../src/providers/cli.ts');
  const claude = __test.buildArgs('cli-claude', { effort: 'high' });
  assert.deepEqual(claude.slice(claude.indexOf('--effort'), claude.indexOf('--effort') + 2), ['--effort', 'high']);
  assert.ok(__test.buildArgs('cli-codex', { effort: 'low' }).includes('model_reasoning_effort="low"'));
  assert.ok(!__test.buildArgs('cli-claude', {}).includes('--effort'));
});

test('Codex gets NeuroSploit tools as a pre-approved MCP server, with the bridge address kept out of argv', () => {
  const args = __test.buildArgs('cli-codex', { mcpServers: { neurosploit: { command: '/usr/bin/node', args: ['/x/bridge-mcp.ts'], env: { NEUROSPLOIT_BRIDGE_URL: 'http://127.0.0.1:8787/api/bridge/SECRET' } } } } as any);
  const joined = args.join(' ');
  assert.ok(joined.includes('mcp_servers.neurosploit.command="/usr/bin/node"'));
  assert.ok(joined.includes('mcp_servers.neurosploit.env_vars=["NEUROSPLOIT_BRIDGE_URL"]'));
  assert.ok(joined.includes('mcp_servers.neurosploit.default_tools_approval_mode="approve"'));
  assert.ok(!joined.includes('SECRET'), 'the token must not be on the command line');
});

test('media pipeline: extra output folders and disk_free', async () => {
  const fs = await import('node:fs');
  const os = await import('node:os');
  const path = await import('node:path');
  const { run: q } = await import('../src/db.ts');
  const { mediaConfig, mediaToolImpl } = await import('../src/tools/media.ts');
  const prev = process.env.NEUROSPLOIT_HOST_EXEC;
  process.env.NEUROSPLOIT_HOST_EXEC = 'all';
  try {
    const out = fs.mkdtempSync(path.join(os.tmpdir(), 'syn-out-'));
    const extra = fs.mkdtempSync(path.join(os.tmpdir(), 'syn-extra-'));
    q("INSERT OR IGNORE INTO users (id,email,name,password_hash,created_at,settings_json) VALUES ('u_mp','mp@t','M','x',0,'{}')");
    q("UPDATE users SET settings_json=? WHERE id='u_mp'", JSON.stringify({ mediaPipeline: { enabled: true, outputDir: out, extraOutputDirs: [extra] } }));
    assert.deepEqual(mediaConfig('u_mp').writeDirs, [path.resolve(out), path.resolve(extra)]);
    const tool = mediaToolImpl('u_mp')!;
    const target = path.join(extra, 'ep2', 'roteiro.md');
    await tool.run({ program: 'write_file', path: target, content: 'oi' }, undefined, { userId: 'u_mp' } as any);
    assert.equal(fs.readFileSync(target, 'utf8'), 'oi');
    await assert.rejects(tool.run({ program: 'write_file', path: path.join(os.tmpdir(), 'elsewhere.md'), content: 'x' }, undefined, { userId: 'u_mp' } as any), /outside|inside the media output/);
    const free: any = await tool.run({ program: 'disk_free' }, undefined, { userId: 'u_mp' } as any);
    assert.ok(free.freeGB > 0 && free.totalGB >= free.freeGB);
  } finally {
    if (prev === undefined) delete process.env.NEUROSPLOIT_HOST_EXEC; else process.env.NEUROSPLOIT_HOST_EXEC = prev;
  }
});
