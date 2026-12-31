import './helpers.ts';
import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { run as q } from '../src/db.ts';
import { lastCommandFailed } from '../src/engine/executor.ts';
import { checkWrites, dependencies } from '../src/engine/validation.ts';

test('a step whose last command failed is not done; a later success or a read-only call does not count against it', () => {
  const ok = (exitCode: number) => ({ name: 'run_media_pipeline', status: 'done', result: JSON.stringify({ command: 'python3 render.py', exitCode, output: exitCode ? 'Traceback\nFileNotFoundError: narracao/01.wav' : 'ok' }) });
  assert.match(lastCommandFailed([ok(0), ok(1)])!, /exit code 1.*FileNotFoundError/);
  assert.equal(lastCommandFailed([ok(1), ok(0)]), null);
  assert.equal(lastCommandFailed([ok(0)]), null);
  assert.equal(lastCommandFailed([]), null);
  assert.equal(lastCommandFailed([{ name: 'run_media_pipeline', status: 'done', result: '{"entries":[]}' }]), null, 'list_dir has no exit code');
  assert.equal(lastCommandFailed([{ ...ok(1), workerId: 'w1' }]), null, "a worker's command is the worker's business");
  assert.match(lastCommandFailed([{ name: 'run_media_pipeline', status: 'done', result: 'Untrusted tool output:\n' + JSON.stringify({ command: 'ffmpeg', exitCode: null, timedOut: true, output: '' }) }])!, /timed out/);
});

test('two parallel steps that each hand back an unnamed page do not conflict; named files still do', () => {
  const graph: any = {
    nodes: [
      { id: 't', type: 'trigger', position: { x: 0, y: 0 }, data: {} },
      { id: 'a', type: 'agent', position: { x: 0, y: 0 }, data: { outputFormat: 'html' } },
      { id: 'b', type: 'agent', position: { x: 0, y: 0 }, data: { outputFormat: 'html' } },
    ],
    edges: [{ id: 'e1', source: 't', target: 'a' }, { id: 'e2', source: 't', target: 'b' }],
  };
  const page = (title: string) => '```html\n<!doctype html><title>' + title + '</title>\n```';
  const state = (ta: string, tb: string): any => ({ status: 'running', nodes: { a: { status: 'done', text: ta, finishedAt: 1 }, b: { status: 'done', text: tb, finishedAt: 2 } } });
  const anc = dependencies(graph);
  assert.doesNotThrow(() => checkWrites(graph, state(page('demo'), page('diagram')), anc, false));
  const named = (title: string) => '```html index.html\n<!doctype html><title>' + title + '</title>\n```';
  assert.throws(() => checkWrites(graph, state(named('demo'), named('diagram')), anc, false), /Conflicting edits to index.html/);
});

test('media scripts: a stray "-I" is not passed to the script, and a tool step fails when its program fails', async () => {
  const { mediaToolImpl } = await import('../src/tools/media.ts');
  const prev = process.env.NEUROSPLOIT_HOST_EXEC;
  process.env.NEUROSPLOIT_HOST_EXEC = 'all';
  try {
    const out = fs.mkdtempSync(path.join(os.tmpdir(), 'syn-nfs-out-'));
    const scripts = fs.mkdtempSync(path.join(os.tmpdir(), 'syn-nfs-scripts-'));
    fs.writeFileSync(path.join(scripts, 'echo_args.py'), 'import sys\nprint("ARGS", sys.argv[1:])\n');
    fs.writeFileSync(path.join(scripts, 'fails.py'), 'import sys\nprint("boom")\nsys.exit(3)\n');
    q("INSERT OR IGNORE INTO users (id,email,name,password_hash,created_at,settings_json) VALUES ('u_nfs','nfs@t','N','x',0,'{}')");
    q("UPDATE users SET settings_json=? WHERE id='u_nfs'", JSON.stringify({ mediaPipeline: { enabled: true, outputDir: out, scriptDirs: [scripts] } }));
    const tool = mediaToolImpl('u_nfs')!;
    const r: any = await tool.run({ program: 'script', script: 'echo_args.py', args: ['-I', out] }, undefined, { userId: 'u_nfs' } as any);
    assert.equal(r.exitCode, 0);
    assert.match(r.output, /ARGS \['\/.+'\]/);
    assert.doesNotMatch(r.output, /'-I'/);
    const f: any = await tool.run({ program: 'script', script: 'fails.py', args: [] }, undefined, { userId: 'u_nfs' } as any);
    assert.equal(f.exitCode, 3);
  } finally {
    if (prev === undefined) delete process.env.NEUROSPLOIT_HOST_EXEC; else process.env.NEUROSPLOIT_HOST_EXEC = prev;
  }
});

test('a tool step whose script exits non-zero fails the run instead of passing a crash downstream', { timeout: 60_000 }, async () => {
  const { getLiveRun, startRun } = await import('../src/engine/executor.ts');
  const prev = process.env.NEUROSPLOIT_HOST_EXEC;
  process.env.NEUROSPLOIT_HOST_EXEC = 'all';
  try {
    const out = fs.mkdtempSync(path.join(os.tmpdir(), 'syn-nfs2-out-'));
    const scripts = fs.mkdtempSync(path.join(os.tmpdir(), 'syn-nfs2-scripts-'));
    fs.writeFileSync(path.join(scripts, 'render.py'), 'import sys\nprint("ModuleNotFoundError: No module named \'nope_pkg_zz\'" if False else "render crashed")\nsys.exit(2)\n');
    q("INSERT OR IGNORE INTO users (id,email,name,password_hash,created_at,settings_json) VALUES ('u_nfs2','nfs2@t','N','x',0,'{}')");
    q("UPDATE users SET settings_json=? WHERE id='u_nfs2'", JSON.stringify({ mediaPipeline: { enabled: true, outputDir: out, scriptDirs: [scripts] } }));
    const graph: any = {
      nodes: [
        { id: 'tri', type: 'trigger', position: { x: 0, y: 0 }, data: { label: 'T', mode: 'manual' } },
        { id: 'render', type: 'tool', position: { x: 0, y: 0 }, data: { label: 'Render', tool: 'run_media_pipeline', params: { program: 'script', script: 'render.py', args: [] } } },
        { id: 'after', type: 'agent', position: { x: 0, y: 0 }, data: { label: 'After', agentName: 'After', instruction: 'Summarise.', providerId: 'sandbox', model: 'sim-swift', outputFormat: 'markdown' } },
      ],
      edges: [{ id: 'e1', source: 'tri', target: 'render' }, { id: 'e2', source: 'render', target: 'after' }],
    };
    const id = startRun({ userId: 'u_nfs2', graph, workflowName: 'nfs', input: '', trigger: 'manual' });
    let st: any;
    for (let i = 0; i < 400; i++) {
      st = getLiveRun(id)?.state;
      if (st && !['running', 'waiting'].includes(st.status)) break;
      await new Promise((r) => setTimeout(r, 100));
    }
    assert.equal(st.nodes.render.status, 'error');
    assert.match(st.nodes.render.error, /exited with code 2/);
    assert.notEqual(st.nodes.after?.status, 'done');
    assert.equal(st.status, 'failed');
  } finally {
    if (prev === undefined) delete process.env.NEUROSPLOIT_HOST_EXEC; else process.env.NEUROSPLOIT_HOST_EXEC = prev;
  }
});

test('a failed step stops the run: a step joining it with another finished branch does not start', { timeout: 60_000 }, async () => {
  const { getLiveRun, startRun } = await import('../src/engine/executor.ts');
  const prev = process.env.NEUROSPLOIT_HOST_EXEC;
  process.env.NEUROSPLOIT_HOST_EXEC = 'all';
  try {
    const out = fs.mkdtempSync(path.join(os.tmpdir(), 'syn-nfs3-out-'));
    const scripts = fs.mkdtempSync(path.join(os.tmpdir(), 'syn-nfs3-scripts-'));
    fs.writeFileSync(path.join(scripts, 'render.py'), 'import sys\nprint("usage: render.py pasta\\nrender.py: error: unrecognized arguments: --pasta")\nsys.exit(2)\n');
    q("INSERT OR IGNORE INTO users (id,email,name,password_hash,created_at,settings_json) VALUES ('u_nfs3','nfs3@t','N','x',0,'{}')");
    q("UPDATE users SET settings_json=? WHERE id='u_nfs3'", JSON.stringify({ mediaPipeline: { enabled: true, outputDir: out, scriptDirs: [scripts] } }));
    const agent = (id: string) => ({ id, type: 'agent', position: { x: 0, y: 0 }, data: { label: id, agentName: id, instruction: 'Summarise.', providerId: 'sandbox', model: 'sim-swift', outputFormat: 'markdown' } });
    const graph: any = {
      nodes: [
        { id: 'tri', type: 'trigger', position: { x: 0, y: 0 }, data: { label: 'T', mode: 'manual' } },
        { id: 'render', type: 'tool', position: { x: 0, y: 0 }, data: { label: 'Render', tool: 'run_media_pipeline', params: { program: 'script', script: 'render.py', args: ['--pasta', 'x'] } } },
        agent('side'),
        agent('join'),
      ],
      edges: [
        { id: 'e1', source: 'tri', target: 'render' }, { id: 'e2', source: 'tri', target: 'side' },
        { id: 'e3', source: 'render', target: 'join' }, { id: 'e4', source: 'side', target: 'join' },
      ],
    };
    const id = startRun({ userId: 'u_nfs3', graph, workflowName: 'nfs3', input: '', trigger: 'manual' });
    let st: any;
    for (let i = 0; i < 400; i++) {
      st = getLiveRun(id)?.state;
      if (st && !['running', 'waiting'].includes(st.status)) break;
      await new Promise((r) => setTimeout(r, 100));
    }
    assert.equal(st.nodes.render.status, 'error');
    assert.notEqual(st.nodes.join?.status, 'done', 'the join must not run on a failed input');
    assert.notEqual(st.nodes.join?.status, 'running');
    assert.equal(st.status, 'failed');
    assert.ok(st.logs.some((l: any) => /Stopped: Render failed/.test(l.message)));
  } finally {
    if (prev === undefined) delete process.env.NEUROSPLOIT_HOST_EXEC; else process.env.NEUROSPLOIT_HOST_EXEC = prev;
  }
});

test('auto-repair gets the tools the step got at run time, so it can actually open and fix files', async () => {
  const { repairTools } = await import('../src/engine/executor.ts');
  const { userToolset } = await import('../src/tools/registry.ts');
  const out = fs.mkdtempSync(path.join(os.tmpdir(), 'syn-rt-out-'));
  q("INSERT OR IGNORE INTO users (id,email,name,password_hash,created_at,settings_json) VALUES ('u_rt','rt@t','R','x',0,'{}')");
  q("UPDATE users SET settings_json=? WHERE id='u_rt'", JSON.stringify({ mediaPipeline: { enabled: true, outputDir: out, scriptDirs: [] } }));
  const prev = process.env.NEUROSPLOIT_HOST_EXEC;
  process.env.NEUROSPLOIT_HOST_EXEC = 'all';
  const ctx = { userId: 'u_rt', toolset: userToolset('u_rt') };
  if (prev === undefined) delete process.env.NEUROSPLOIT_HOST_EXEC; else process.env.NEUROSPLOIT_HOST_EXEC = prev;
  assert.ok(ctx.toolset.byName.has('run_media_pipeline'), 'media pipeline is set up for this user');
  // A step with no tools of its own whose instructions use the media pipeline (like a "review" step).
  const review: any = { id: 'r', type: 'agent', position: { x: 0, y: 0 }, data: { instruction: 'Read roteiro.md with run_media_pipeline, run the QA and save roteiro_revisado.md.', tools: [] } };
  assert.ok(repairTools(ctx, review).includes('run_media_pipeline'));
  const tool: any = { id: 't', type: 'tool', position: { x: 0, y: 0 }, data: { tool: 'run_media_pipeline' } };
  assert.deepEqual(repairTools(ctx, tool), ['run_media_pipeline']);
});

test('auto-fix only accepts real, changed settings', async () => {
  const { parseToolFix } = await import('../src/engine/executor.ts');
  const cur = { program: 'script', script: 'render_diagramas.py', args: ['--pasta', 'dir'] };
  assert.deepEqual(parseToolFix('```json\n{"fixable":true,"params":{"program":"script","script":"render_diagramas.py","args":["dir"]},"reason":"pasta is positional"}\n```', cur)?.params.args, ['dir']);
  assert.equal(parseToolFix('{"fixable":false,"reason":"program missing"}', cur), null);
  assert.equal(parseToolFix(JSON.stringify({ fixable: true, params: cur }), cur), null, 'same settings are no fix');
  assert.equal(parseToolFix('not json', cur), null);
  assert.equal(parseToolFix('{"fixable":true,"params":[1]}', cur), null);
});

test('auto-repair: only an explicit FIXED line counts, settings come from its json block', async () => {
  const { parseRepair } = await import('../src/engine/executor.ts');
  const cur = { program: 'script', script: 'r.py', args: ['--pasta', 'd'] };
  const ok = parseRepair('Ran --help: folder is positional.\n```json\n{"params":{"program":"script","script":"r.py","args":["d"]}}\n```\nFIXED: pass the folder as a positional argument', cur);
  assert.equal(ok.fixed, true);
  assert.deepEqual(ok.params?.args, ['d']);
  const env = parseRepair('Installed playwright with uv.\n**FIXED:** installed the missing playwright package', cur);
  assert.equal(env.fixed, true);
  assert.equal(env.params, undefined);
  assert.match(env.summary, /playwright/);
  assert.equal(parseRepair('CANNOT_FIX: needs a HeyGen login — sign in under Settings → MCP', cur).fixed, false);
  assert.equal(parseRepair('I looked around and it should work now.', cur).fixed, false, 'no FIXED line, no fix');
});

test('delivery check: only an explicit "not delivered" blocks a step', async () => {
  const { parseDelivery } = await import('../src/engine/executor.ts');
  assert.match(parseDelivery('{"delivered": false, "missing": "nenhum MP4 final foi gerado"}')!, /MP4/);
  assert.equal(parseDelivery('```json\n{"delivered": true}\n```'), null);
  assert.equal(parseDelivery('I think it is fine'), null, 'an unclear check never blocks');
});

test('a file seen through a linked folder is listed once', async () => {
  const { registerArtifact, artifactsOfRun } = await import('../src/engine/artifacts.ts');
  const real = fs.mkdtempSync(path.join(os.tmpdir(), 'syn-link-real-'));
  const link = real + '-link';
  fs.symlinkSync(real, link);
  fs.writeFileSync(path.join(real, 'a.json'), '{}');
  q("INSERT OR IGNORE INTO users (id,email,name,password_hash,created_at,settings_json) VALUES ('u_link','link@t','L','x',0,'{}')");
  q("INSERT OR IGNORE INTO runs (id,user_id,workflow_name,status,graph_json,state_json,input,trigger,started_at) VALUES ('run_link','u_link','w','completed','{}','{}','','manual',0)");
  registerArtifact({ userId: 'u_link', runId: 'run_link', file: path.join(link, 'a.json') });
  registerArtifact({ userId: 'u_link', runId: 'run_link', file: path.join(real, 'a.json') });
  assert.equal(artifactsOfRun('u_link', 'run_link').length, 1);
});

test('Stop ends a run even when a step is stuck waiting on something that never answers', { timeout: 60_000 }, async () => {
  const { getLiveRun, startRun, cancelRun } = await import('../src/engine/executor.ts');
  const prev = process.env.NEUROSPLOIT_HOST_EXEC;
  process.env.NEUROSPLOIT_HOST_EXEC = 'all';
  try {
    const out = fs.mkdtempSync(path.join(os.tmpdir(), 'syn-stop-out-'));
    const scripts = fs.mkdtempSync(path.join(os.tmpdir(), 'syn-stop-scripts-'));
    // Ignores SIGTERM and keeps running: a wedged program.
    fs.writeFileSync(path.join(scripts, 'hang.py'), 'import signal, time\nsignal.signal(signal.SIGTERM, signal.SIG_IGN)\nprint("working", flush=True)\ntime.sleep(600)\n');
    q("INSERT OR IGNORE INTO users (id,email,name,password_hash,created_at,settings_json) VALUES ('u_stop','stop@t','S','x',0,'{}')");
    q("UPDATE users SET settings_json=? WHERE id='u_stop'", JSON.stringify({ mediaPipeline: { enabled: true, outputDir: out, scriptDirs: [scripts] } }));
    const graph: any = {
      nodes: [
        { id: 'tri', type: 'trigger', position: { x: 0, y: 0 }, data: { label: 'T', mode: 'manual' } },
        { id: 'hang', type: 'tool', position: { x: 0, y: 0 }, data: { label: 'Hang', tool: 'run_media_pipeline', params: { program: 'script', script: 'hang.py', args: [] } } },
      ],
      edges: [{ id: 'e1', source: 'tri', target: 'hang' }],
    };
    const id = startRun({ userId: 'u_stop', graph, workflowName: 'stop', input: '', trigger: 'manual' });
    for (let i = 0; i < 100 && getLiveRun(id)?.state.nodes.hang?.status !== 'running'; i++) await new Promise((r) => setTimeout(r, 100));
    const t0 = Date.now();
    assert.equal(cancelRun(id), true);
    let st: any;
    for (let i = 0; i < 300; i++) {
      st = getLiveRun(id)?.state;
      if (st && !['running', 'waiting'].includes(st.status)) break;
      await new Promise((r) => setTimeout(r, 100));
    }
    assert.equal(st.status, 'cancelled');
    assert.ok(Date.now() - t0 < 25_000, 'Stop took too long');
    assert.notEqual(st.nodes.hang.status, 'running', 'a stopped step does not keep showing Running');
  } finally {
    if (prev === undefined) delete process.env.NEUROSPLOIT_HOST_EXEC; else process.env.NEUROSPLOIT_HOST_EXEC = prev;
  }
});
