import './helpers.ts';
import { test } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { run as sqlRun, get } from '../src/db.ts';
import { encrypt } from '../src/security.ts';
import { applyEvent, initialRunState } from '../src/engine/reducer.ts';
import { cliErrorText } from '../src/providers/cli.ts';
import { PROGRESS_LINE } from '../src/tools/media.ts';
import { cancelRun, getLiveRun, limitRetryAt, MAX_LIMIT_RETRIES, resumeInterruptedRuns, resumeRunsAfterLimits, startRun } from '../src/engine/executor.ts';

sqlRun("INSERT INTO users (id,email,name,password_hash,created_at) VALUES ('u_r','r@test.dev','R','x',0)");

test('a trimmed run log keeps warnings and errors, dropping old info lines first', () => {
  const s = initialRunState('run_log');
  applyEvent(s, { type: 'log', ts: 0, level: 'error', message: 'step failed' });
  for (let i = 0; i < 600; i++) applyEvent(s, { type: 'log', ts: i + 1, level: 'info', message: `frame=${i}` });
  assert.equal(s.logs.length, 500);
  assert.equal(s.logs[0].message, 'step failed');
  assert.equal(s.logs.at(-1)!.message, 'frame=599');
});

test('CLI errors lose terminal notices; ffmpeg and tqdm progress lines are recognised', () => {
  const stderr = 'Warning: Basic terminal detected (TERM=dumb). Visual rendering will be limited. For the best experience, use a terminal emulator with truecolor support.\nWarning: 256-color support not detected. Using a terminal with at least 256-color support is recommended for a better visual experience.\nRipgrep is not available. Falling back to GrepTool.\nAuthentication cancelled by user.';
  assert.equal(cliErrorText(stderr), 'Authentication cancelled by user.');
  assert.equal(cliErrorText('boom'), 'boom');
  assert.ok(PROGRESS_LINE.test('frame=17449 fps=101 q=27.0 size=  226304KiB time=00:09:41.56 bitrate=3187.7kbits/s'));
  assert.ok(PROGRESS_LINE.test('size=  2048KiB time=00:00:10.00 bitrate= 1677.7kbits/s speed=10x'));
  assert.ok(PROGRESS_LINE.test(' 45%|████▌     | 9/20 [00:03<00:04]'));
  assert.ok(!PROGRESS_LINE.test('✓ legendas: episodio.srt'));
});

test('a fallback that is not signed in passes the step on to the next fallback', { timeout: 30_000 }, async () => {
  const mk = (handler: (res: http.ServerResponse) => void) => http.createServer((req, res) => { req.resume(); req.on('end', () => handler(res)); });
  const limited = mk((res) => { res.writeHead(429, { 'content-type': 'application/json' }); res.end(JSON.stringify({ error: { message: "You've hit your usage limit." } })); });
  const signedOut = mk((res) => { res.writeHead(400, { 'content-type': 'application/json' }); res.end(JSON.stringify({ error: { message: 'Authentication cancelled by user.' } })); });
  const backup = mk((res) => { res.writeHead(200, { 'content-type': 'text/event-stream' }); res.write(`data: ${JSON.stringify({ choices: [{ delta: { content: 'done by backup' }, finish_reason: 'stop' }] })}\n\n`); res.end('data: [DONE]\n\n'); });
  const servers = { lim: limited, out: signedOut, bak: backup };
  for (const [key, s] of Object.entries(servers)) {
    await new Promise<void>((r) => s.listen(0, '127.0.0.1', () => r()));
    sqlRun('INSERT INTO providers (id,user_id,name,kind,base_url,api_key_enc,models_json,created_at) VALUES (?,?,?,?,?,?,?,?)', `prv_${key}`, 'u_r', key, 'custom-openai', `http://127.0.0.1:${(s.address() as any).port}/v1`, encrypt('k'), JSON.stringify([{ id: `${key}-1`, name: key }]), 0);
  }
  sqlRun('UPDATE users SET settings_json=? WHERE id=?', JSON.stringify({ fallbackModels: [{ providerId: 'prv_out', model: 'out-1' }, { providerId: 'prv_bak', model: 'bak-1' }] }), 'u_r');
  const id = startRun({ userId: 'u_r', workflowName: 'fb', input: 'x', trigger: 'manual', graph: {
    nodes: [
      { id: 'tri', type: 'trigger', position: { x: 0, y: 0 }, data: { label: 'T' } },
      { id: 'a', type: 'agent', position: { x: 0, y: 0 }, data: { label: 'Editor', providerId: 'prv_lim', model: 'lim-1' } },
    ],
    edges: [{ id: 'e', source: 'tri', target: 'a' }],
  } as any });
  let st: any;
  for (let i = 0; i < 200; i++) {
    st = getLiveRun(id)?.state;
    if (st && !['running', 'waiting'].includes(st.status)) break;
    await new Promise((r) => setTimeout(r, 100));
  }
  for (const s of Object.values(servers)) s.close();
  assert.equal(st.status, 'completed', JSON.stringify(st.logs.map((l: any) => l.message)));
  assert.equal(st.nodes.a.output, 'done by backup');
  assert.ok(st.logs.some((l: any) => /out-1 \(out\) can't be used \(.*Authentication cancelled.*\) — switching to bak-1/.test(l.message)));
  // A sign-in failure is permanent: no 5 s / 20 s retries of the same model.
  assert.ok(!st.logs.some((l: any) => /retrying in/.test(l.message)));
});

test('an automatic resume gives up on a step that keeps being cut off', () => {
  const state = initialRunState('run_cut');
  state.nodes.a = { status: 'running', text: '', tools: [], workers: {}, startedAt: 1, interruptions: 3 } as any;
  const graph = { nodes: [{ id: 'a', type: 'agent', position: { x: 0, y: 0 }, data: {} }], edges: [] };
  sqlRun("INSERT INTO runs (id,user_id,workflow_name,trigger,status,graph_json,state_json,started_at) VALUES ('run_cut','u_r','big','manual','running',?,?,0)", JSON.stringify(graph), JSON.stringify(state));
  resumeInterruptedRuns();
  const r = get("SELECT status, error FROM runs WHERE id='run_cut'")!;
  assert.equal(r.status, 'failed');
  assert.match(r.error, /cut off 3 times/);
});

test('the reset time a provider gives sets when a run that ran out of usage continues', () => {
  const at = new Date(2026, 11, 18, 15, 7, 0);
  const min = 60_000;
  assert.equal(limitRetryAt('Try again in 2 hours', 0, at), at.getTime() + 121 * min);
  assert.equal(limitRetryAt('rate limited, retry in 15 minutes', 0, at), at.getTime() + 16 * min);
  assert.equal(new Date(limitRetryAt("You've hit your usage limit. Try again at 6:03 PM.", 0, at)).getHours(), 18);
  // A time already past today means tomorrow.
  const next = new Date(limitRetryAt('Your limit resets at 6:03 AM', 0, at));
  assert.equal(next.getDate(), 19);
  assert.equal(next.getHours(), 6);
  // No time given: 30 minutes, doubling up to 4 hours.
  assert.equal(limitRetryAt('quota exceeded', 0, at), at.getTime() + 30 * min);
  assert.equal(limitRetryAt('quota exceeded', 5, at), at.getTime() + 240 * min);
  // Numbers that are not times are ignored.
  assert.equal(limitRetryAt('limit at 100 requests per day', 0, at), at.getTime() + 30 * min);
});

test('a run out of usage on every model keeps its work and continues by itself once the limit resets', { timeout: 30_000 }, async (t) => {
  let limited = true;
  let calls = 0;
  const srv = http.createServer((req, res) => {
    let body = '';
    req.on('data', (c) => (body += c));
    req.on('end', () => {
      calls++;
      // Only the second step meets the limit, so the first one finishes either way.
      if (limited && body.includes('SECOND-STEP')) { res.writeHead(429, { 'content-type': 'application/json' }); return res.end(JSON.stringify({ error: { message: "You've hit your usage limit. Try again in 1 hour." } })); }
      res.writeHead(200, { 'content-type': 'text/event-stream' });
      res.write(`data: ${JSON.stringify({ choices: [{ delta: { content: 'finished after reset' }, finish_reason: 'stop' }] })}\n\n`);
      res.end('data: [DONE]\n\n');
    });
  });
  await new Promise<void>((r) => srv.listen(0, '127.0.0.1', () => r()));
  t.after(() => srv.close());
  sqlRun('INSERT INTO providers (id,user_id,name,kind,base_url,api_key_enc,models_json,created_at) VALUES (?,?,?,?,?,?,?,?)', 'prv_only', 'u_r', 'only', 'custom-openai', `http://127.0.0.1:${(srv.address() as any).port}/v1`, encrypt('k'), JSON.stringify([{ id: 'only-1', name: 'only' }]), 0);
  sqlRun("UPDATE users SET settings_json='{}' WHERE id='u_r'");
  const graph: any = {
    nodes: [
      { id: 'tri', type: 'trigger', position: { x: 0, y: 0 }, data: { label: 'T' } },
      { id: 'first', type: 'agent', position: { x: 0, y: 0 }, data: { label: 'First', instruction: 'FIRST-STEP', providerId: 'prv_only', model: 'only-1', retries: 0 } },
      { id: 'second', type: 'agent', position: { x: 0, y: 0 }, data: { label: 'Second', instruction: 'SECOND-STEP', providerId: 'prv_only', model: 'only-1', retries: 0 } },
    ],
    edges: [{ id: 'e1', source: 'tri', target: 'first' }, { id: 'e2', source: 'first', target: 'second' }],
  };
  const settle = async (id: string) => {
    for (let i = 0; i < 200; i++) {
      const st = getLiveRun(id)?.state;
      if (st && !['running', 'waiting'].includes(st.status)) return st;
      await new Promise((r) => setTimeout(r, 100));
    }
    throw new Error('run did not settle');
  };
  // The first step finishes, then the limit hits on the second.
  const id = startRun({ userId: 'u_r', graph, workflowName: 'limit', input: 'x', trigger: 'manual' });
  let st: any = await settle(id);
  assert.equal(st.status, 'failed');
  assert.equal(st.nodes.first.status, 'done');
  assert.match(st.error, /resumes this run by itself/);
  const opts = JSON.parse(get('SELECT options_json FROM runs WHERE id=?', id)!.options_json);
  assert.ok(opts.retryAt > Date.now() + 55 * 60_000, 'waits for the reset time the provider gave');
  // The same time as a number, not only as words inside the error: the page counts down from it, and
  // somebody deciding whether to wait or move the work to another model reads the countdown, not the prose.
  assert.equal(st.retryAt, opts.retryAt);

  // Not yet due: nothing happens.
  resumeRunsAfterLimits();
  assert.equal(get('SELECT status FROM runs WHERE id=?', id)!.status, 'failed');

  // The limit resets: only the unfinished step runs again.
  limited = false;
  // Resuming clears it, so a run going again never shows a countdown to a limit that has lifted.
  assert.equal(JSON.parse(get('SELECT options_json FROM runs WHERE id=?', id)!.options_json).retryAt > 0, true);
  const before = calls;
  sqlRun("UPDATE runs SET options_json=json_set(options_json,'$.retryAt',0) WHERE id=?", id);
  resumeRunsAfterLimits();
  st = await settle(id);
  assert.equal(st.status, 'completed');
  assert.equal(st.retryAt, undefined, 'and the run that completed carries no reset time at all');
  assert.equal(st.nodes.second.output, 'finished after reset');
  assert.equal(calls - before, 1, 'the finished first step was not run again');
  assert.equal(JSON.parse(get('SELECT options_json FROM runs WHERE id=?', id)!.options_json).limitRetries, 1);
  assert.ok(MAX_LIMIT_RETRIES >= 3);
});

test('Stop calls off an automatic resume planned after a usage limit', () => {
  sqlRun("INSERT INTO runs (id,user_id,workflow_name,trigger,status,graph_json,state_json,options_json,started_at) VALUES ('run_plan','u_r','p','manual','failed','{\"nodes\":[],\"edges\":[]}','{}','{\"retryAt\":1}',0)");
  assert.equal(cancelRun('run_plan'), true);
  const r = get("SELECT status, options_json FROM runs WHERE id='run_plan'")!;
  assert.equal(r.status, 'cancelled');
  assert.equal(JSON.parse(r.options_json).retryAt, undefined);
  resumeRunsAfterLimits();
  assert.equal(get("SELECT status FROM runs WHERE id='run_plan'")!.status, 'cancelled');
});

test('a limit is not forgotten when the fallback is signed out: the run pauses and goes on by itself', { timeout: 30_000 }, async (t) => {
  const mk = async (key: string, reply: () => string | null) => {
    const srv = http.createServer((req, res) => { req.resume(); req.on('end', () => {
      const error = reply();
      if (error) { res.writeHead(400, { 'content-type': 'application/json' }); return res.end(JSON.stringify({ error: { message: error } })); }
      res.writeHead(200, { 'content-type': 'text/event-stream' });
      res.end(`data: ${JSON.stringify({ choices: [{ delta: { content: `done by ${key}` }, finish_reason: 'stop' }] })}\n\ndata: [DONE]\n\n`);
    }); });
    await new Promise<void>((r) => srv.listen(0, '127.0.0.1', () => r()));
    t.after(() => srv.close());
    sqlRun('INSERT INTO providers (id,user_id,name,kind,base_url,api_key_enc,models_json,created_at) VALUES (?,?,?,?,?,?,?,?)', `prv_${key}`, 'u_r', key, 'custom-openai', `http://127.0.0.1:${(srv.address() as any).port}/v1`, encrypt('k'), JSON.stringify([{ id: `${key}-1`, name: key }, { id: `${key}-2`, name: key }]), 0);
  };
  let limited = true;
  await mk('five', () => (limited ? "You've hit your 5-hour limit · resets in 2 hours · out of usage credits" : null));
  await mk('gone', () => 'Authentication cancelled by user.');
  let off = true;
  await mk('shut', () => (off ? 'Model access is disabled for shut-1 in this workspace.' : null));
  const go = async (graph: any, settings: any) => {
    sqlRun('UPDATE users SET settings_json=? WHERE id=?', JSON.stringify(settings), 'u_r');
    const id = startRun({ userId: 'u_r', workflowName: 'fb', input: 'x', trigger: 'manual', graph });
    return { id, st: await settled(id) };
  };
  const settled = async (id: string) => {
    for (let i = 0; i < 200; i++) {
      const st = getLiveRun(id)?.state;
      if (st && !['running', 'waiting'].includes(st.status)) return st;
      await new Promise((r) => setTimeout(r, 50));
    }
    throw new Error('did not settle');
  };
  const one = (p: string) => ({
    nodes: [{ id: 'tri', type: 'trigger', position: { x: 0, y: 0 }, data: { label: 'T' } }, { id: 'a', type: 'agent', position: { x: 0, y: 0 }, data: { label: 'Editor', providerId: `prv_${p}`, model: `${p}-1`, retries: 0 } }],
    edges: [{ id: 'e', source: 'tri', target: 'a' }],
  });
  const { id, st } = await go(one('five'), { fallbackModels: [{ providerId: 'prv_gone', model: 'gone-1' }] });
  assert.equal(st.status, 'failed');
  assert.match(st.error!, /resumes this run by itself/);
  const at = JSON.parse(get('SELECT options_json FROM runs WHERE id=?', id)!.options_json).retryAt;
  assert.ok(at > Date.now() + 115 * 60_000 && at < Date.now() + 125 * 60_000, 'when the limit resets, not the sign-in');

  // A step that may fail without stopping the run is still waited for, not skipped.
  const soft = one('five');
  Object.assign(soft.nodes[1].data, { continueOnError: true });
  soft.nodes.push({ id: 'b', type: 'agent', position: { x: 0, y: 0 }, data: { label: 'Next', providerId: 'prv_five', model: 'five-1', retries: 0 } });
  soft.edges.push({ id: 'e2', source: 'a', target: 'b' });
  const s2 = await go(soft, {});
  assert.match(s2.st.error!, /resumes this run by itself/);
  assert.equal(s2.st.nodes.b.startedAt, undefined, 'the next step did not start');
  sqlRun("UPDATE runs SET options_json=json_remove(options_json,'$.retryAt') WHERE id=?", s2.id);

  // The limit resets: the step goes back to its own model and the run completes.
  limited = false;
  sqlRun("UPDATE runs SET options_json=json_set(options_json,'$.retryAt',0) WHERE id=?", id);
  resumeRunsAfterLimits();
  const again = await settled(id);
  assert.equal(again.status, 'completed');
  assert.equal(again.nodes.a.output, 'done by five');

  // A model that is turned off, or an account that is signed out, is replaced right away, with no retries.
  for (const p of ['shut', 'gone']) {
    const r = await go(one(p), { fallbackModels: [{ providerId: 'prv_five', model: 'five-1' }] });
    assert.equal(r.st.status, 'completed', JSON.stringify(r.st.logs.map((l: any) => l.message)));
    assert.equal(r.st.nodes.a.output, 'done by five');
    assert.ok(!r.st.logs.some((l: any) => /retrying in/.test(l.message)));
  }
});
