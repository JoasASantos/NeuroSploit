import './helpers.ts';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { once } from 'node:events';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { after, test } from 'node:test';
import express from 'express';
import { ApiError, Client, isProved } from '../../sdk/src/index.ts';
import { finished, lineGraph, mockModel } from './mock-model.ts';

const { get, run: q } = await import('../src/db.ts');
const { createKey } = await import('../src/api-keys.ts');
const { registerArtifact } = await import('../src/engine/artifacts.ts');
const { v1 } = await import('../src/routes/v1.ts');
const mock = await mockModel('u_s', (r) => {
  if (/NEUROSPLOIT_DELIVERY_CHECK/.test(r.system)) return '{"delivered":true}';
  if (/PLAN-ME/.test(r.user)) return JSON.stringify({ reply: 'ok', workflow: { name: 'Planned', description: '', input: 'x', steps: [{ id: 't', type: 'trigger', mode: 'manual' }, { id: 'a', type: 'agent', label: 'Writer', instruction: 'Write it', after: ['t'] }] } });
  return 'The answer is 42.';
});
const add = (id: string, g: any) => q("INSERT INTO workflows (id,user_id,name,description,graph_json,webhook_token,created_at,updated_at) VALUES (?,'u_s',?,'',?,'t',1,1)", id, id, JSON.stringify(g));
add('wf_ok', lineGraph(mock.providerId, [{ label: 'Writer' }], { contract: [{ id: 'd1', title: 'The answer', kind: 'document', criteria: ['Says 42'] }] }));
add('wf_ask', lineGraph(mock.providerId, [{}, { type: 'approval', question: 'Go on?' }]));
q("INSERT INTO runs (id,user_id,workflow_id,workflow_name,trigger,status,error,graph_json,started_at,finished_at) VALUES ('r_bad','u_s','wf_ok','w','api','failed','It broke','{}',1,2)");

/** Drops the connection after this many requests were handled, to act like a bad network. */
let drop = 0;
const srv = http.createServer(express().use((_req, res, next) => {
  if (drop > 0) {
    drop--;
    res.json = () => (res.destroy(), res);
  }
  next();
}).use(express.json()).use('/api/v1', v1)).listen(0, '127.0.0.1');
await once(srv, 'listening');
after(() => (srv.close(), srv.closeAllConnections(), mock.close()));
const url = `http://127.0.0.1:${(srv.address() as any).port}`;
const key = createKey('u_s', { name: 'k', scopes: ['write', 'run'] }).secret;
const client = new Client({ url: `${url}/`, key });
const count = () => Number(get("SELECT count(*) n FROM runs WHERE user_id='u_s'")!.n);

const wf = async (args: string[], env: Record<string, string> = {}, stdin = '') => {
  const p = spawn(process.execPath, ['--disable-warning=ExperimentalWarning', path.resolve(import.meta.dirname, '../../sdk/src/cli.ts'), ...args], { env: { ...process.env, WORKFLOWS_KEY: key, WORKFLOWS_URL: url, ...env } });
  let out = '';
  let err = '';
  p.stdout.on('data', (d) => (out += d));
  p.stderr.on('data', (d) => (err += d));
  p.stdin.end(stdin);
  const [code] = await once(p, 'close');
  return { code, out, err };
};

test('client: create, run with progress, and know if it was proved', async () => {
  const w = await client.createWorkflow({ prompt: 'PLAN-ME', name: 'Mine' });
  assert.equal((await client.getWorkflow(w.id)).name, 'Mine');
  const steps: string[] = [];
  const r = await client.run('wf_ok', { input: 'x', onStep: (s) => steps.push(`${s.name} ${s.status}`) });
  assert.match(r.output!, /42/);
  assert.ok(isProved(r));
  assert.ok(steps.includes('Writer done'));
  assert.equal(isProved({ ...r, deliverables: [{ ...r.deliverables[0]!, status: 'not_verified' }] }), false);
  assert.equal(isProved({ ...r, deliverables: [] }), false, 'nothing checked is not proof');
  await assert.rejects(client.getRun('nope'), (e: any) => e instanceof ApiError && e.code === 'not_found' && e.status === 404);
});

test('client: when the answer is lost, the retry finds the run already started', async () => {
  const before = count();
  drop = 1;
  const r = await client.startRun('wf_ok', { input: 'lost' });
  assert.equal(count(), before + 1);
  await finished(r.id);
  await assert.rejects(new Client({ url: 'http://127.0.0.1:1', key }).listWorkflows(), (e: any) => e.code === 'unreachable');
});

test('client: comes back when a person is needed; a signal stops waiting, not the run', async () => {
  const r = await client.run('wf_ask');
  assert.equal(r.status, 'waiting');
  await assert.rejects(client.followRun(r.id, { signal: AbortSignal.abort() }));
  assert.equal((await client.getRun(r.id)).status, 'waiting');
  await client.stopRun(r.id);
  await finished(r.id);
});

test('command line: the result alone on stdout, and exit codes a script can trust', async () => {
  const ok = await wf(['run', 'wf_ok', '-', '--once', 'job-1'], {}, 'from stdin');
  assert.deepEqual([ok.code, ok.out.trim()], [0, 'The answer is 42.']);
  assert.match(ok.err, /✓ The answer: passed/);
  const n = count();
  const again = await wf(['run', 'wf_ok', 'from stdin', '--once', 'job-1', '--json']);
  assert.equal(JSON.parse(again.out).status, 'completed');
  assert.equal(count(), n);
  assert.equal(get("SELECT input FROM runs WHERE id=?", JSON.parse(again.out).id)!.input, 'from stdin');
  const [ask, bad, use, off, nokey] = await Promise.all([wf(['run', 'wf_ask']), wf(['follow', 'r_bad']), wf(['nope']), wf(['list'], { WORKFLOWS_URL: 'http://127.0.0.1:1' }), wf(['list'], { WORKFLOWS_KEY: '' })]);
  assert.deepEqual([ask.code, bad.code, use.code, off.code, nokey.code], [3, 1, 2, 2, 2]);
  assert.match(ask.err, /Go on/);
  assert.ok(!`${off.err}${nokey.err}`.includes(key));
});

test('command line: downloads stay in the folder and never replace a file', async () => {
  const run = await client.run('wf_ok');
  const src = fs.mkdtempSync(path.join(os.tmpdir(), 'sdk-src-'));
  const to = path.join(fs.mkdtempSync(path.join(os.tmpdir(), 'sdk-to-')), 'here');
  for (const [i, name] of ['a/new.txt', 'mine.txt', '/abs.txt'].entries()) {
    fs.writeFileSync(path.join(src, `${i}.txt`), `file ${i}`);
    registerArtifact({ userId: 'u_s', runId: run.id, file: path.join(src, `${i}.txt`), name });
  }
  fs.mkdirSync(to);
  fs.writeFileSync(path.join(to, 'mine.txt'), 'the person wrote this');
  const r = await wf(['download', run.id, to]);
  assert.equal(r.code, 0);
  assert.equal(fs.readFileSync(path.join(to, 'a/new.txt'), 'utf8'), 'file 0');
  assert.equal(fs.readFileSync(path.join(to, 'mine.txt'), 'utf8'), 'the person wrote this');
  assert.ok(fs.existsSync(path.join(to, 'abs.txt')));
  fs.writeFileSync(path.join(src, 'x.txt'), 'x');
  registerArtifact({ userId: 'u_s', runId: run.id, file: path.join(src, 'x.txt'), name: '../out.txt' });
  assert.equal((await wf(['download', run.id, to])).code, 2);
  assert.ok(!fs.existsSync(path.join(to, '../out.txt')));
});
