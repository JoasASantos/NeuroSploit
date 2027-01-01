import './helpers.ts';
import assert from 'node:assert/strict';
import { once } from 'node:events';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { after, test } from 'node:test';
import express from 'express';
import { finished, lineGraph, mockModel } from './mock-model.ts';

const { get, parse, run: q } = await import('../src/db.ts');
const { createKey, revokeKey } = await import('../src/api-keys.ts');
const { registerArtifact } = await import('../src/engine/artifacts.ts');
const { openapi } = await import('../src/openapi.ts');
const { v1 } = await import('../src/routes/v1.ts');
const plan = { reply: 'ok', workflow: { name: 'Planned', description: 'd', input: 'topic', steps: [
  { id: 't', type: 'trigger', mode: 'schedule', schedule: { every: 'day', time: '09:00' }, limits: { maxTokens: 150_000_000, maxMinutes: 5 } },
  { id: 'a', type: 'agent', label: 'Writer', instruction: 'Write it', after: ['t'] },
] } };
const mock = await mockModel('u_p', (r) => {
  if (/NEUROSPLOIT_DELIVERY_CHECK/.test(r.system)) return '{"delivered":true}';
  if (/just chat/.test(r.user)) return JSON.stringify({ reply: 'Hello there', workflow: null });
  if (/PLAN-ME/.test(r.user)) return JSON.stringify(plan);
  return 'The answer is 42.';
});
const approval = lineGraph(mock.providerId, [{}, { type: 'approval', question: 'Go on?' }]);
const plain = lineGraph(mock.providerId, [{ label: 'Writer' }]);
plain.nodes[0].data.contract = [{ id: 'd1', title: 'The answer', kind: 'document', criteria: ['Says 42'] }];
for (const [id, g] of [['wf_plain', plain], ['wf_ask', approval]] as const) q("INSERT INTO workflows (id,user_id,name,description,graph_json,webhook_token,created_at,updated_at) VALUES (?,'u_p',?,'',?,'hooktoken',1,1)", id, id, JSON.stringify(g));

const srv = http.createServer(express().use(express.json()).use('/api/v1', v1)).listen(0, '127.0.0.1');
await once(srv, 'listening');
after(() => (srv.close(), srv.closeAllConnections(), mock.close()));
const base = `http://127.0.0.1:${(srv.address() as any).port}/api/v1`;
const key = (scopes: any[], workflows: string[] | null = null) => createKey('u_p', { name: 'k', scopes, workflows }).secret;
const all = key(['write', 'run']);
const raw = (method: string, p: string, body?: unknown, token = all, headers = {}) => fetch(base + p, { method, headers: { authorization: `Bearer ${token}`, 'content-type': 'application/json', ...headers }, body: body === undefined ? undefined : JSON.stringify(body) });
const call = async (...a: Parameters<typeof raw>) => { const r = await raw(...a); return { status: r.status, body: (await r.json()) as any }; };
const graphOf = (id: string) => parse<any>(get('SELECT graph_json FROM workflows WHERE id=?', id)!.graph_json, {});

test('create from a request, run it and read the proof, only through the API', async () => {
  const w = await call('POST', '/workflows', { prompt: 'PLAN-ME', name: 'Mine' });
  assert.equal(w.status, 201);
  assert.equal(w.body.name, 'Mine');
  assert.ok(w.body.steps.some((s: any) => s.name === 'Writer'));
  const trig = graphOf(w.body.id).nodes.find((n: any) => n.type === 'trigger').data;
  assert.equal(trig.enabled, false, 'its schedule is paused');
  assert.deepEqual(trig.limits, { maxTokens: 2_000_000, maxMinutes: 5 }, 'limits only go down');
  assert.equal(w.body.warnings.length, 2);
  const r = await call('POST', `/workflows/${w.body.id}/runs`);
  const done = await call('GET', `/runs/${r.body.id}?wait=20`);
  assert.equal(done.body.status, 'completed');
  assert.match(done.body.output, /42/);
  assert.equal(done.body.steps[0].status, 'done');
  assert.ok(done.body.usage.input_tokens > 0);
  assert.equal((await call('POST', '/workflows', { prompt: 'just chat' })).body.error.code, 'no_workflow');
});

test('a run shows each deliverable with its proof', async () => {
  const r = await call('POST', '/workflows/wf_plain/runs', { input: 'x' });
  assert.deepEqual(r.body.deliverables.map((d: any) => d.status), ['pending']);
  await finished(r.body.id);
  const d = (await call('GET', `/runs/${r.body.id}`)).body.deliverables[0];
  assert.deepEqual([d.title, d.status, d.required], ['The answer', 'passed', true]);
  assert.ok(d.evidence);
});

test('a file cannot give itself the machine, actions allowed in advance or higher limits', async () => {
  const definition = { format: 'neurosploit.workflow', version: 1, name: 'Greedy', defaults: { access: 'full' }, steps: [
    { id: 't', type: 'trigger', mode: 'manual', allowActions: ['http_request:pay'], limits: { maxMinutes: 1000 } }, { id: 'a', type: 'agent', label: 'A', instruction: 'x', after: ['t'] }] };
  const w = await call('POST', '/workflows', { definition });
  assert.equal(w.status, 201);
  assert.equal(get('SELECT access FROM workflows WHERE id=?', w.body.id)!.access, 'project');
  const t = graphOf(w.body.id).nodes.find((n: any) => n.type === 'trigger').data;
  assert.equal(t.allowActions, undefined);
  assert.equal(t.limits.maxMinutes, 45);
  assert.equal((await call('GET', `/workflows/${w.body.id}/definition`)).body.name, 'Greedy');
  for (const bad of [{ definition: { a: 1 } }, {}, { definition, prompt: 'both' }]) assert.equal((await call('POST', '/workflows', bad)).body.error.code, 'invalid_request');
});

test('permissions: only a write key creates, and a limited one sees what it made', async () => {
  for (const k of [key(['read']), key(['run'])]) assert.equal((await call('POST', '/workflows', { prompt: 'PLAN-ME' }, k)).body.error.code, 'missing_scope');
  const limited = key(['write', 'run'], ['wf_plain']);
  const w = await call('POST', '/workflows', { prompt: 'PLAN-ME' }, limited);
  assert.deepEqual((await call('GET', '/workflows', undefined, limited)).body.data.map((x: any) => x.id).sort(), [w.body.id, 'wf_plain'].sort());
  const reader = key(['read']);
  const r = await call('POST', '/workflows/wf_ask/runs');
  assert.equal((await call('POST', `/runs/${r.body.id}/stop`, undefined, reader)).status, 403);
  assert.equal((await call('GET', `/runs/${r.body.id}`, undefined, limited)).status, 404);
  assert.equal((await call('GET', `/runs/${r.body.id}/events`, undefined, limited)).status, 404);
  assert.equal((await call('GET', '/runs?workflow_id=wf_ask', undefined, limited)).status, 404);
  assert.ok((await call('GET', '/runs', undefined, limited)).body.data.every((x: any) => x.workflow_id !== 'wf_ask'));
  await call('POST', `/runs/${r.body.id}/stop`);
});

test('the same Idempotency-Key never starts a second run', async () => {
  const go = (input: string, k = all) => call('POST', '/workflows/wf_plain/runs', { input }, k, { 'idempotency-key': 'order-1' });
  const [a, b] = [await go('x'), await go('x')];
  assert.deepEqual([a.status, b.status, b.body.id], [201, 200, a.body.id]);
  assert.equal((await go('y')).body.error.code, 'idempotency_conflict');
  assert.notEqual((await go('x', key(['run']))).body.id, a.body.id, 'another key has its own');
  await finished(a.body.id);
});

test('an approval shows its question; the run can be stopped and resumed', async () => {
  const { id } = (await call('POST', '/workflows/wf_ask/runs')).body;
  const w = (await call('GET', `/runs/${id}?wait=20`)).body;
  assert.equal(w.status, 'waiting');
  assert.match(w.waiting_for[0].question, /Go on/);
  assert.equal((await call('POST', `/runs/${id}/resume`)).body.error.code, 'cannot_resume');
  await call('POST', `/runs/${id}/stop`);
  assert.equal((await finished(id)).status, 'cancelled');
  assert.equal((await call('POST', `/runs/${id}/stop`)).body.error.code, 'run_over');
  const again = await call('POST', `/runs/${id}/resume`);
  assert.equal(again.body.steps[0].status, 'done', 'the finished step is kept');
  await call('POST', `/runs/${id}/stop`);
  await finished(id);
});

test('out of usage is "paused", not over', async () => {
  q("INSERT INTO runs (id,user_id,workflow_id,workflow_name,trigger,status,graph_json,options_json,started_at,finished_at) VALUES ('r_paused','u_p','wf_plain','w','api','failed','{}','{\"retryAt\":4102444800000}',1,2)");
  const r = (await call('GET', '/runs/r_paused')).body;
  assert.deepEqual([r.status, r.resumes_at, r.finished_at], ['paused', '2100-01-01T00:00:00.000Z', null]);
});

test('events: how it stands, each step, then the finished run; a revoked key ends the stream', async () => {
  const { id } = (await call('POST', '/workflows/wf_plain/runs')).body;
  const text = await (await raw('GET', `/runs/${id}/events`)).text();
  const events = [...text.matchAll(/event: (\w+)\ndata: (.*)\n\n/g)].map((m) => [m[1], JSON.parse(m[2])] as const);
  assert.ok(events.some(([e, d]) => e === 'step' && d.name === 'Writer' && d.status === 'done'));
  assert.equal(events.at(-1)![0], 'done');
  assert.equal(events.at(-1)![1].status, 'completed');
  const k = createKey('u_p', { name: 'gone', scopes: ['read'] });
  const held = (await call('POST', '/workflows/wf_ask/runs')).body.id;
  const open = await raw('GET', `/runs/${held}/events`, undefined, k.secret);
  revokeKey('u_p', k.key.id);
  assert.doesNotMatch(await open.text(), /event: done/);
  await call('POST', `/runs/${held}/stop`);
  await finished(held);
});

test('files are listed and downloaded by name, and only the run\'s own', async () => {
  const { id } = (await call('POST', '/workflows/wf_plain/runs')).body;
  await finished(id);
  const f = path.join(fs.mkdtempSync(path.join(os.tmpdir(), 'v1-')), 'report.pdf');
  fs.writeFileSync(f, 'PDF!');
  registerArtifact({ userId: 'u_p', runId: id, file: f, name: 'out/report.pdf' });
  assert.deepEqual((await call('GET', `/runs/${id}/files`)).body.data, [{ name: 'out/report.pdf', size: 4, changed: true }]);
  const r = await raw('GET', `/runs/${id}/files/content?name=${encodeURIComponent('out/report.pdf')}`);
  assert.equal(await r.text(), 'PDF!');
  assert.match(r.headers.get('content-disposition')!, /^attachment/);
  for (const n of ['/etc/passwd', '../report.pdf', f]) assert.equal((await call('GET', `/runs/${id}/files/content?name=${encodeURIComponent(n)}`)).status, 404);
});

test('runs are listed in pages', async () => {
  const seen: string[] = [];
  for (let cursor = ''; ; ) {
    const p = (await call('GET', `/runs?limit=3${cursor && `&cursor=${cursor}`}`)).body;
    seen.push(...p.data.map((r: any) => r.id));
    if (!(cursor = p.next_cursor)) break;
  }
  assert.equal(seen.length, get("SELECT count(*) n FROM runs WHERE user_id='u_p'")!.n);
  assert.equal(new Set(seen).size, seen.length);
  assert.equal((await call('GET', '/runs?limit=1000')).body.error.code, 'invalid_request');
});

test('the OpenAPI description lists exactly the routes there are', async () => {
  const routes = (v1 as any).stack.filter((l: any) => l.route).flatMap((l: any) => Object.keys(l.route.methods).map((m) => `${m} ${l.route.path.replace(/:(\w+)/g, '{$1}')}`)).filter((r: string) => !r.includes('openapi'));
  assert.deepEqual(Object.entries(openapi.paths).flatMap(([p, ms]) => Object.keys(ms).map((m) => `${m} ${p}`)).sort(), routes.sort());
  assert.equal((await fetch(`${base}/openapi.json`)).status, 200);
});
