import './helpers.ts';
import assert from 'node:assert/strict';
import { once } from 'node:events';
import http from 'node:http';
import { after, test } from 'node:test';
import express from 'express';
import { finished, lineGraph, mockModel } from './mock-model.ts';

const { all, get, run: q } = await import('../src/db.ts');
const { signToken } = await import('../src/security.ts');
const { api } = await import('../src/routes/api.ts');
const mock = await mockModel('u_k', (r) => (/NEUROSPLOIT_DELIVERY_CHECK/.test(r.system) ? '{"delivered":true}' : 'All good.'));
q("INSERT INTO users (id,email,name,password_hash,created_at) VALUES ('u_other','o@t','O','x',0)");
const graph = JSON.stringify(lineGraph(mock.providerId, [{}]));
for (const [id, u] of [['wf_1', 'u_k'], ['wf_2', 'u_k'], ['wf_o', 'u_other']]) q("INSERT INTO workflows (id,user_id,name,description,graph_json,webhook_token,created_at,updated_at) VALUES (?,?,?,'',?,'hooktoken',1,1)", id, u, id, graph);

const app = express().use(express.json()).use('/api', api);
const srv = http.createServer(app).listen(0, '127.0.0.1');
await once(srv, 'listening');
after(() => (srv.close(), mock.close()));
const call = async (method: string, path: string, token?: string, body?: unknown) => {
  const r = await fetch(`http://127.0.0.1:${(srv.address() as any).port}/api${path}`, { method, headers: { ...(token ? { authorization: `Bearer ${token}` } : {}), 'content-type': 'application/json' }, body: body === undefined ? undefined : JSON.stringify(body) });
  const text = await r.text();
  return { status: r.status, body: text ? JSON.parse(text) : null };
};
const me = signToken('u_k');
const make = async (o: Record<string, unknown> = {}) => (await call('POST', '/keys', me, { name: 'k', scopes: ['read'], ...o })).body as { secret: string; key: { id: string } };

test('the secret is shown once and only its hash is stored', async () => {
  const { secret, key } = await make();
  assert.match(secret, /^ak_[a-f0-9]{12}_[\w-]{43}$/);
  const stored = JSON.stringify(all('SELECT * FROM api_keys'));
  assert.ok(!stored.includes(secret.split('_').slice(2).join('_')));
  const listed = JSON.stringify((await call('GET', '/keys', me)).body);
  assert.ok(listed.includes(key.id) && !listed.includes(secret) && !/hash/.test(listed));
});

test('a read key reads and does not run', async () => {
  const { secret } = await make();
  const list = await call('GET', '/v1/workflows', secret);
  assert.deepEqual(list.body.data.map((w: any) => w.id).sort(), ['wf_1', 'wf_2'], "another account's workflow is not there");
  assert.ok(!JSON.stringify(list.body).includes('hooktoken'));
  const before = get('SELECT count(*) n FROM runs')!.n;
  const no = await call('POST', '/v1/workflows/wf_1/runs', secret, { input: 'x' });
  assert.deepEqual([no.status, no.body.error.code], [403, 'missing_scope']);
  assert.equal(get('SELECT count(*) n FROM runs')!.n, before);
});

test('a run key starts a workflow and reads the result', async () => {
  const { secret } = await make({ scopes: ['run'] });
  const r = await call('POST', '/v1/workflows/wf_1/runs', secret, { input: 'hello' });
  assert.equal(r.status, 201);
  await finished(r.body.id);
  const done = (await call('GET', `/v1/runs/${r.body.id}`, secret)).body;
  assert.equal(done.status, 'completed');
  assert.match(done.output, /All good/);
  assert.deepEqual({ ...get('SELECT trigger, input FROM runs WHERE id=?', r.body.id) }, { trigger: 'api', input: 'hello' });
  assert.equal((await call('POST', '/v1/workflows/wf_1/runs', secret, { inptu: 'typo' })).body.error.code, 'invalid_request');
  assert.equal((await call('POST', '/v1/workflows/wf_o/runs', secret, {})).status, 404);
});

test('a revoked or expired key stops at once', async () => {
  const { secret, key } = await make({ scopes: ['run'] });
  assert.equal((await call('GET', '/v1/key', secret)).status, 200);
  assert.equal((await call('DELETE', `/keys/${key.id}`, signToken('u_other'))).status, 404, 'only its owner revokes it');
  assert.equal((await call('GET', '/v1/key', secret)).status, 200);
  assert.equal((await call('DELETE', `/keys/${key.id}`, me)).status, 200);
  assert.equal((await call('GET', '/v1/key', secret)).status, 401);
  assert.equal((await call('POST', '/v1/workflows/wf_1/runs', secret, {})).status, 401);
  const e = await make({ expiresInDays: 30 });
  assert.equal((await call('GET', '/v1/key', e.secret)).status, 200);
  q('UPDATE api_keys SET expires_at=1 WHERE id=?', e.key.id);
  assert.equal((await call('GET', '/v1/key', e.secret)).status, 401);
});

test('a key limited to a workflow does not see the others or their runs', async () => {
  const { secret } = await make({ scopes: ['run'], workflows: ['wf_1'] });
  assert.deepEqual((await call('GET', '/v1/workflows', secret)).body.data.map((w: any) => w.id), ['wf_1']);
  assert.equal((await call('GET', '/v1/workflows/wf_2', secret)).status, 404);
  assert.equal((await call('POST', '/v1/workflows/wf_2/runs', secret, {})).status, 404);
  q("INSERT INTO runs (id,user_id,workflow_id,workflow_name,trigger,status,graph_json,started_at) VALUES ('r_2','u_k','wf_2','w','manual','completed','{}',1),('r_chat','u_k',NULL,'w','chat','completed','{}',1)");
  assert.equal((await call('GET', '/v1/runs/r_2', secret)).status, 404);
  assert.equal((await call('GET', '/v1/runs/r_chat', secret)).status, 404);
  assert.equal((await call('GET', '/v1/runs/r_2', (await make()).secret)).status, 200);
  assert.equal((await call('POST', '/keys', me, { name: 'k', scopes: ['read'], workflows: ['wf_o'] })).status, 400, "not another account's workflow");
  assert.equal((await call('POST', '/keys', me, { name: 'k', scopes: ['read'], workflows: [] })).status, 400);
});

test('keys and sign-ins do not cross: a key only works on /v1, a sign-in only outside it', async () => {
  const { secret } = await make({ scopes: ['run'] });
  for (const [m, p] of [['GET', '/me'], ['GET', '/providers'], ['GET', '/keys'], ['POST', '/keys'], ['GET', '/workflows'], ['GET', '/runs'], ['GET', '/mcp/servers'], ['GET', '/skills'], ['POST', '/remote/start']]) assert.equal((await call(m, p, secret, m === 'POST' ? {} : undefined)).status, 401, `${m} ${p}`);
  assert.equal((await call('GET', '/v1/workflows', me)).status, 401);
  for (const bad of [undefined, 'x', secret.slice(0, -1) + (secret.endsWith('A') ? 'B' : 'A'), `ak_${'0'.repeat(12)}_${'a'.repeat(43)}`]) assert.equal((await call('GET', '/v1/key', bad)).status, 401);
  assert.equal((await call('GET', '/v1/nothing', secret)).body.error.code, 'not_found');
});
