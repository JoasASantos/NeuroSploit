import './helpers.ts';
import assert from 'node:assert/strict';
import { once } from 'node:events';
import http from 'node:http';
import { after, test } from 'node:test';
import express from 'express';

const { run: q } = await import('../src/db.ts');
const { hashPassword, signToken } = await import('../src/security.ts');
const { roleNeeded } = await import('../src/org-access.ts');
const { api } = await import('../src/routes/api.ts');

const srv = http.createServer(express().use(express.json()).use('/api', api)).listen(0, '127.0.0.1');
await once(srv, 'listening');
after(() => srv.close());
const call = async (method: string, url: string, token?: string, body?: unknown) => {
  const r = await fetch(`http://127.0.0.1:${(srv.address() as any).port}/api${url}`, {
    method,
    headers: { ...(token ? { authorization: `Bearer ${token}` } : {}), 'content-type': 'application/json' },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  const text = await r.text();
  return { status: r.status, body: /json/.test(r.headers.get('content-type') || '') ? JSON.parse(text) : null, text };
};

q("INSERT INTO users (id,email,name,password_hash,created_at) VALUES ('u_er','er@example.com','Er',?,0)", hashPassword('pw'));
q("INSERT INTO users (id,email,name,password_hash,created_at) VALUES ('u_other','other@example.com','Other',?,0)", hashPassword('pw'));
const token = signToken('u_er');
const otherToken = signToken('u_other');

const DAY = 86400_000;
const grant = { inScope: ['*.example.com'], outOfScope: ['payments.example.com'] };
const open = (body: Record<string, unknown> = {}) => call('POST', '/engagements', token, { name: 'Checkout review', objective: 'order access', grant, ...body });

test('these routes are not reachable without signing in', async () => {
  for (const [m, u] of [['GET', '/engagements'], ['POST', '/engagements'], ['GET', '/engagements/eng_x/audit']] as const) {
    const r = await call(m, u, undefined, m === 'POST' ? {} : undefined);
    assert.equal(r.status, 401, `${m} ${u}`);
  }
});

test('inside an organization, engagements are for admins only — reading them too', () => {
  assert.equal(roleNeeded('GET', '/engagements'), 'admin', 'who authorized the work is not for viewers');
  assert.equal(roleNeeded('POST', '/engagements'), 'admin');
  assert.equal(roleNeeded('POST', '/engagements/eng_1/authorize'), 'admin');
  assert.equal(roleNeeded('GET', '/engagements/eng_1/audit'), 'admin');
});

test('an engagement is opened in draft, and says plainly that it can do nothing yet', async () => {
  const r = await open();
  assert.equal(r.status, 201);
  assert.equal(r.body.state, 'draft');
  assert.equal(r.body.authorization, null);
  assert.match(r.body.blocked, /no authorization on record/);
  assert.deepEqual(r.body.scope.outOfScope, ['payments.example.com']);
});

test('a boundary wider than the grant is refused with 403, not 500', async () => {
  const r = await open({ proposal: { inScope: ['*.example.com', 'other.test'], outOfScope: [] } });
  assert.equal(r.status, 403);
  assert.match(r.body.error, /other\.test/);
  assert.match(r.body.error, /never widen/);
});

test('a body the schema does not accept is a 400 that names the field', async () => {
  const r = await call('POST', '/engagements', token, { name: '', grant });
  assert.equal(r.status, 400);
  assert.match(r.body.error, /name/);
});

test('recording the authorization opens it, and withdrawing it closes it again', async () => {
  const e = (await open()).body;
  const a = await call('POST', `/engagements/${e.id}/authorize`, token, { ref: 'SOW-2026-114', authorizedBy: 'Ana Pereira, CISO', untilAt: Date.now() + 7 * DAY });
  assert.equal(a.status, 201);
  assert.equal(a.body.state, 'active');
  assert.equal(a.body.blocked, null);
  assert.equal(a.body.authorization.ref, 'SOW-2026-114');

  const w = await call('POST', `/engagements/${e.id}/revoke`, token);
  assert.equal(w.status, 200);
  assert.equal(w.body.state, 'draft');
  assert.match(w.body.blocked, /was withdrawn/);

  const again = await call('POST', `/engagements/${e.id}/revoke`, token);
  assert.equal(again.status, 403, 'there is nothing left to withdraw');
});

test('an authorization that never was in force is refused', async () => {
  const e = (await open()).body;
  const r = await call('POST', `/engagements/${e.id}/authorize`, token, { ref: 'SOW-1', authorizedBy: 'Ana', untilAt: Date.now() - DAY });
  assert.equal(r.status, 403);
  assert.match(r.body.error, /already ended/);
});

test('scope narrows while it is a draft, and not after', async () => {
  const e = (await open()).body;
  const n = await call('PATCH', `/engagements/${e.id}/scope`, token, { inScope: ['app.example.com'], outOfScope: [] });
  assert.equal(n.status, 200);
  assert.deepEqual(n.body.scope.inScope, ['app.example.com']);

  await call('POST', `/engagements/${e.id}/authorize`, token, { ref: 'S', authorizedBy: 'A', untilAt: Date.now() + DAY });
  const late = await call('PATCH', `/engagements/${e.id}/scope`, token, { inScope: ['app.example.com'], outOfScope: [] });
  assert.equal(late.status, 403);
  assert.match(late.body.error, /already been authorized/);
});

test('another space does not find it, and is not told it exists', async () => {
  const e = (await open()).body;
  for (const [m, u] of [['GET', `/engagements/${e.id}`], ['PATCH', `/engagements/${e.id}/scope`], ['POST', `/engagements/${e.id}/close`]] as const) {
    const r = await call(m, u, otherToken, m === 'GET' ? undefined : { inScope: ['app.example.com'], outOfScope: [] });
    assert.equal(r.status, 403, `${m} ${u}`);
    assert.match(r.body.error, /No such engagement/);
  }
  assert.deepEqual((await call('GET', '/engagements', otherToken)).body, [], 'nor in their list');
});

test('the audit endpoint reports the chain as a whole, not just this engagement', async () => {
  const e = (await open()).body;
  await call('POST', `/engagements/${e.id}/authorize`, token, { ref: 'S', authorizedBy: 'A', untilAt: Date.now() + DAY });
  const r = await call('GET', `/engagements/${e.id}/audit`, token);
  assert.equal(r.status, 200);
  assert.equal(r.body.chain.ok, true);
  assert.ok(Array.isArray(r.body.links));
  assert.match(r.body.key.publicKey, /^[A-Za-z0-9+/=]+$/, 'with the key to check an export against');
});

test('closing one stops it for good', async () => {
  const e = (await open()).body;
  await call('POST', `/engagements/${e.id}/authorize`, token, { ref: 'S', authorizedBy: 'A', untilAt: Date.now() + DAY });
  const c = await call('POST', `/engagements/${e.id}/close`, token);
  assert.equal(c.body.state, 'closed');
  assert.match(c.body.blocked, /is closed/);
});
