/**
 * The arsenal and the vault over HTTP.
 *
 * The rule worth pinning is the one a mistake would be expensive: there is no route, anywhere, that
 * returns a secret's value — not to the owner, not with a query string, not by asking for the record.
 */
import './helpers.ts';
import assert from 'node:assert/strict';
import { once } from 'node:events';
import http from 'node:http';
import { after, test } from 'node:test';
import express from 'express';

const { run: q } = await import('../src/db.ts');
const { hashPassword, signToken } = await import('../src/security.ts');
const { api } = await import('../src/routes/api.ts');

const srv = http.createServer(express().use(express.json()).use('/api', api)).listen(0, '127.0.0.1');
await once(srv, 'listening');
after(() => srv.close());
const base = () => `http://127.0.0.1:${(srv.address() as any).port}/api`;

const call = async (method: string, url: string, token?: string, body?: unknown) => {
  const r = await fetch(`${base()}${url}`, {
    method,
    headers: { ...(token ? { authorization: `Bearer ${token}` } : {}), 'content-type': 'application/json' },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  const text = await r.text();
  return { status: r.status, body: /json/.test(r.headers.get('content-type') || '') ? JSON.parse(text) : null, text };
};

q("INSERT INTO users (id,email,name,password_hash,created_at) VALUES ('u_ars','ars@example.com','Ars',?,0)", hashPassword('pw'));
const token = signToken('u_ars');

const upload = (query: string, body: Buffer) =>
  fetch(`${base()}/arsenal?${query}`, { method: 'POST', headers: { 'content-type': 'application/octet-stream', authorization: `Bearer ${token}` }, body });

test('these routes are not reachable without signing in', async () => {
  for (const [m, u] of [['GET', '/arsenal'], ['GET', '/vault'], ['POST', '/vault']] as const) {
    assert.equal((await call(m, u, undefined, m === 'POST' ? {} : undefined)).status, 401, `${m} ${u}`);
  }
});

test('an artefact is stored by path and hash, and its bytes never come back', async () => {
  const bytes = Buffer.from('MZ\u0090\u0000payload-bytes-here');
  const res = await upload('name=Beacon%20X64&kind=payload&note=staged', bytes);
  assert.equal(res.status, 200);
  const a = (await res.json()) as any;
  assert.equal(a.name, 'beacon-x64', 'the reference is cleaned to what can follow an @');
  assert.equal(a.size, bytes.length);
  assert.match(a.sha256, /^[0-9a-f]{64}$/);
  assert.ok(!JSON.stringify(a).includes('payload-bytes-here'), 'the bytes stay on disk');

  const list = (await call('GET', '/arsenal', token)).body as any;
  assert.equal(list.artefacts.length, 1);
  assert.ok(!JSON.stringify(list).includes('payload-bytes-here'));
});

test('no route returns a secret, by any spelling', async () => {
  const ref = (await call('POST', '/vault', token, { name: 'Staging Admin', kind: 'password', username: 'svc', secret: 'hunter2-correct-horse', scope: '*.staging.example.com' })).body as any;
  assert.equal(ref.name, 'staging-admin');
  assert.ok(!('secret' in ref) && !('value' in ref), `the answer has no value field: ${Object.keys(ref).join(', ')}`);

  for (const url of ['/vault', '/vault?reveal=1', `/vault/${ref.id}`, `/vault/${ref.id}/reveal`, `/vault/${ref.id}?reveal=true`]) {
    const r = await call('GET', url, token);
    assert.ok(!r.text.includes('hunter2'), `${url} leaked the secret`);
  }
});

test('a secret under the same name replaces it, and deleting it is final', async () => {
  await call('POST', '/vault', token, { name: 'rotate-me', secret: 'first' });
  await call('POST', '/vault', token, { name: 'rotate-me', secret: 'second' });
  const list = (await call('GET', '/vault', token)).body as any;
  assert.equal(list.secrets.filter((s: any) => s.name === 'rotate-me').length, 1, 'one name, one secret');

  const id = list.secrets.find((s: any) => s.name === 'rotate-me').id;
  assert.equal((await call('DELETE', `/vault/${id}`, token)).status, 200);
  const after = (await call('GET', '/vault', token)).body as any;
  assert.ok(!after.secrets.some((s: any) => s.id === id));
  assert.equal((await call('DELETE', `/vault/${id}`, token)).status, 404, 'a second delete is a 404, not a silent success');
});

test('an empty file and a nameless or valueless secret are refused', async () => {
  assert.equal((await upload('name=nothing&kind=payload', Buffer.alloc(0))).status, 400);
  assert.equal((await call('POST', '/vault', token, { name: '', secret: 'x' })).status, 400);
  assert.equal((await call('POST', '/vault', token, { name: 'no-value', secret: '' })).status, 400);
});

test('what an agent is told about a reference: a path for a file, a name for a secret', async () => {
  const { referenceBlock, referenced } = await import('../src/offensive/arsenal.ts');
  const block = referenceBlock(referenced('u_ars', 'drop @beacon-x64 and log in with $staging-admin'));
  assert.match(block, /beacon-x64/);
  assert.match(block, /sha256/);
  assert.match(block, /\$staging-admin/);
  assert.ok(!block.includes('hunter2'), 'the value is not in what the agent reads');
});
