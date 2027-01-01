/**
 * The authorization letter.
 *
 * It is optional, and it is evidence — which means the rule worth a test is that it cannot be swapped.
 * A letter that can be replaced after the fact proves nothing about what was on file when the work was
 * authorized, so the route refuses rather than overwriting.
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

q("INSERT INTO users (id,email,name,password_hash,created_at) VALUES ('u_let','let@example.com','Let',?,0)", hashPassword('pw'));
q("INSERT INTO users (id,email,name,password_hash,created_at) VALUES ('u_let2','let2@example.com','Other',?,0)", hashPassword('pw'));
const token = signToken('u_let');
const other = signToken('u_let2');

const SOW = Buffer.from('%PDF-1.7\nStatement of work SOW-2026-114, signed.\n');
const putLetter = (id: string, bytes: Buffer, as = token, name = 'SOW 2026-114.pdf') =>
  fetch(`${base()}/engagements/${id}/letter?name=${encodeURIComponent(name)}`, {
    method: 'POST',
    headers: { 'content-type': 'application/octet-stream', authorization: `Bearer ${as}` },
    body: bytes,
  });

const open = async () =>
  (await call('POST', '/engagements', token, { name: 'Checkout review', objective: 'order access', grant: { inScope: ['*.example.com'], outOfScope: [] } })).body as any;

test('an engagement opens without a letter, and says so', async () => {
  const e = await open();
  assert.equal(e.letter, null);
  const r = await fetch(`${base()}/engagements/${e.id}/letter`, { headers: { authorization: `Bearer ${token}` } });
  assert.equal(r.status, 404);
});

test('a letter is stored with its hash, and comes back byte for byte', async () => {
  const e = await open();
  const res = await putLetter(e.id, SOW);
  assert.equal(res.status, 200);
  const after = (await res.json()) as any;
  assert.equal(after.letter.name, 'SOW-2026-114.pdf', 'the name is cleaned to something safe on a filesystem');
  assert.equal(after.letter.size, SOW.length);
  assert.match(after.letter.sha256, /^[0-9a-f]{64}$/);
  assert.ok(!JSON.stringify(after).includes('Statement of work'), 'the record carries the hash, not the document');

  const back = await fetch(`${base()}/engagements/${e.id}/letter`, { headers: { authorization: `Bearer ${token}` } });
  assert.equal(back.status, 200);
  assert.deepEqual(Buffer.from(await back.arrayBuffer()), SOW);
});

test('a letter on file cannot be swapped', async () => {
  const e = await open();
  assert.equal((await putLetter(e.id, SOW)).status, 200);
  const second = await putLetter(e.id, Buffer.from('a different document entirely'));
  assert.equal(second.status, 403);
  assert.match(((await second.json()) as any).error, /cannot be swapped/i);

  const back = await fetch(`${base()}/engagements/${e.id}/letter`, { headers: { authorization: `Bearer ${token}` } });
  assert.deepEqual(Buffer.from(await back.arrayBuffer()), SOW, 'the original is still the one on file');
});

test('an empty file is refused, so an engagement never claims a letter it does not have', async () => {
  const e = await open();
  assert.equal((await putLetter(e.id, Buffer.alloc(0))).status, 403);
  assert.equal(((await call('GET', `/engagements/${e.id}`, token)).body as any).letter, null);
});

test("nobody else's letter, in either direction", async () => {
  const e = await open();
  await putLetter(e.id, SOW);
  assert.equal((await putLetter(e.id, SOW, other)).status, 403);
  const peek = await fetch(`${base()}/engagements/${e.id}/letter`, { headers: { authorization: `Bearer ${other}` } });
  assert.equal(peek.status, 403);
  assert.ok(!peek.headers.get('content-disposition'), 'not even the filename');
});
