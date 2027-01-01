import './helpers.ts';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { once } from 'node:events';
import fs from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import { after, test } from 'node:test';
import express from 'express';
import { DATA } from './helpers.ts';

delete process.env.NEUROSPLOIT_DISABLE_SIGNUP;
delete process.env.NEUROSPLOIT_ALLOW_SIGNUP;
delete process.env.NEUROSPLOIT_SECRET;
const { run: q } = await import('../src/db.ts');
const { hashPassword, onSignOut, signToken, verifyToken } = await import('../src/security.ts');
const { api } = await import('../src/routes/api.ts');
const srv = http.createServer(express().use(express.json()).use('/api', api)).listen(0, '127.0.0.1');
await once(srv, 'listening');
after(() => srv.close());
const call = async (method: string, url: string, token?: string, body?: unknown) => {
  const r = await fetch(`http://127.0.0.1:${(srv.address() as any).port}/api${url}`, { method, headers: { ...(token ? { authorization: `Bearer ${token}` } : {}), 'content-type': 'application/json' }, body: body === undefined ? undefined : JSON.stringify(body) });
  const text = await r.text();
  return { status: r.status, headers: r.headers, text, body: /json/.test(r.headers.get('content-type') || '') ? JSON.parse(text) : null };
};
const join = (email: string) => call('POST', '/auth/register', undefined, { email, password: 'long enough', name: 'N' });

test('the first account can be created, then sign-ups are closed until the owner opens them', async () => {
  const owner = await join('owner@example.com');
  assert.equal(owner.status, 200);
  assert.equal((await call('GET', '/auth/status')).body.allowSignup, false);
  assert.equal((await join('second@example.com')).status, 403);
  await call('PATCH', '/me', owner.body.token, { settings: { allowSignup: true } });
  const second = await join('second@example.com');
  assert.equal(second.status, 200);
  await call('PATCH', '/me', owner.body.token, { settings: { allowSignup: false } });
  await call('PATCH', '/me', second.body.token, { settings: { allowSignup: true } });
  assert.equal((await join('third@example.com')).status, 403, 'only the owner decides');
  assert.equal((await call('GET', '/signup', second.body.token)).body.owner, false);
  process.env.NEUROSPLOIT_ALLOW_SIGNUP = '1';
  assert.equal((await call('GET', '/auth/status')).body.allowSignup, true);
  process.env.NEUROSPLOIT_DISABLE_SIGNUP = '1';
  assert.equal((await join('third@example.com')).status, 403, 'disable wins');
  delete process.env.NEUROSPLOIT_ALLOW_SIGNUP;
  delete process.env.NEUROSPLOIT_DISABLE_SIGNUP;
});

test('changing the password ends every other sign-in and keeps this one', async () => {
  q("INSERT INTO users (id,email,name,password_hash,created_at) VALUES ('u_p','p@example.com','P',?,?)", hashPassword('old password'), Date.now());
  const here = signToken('u_p'), elsewhere = signToken('u_p');
  assert.equal((await call('PATCH', '/me', here, { currentPassword: 'wrong', newPassword: 'new password' })).status, 400);
  assert.equal((await call('GET', '/me', elsewhere)).status, 200);
  const r = await call('PATCH', '/me', here, { currentPassword: 'old password', newPassword: 'new password' });
  assert.equal((await call('GET', '/me', elsewhere)).status, 401);
  assert.equal((await call('GET', '/me', here)).status, 401);
  assert.equal((await call('GET', '/me', r.body.token)).status, 200);
});

test('sign out everywhere ends other sign-ins of that account only, and closes what they left open', async () => {
  q("INSERT INTO users (id,email,name,password_hash,created_at) VALUES ('u_s','s@example.com','S','x',?)", Date.now());
  const closed: string[] = [];
  onSignOut((uid) => closed.push(uid));
  const mine = signToken('u_s'), other = signToken('u_p');
  const { token } = (await call('POST', '/me/sign-out-everywhere', mine)).body;
  assert.equal(verifyToken(mine), null);
  assert.equal(verifyToken(token), 'u_s');
  assert.equal(verifyToken(other), 'u_p');
  assert.deepEqual(closed, ['u_s']);
});

test('sign-ins from before this version still work, until revoked', async () => {
  const secret = Buffer.from(fs.readFileSync(path.join(DATA, 'secret.key'), 'utf8').trim(), 'hex');
  const key = crypto.createHash('sha256').update(Buffer.concat([secret, Buffer.from('sig')])).digest();
  const old = (uid: string) => {
    const body = Buffer.from(JSON.stringify({ sub: uid, exp: Date.now() + 60_000 })).toString('base64url');
    return `${body}.${crypto.createHmac('sha256', key).update(body).digest('base64url')}`;
  };
  q("INSERT INTO users (id,email,name,password_hash,created_at) VALUES ('u_o','o@example.com','O','x',?)", Date.now());
  assert.equal(verifyToken(old('u_o')), 'u_o');
  assert.equal(verifyToken(old('u_s')), null);
  assert.equal(verifyToken(old('u_gone')), null, 'no such account');
});

test('the preview frame is sandboxed away from NeuroSploit, and health needs no sign-in', async () => {
  const r = await call('GET', '/preview-frame');
  assert.equal(r.status, 200);
  const csp = r.headers.get('content-security-policy')!;
  assert.match(csp, /^sandbox allow-scripts/);
  assert.ok(!csp.includes('allow-same-origin'));
  assert.deepEqual([(await call('GET', '/health')).status, (await call('GET', '/health')).body], [200, { ok: true }]);
});
