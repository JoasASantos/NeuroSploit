// Switching the Claude Code provider between logins: the chosen folder reaches the CLI, and only that one.
import { DATA } from './helpers.ts';
import assert from 'node:assert/strict';
import { once } from 'node:events';
import fs from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import { after, test } from 'node:test';
import express from 'express';

const root = path.join(DATA, 'claude-profiles');
for (const n of ['work', 'home', 'signed-out']) fs.mkdirSync(path.join(root, n), { recursive: true });
process.env.NEUROSPLOIT_CLAUDE_PROFILES_DIR = root;
process.env.ANTHROPIC_API_KEY = 'key-of-another-account';
delete process.env.CLAUDE_CONFIG_DIR;

// Stands in for Claude Code: answers with the config folder and API key it was given.
const bin = path.join(DATA, 'claude');
fs.writeFileSync(bin, `#!${process.execPath}
const dir = process.env.CLAUDE_CONFIG_DIR || 'default';
if (process.argv[2] === '--version') console.log('0.0.0');
else if (process.argv[2] === 'auth') console.log(JSON.stringify({ loggedIn: !dir.endsWith('signed-out'), subscriptionType: 'max', orgName: 'Same Org', email: require('path').basename(dir) + '@example.com' }));
else console.log(JSON.stringify({ type: 'result', usage: {}, result: dir + '|' + (process.env.ANTHROPIC_API_KEY || 'no key') }));
`, { mode: 0o755 });

const { run: q, get } = await import('../src/db.ts');
const { api } = await import('../src/routes/api.ts');
const { cliStatus, cliStream } = await import('../src/providers/cli.ts');
const { getProvider } = await import('../src/providers/registry.ts');
const { listClaudeProfiles, claudeProfileEnv } = await import('../src/providers/claude-profiles.ts');

const srv = http.createServer(express().use(express.json()).use('/api', api)).listen(0, '127.0.0.1');
await once(srv, 'listening');
after(() => srv.close());
let token = '';
const call = async (method: string, url: string, body?: unknown) => {
  const r = await fetch(`http://127.0.0.1:${(srv.address() as any).port}/api${url}`, { method, headers: { authorization: `Bearer ${token}`, 'content-type': 'application/json' }, body: body === undefined ? undefined : JSON.stringify(body) });
  return { status: r.status, body: await r.json() as any };
};
token = (await call('POST', '/auth/register', { email: 'a@example.com', password: 'long enough', name: 'A' })).body.token;
const added = await call('POST', '/providers', { name: 'Claude Code', kind: 'cli-claude', baseUrl: bin });
const id: string = added.body.provider.id;
const uid: string = get('SELECT user_id FROM providers WHERE id=?', id)!.user_id;
const pick = (claudeProfile: string) => call('PATCH', `/providers/${id}`, { options: { claudeProfile } });
const answer = async () => (await cliStream(getProvider(uid, id)!, { model: 'default', messages: [{ role: 'user', content: 'hi' }] } as any)).text;

test('the chosen login reaches the CLI, and the default one comes back', async () => {
  assert.equal(await answer(), 'default|key-of-another-account');
  await call('PATCH', `/providers/${id}`, { options: { userSettings: true } });
  const r = await pick('work');
  assert.equal(r.status, 200);
  assert.deepEqual(r.body.options, { userSettings: true, claudeProfile: 'work' });
  assert.equal(await answer(), `${path.join(root, 'work')}|no key`);
  assert.equal((await cliStatus('cli-claude', bin, 'work')).auth.account, 'work@example.com', 'tells apart logins of one organization');
  await pick('home');
  assert.equal(await answer(), `${path.join(root, 'home')}|no key`);
  await pick('');
  assert.equal(await answer(), 'default|key-of-another-account');
});

test('what was learned about models on one account is forgotten on the next', async () => {
  const models = getProvider(uid, id)!.models.map((m) => ({ ...m, status: 'unavailable', note: 'not on this plan' }));
  const save = () => q('UPDATE providers SET models_json=? WHERE id=?', JSON.stringify(models), id);
  save();
  await pick('work');
  assert.ok(getProvider(uid, id)!.models.every((m) => !m.status && !m.note && m.name));
  save();
  await pick('work');
  assert.ok(getProvider(uid, id)!.models.every((m) => m.status === 'unavailable'), 'same login: kept');
});

test('signed-out, missing and made-up profiles are refused and change nothing', async () => {
  await pick('work');
  const out = await pick('signed-out');
  assert.equal(out.status, 400);
  assert.match(out.body.error, /Not signed in.*CLAUDE_CONFIG_DIR=.*signed-out/);
  for (const bad of ['nope', '..', '../work', '/etc', 'work/..']) assert.equal((await pick(bad)).status, 400, bad);
  assert.equal(getProvider(uid, id)!.options?.claudeProfile, 'work');
  assert.throws(() => claudeProfileEnv('../work'));
  assert.deepEqual(listClaudeProfiles(), ['home', 'signed-out', 'work']);
});

test('a provider can be connected with a profile from the start', async () => {
  const r = await call('POST', '/providers', { name: 'Second', kind: 'cli-claude', baseUrl: bin, options: { claudeProfile: 'work' } });
  assert.equal(r.body.provider.options.claudeProfile, 'work');
  for (const bad of ['signed-out', '../work']) assert.equal((await call('POST', '/providers', { name: 'X', kind: 'cli-claude', baseUrl: bin, options: { claudeProfile: bad } })).status, 400, bad);
  await call('DELETE', `/providers/${r.body.provider.id}`);
});

test('a profile deleted later fails the call instead of using the default account', async () => {
  await pick('home');
  fs.rmSync(path.join(root, 'home'), { recursive: true });
  await assert.rejects(answer(), /profile "home" was not found/);
  assert.equal((await pick('')).status, 200);
});
