import './helpers.ts';
import assert from 'node:assert/strict';
import { once } from 'node:events';
import http from 'node:http';
import { after, test } from 'node:test';
import express from 'express';

delete process.env.NEUROSPLOIT_DISABLE_SIGNUP;
delete process.env.NEUROSPLOIT_ALLOW_SIGNUP;
delete process.env.NEUROSPLOIT_HOST_EXEC;
const { all, get, run: q } = await import('../src/db.ts');
const { api } = await import('../src/routes/api.ts');
const { hostExecAllowed, isOwner, onSignOut, readToken, signToken, verifyToken } = await import('../src/security.ts');
const { roleNeeded } = await import('../src/org-access.ts');
const { startRun, cancelRun } = await import('../src/engine/executor.ts');
const srv = http.createServer(express().use(express.json()).use('/api', api)).listen(0, '127.0.0.1');
await once(srv, 'listening');
after(() => { srv.closeAllConnections(); srv.close(); });
const base = () => `http://127.0.0.1:${(srv.address() as any).port}/api`;
const call = async (method: string, url: string, token?: string, body?: unknown) => {
  const r = await fetch(base() + url, { method, headers: { ...(token ? { authorization: `Bearer ${token}` } : {}), 'content-type': 'application/json' }, body: body === undefined ? undefined : JSON.stringify(body) });
  const text = await r.text();
  return { status: r.status, text, body: /application\/json/.test(r.headers.get('content-type') || '') && text ? JSON.parse(text) : null };
};
const ok = async (...a: Parameters<typeof call>) => { const r = await call(...a); assert.equal(r.status, 200, `${a[0]} ${a[1]}: ${r.text}`); return r.body; };
const PW = 'long enough';

const owner = (await ok('POST', '/auth/register', undefined, { email: 'owner@example.com', password: PW, name: 'Olga' })).token as string;
const ownerId = verifyToken(owner)!;
const org = (await ok('POST', '/orgs', owner, { name: 'Acme' })).id as string;
const inOrg = async (token: string, orgId: string | null = org) => (await ok('POST', '/orgs/switch', token, { orgId })).token as string;
const people: Record<string, { id: string; personal: string; token: string }> = {};
for (const role of ['admin', 'member', 'viewer']) {
  const { token } = await ok('POST', `/orgs/${org}/invites`, owner, { email: `${role}@example.com`, role });
  const r = await ok('POST', '/auth/invite/register', undefined, { token, name: role, password: PW });
  const s = readToken(r.token) as any;
  people[role] = { id: s.actor.id, personal: await inOrg(r.token, null), token: r.token };
}
const boss = await inOrg(owner);

test('an organization has its own things: neither side sees the other, and outsiders see nothing', async () => {
  const mine = await ok('POST', '/projects', owner, { name: 'Private' });
  const ours = await ok('POST', '/projects', people.member.token, { name: 'Shared' });
  assert.deepEqual((await ok('GET', '/projects', people.viewer.token)).map((p: any) => p.name), ['Shared']);
  assert.deepEqual((await ok('GET', '/projects', owner)).map((p: any) => p.name), ['Private']);
  assert.equal((await call('GET', `/projects/${mine.id}/overview`, people.member.token)).status, 404);
  assert.equal((await call('GET', `/projects/${ours.id}/overview`, people.member.personal)).status, 404);
  q("INSERT INTO users (id,email,name,password_hash,created_at) VALUES ('u_out','out@example.com','Out','x',?)", Date.now());
  const out = signToken('u_out');
  for (const [m, u, b] of [['GET', `/orgs/${org}`], ['PATCH', `/orgs/${org}`, { name: 'x' }], ['GET', `/orgs/${org}/audit`], ['POST', '/orgs/switch', { orgId: org }]] as const) assert.equal((await call(m, u, out, b)).status, 404, u);
  // A token that names the organization is worth nothing without a membership.
  assert.equal((await call('GET', '/projects', signToken('u_out', org))).status, 401);
  assert.equal((await call('POST', '/orgs', out, { name: 'Mine' })).status, 403, 'only the instance owner creates organizations');
});

test('every route that changes something refuses viewers, and the sensitive ones refuse members', async () => {
  const routes: { method: string; path: string }[] = [];
  const walk = (stack: any[]) => { for (const l of stack) { if (l.route) for (const m of Object.keys(l.route.methods)) routes.push({ method: m.toUpperCase(), path: l.route.path }); else if (l.handle?.stack) walk(l.handle.stack); } };
  const start = (api as any).stack.findIndex((l: any) => l.name === 'requireAuth');
  walk((api as any).stack.slice(start));
  assert.ok(routes.length > 150, `only ${routes.length} routes found`);
  const changing = routes.filter((r) => r.method !== 'GET' && !/^\/(orgs|me)/.test(r.path));
  for (const r of changing) {
    const url = r.path.replace(/:\w+/g, 'x');
    assert.equal((await call(r.method, url, people.viewer.token, {})).status, 403, `viewer ${r.method} ${r.path}`);
  }
  const forMembers = changing.filter((r) => roleNeeded(r.method, r.path.replace(/:\w+/g, 'x')) === 'member');
  for (const r of forMembers) assert.ok(!/^\/(keys|providers|budgets|mcp|notifications|telemetry|remote|update|host|cli|browser)\b|access$/.test(r.path), `${r.method} ${r.path} should need an admin`);
  for (const u of ['/keys', '/KEYS', '/keys/', '/telemetry']) assert.equal((await call('GET', u, people.member.token)).status, 403, u);
  assert.equal((await call('POST', '/Providers/', people.member.token, {})).status, 403, 'other spellings of a path are the same route');
  assert.equal((await call('GET', '/browser/extension-key', boss)).status, 403, "a person's browser is never the organization's");
  assert.equal((await call('GET', '/keys', people.admin.token)).status, 200);
});

test('members work, viewers read without the webhook secret, and settings belong to the space', async () => {
  const w = await ok('POST', '/workflows', people.member.token, { name: 'Ours' });
  assert.ok(w.webhookToken);
  assert.equal((await ok('GET', `/workflows/${w.id}`, people.viewer.token)).webhookToken, '');
  assert.equal((await call('PATCH', '/me', people.member.token, { settings: { scriptMode: false } })).status, 403);
  await ok('PATCH', '/me', people.admin.token, { settings: { scriptMode: false } });
  assert.equal((await ok('GET', '/me', people.member.token)).settings.scriptMode, false);
  assert.equal((await ok('GET', '/me', people.admin.personal)).settings.scriptMode, undefined);
  const me = await ok('PATCH', '/me', people.viewer.token, { name: 'Vera' });
  assert.deepEqual([me.name, me.org.name, me.org.role], ['Vera', 'Acme', 'viewer']);
  assert.equal((await ok('GET', `/orgs/${org}`, boss)).name, 'Acme', 'the name changed is the person’s');
  const pw = await ok('PATCH', '/me', people.viewer.token, { currentPassword: PW, newPassword: 'another one 1' });
  assert.equal((await ok('GET', '/me', pw.token)).org.id, org, 'stays in the organization');
  people.viewer.token = pw.token;
  people.viewer.personal = await inOrg(pw.token, null);
});

test('an organization is not an account: no sign-in, no instance ownership, no host access, no personal subscriptions', async () => {
  assert.equal((await call('POST', '/auth/login', undefined, { email: `org:${org}`, password: '!' })).status, 400);
  assert.equal(readToken(signToken(org)), null);
  assert.equal(verifyToken(boss), null, 'the browser extension cannot connect to one');
  assert.equal(isOwner(org), false);
  assert.equal(hostExecAllowed(org), false);
  assert.match((await call('POST', '/providers', boss, { name: 'Claude', kind: 'cli-claude' })).body.error, /subscription/);
  assert.equal((await call('POST', '/update/apply', boss, {})).status, 403);
  // Allowed by the instance owner, members still cannot open the whole machine by themselves.
  await ok('PUT', `/host/accounts/${org}`, owner, { allowed: true });
  assert.equal((await ok('POST', '/sessions', people.member.token, { access: 'full' })).access, 'project');
  assert.equal((await ok('POST', '/sessions', people.admin.token, { access: 'full' })).access, 'full');
  await ok('PUT', `/host/accounts/${org}`, owner, { allowed: false });
});

test('roles: admins manage people but not owners, and there is always an owner', async () => {
  const at = (id: string) => `/orgs/${org}/members/${id}`;
  assert.equal((await call('PATCH', at(people.viewer.id), people.member.token, { role: 'admin' })).status, 403);
  assert.equal((await call('PATCH', at(people.admin.id), people.admin.token, { role: 'owner' })).status, 403, 'nobody makes themselves an owner');
  assert.equal((await call('PATCH', at(ownerId), people.admin.token, { role: 'viewer' })).status, 403);
  assert.equal((await call('DELETE', at(ownerId), people.admin.token)).status, 403);
  assert.equal((await call('PATCH', at(ownerId), owner, { role: 'admin' })).status, 409);
  assert.equal((await call('DELETE', at(ownerId), owner)).status, 409, 'the only owner cannot leave');
  assert.equal((await call('POST', `/orgs/${org}/delete`, people.admin.token, { name: 'Acme' })).status, 403);
  // A changed role counts at once, with the same sign-in.
  assert.equal((await call('POST', '/projects', people.viewer.token, { name: 'V' })).status, 403);
  await ok('PATCH', at(people.viewer.id), people.admin.token, { role: 'member' });
  assert.equal((await call('POST', '/projects', people.viewer.token, { name: 'V' })).status, 200);
  await ok('PATCH', at(people.viewer.id), people.admin.token, { role: 'viewer' });
});

test('an invitation works once, for its email, while whoever sent it is still an admin', async () => {
  const inv = async (by: string, email: string) => (await ok('POST', `/orgs/${org}/invites`, by, { email, role: 'member' })).token as string;
  assert.equal((await call('POST', '/auth/register', undefined, { email: 'x@example.com', password: PW })).status, 403, 'sign-ups are closed');
  const t = await inv(boss, 'New@Example.com');
  assert.ok(!JSON.stringify(all('SELECT * FROM org_invites')).includes(t), 'only its digest is kept');
  assert.deepEqual(await ok('POST', '/auth/invite', undefined, { token: t }), { orgName: 'Acme', email: 'new@example.com', role: 'member', hasAccount: false });
  assert.equal((await call('POST', '/orgs/accept', signToken('u_out'), { token: t })).status, 403, 'someone else’s link');
  await ok('POST', '/auth/invite/register', undefined, { token: t, name: 'New', password: PW });
  assert.equal((await call('POST', '/auth/invite', undefined, { token: t })).status, 404, 'used');
  // An existing account must sign in: the link alone does not open it.
  const t2 = await inv(boss, 'out@example.com');
  assert.equal((await call('POST', '/auth/invite/register', undefined, { token: t2, name: 'X', password: PW })).status, 409);
  const joined = await ok('POST', '/orgs/accept', signToken('u_out'), { token: t2 });
  assert.equal((readToken(joined.token) as any).role, 'member');
  const old = await inv(boss, 'late@example.com');
  const again = await inv(boss, 'late@example.com');
  assert.equal((await call('POST', '/auth/invite', undefined, { token: old })).status, 404, 'replaced by the newer link');
  q('UPDATE org_invites SET expires_at=1 WHERE email=?', 'late@example.com');
  assert.equal((await call('POST', '/auth/invite', undefined, { token: again })).status, 404, 'expired');
  const byAdmin = await inv(people.admin.token, 'friend@example.com');
  await ok('PATCH', `/orgs/${org}/members/${people.admin.id}`, owner, { role: 'member' });
  assert.equal((await call('POST', '/auth/invite', undefined, { token: byAdmin })).status, 404);
  await ok('PATCH', `/orgs/${org}/members/${people.admin.id}`, owner, { role: 'admin' });
});

test('a removed member is out at once: next request, runs being followed, terminals; their account stays', async () => {
  const { id: uid } = get("SELECT id FROM users WHERE email='out@example.com'")!;
  const token = signToken(uid, org);
  const graph = { nodes: [{ id: 't', type: 'trigger', position: { x: 0, y: 0 }, data: {} }, { id: 'a', type: 'approval', position: { x: 0, y: 0 }, data: { question: 'ok?' } }], edges: [{ id: 'e', source: 't', target: 'a' }] };
  const runId = startRun({ userId: org, graph: graph as any, workflowName: 'Wait', input: '', trigger: 'manual' });
  const stream = await fetch(`${base()}/runs/${runId}/stream`, { headers: { authorization: `Bearer ${token}` } });
  const read = (async () => { for await (const _ of stream.body as any); })();
  const closed: unknown[] = [];
  onSignOut((...a) => closed.push(a));
  await ok('DELETE', `/orgs/${org}/members/${uid}`, people.admin.token);
  await assert.rejects(read);
  assert.deepEqual(closed, [[uid, org]]);
  const r = await call('GET', '/projects', token);
  assert.equal(r.status, 401);
  assert.equal((await call('GET', '/projects', r.body.personal)).status, 200, 'back to their own space');
  assert.equal((await call('POST', `/orgs/${org}/delete`, owner, { name: 'Acme' })).status, 409, 'runs in progress');
  cancelRun(runId);
});

test('runs and messages say who, in an organization only', async () => {
  const w = await ok('POST', '/workflows', people.member.token, { name: 'W' });
  const { runId } = await ok('POST', `/workflows/${w.id}/run`, people.member.token, {});
  assert.equal((await ok('GET', `/runs/${runId}`, people.viewer.token)).startedBy, 'member');
  const s = await ok('POST', '/sessions', people.member.token, {});
  await call('POST', `/sessions/${s.id}/messages`, people.member.token, { content: 'hello' });
  const msg = (await ok('GET', `/sessions/${s.id}`, people.viewer.token)).messages[0];
  assert.deepEqual(msg.meta.author, { id: people.member.id, name: 'member' });
  const p = await ok('POST', '/sessions', owner, {});
  await call('POST', `/sessions/${p.id}/messages`, owner, { content: 'hello' });
  assert.equal((await ok('GET', `/sessions/${p.id}`, owner)).messages[0].meta.author, undefined);
});

test('copies go between spaces without credentials, and need the member role on both sides', async () => {
  const p = await ok('POST', '/projects', owner, { name: 'Tool', instructions: 'Be brief' });
  await ok('PUT', `/projects/${p.id}/files`, owner, { path: 'a.txt', content: 'hi' });
  await ok('POST', `/projects/${p.id}/notes`, owner, { title: 'Note', content: 'Remember' });
  q('UPDATE projects SET git_json=? WHERE id=?', '{"tokenEnc":"secret"}', p.id);
  const c = await ok('POST', '/orgs/copy', owner, { kind: 'project', id: p.id, orgId: org });
  const ov = await ok('GET', `/projects/${c.id}/overview`, people.viewer.token);
  assert.deepEqual([ov.project.name, ov.project.instructions, ov.stats.files, ov.notes.length], ['Tool', 'Be brief', 1, 1]);
  assert.equal(get('SELECT git_json FROM projects WHERE id=?', c.id)!.git_json, '{}');
  const w = await ok('POST', '/workflows', people.member.token, { name: 'Flow' });
  const c2 = await ok('POST', '/orgs/copy', people.member.token, { kind: 'workflow', id: w.id, orgId: null });
  assert.equal((await ok('GET', `/workflows/${c2.id}`, people.member.personal)).name, 'Flow');
  assert.equal((await call('POST', '/orgs/copy', people.viewer.token, { kind: 'workflow', id: w.id, orgId: null })).status, 403);
  assert.equal((await call('POST', '/orgs/copy', people.member.personal, { kind: 'project', id: p.id, orgId: org })).status, 404, "someone else's project");
});

test('the record says who changed what, never what was typed', async () => {
  const pr = await ok('POST', '/projects', people.member.token, { name: 'Gone' });
  await ok('DELETE', `/projects/${pr.id}`, people.admin.token);
  await call('POST', '/notifications/channels', people.admin.token, { kind: 'slack', label: '=HYPERLINK("x")', url: 'https://hooks.example.com/very-secret' });
  await new Promise((r) => setTimeout(r, 50));
  const log = await ok('GET', `/orgs/${org}/audit?limit=500`, people.admin.token);
  const has = (actor: string, action: string, target: string) => assert.ok(log.some((a: any) => a.actor === actor && a.action === action && a.target === target), `${actor}: ${action} ${target}\n${log.map((a: any) => `${a.actor}: ${a.action} ${a.target}`).join('\n')}`);
  has('member', 'Added a project', 'Gone');
  has('admin', 'Deleted a project', 'Gone');
  has('admin', 'Changed settings', 'scriptMode');
  has('Olga', 'Invited a person as member', 'new@example.com');
  has('member', 'Sent a message in a chat', 'New session');
  assert.ok(!JSON.stringify(log).includes('very-secret'));
  const csv = (await call('GET', `/orgs/${org}/audit.csv`, people.admin.token)).text;
  assert.ok(!/[,\n]"[=+@]/.test(csv), 'no cell starts a formula');
  assert.equal((await call('GET', `/orgs/${org}/audit`, people.member.token)).status, 403);
});

test('deleting an organization takes its things and nobody’s account', async () => {
  for (const r of all("SELECT id FROM runs WHERE user_id=? AND status IN ('running','waiting')", org)) cancelRun(r.id);
  for (let i = 0; i < 100 && get("SELECT 1 AS ok FROM runs WHERE user_id=? AND status IN ('running','waiting')", org); i++) await new Promise((r) => setTimeout(r, 50));
  assert.equal((await call('POST', `/orgs/${org}/delete`, owner, { name: 'acme' })).status, 400, 'the exact name');
  await ok('POST', `/orgs/${org}/delete`, boss, { name: 'Acme' });
  for (const t of ['projects', 'workflows', 'sessions', 'runs']) assert.equal(get(`SELECT COUNT(*) AS n FROM ${t} WHERE user_id=?`, org)!.n, 0, t);
  assert.equal(all('SELECT * FROM org_members').length, 0);
  assert.equal((await call('GET', '/me', people.member.personal)).status, 200);
  assert.equal((await ok('GET', '/projects', owner)).some((p: any) => p.name === 'Private'), true);
});
