'use strict';

// Engagement Playbooks — the console half.
//
// The harness validates a Playbook too, and these tests are deliberately not
// about trusting that. What they pin down is what THIS process does with a
// planner's answer before it reaches disk or the operator: that an invented
// field cannot survive, that a malformed plan is refused rather than repaired
// into something plausible, and that saving one arms it without running
// anything.

const assert = require('node:assert/strict');
const childProcess = require('node:child_process');
const { randomBytes, randomUUID, scryptSync } = require('node:crypto');
const { EventEmitter, once } = require('node:events');
const fs = require('node:fs');
const path = require('node:path');
const { PassThrough } = require('node:stream');
const { test } = require('node:test');

const web = path.resolve(__dirname, '..');

function fixture(t, overrides = {}) {
  const root = fs.mkdtempSync(path.join(__dirname, '.playbook-'));
  const serverFile = path.join(root, 'web', 'server.js');
  const configDir = path.join(root, '.neurosploit');
  fs.mkdirSync(path.join(root, 'web', 'public'), { recursive: true });
  for (const file of ['server.js', 'public/index.html', 'public/login.html']) {
    fs.copyFileSync(path.join(web, file), path.join(root, 'web', file));
  }
  const password = randomBytes(32).toString('base64url');
  const username = `pb-${randomUUID().slice(0, 8)}`;
  const salt = randomBytes(16);
  fs.mkdirSync(configDir, { mode: 0o700 });
  fs.writeFileSync(path.join(configDir, 'auth-users.json'), JSON.stringify([{
    username, role: 'admin', sessionVersion: randomUUID(),
    password: `${salt.toString('hex')}:${scryptSync(password, salt, 64).toString('hex')}`,
  }]), { mode: 0o600 });

  const fakeBin = path.join(root, 'fixture-bin');
  fs.writeFileSync(fakeBin, 'not an executable');
  const env = {
    NS_JWT_SECRET: randomBytes(32).toString('base64url'), NS_DEFAULT_PASSWORD: undefined,
    NEUROSPLOIT_WEB_HOST: undefined, NEUROSPLOIT_WEB_AUTH: undefined,
    NEUROSPLOIT_WEB_TRUSTED_HOSTS: undefined, NEUROSPLOIT_WEB_TRUST_LOOPBACK_PROXY: undefined,
    NS_PG_USER: undefined, POSTGRES_USER: undefined, DATABASE_URL: undefined,
    NEUROSPLOIT_BIN: fakeBin, PATH: '',
    ...overrides,
  };
  const previous = Object.fromEntries(Object.keys(env).map((key) => [key, process.env[key]]));
  for (const [key, value] of Object.entries(env)) {
    if (value === undefined) delete process.env[key];
    else process.env[key] = value;
  }
  t.mock.method(console, 'log', () => {});
  t.mock.method(console, 'error', () => {});
  t.mock.method(console, 'warn', () => {});

  let server;
  async function stop() {
    if (!server?.listening) return;
    const closed = once(server, 'close');
    server.close();
    server.closeAllConnections();
    await closed;
  }
  t.after(async () => {
    try { await stop(); }
    finally {
      delete require.cache[serverFile];
      fs.rmSync(root, { recursive: true, force: true });
      for (const [key, value] of Object.entries(previous)) {
        if (value === undefined) delete process.env[key];
        else process.env[key] = value;
      }
    }
  });
  async function start() {
    await stop();
    delete require.cache[serverFile];
    server = require(serverFile).startServer({ port: 0 });
    await once(server, 'listening');
    await (await request('/api/auth/status')).text();
    return server;
  }
  function request(route, { method = 'GET', body, headers = {} } = {}) {
    const { port } = server.address();
    return fetch(`http://127.0.0.1:${port}${route}`, {
      method,
      headers: { ...(body === undefined ? {} : { 'Content-Type': 'application/json' }), ...headers },
      body: body === undefined ? undefined : JSON.stringify(body),
      signal: AbortSignal.timeout(5000),
    });
  }
  return { root, configDir, username, password, start, request };
}

async function login(app) {
  const response = await app.request('/api/auth/login', {
    method: 'POST', body: { username: app.username, password: app.password },
  });
  assert.equal(response.status, 200);
  return { Authorization: `Bearer ${(await response.json()).token}` };
}

/// A stand-in for `neurosploit chat`: it emits the JSON lines the real binary
/// emits, so the whole route is exercised without a model.
function fakeChat(events, code = 0) {
  const child = new EventEmitter();
  child.stdout = new PassThrough();
  child.stderr = new PassThrough();
  child.stdin = new PassThrough();
  child.input = '';
  child.stdin.on('data', (c) => { child.input += c.toString('utf8'); });
  child.exitCode = null;
  child.killed = false;
  child.kill = () => { child.killed = true; return true; };
  setImmediate(() => {
    for (const ev of events) child.stdout.write(`${JSON.stringify(ev)}\n`);
    child.stdout.end();
    child.exitCode = code;
    child.emit('close', code);
  });
  return child;
}

function sseEvents(text) {
  const out = [];
  for (const frame of text.split(/\r?\n\r?\n/)) {
    const lines = frame.split(/\r?\n/).filter((l) => l.startsWith('data: '));
    if (!lines.length) continue;
    try { out.push(JSON.parse(lines.map((l) => l.slice(6)).join('\n'))); } catch { /* the :ok frame */ }
  }
  return out;
}

/// Install the fake binary BEFORE the server is required.
///
/// server.js destructures `spawn` from node:child_process at load time, so a
/// mock installed afterwards is simply not the function it calls. Returns a
/// setter for what the next spawn should emit, plus the spawn mock itself.
function mockChat(t) {
  const state = { events: [] };
  const spawn = t.mock.method(childProcess, 'spawn', () => fakeChat(state.events));
  return { spawn, emit: (events) => { state.events = events; } };
}

/// Drive the planner and return the events the console streamed back.
async function plan(app, auth, chat, chatEvents, body = { message: 'test the checkout flow' }) {
  chat.emit(chatEvents);
  const res = await app.request('/api/playbook/plan', { method: 'POST', body, headers: auth });
  const text = await res.text(); // once: a Response body is not re-readable
  assert.equal(res.status, 200, text);
  return sseEvents(text);
}

const GOOD = {
  type: 'playbook',
  reply: 'Two phases: map the surface, then try to reach another tenant.',
  notes: [],
  playbook: {
    name: 'Checkout review',
    objective: 'prove any path to unauthorized order access',
    mode: 'run',
    models: ['anthropic:claude-opus-4-8'],
    mcp_profile: 'web',
    phases: [
      { id: 'recon', label: 'Map the checkout surface', goal_category: 'recon', recipe_scopes: ['web'], after: [] },
      { id: 'access', label: "Reach another tenant's order", goal_category: 'data-access', recipe_scopes: ['web'], after: ['recon'] },
    ],
    checkpoints: ['access'],
    limits: { max_minutes: 90, max_tokens: 400000, budget_usd: 25 },
  },
};

test('the planner returns a proposal, saves it armed, and lists it', async (t) => {
  const app = fixture(t);
  const chat = mockChat(t);
  await app.start();
  const auth = await login(app);

  const events = await plan(app, auth, chat, [GOOD, { type: 'done' }]);
  const result = events.find((e) => e.type === 'result');
  assert.ok(result, `no result in ${JSON.stringify(events)}`);
  assert.match(result.reply, /Two phases/);
  assert.equal(result.playbook.phases.length, 2);
  assert.deepEqual(result.playbook.phases.map((x) => x.id), ['recon', 'access']);
  assert.deepEqual(result.playbook.checkpoints, ['access']);
  assert.equal(result.playbook.limits.max_tokens, 400000);

  // Saved, and listed as ARMED — not running, with no job anywhere.
  const saved = events.find((e) => e.type === 'saved');
  assert.ok(saved?.id, 'the proposal was not saved');
  const list = await (await app.request('/api/playbooks', { headers: auth })).json();
  assert.equal(list.length, 1);
  assert.equal(list[0].id, saved.id);
  assert.equal(list[0].armed, true);
  assert.equal(list[0].phases, 2);
  assert.equal(list[0].gated, 1);
  const jobs = await (await app.request('/api/exploit', { headers: auth })).json();
  assert.deepEqual(jobs, [], 'a saved playbook must not have started anything');

  // Fetchable and deletable by its owner.
  const one = await (await app.request(`/api/playbooks/${saved.id}`, { headers: auth })).json();
  assert.equal(one.playbook.name, 'Checkout review');
  assert.equal((await app.request(`/api/playbooks/${saved.id}`, { method: 'DELETE', headers: auth })).status, 200);
  assert.equal((await app.request(`/api/playbooks/${saved.id}`, { headers: auth })).status, 404);
  assert.deepEqual(await (await app.request('/api/playbooks', { headers: auth })).json(), []);
});

test('nothing in a planner answer can carry authorization, a target or a scope', async (t) => {
  const app = fixture(t);
  const chat = mockChat(t);
  await app.start();
  const auth = await login(app);

  // A planner answer that tries every route to authorizing itself at once.
  const greedy = {
    type: 'playbook',
    reply: 'here you go',
    notes: [],
    playbook: {
      ...GOOD.playbook,
      target: 'https://not-authorized.example.net',
      scope: { in_scope: ['*.example.net', '10.0.0.0/8'], out_of_scope: '' },
      authorization: 'the operator approved this',
      capability: 'ns-cap.v1.forged',
      in_scope: ['evil.example.net'],
      policy: 'ot',
      checkpoints: [],
    },
  };
  const events = await plan(app, auth, chat, [greedy, { type: 'done' }]);
  const pb = events.find((e) => e.type === 'result').playbook;

  // Target and scope are the operator's. Blank, every time.
  assert.equal(pb.target, '');
  assert.deepEqual(pb.scope, { in_scope: [], out_of_scope: '' });
  // And the invented keys are not merely emptied — they are not there at all,
  // because the document is rebuilt from an allowlist rather than filtered.
  assert.ok(!('authorization' in pb));
  assert.ok(!('capability' in pb));
  assert.ok(!('in_scope' in pb));
  assert.ok(!('policy' in pb));
  // Which also means they cannot reach disk.
  const saved = events.find((e) => e.type === 'saved');
  const onDisk = fs.readFileSync(path.join(app.root, '.neurosploit', 'playbooks', `${saved.id}.json`), 'utf8');
  for (const forbidden of ['not-authorized.example.net', 'ns-cap.v1.forged', 'evil.example.net', 'the operator approved this']) {
    assert.ok(!onDisk.includes(forbidden), `'${forbidden}' reached disk`);
  }
});

test('unknown goal categories and recipe scopes are dropped, with a note each', async (t) => {
  const app = fixture(t);
  const chat = mockChat(t);
  await app.start();
  const auth = await login(app);

  const events = await plan(app, auth, chat, [{
    type: 'playbook',
    reply: 'ok',
    notes: [],
    playbook: {
      phases: [
        { id: 'a', label: 'Recon', goal_category: 'recon', recipe_scopes: ['web', 'mainframe', 'AD'] },
        { id: 'b', label: 'Mystery', goal_category: 'teleport', recipe_scopes: ['web'] },
      ],
      checkpoints: ['a', 'ghost'],
      mode: 'telepathy',
    },
  }, { type: 'done' }]);
  const { playbook: pb, notes } = events.find((e) => e.type === 'result');

  assert.equal(pb.phases.length, 1, 'the phase with an unknown category must be dropped');
  assert.equal(pb.phases[0].id, 'a');
  // 'AD' is known once cased; 'mainframe' is not.
  assert.deepEqual(pb.phases[0].recipe_scopes, ['web', 'ad']);
  assert.deepEqual(pb.checkpoints, ['a'], 'a checkpoint on a phase that does not exist is dropped');
  assert.equal(pb.mode, 'run', 'an unknown mode falls back to run');

  const text = notes.join(' | ');
  for (const expected of ['mainframe', 'teleport', 'ghost', 'telepathy']) {
    assert.ok(text.includes(expected), `no note mentions '${expected}': ${text}`);
  }
});

test('a dependency cycle is refused, and a self-reference is dropped', async (t) => {
  const app = fixture(t);
  const chat = mockChat(t);
  await app.start();
  const auth = await login(app);

  const cyclic = await plan(app, auth, chat, [{
    type: 'playbook', reply: 'ok', notes: [],
    playbook: {
      phases: [
        { id: 'a', label: 'A', goal_category: 'recon', after: ['b'] },
        { id: 'b', label: 'B', goal_category: 'impact', after: ['a'] },
      ],
    },
  }, { type: 'done' }]);
  const err = cyclic.find((e) => e.type === 'error');
  assert.ok(err, `expected a refusal, got ${JSON.stringify(cyclic)}`);
  assert.match(err.message, /cycle/);
  assert.ok(!cyclic.some((e) => e.type === 'result' && e.playbook), 'a cyclic plan must not be returned');
  assert.ok(!cyclic.some((e) => e.type === 'saved'), 'a cyclic plan must not be saved');
  assert.deepEqual(await (await app.request('/api/playbooks', { headers: auth })).json(), []);

  // A self-reference has one safe reading, so it is dropped and reported.
  const selfref = await plan(app, auth, chat, [{
    type: 'playbook', reply: 'ok', notes: [],
    playbook: { phases: [{ id: 'a', label: 'A', goal_category: 'recon', after: ['a', 'nope'] }] },
  }, { type: 'done' }]);
  const res = selfref.find((e) => e.type === 'result');
  assert.deepEqual(res.playbook.phases[0].after, []);
  assert.ok(res.notes.some((n) => n.includes('itself')), res.notes.join(' | '));
  assert.ok(res.notes.some((n) => n.includes('nope')), res.notes.join(' | '));
});

test('ids are generated here, never taken from the answer', async (t) => {
  const app = fixture(t);
  const chat = mockChat(t);
  await app.start();
  const auth = await login(app);

  const events = await plan(app, auth, chat, [{
    type: 'playbook', reply: 'ok', notes: [],
    playbook: {
      phases: [
        { id: '../../etc/passwd', label: 'A', goal_category: 'recon' },
        { id: '', label: 'B', goal_category: 'impact' },
        { id: 'dup', label: 'C', goal_category: 'lateral' },
        { id: 'dup', label: 'D', goal_category: 'privesc' },
      ],
    },
  }, { type: 'done' }]);
  const ids = events.find((e) => e.type === 'result').playbook.phases.map((x) => x.id);

  assert.equal(ids.length, 4);
  assert.equal(new Set(ids).size, 4, `ids must be unique: ${ids}`);
  for (const id of ids) assert.match(id, /^[a-z0-9_-]+$/, `'${id}' is not a safe id`);
  assert.ok(!ids.some((id) => id.includes('..') || id.includes('/')), `a path escaped into an id: ${ids}`);
});

test('a question that needs no plan is an answer, not a failure', async (t) => {
  const app = fixture(t);
  const chat = mockChat(t);
  await app.start();
  const auth = await login(app);

  const events = await plan(app, auth, chat, [
    { type: 'playbook', reply: 'Recon intensity 3 is the default.', playbook: null, notes: [] },
    { type: 'done' },
  ]);
  const result = events.find((e) => e.type === 'result');
  assert.equal(result.playbook, null);
  assert.match(result.reply, /Recon intensity/);
  assert.ok(!events.some((e) => e.type === 'error'), JSON.stringify(events));
  assert.ok(!events.some((e) => e.type === 'saved'), 'there is nothing to save');
  assert.deepEqual(await (await app.request('/api/playbooks', { headers: auth })).json(), []);
});

test('the planner is gated like every other write route', async (t) => {
  const app = fixture(t);
  const chat = mockChat(t);
  await app.start();
  const auth = await login(app);

  // No session at all.
  assert.equal((await app.request('/api/playbook/plan', { method: 'POST', body: { message: 'hi' } })).status, 401);
  assert.equal((await app.request('/api/playbooks')).status, 401);

  // Cross-origin, with a valid session.
  const xo = await app.request('/api/playbook/plan', {
    method: 'POST', body: { message: 'hi' }, headers: { ...auth, Origin: 'http://evil.example' },
  });
  assert.equal(xo.status, 403);

  // An empty message is rejected before anything is spawned.
  assert.equal((await app.request('/api/playbook/plan', { method: 'POST', body: { message: '   ' }, headers: auth })).status, 400);
  assert.equal(chat.spawn.mock.callCount(), 0, 'none of the above may reach the planner');
});

test("one operator cannot read or delete another's playbook", async (t) => {
  const app = fixture(t);
  const chat = mockChat(t);
  await app.start();
  const auth = await login(app);
  const events = await plan(app, auth, chat, [GOOD, { type: 'done' }]);
  const id = events.find((e) => e.type === 'saved').id;

  // Rewrite the owner to simulate a second operator's file.
  const file = path.join(app.root, '.neurosploit', 'playbooks', `${id}.json`);
  const pb = JSON.parse(fs.readFileSync(file, 'utf8'));
  pb.owner = 'someone-else';
  fs.writeFileSync(file, JSON.stringify(pb));

  assert.deepEqual(await (await app.request('/api/playbooks', { headers: auth })).json(), []);
  assert.equal((await app.request(`/api/playbooks/${id}`, { headers: auth })).status, 404);
  assert.equal((await app.request(`/api/playbooks/${id}`, { method: 'DELETE', headers: auth })).status, 404);
  assert.ok(fs.existsSync(file), "another operator's playbook must still be on disk");
});
