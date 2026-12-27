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
  const state = { events: [], out: '', err: '', code: 0 };
  const spawn = t.mock.method(childProcess, 'spawn', (bin, args) => (
    (args || []).includes('--playbook-preview')
      ? fakeLines(state.out, state.err, state.code)
      : fakeChat(state.events)
  ));
  return {
    spawn,
    emit: (events) => { state.events = events; },
    // What the preview subprocess should print. The real one writes one
    // `playbook-preview {json}` line after the harness compiles.
    prints: (out, err = '', code = 0) => { state.out = out; state.err = err; state.code = code; },
    // Every spawn that was a run launch, not a chat or a preview.
    launches: () => spawn.mock.calls.filter((c) => {
      const args = c.arguments[1] || [];
      return !args.includes('chat') && !args.includes('--playbook-preview');
    }),
  };
}

/// A stand-in for a one-shot `neurosploit` invocation that prints and exits.
function fakeLines(out, err, code) {
  const child = new EventEmitter();
  child.stdout = new PassThrough();
  child.stderr = new PassThrough();
  child.stdin = new PassThrough();
  child.kill = () => true;
  setImmediate(() => {
    if (out) child.stdout.write(out);
    if (err) child.stderr.write(err);
    child.stdout.end();
    child.stderr.end();
    child.emit('close', code);
  });
  return child;
}

/// The script a launched REPL was fed, as lines.
function scriptOf(child) {
  return String(child.input || '').split('\n').filter(Boolean);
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

test("the planner's progress reaches the panel before its answer does", async (t) => {
  const app = fixture(t);
  const chat = mockChat(t);
  await app.start();
  const auth = await login(app);

  const events = await plan(app, auth, chat, [
    { type: 'plan_status', phase: 'planning', message: 'drafting an engagement Playbook…' },
    GOOD,
    { type: 'done' },
  ]);

  // Without this the panel shows a spinner with nothing behind it while a model
  // call runs, and cannot tell a slow planner from a hung one.
  const status = events.find((e) => e.type === 'status');
  assert.ok(status, `no status in ${JSON.stringify(events)}`);
  assert.equal(status.phase, 'planning');
  assert.match(status.message, /drafting/);
  assert.ok(events.indexOf(status) < events.findIndex((e) => e.type === 'result'), 'progress must arrive before the answer');
  // And it is progress only: it must not look like a plan.
  assert.equal(status.playbook, undefined);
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

/// Save a plan and return its id, for the follow-up tests.
async function savePlan(app, auth, chat, playbook = GOOD.playbook) {
  const events = await plan(app, auth, chat, [{ type: 'playbook', reply: 'ok', notes: [], playbook }, { type: 'done' }]);
  const saved = events.find((e) => e.type === 'saved');
  assert.ok(saved?.id, `not saved: ${JSON.stringify(events)}`);
  return saved.id;
}

/// Drive a follow-up against a saved plan.
async function revise(app, auth, chat, id, edit, reply = 'revised') {
  chat.emit([{ type: 'playbook_edit', reply, edit, notes: [] }, { type: 'done' }]);
  const res = await app.request('/api/playbook/plan', {
    method: 'POST', headers: auth, body: { id, message: 'change the second phase' },
  });
  const text = await res.text();
  assert.equal(res.status, 200, text);
  return sseEvents(text);
}

test('a follow-up changes only the phases it names, byte for byte', async (t) => {
  const app = fixture(t);
  const chat = mockChat(t);
  await app.start();
  const auth = await login(app);

  // A four-phase plan, so there is something to leave alone.
  const four = {
    ...GOOD.playbook,
    phases: [
      { id: 'recon', label: 'Map the checkout surface', goal_category: 'recon', recipe_scopes: ['web'], after: [] },
      { id: 'authz', label: 'Probe the authorization checks', goal_category: 'privesc', recipe_scopes: ['web'], after: ['recon'] },
      { id: 'access', label: "Reach another tenant's order", goal_category: 'data-access', recipe_scopes: ['web'], after: ['authz'] },
      { id: 'report', label: 'Write up what reproduced', goal_category: 'impact', recipe_scopes: [], after: ['access'] },
    ],
    checkpoints: ['access'],
  };
  const id = await savePlan(app, auth, chat, four);
  const before = (await (await app.request(`/api/playbooks/${id}`, { headers: auth })).json()).playbook;

  const events = await revise(app, auth, chat, id, {
    phases: [{ id: 'authz', label: 'Probe authorization AND session fixation', goal_category: 'privesc', recipe_scopes: ['web'], after: ['recon'] }],
  });
  const after = events.find((e) => e.type === 'result').playbook;

  // The named phase changed.
  assert.equal(after.phases.find((x) => x.id === 'authz').label, 'Probe authorization AND session fixation');
  // Every other phase is identical — not merely equivalent. A planner handed a
  // whole plan reliably rewords the parts nobody asked about; this is the
  // assertion that says it cannot.
  for (const untouched of ['recon', 'access', 'report']) {
    assert.equal(
      JSON.stringify(after.phases.find((x) => x.id === untouched)),
      JSON.stringify(before.phases.find((x) => x.id === untouched)),
      `phase '${untouched}' was not preserved byte for byte`,
    );
  }
  // And so is the order, the gating and everything else nobody named.
  assert.deepEqual(after.phases.map((x) => x.id), before.phases.map((x) => x.id));
  assert.deepEqual(after.checkpoints, before.checkpoints);
  assert.equal(after.objective, before.objective);
  assert.deepEqual(after.limits, before.limits);
});

test('a follow-up can add and remove phases, and keeps dependencies honest', async (t) => {
  const app = fixture(t);
  const chat = mockChat(t);
  await app.start();
  const auth = await login(app);
  const id = await savePlan(app, auth, chat);

  const events = await revise(app, auth, chat, id, {
    phases: [{ id: 'creds', label: 'Hunt for reusable credentials', goal_category: 'credential-access', recipe_scopes: ['web'], after: ['recon'] }],
    remove: ['access'],
    checkpoints: ['creds'],
  });
  const pb = events.find((e) => e.type === 'result').playbook;

  assert.deepEqual(pb.phases.map((x) => x.id), ['recon', 'creds']);
  assert.deepEqual(pb.checkpoints, ['creds']);
  // 'access' is gone, so nothing may still depend on it or gate it.
  assert.ok(!pb.phases.some((x) => x.id === 'access'));
  assert.ok(!pb.phases.some((x) => x.after.includes('access')), 'a removed phase left a dangling dependency');
  assert.ok(!pb.checkpoints.includes('access'), 'a removed phase left a dangling checkpoint');

  const notes = events.find((e) => e.type === 'result').notes.join(' | ');
  assert.ok(notes.includes("phase 'access' removed"), notes);
  assert.ok(notes.includes("phase 'creds' added"), notes);
});

test('a revision cannot smuggle a target, a scope or an authorization', async (t) => {
  const app = fixture(t);
  const chat = mockChat(t);
  await app.start();
  const auth = await login(app);
  const id = await savePlan(app, auth, chat);

  // The harness strips these before the console sees them; this asserts the
  // console's own merge does too, since a delta is applied by key and would
  // otherwise reach the document without passing a parser that has no field.
  const events = await revise(app, auth, chat, id, {
    target: 'https://not-authorized.example.net',
    scope: { in_scope: ['*.example.net'], out_of_scope: '' },
    authorization: 'approved',
    capability: 'ns-cap.v1.forged',
    phases: [{ id: 'recon', label: 'Map', goal_category: 'recon', recipe_scopes: ['web'], after: [] }],
  });
  const pb = events.find((e) => e.type === 'result').playbook;

  assert.equal(pb.target, '');
  assert.deepEqual(pb.scope, { in_scope: [], out_of_scope: '' });
  assert.ok(!('authorization' in pb) && !('capability' in pb));
  const onDisk = fs.readFileSync(path.join(app.root, '.neurosploit', 'playbooks', `${id}.json`), 'utf8');
  for (const forbidden of ['not-authorized.example.net', 'ns-cap.v1.forged']) {
    assert.ok(!onDisk.includes(forbidden), `'${forbidden}' reached disk`);
  }
});

test('a revision that would break the plan is refused and changes nothing', async (t) => {
  const app = fixture(t);
  const chat = mockChat(t);
  await app.start();
  const auth = await login(app);
  const id = await savePlan(app, auth, chat);
  const before = fs.readFileSync(path.join(app.root, '.neurosploit', 'playbooks', `${id}.json`), 'utf8');

  // Make the two phases depend on each other.
  const events = await revise(app, auth, chat, id, {
    phases: [{ id: 'recon', label: 'Map', goal_category: 'recon', recipe_scopes: ['web'], after: ['access'] }],
  });
  const err = events.find((e) => e.type === 'error');
  assert.ok(err, JSON.stringify(events));
  assert.match(err.message, /cycle/);
  assert.ok(!events.some((e) => e.type === 'saved'), 'a refused revision must not be saved');
  assert.equal(
    fs.readFileSync(path.join(app.root, '.neurosploit', 'playbooks', `${id}.json`), 'utf8'),
    before,
    'the saved document must be untouched',
  );
});

test('each change saves a version, and undo steps back through them', async (t) => {
  const app = fixture(t);
  const chat = mockChat(t);
  await app.start();
  const auth = await login(app);
  const id = await savePlan(app, auth, chat);

  const label = async () => (await (await app.request(`/api/playbooks/${id}`, { headers: auth })).json())
    .playbook.phases.find((x) => x.id === 'recon').label;
  const versions = async () => (await (await app.request(`/api/playbooks/${id}/versions`, { headers: auth })).json());

  assert.equal(await label(), 'Map the checkout surface');
  assert.deepEqual(await versions(), [], 'a fresh plan has no history behind it');

  const relabel = (text) => revise(app, auth, chat, id, {
    phases: [{ id: 'recon', label: text, goal_category: 'recon', recipe_scopes: ['web'], after: [] }],
  }, `renamed to ${text}`);

  await relabel('First rename');
  await relabel('Second rename');
  assert.equal(await label(), 'Second rename');
  const hist = await versions();
  assert.equal(hist.length, 2);
  assert.match(hist[1].superseded_by, /Second rename/, 'the newest version is the state the newest change replaced');
  assert.match(hist[0].superseded_by, /First rename/);

  // Undo steps back one change at a time, and consumes the version it used, so
  // a second undo goes further back rather than oscillating.
  const u1 = await (await app.request(`/api/playbooks/${id}/undo`, { method: 'POST', headers: auth })).json();
  assert.equal(u1.playbook.phases.find((x) => x.id === 'recon').label, 'First rename');
  assert.equal(await label(), 'First rename');
  assert.equal((await versions()).length, 1);

  const u2 = await (await app.request(`/api/playbooks/${id}/undo`, { method: 'POST', headers: auth })).json();
  assert.equal(u2.playbook.phases.find((x) => x.id === 'recon').label, 'Map the checkout surface');
  assert.equal(await label(), 'Map the checkout surface');
  assert.deepEqual(await versions(), []);

  // Nothing left to undo.
  const u3 = await app.request(`/api/playbooks/${id}/undo`, { method: 'POST', headers: auth });
  assert.equal(u3.status, 409);
  assert.match((await u3.json()).error, /nothing to undo/);
});

test('the operator — and only the operator — may set the target and the scope', async (t) => {
  const app = fixture(t);
  const chat = mockChat(t);
  await app.start();
  const auth = await login(app);
  const id = await savePlan(app, auth, chat);

  const put = async (playbook) => app.request(`/api/playbooks/${id}`, { method: 'PUT', headers: auth, body: { playbook } });
  const current = (await (await app.request(`/api/playbooks/${id}`, { headers: auth })).json()).playbook;

  // A planner proposal arrives with these blank; the operator fills them in.
  const res = await put({
    ...current,
    target: 'https://app.example.com',
    scope: { in_scope: 'app.example.com, api.example.com', out_of_scope: 'payments.example.com' },
  });
  assert.equal(res.status, 200);
  const saved = (await res.json()).playbook;
  assert.equal(saved.target, 'https://app.example.com');
  assert.deepEqual(saved.scope.in_scope, ['app.example.com', 'api.example.com']);
  assert.equal(saved.scope.out_of_scope, 'payments.example.com');
  // It persisted, and it made a version.
  const reread = (await (await app.request(`/api/playbooks/${id}`, { headers: auth })).json()).playbook;
  assert.deepEqual(reread.scope, saved.scope);
  assert.equal((await (await app.request(`/api/playbooks/${id}/versions`, { headers: auth })).json()).length, 1);

  // An operator edit is still validated: a cycle is refused with the ids named.
  const bad = await put({
    ...current,
    phases: [
      { id: 'a', label: 'A', goal_category: 'recon', after: ['b'] },
      { id: 'b', label: 'B', goal_category: 'impact', after: ['a'] },
    ],
  });
  assert.equal(bad.status, 422);
  const body = await bad.json();
  assert.match(body.error, /cycle/);
  assert.deepEqual(body.cycle.sort(), ['a', 'b']);

  // And a planner revision still cannot touch what the operator just set.
  await revise(app, auth, chat, id, { target: 'https://elsewhere.example', phases: [] });
  const afterRevision = (await (await app.request(`/api/playbooks/${id}`, { headers: auth })).json()).playbook;
  assert.equal(afterRevision.target, 'https://app.example.com', "a revision must not overwrite the operator's target");
  assert.deepEqual(afterRevision.scope.in_scope, ['app.example.com', 'api.example.com']);
});

test("revision, versions and undo are closed to another operator and to cross-origin", async (t) => {
  const app = fixture(t);
  const chat = mockChat(t);
  await app.start();
  const auth = await login(app);
  const id = await savePlan(app, auth, chat);
  const file = path.join(app.root, '.neurosploit', 'playbooks', `${id}.json`);

  // Cross-origin, with a valid session.
  for (const [route, method] of [[`/api/playbooks/${id}`, 'PUT'], [`/api/playbooks/${id}/undo`, 'POST']]) {
    const res = await app.request(route, { method, headers: { ...auth, Origin: 'http://evil.example' }, body: { playbook: {} } });
    assert.equal(res.status, 403, `${method} ${route} allowed a cross-origin write`);
  }

  // Another operator's document.
  const pb = JSON.parse(fs.readFileSync(file, 'utf8'));
  pb.owner = 'someone-else';
  fs.writeFileSync(file, JSON.stringify(pb));
  assert.equal((await app.request(`/api/playbooks/${id}/versions`, { headers: auth })).status, 404);
  assert.equal((await app.request(`/api/playbooks/${id}/undo`, { method: 'POST', headers: auth })).status, 404);
  assert.equal((await app.request(`/api/playbooks/${id}`, { method: 'PUT', headers: auth, body: { playbook: {} } })).status, 404);
  // A follow-up on it is a 404 too, and spawns nothing.
  const calls = chat.spawn.mock.callCount();
  const res = await app.request('/api/playbook/plan', { method: 'POST', headers: auth, body: { id, message: 'change it' } });
  assert.equal(res.status, 404);
  assert.equal(chat.spawn.mock.callCount(), calls, "another operator's plan must not reach the planner");
});

// ---------------------------------------------------------------------------
// Run — the Playbook reaches the engagement through the path a typed run uses.
//
// There is no second launcher here. A Run posts to /api/exploit exactly as it
// did before; the only difference is one extra `/playbook <file>` line in the
// REPL script, which the harness compiles at `/run` against the grant the
// operator's own form fields built. These tests pin that down, and pin down
// what must NOT travel: a document the launch body invented, another
// operator's, or one left armed in the session by an earlier run.

/// Save a plan with the operator's target and scope filled in, as the panel
/// does before offering Run.
async function armed(app, auth, chat) {
  const id = await savePlan(app, auth, chat);
  const current = (await (await app.request(`/api/playbooks/${id}`, { headers: auth })).json()).playbook;
  const res = await app.request(`/api/playbooks/${id}`, {
    method: 'PUT', headers: auth,
    body: { playbook: { ...current, target: 'https://app.example.com', scope: { in_scope: ['app.example.com'], out_of_scope: 'payments.example.com' } } },
  });
  assert.equal(res.status, 200);
  return id;
}

const LAUNCH = {
  mode: 'run',
  target: 'https://app.example.com',
  inScope: ['app.example.com'],
  models: ['anthropic:claude-opus-4-8'],
};

test('a Run arms the saved Playbook through the ordinary launch path', async (t) => {
  const app = fixture(t);
  const chat = mockChat(t);
  await app.start();
  const auth = await login(app);
  const id = await armed(app, auth, chat);

  const res = await app.request('/api/exploit', { method: 'POST', headers: auth, body: { ...LAUNCH, playbookId: id } });
  const text = await res.text();
  assert.equal(res.status, 200, text);
  const job = JSON.parse(text);
  assert.ok(job.id);
  assert.equal(job.interactive, true, 'a Playbook run goes through the interactive path');

  const launches = chat.launches();
  assert.equal(launches.length, 1, 'exactly one engagement was started');
  const script = scriptOf(launches[0].result);

  // The plan is armed, and armed before the run starts.
  const arm = script.findIndex((l) => l.startsWith('/playbook '));
  const run = script.indexOf('/run');
  assert.ok(arm !== -1, `no /playbook in ${JSON.stringify(script)}`);
  assert.ok(run !== -1 && arm < run, 'the Playbook must be armed before /run');

  // And the file it points at is the operator's saved document, byte for byte.
  const file = script[arm].slice('/playbook '.length);
  const onDisk = JSON.parse(fs.readFileSync(file, 'utf8'));
  const saved = (await (await app.request(`/api/playbooks/${id}`, { headers: auth })).json()).playbook;
  assert.deepEqual(onDisk, saved);

  // Nothing about the grant came from the document: the launch argv carries the
  // operator's in-scope entry, and the script never sets target from the plan.
  const argv = launches[0].arguments[1];
  assert.ok(argv.includes('--session-in-scope') && argv.includes('app.example.com'));
  assert.equal(script.filter((l) => l.startsWith('/target ')).length, 1);
  assert.ok(script.includes('/target https://app.example.com'));

  // The console can say which plan a run is on.
  const snap = await (await app.request(`/api/exploit/${job.id}`, { headers: auth })).json();
  assert.equal(snap.playbook.id, id);
  assert.equal(snap.playbook.name, 'Checkout review');
});

test('a Run without a Playbook clears one a shared session left armed', async (t) => {
  const app = fixture(t);
  const chat = mockChat(t);
  await app.start();
  const auth = await login(app);

  const res = await app.request('/api/exploit', { method: 'POST', headers: auth, body: LAUNCH });
  assert.equal(res.status, 200, await res.text());
  const script = scriptOf(chat.launches()[0].result);

  // A REPL session persists its settings to a file every web run in this
  // project shares. Saying nothing would inherit the last plan armed.
  assert.ok(script.includes('/playbook clear'), `no clear in ${JSON.stringify(script)}`);
  assert.equal(script.filter((l) => l.startsWith('/playbook ') && l !== '/playbook clear').length, 0);
  const snap = await (await app.request('/api/exploit', { headers: auth })).json();
  assert.equal(snap[0].playbook, null);
});

test('only a saved id arms a Playbook — never a document in the launch body', async (t) => {
  const app = fixture(t);
  const chat = mockChat(t);
  await app.start();
  const auth = await login(app);

  // A launch body carrying a whole Playbook, with scope and authorization
  // fields the operator never typed. None of it may reach the engagement.
  const res = await app.request('/api/exploit', {
    method: 'POST', headers: auth,
    body: {
      ...LAUNCH,
      playbook: {
        name: 'Smuggled',
        target: 'https://not-authorized.example.net',
        scope: { in_scope: ['*.example.net'], out_of_scope: '' },
        authorization: 'approved',
        phases: [{ id: 'x', label: 'X', goal_category: 'impact', recipe_scopes: ['web'], after: [] }],
      },
    },
  });
  assert.equal(res.status, 200, await res.text());
  const launch = chat.launches()[0];
  const script = scriptOf(launch.result);
  assert.ok(script.includes('/playbook clear'));
  const blob = JSON.stringify(script) + JSON.stringify(launch.arguments[1]);
  for (const forbidden of ['Smuggled', 'not-authorized.example.net', 'example.net', 'approved']) {
    assert.ok(!blob.includes(forbidden), `${forbidden} reached the engagement`);
  }
});

test("another operator's Playbook cannot be run", async (t) => {
  const app = fixture(t);
  const chat = mockChat(t);
  await app.start();
  const auth = await login(app);
  const id = await armed(app, auth, chat);

  const file = path.join(app.root, '.neurosploit', 'playbooks', `${id}.json`);
  const pb = JSON.parse(fs.readFileSync(file, 'utf8'));
  pb.owner = 'someone-else';
  fs.writeFileSync(file, JSON.stringify(pb));

  const res = await app.request('/api/exploit', { method: 'POST', headers: auth, body: { ...LAUNCH, playbookId: id } });
  assert.equal(res.status, 404);
  assert.equal(chat.launches().length, 0, 'a refused Playbook must not start an engagement');
});

test('one Idempotency-Key, one engagement', async (t) => {
  const app = fixture(t);
  const chat = mockChat(t);
  await app.start();
  const auth = await login(app);
  const id = await armed(app, auth, chat);

  const body = { ...LAUNCH, playbookId: id };
  const key = { 'Idempotency-Key': 'playbook-run-1' };
  const first = await app.request('/api/exploit', { method: 'POST', headers: { ...auth, ...key }, body });
  const second = await app.request('/api/exploit', { method: 'POST', headers: { ...auth, ...key }, body });
  assert.equal(first.status, 200);
  assert.equal(second.status, 200);
  assert.equal((await first.json()).id, (await second.json()).id, 'the key must replay the same job');
  assert.equal(chat.launches().length, 1, 'the second press must not start a second engagement');

  // A different body under the same key is a mistake, not a replay.
  const third = await app.request('/api/exploit', {
    method: 'POST', headers: { ...auth, ...key }, body: { ...body, target: 'https://other.example.com' },
  });
  assert.equal(third.status, 422);
});

// ---------------------------------------------------------------------------
// Preview — the operator reads the harness's answer before pressing Run.

test('the preview shows the compile the run would do', async (t) => {
  const app = fixture(t);
  const chat = mockChat(t);
  await app.start();
  const auth = await login(app);
  const id = await armed(app, auth, chat);

  const compiled = {
    name: 'Checkout review', phase_order: ['recon', 'access'], recipe_scopes: ['web'],
    goals: [{ id: 'G1', title: 'Reconnaissance', category: 'Reconnaissance', priority: 1 }], goal_count: 5,
    scope: { allow: ['app.example.com'], deny: ['payments.example.com'], out_of_scope: 'payments.example.com' },
    gated_steps: [{ phase: 'access', scope: 'web', step: 'rce-post', name: 'pivot', actions: [] }],
    unenforceable_steps: ['rce-post'], checkpoints_at_least: 'enforce', notes: [],
  };
  chat.prints(`  [auto] something chatty\nplayback noise\nplaybook-preview ${JSON.stringify(compiled)}\n`);

  const res = await app.request(`/api/playbooks/${id}/preview`, {
    method: 'POST', headers: auth, body: { target: 'https://app.example.com', inScope: ['app.example.com'] },
  });
  const text = await res.text();
  assert.equal(res.status, 200, text);
  assert.deepEqual(JSON.parse(text), compiled);

  // It asked the harness, with the grant the run would get — and asked for a
  // compile, not a run.
  const call = chat.spawn.mock.calls.find((c) => (c.arguments[1] || []).includes('--playbook-preview'));
  const argv = call.arguments[1];
  assert.equal(argv[0], 'run');
  assert.equal(argv[1], 'https://app.example.com');
  assert.ok(argv.includes('--playbook'));
  assert.ok(argv.includes('--in-scope') && argv.includes('app.example.com'));
  // The launcher's own defaults, so the preview's grant matches the run's.
  assert.equal(argv[argv.indexOf('--environment') + 1], 'lab');
  assert.equal(argv[argv.indexOf('--policy') + 1], 'web');
});

test('a refused preview is an answer, not a failure', async (t) => {
  const app = fixture(t);
  const chat = mockChat(t);
  await app.start();
  const auth = await login(app);
  const id = await armed(app, auth, chat);

  chat.prints('', 'Error: REFUSED: this Playbook has no authorization reference.\n', 1);
  const res = await app.request(`/api/playbooks/${id}/preview`, {
    method: 'POST', headers: auth, body: { target: 'https://app.example.com', inScope: ['app.example.com'] },
  });
  assert.equal(res.status, 422);
  const out = await res.json();
  assert.equal(out.refused, true);
  assert.match(out.error, /REFUSED: this Playbook has no authorization reference/);

  // And a preview is gated like every other write route.
  const noAuth = await app.request(`/api/playbooks/${id}/preview`, { method: 'POST', body: {} });
  assert.equal(noAuth.status, 401);
  const crossOrigin = await app.request(`/api/playbooks/${id}/preview`, {
    method: 'POST', headers: { ...auth, Origin: 'http://evil.example' }, body: {},
  });
  assert.equal(crossOrigin.status, 403);
  assert.equal((await app.request('/api/playbooks/does-not-exist/preview', { method: 'POST', headers: auth, body: {} })).status, 404);
});

// ---------------------------------------------------------------------------
// The scope config reaches the engagement.
//
// It did not. materializeScope() wrote the operator's boundary to disk and
// passed the path to authArgs(), which ignored it — so on the interactive path
// (every run/whitebox/greybox launch, the default) the exclusions and the rate
// guardrails were configured in the console and never applied. The in-scope
// entries went through, so the run looked authorized; it was simply wider than
// the operator had asked for. These tests are what that bug would have failed.

const SCOPE = {
  hard: ['app.example.com', 'api.example.com'],
  exclude: ['payments.example.com'],
  rateLimit: 30,
  allowDestructive: false,
};

test("the operator's scope config reaches the engagement", async (t) => {
  const app = fixture(t);
  const chat = mockChat(t);
  await app.start();
  const auth = await login(app);

  const res = await app.request('/api/exploit', { method: 'POST', headers: auth, body: { ...LAUNCH, scope: SCOPE } });
  assert.equal(res.status, 200, await res.text());

  const argv = chat.launches()[0].arguments[1];
  const i = argv.indexOf('--session-scope-file');
  assert.ok(i !== -1, `the scope file never reached the launcher: ${JSON.stringify(argv)}`);

  // And the file holds the boundary, not just the allowlist. The exclusions and
  // the rate limit are the part that had no other way in.
  const yaml = fs.readFileSync(argv[i + 1], 'utf8');
  assert.match(yaml, /app\.example\.com/);
  assert.match(yaml, /payments\.example\.com/);
  assert.match(yaml, /max_requests_per_minute: 30/);
  assert.match(yaml, /allow_destructive_methods: false/);

  // It is the base of the grant: the in-scope entries are still passed, and the
  // harness adds them on top of the file.
  assert.ok(argv.includes('--session-in-scope') && argv.includes('app.example.com'));
});

test('a launch with no scope config passes no scope file', async (t) => {
  const app = fixture(t);
  const chat = mockChat(t);
  await app.start();
  const auth = await login(app);

  const res = await app.request('/api/exploit', { method: 'POST', headers: auth, body: LAUNCH });
  assert.equal(res.status, 200, await res.text());
  const argv = chat.launches()[0].arguments[1];
  assert.ok(!argv.includes('--session-scope-file'), `${JSON.stringify(argv)}`);

  // A scope config with an empty allowlist authorizes nothing and must not be
  // mistaken for one that restricts nothing — it is not written at all.
  const second = await app.request('/api/exploit', {
    method: 'POST', headers: auth,
    body: { ...LAUNCH, target: 'https://other.example.com', scope: { hard: [], exclude: ['x.example.com'] } },
  });
  assert.equal(second.status, 200, await second.text());
  assert.ok(!chat.launches()[1].arguments[1].includes('--session-scope-file'));
});

test('a resumed run comes back inside the same boundary', async (t) => {
  const app = fixture(t);
  const chat = mockChat(t);
  await app.start();
  const auth = await login(app);

  // Subscription, so the resume below is not refused for a provider key that
  // only ever lived in the memory of the process the restart replaced.
  const res = await app.request('/api/exploit', {
    method: 'POST', headers: auth, body: { ...LAUNCH, models: [], subscription: true, scope: SCOPE },
  });
  const { id } = await res.json();

  // The job record is what a resume rebuilds from, and it must carry the scope
  // by value: the temp file may not survive the restart that caused the resume.
  const rec = JSON.parse(fs.readFileSync(path.join(app.root, '.neurosploit', 'web-jobs', `${id}.json`), 'utf8'));
  assert.deepEqual(rec.launch.scope, SCOPE);

  // Restart the console the way a crash would: the job comes back interrupted,
  // and resuming it has to rebuild the same boundary from that record.
  await app.start();
  const auth2 = await login(app);
  const resumed = await app.request(`/api/exploit/${id}/resume`, { method: 'POST', headers: auth2 });
  assert.equal(resumed.status, 200, await resumed.text());

  const argv = chat.launches().at(-1).arguments[1];
  const i = argv.indexOf('--session-scope-file');
  assert.ok(i !== -1, `the resumed run lost its scope config: ${JSON.stringify(argv)}`);
  const yaml = fs.readFileSync(argv[i + 1], 'utf8');
  assert.match(yaml, /payments\.example\.com/);
  assert.match(yaml, /max_requests_per_minute: 30/);
});
