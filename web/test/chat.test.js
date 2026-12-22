'use strict';

const assert = require('node:assert/strict');
const childProcess = require('node:child_process');
const { randomBytes, randomUUID, scryptSync } = require('node:crypto');
const { EventEmitter, once } = require('node:events');
const fs = require('node:fs');
const path = require('node:path');
const { PassThrough } = require('node:stream');
const { test } = require('node:test');

const web = path.resolve(__dirname, '..');
const delay = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

function fixture(t, overrides = {}) {
  const root = fs.mkdtempSync(path.join(__dirname, '.chat-'));
  const serverFile = path.join(root, 'web', 'server.js');
  const configDir = path.join(root, '.neurosploit');
  fs.mkdirSync(path.join(root, 'web', 'public'), { recursive: true });
  for (const file of ['server.js', 'public/index.html', 'public/login.html']) {
    fs.copyFileSync(path.join(web, file), path.join(root, 'web', file));
  }
  const password = randomBytes(32).toString('base64url');
  const username = `chat-${randomUUID().slice(0, 8)}`;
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
  const { token } = await response.json();
  return { Authorization: `Bearer ${token}` };
}

function fakeChild() {
  const child = new EventEmitter();
  child.stdout = new PassThrough();
  child.stderr = new PassThrough();
  child.stdin = new PassThrough();
  child.input = '';
  child.stdin.on('data', (chunk) => { child.input += chunk.toString('utf8'); });
  child.exitCode = null;
  child.killed = false;
  child.kills = [];
  child.closed = false;
  child.finish = (events = [], code = 0) => {
    for (const event of events) child.stdout.write(`${JSON.stringify(event)}\n`);
    setImmediate(() => {
      child.stdout.end();
      if (!child.closed) {
        child.closed = true;
        child.emit('close', code);
      }
    });
  };
  child.kill = (signal) => {
    child.killed = true;
    child.kills.push(signal);
    setImmediate(() => child.finish([], null));
    return true;
  };
  return child;
}

async function waitFor(fn, label) {
  for (let i = 0; i < 200; i++) {
    const value = fn();
    if (value) return value;
    await new Promise((resolve) => setImmediate(resolve));
  }
  throw new Error(`timed out waiting for ${label}`);
}

function sseEvents(text) {
  const events = [];
  for (const frame of text.split(/\r?\n\r?\n/)) {
    const lines = frame.split(/\r?\n/).filter((line) => line.startsWith('data: '));
    if (!lines.length) continue;
    const data = lines.map((line) => line.slice(6)).join('\n');
    try { events.push(JSON.parse(data)); } catch { /* the :ok frame */ }
  }
  return events;
}

async function createChat(app, auth, title = 'New conversation') {
  const response = await app.request('/api/chat', {
    method: 'POST', headers: auth, body: title === 'New conversation' ? undefined : { title },
  });
  assert.equal(response.status, 201);
  return (await response.json()).id;
}

async function postSend(app, auth, id, body) {
  return app.request(`/api/chat/${encodeURIComponent(id)}/send`, { method: 'POST', body, headers: auth });
}

test('chat send is single-flight and persists one assistant turn when the child closes', async (t) => {
  const children = [];
  const spawn = t.mock.method(childProcess, 'spawn', () => {
    const child = fakeChild();
    children.push(child);
    return child;
  });
  const app = fixture(t);
  await app.start();
  const auth = await login(app);
  const id = await createChat(app, auth);

  const first = await postSend(app, auth, id, {
    message: 'first prompt', refs: ['ref-1'], model: 'fixture-model', tools: true,
    mode: 'orchestrate', target: 'example.test', workersMax: 3, subscription: true,
  });
  assert.equal(first.status, 200);
  const child = await waitFor(() => children[0], 'first chat child');
  assert.deepEqual(spawn.mock.calls[0].arguments[1], ['chat']);
  await delay(10);
  assert.deepEqual(JSON.parse(child.input), {
    message: 'first prompt', history: [], refs: ['ref-1'], model: 'fixture-model', tools: true,
    mode: 'orchestrate', target: 'example.test', workers_max: 3, subscription: true,
  });

  const duplicate = await postSend(app, auth, id, { message: 'second prompt' });
  assert.equal(duplicate.status, 409);
  assert.match((await duplicate.json()).error, /already running/);

  const live = await (await app.request(`/api/chat/${id}`, { headers: auth })).json();
  assert.equal(live.running, true);
  assert.equal(live.messages.length, 1);
  assert.equal(live.messages[0].content, 'first prompt');

  child.finish([
    { type: 'text', text: 'hello ' },
    { type: 'text', text: 'world' },
    { type: 'tool', name: 'nmap', status: 'ok' },
    { type: 'grounding', cited: ['ref-1'], unresolved: [] },
  ]);

  const events = sseEvents(await first.text());
  assert.deepEqual(events.filter((event) => event.type === 'text').map((event) => event.text), ['hello ', 'world']);
  assert.equal(events.at(-1).type, 'saved');
  const saved = await (await app.request(`/api/chat/${id}`, { headers: auth })).json();
  assert.equal(saved.running, false);
  assert.equal(saved.messages.length, 2);
  assert.equal(saved.messages[1].role, 'assistant');
  assert.equal(saved.messages[1].content, 'hello world');
  assert.equal(saved.messages[1].tools.length, 1);
  assert.deepEqual(saved.messages[1].grounding, { cited: ['ref-1'], unresolved: [] });
});

test('chat startup is single-flight before the child process exists', async (t) => {
  const children = [];
  t.mock.method(childProcess, 'spawn', () => {
    const child = fakeChild();
    children.push(child);
    return child;
  });
  const app = fixture(t);
  await app.start();
  const auth = await login(app);
  const id = await createChat(app, auth);

  const [a, b] = await Promise.all([
    postSend(app, auth, id, { message: 'one' }),
    postSend(app, auth, id, { message: 'two' }),
  ]);
  const statuses = [a.status, b.status].sort();
  assert.deepEqual(statuses, [200, 409]);
  const winner = a.status === 200 ? a : b;
  const child = await waitFor(() => children[0], 'startup race child');
  child.finish([{ type: 'text', text: 'winner' }]);
  const events = sseEvents(await winner.text());
  assert.ok(events.some((event) => event.type === 'text' && event.text === 'winner'));
  const [live, conflicted] = a.status === 200 ? [a, b] : [b, a];
  assert.equal(live.status, 200);
  assert.match((await conflicted.json()).error, /already running/);
  const saved = await (await app.request(`/api/chat/${id}`, { headers: auth })).json();
  assert.equal(saved.messages.length, 2);
  assert.equal(saved.messages.filter((message) => message.role === 'user').length, 1);
});

test('chat stop ends the original and reattached SSE, saves a stopped turn, and unblocks the next send', async (t) => {
  const children = [];
  t.mock.method(childProcess, 'spawn', () => {
    const child = fakeChild();
    children.push(child);
    return child;
  });
  const app = fixture(t);
  await app.start();
  const auth = await login(app);
  const id = await createChat(app, auth);

  const first = await postSend(app, auth, id, { message: 'long task' });
  assert.equal(first.status, 200);
  const firstChild = await waitFor(() => children[0], 'first stop child');
  firstChild.stdout.write(`${JSON.stringify({ type: 'text', text: 'partial ' })}\n`);
  await delay(20);

  const reattached = await app.request(`/api/chat/${id}/stream`, { headers: auth });
  assert.equal(reattached.status, 200);
  const reattachedBody = reattached.text();
  await delay(20);

  const crossOrigin = await app.request(`/api/chat/${id}/stop`, {
    method: 'POST', headers: { ...auth, Origin: 'https://evil.example' },
  });
  assert.equal(crossOrigin.status, 403);
  assert.match((await crossOrigin.json()).error, /cross-origin/);

  const stop = await app.request(`/api/chat/${id}/stop`, { method: 'POST', headers: auth });
  assert.equal(stop.status, 200);
  assert.deepEqual(firstChild.kills, ['SIGTERM']);
  const [firstText, reattachedText] = await Promise.all([first.text(), reattachedBody]);
  for (const text of [firstText, reattachedText]) {
    const events = sseEvents(text);
    assert.ok(events.some((event) => event.type === 'text' && event.text === 'partial '), 'replies carry partial text');
    assert.ok(events.some((event) => event.type === 'error' && event.message === 'Stopped by user'), 'replies carry the stop error');
    assert.ok(events.some((event) => event.type === 'saved'), 'replies end with saved');
  }

  const stopped = await (await app.request(`/api/chat/${id}`, { headers: auth })).json();
  assert.equal(stopped.running, false);
  assert.equal(stopped.messages.length, 2);
  assert.equal(stopped.messages[1].content, 'partial \n\n**Stopped by user**');

  const replay = await app.request(`/api/chat/${id}/stream`, { headers: auth });
  assert.equal(replay.status, 200);
  assert.ok(sseEvents(await replay.text()).some((event) => event.type === 'error' && event.message === 'Stopped by user'));

  const next = await postSend(app, auth, id, { message: 'after stop' });
  assert.equal(next.status, 200);
  const secondChild = await waitFor(() => children[1], 'next chat child');
  secondChild.finish([{ type: 'text', text: 'fresh answer' }]);
  assert.ok(sseEvents(await next.text()).some((event) => event.type === 'text' && event.text === 'fresh answer'));
  const final = await (await app.request(`/api/chat/${id}`, { headers: auth })).json();
  assert.equal(final.messages.length, 4);
  assert.equal(final.messages[3].content, 'fresh answer');
});

test('deleting a live chat stops the child, ends its SSE, and does not recreate the file', async (t) => {
  const children = [];
  t.mock.method(childProcess, 'spawn', () => {
    const child = fakeChild();
    children.push(child);
    return child;
  });
  const app = fixture(t);
  await app.start();
  const auth = await login(app);
  const id = await createChat(app, auth);
  const chatFile = path.join(app.configDir, 'chats', `${id}.json`);

  const send = await postSend(app, auth, id, { message: 'delete me' });
  assert.equal(send.status, 200);
  const child = await waitFor(() => children[0], 'delete child');
  assert.equal(fs.existsSync(chatFile), true);

  const deleted = await app.request(`/api/chat/${id}`, { method: 'DELETE', headers: auth });
  assert.equal(deleted.status, 200);
  assert.deepEqual(child.kills, ['SIGTERM']);
  const events = sseEvents(await send.text());
  assert.ok(events.some((event) => event.type === 'error' && event.message === 'Conversation deleted'));
  assert.ok(events.some((event) => event.type === 'saved'));
  await delay(30);
  assert.equal(fs.existsSync(chatFile), false, 'the completion must not write the deleted conversation back');
  assert.equal((await app.request(`/api/chat/${id}`, { headers: auth })).status, 404);
});
