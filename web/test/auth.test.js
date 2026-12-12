'use strict';

const assert = require('node:assert/strict');
const childProcess = require('node:child_process');
const { randomBytes, randomUUID, scryptSync } = require('node:crypto');
const { EventEmitter, once } = require('node:events');
const fs = require('node:fs');
const path = require('node:path');
const { performance } = require('node:perf_hooks');
const { PassThrough, Readable } = require('node:stream');
const { test } = require('node:test');
const { runInNewContext } = require('node:vm');

const web = path.resolve(__dirname, '..');
const browserApp = fs.readFileSync(path.join(web, 'public', 'app.js'), 'utf8');
const randomValue = () => randomBytes(32).toString('base64url');
const credentials = () => ({ username: randomUUID(), password: randomValue() });

function fixture(t, overrides = {}) {
  const root = fs.mkdtempSync(path.join(__dirname, '.auth-'));
  const serverFile = path.join(root, 'web', 'server.js');
  const configDir = path.join(root, '.neurosploit');
  const authFile = path.join(configDir, 'auth-users.json');
  fs.mkdirSync(path.join(root, 'web', 'public'), { recursive: true });
  for (const file of ['server.js', 'public/index.html', 'public/login.html']) {
    fs.copyFileSync(path.join(web, file), path.join(root, 'web', file));
  }

  const admin = credentials();
  const env = {
    NS_DEFAULT_USER: admin.username, NS_DEFAULT_PASSWORD: admin.password, NS_JWT_SECRET: randomValue(),
    NEUROSPLOIT_WEB_HOST: undefined, NEUROSPLOIT_WEB_AUTH: undefined,
    NEUROSPLOIT_WEB_TRUST_LOOPBACK_PROXY: undefined, NEUROSPLOIT_BIN: undefined,
    NS_PG_USER: undefined, POSTGRES_USER: undefined, DATABASE_URL: undefined, PATH: '',
    ...overrides,
  };
  const previous = Object.fromEntries(Object.keys(env).map(key => [key, process.env[key]]));
  function setEnv(values) {
    for (const [key, value] of Object.entries(values)) {
      if (value === undefined) delete process.env[key];
      else process.env[key] = value;
    }
  }
  setEnv(env);
  const output = [];
  t.mock.method(console, 'log', (...args) => output.push(args.join(' ')));
  t.mock.method(console, 'error', (...args) => output.push(args.join(' ')));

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
      setEnv(previous);
    }
  });

  async function start(options = {}) {
    await stop();
    delete require.cache[serverFile];
    server = require(serverFile).startServer({ port: 0, ...options });
    await once(server, 'listening');
    // Startup account writes must finish before teardown can remove the fixture.
    await (await request('/api/auth/status')).text();
    return server;
  }
  function request(route, { method = 'GET', body, headers = {} } = {}) {
    const { port } = server.address();
    return fetch(`http://127.0.0.1:${port}${route}`, {
      method, headers: { ...(body === undefined ? {} : { 'Content-Type': 'application/json' }), ...headers },
      body: body === undefined ? undefined : JSON.stringify(body), signal: AbortSignal.timeout(5000),
    });
  }
  const post = (route, body, headers) => request(`/api/auth/${route}`, { method: 'POST', body, headers });
  return { root, configDir, authFile, admin, output, setEnv, start, request, post };
}

function sessionCookie(header, { secure = false, maxAge = 86400 } = {}) {
  const [cookie, ...attrs] = (header || '').split(/;\s*/);
  assert.ok(cookie.startsWith('ns_token='), 'sets the console cookie');
  const expected = ['HttpOnly', 'Path=/', 'SameSite=Strict', `Max-Age=${maxAge}`];
  if (secure) expected.push('Secure');
  assert.deepEqual(attrs.sort(), expected.sort());
  return cookie;
}

async function login(app, account = app.admin, { headers, secure } = {}) {
  const response = await app.post('login', account, headers);
  assert.equal(response.status, 200);
  const { token, role } = await response.json();
  const cookie = sessionCookie(response.headers.get('set-cookie'), { secure });
  assert.ok(typeof token === 'string' && token.length > 0 && cookie === `ns_token=${token}`, 'cookie and Bearer use the same JWT');
  return { role, cookie: { Cookie: cookie }, bearer: { Authorization: `Bearer ${token}` } };
}

test('API is fail-closed by default; only login and status are public', async (t) => {
  const app = fixture(t, { NS_JWT_SECRET: undefined });
  await app.start();
  for (const configured of [false, true]) {
    if (configured) {
      app.setEnv({ NS_JWT_SECRET: randomValue() });
      await app.start();
    }
    for (const route of ['/api', '/api/meta', '/api/budget', '/api/db/status', '/api/auth/unknown']) {
      assert.equal((await app.request(route)).status, 401, route);
    }
    for (const route of ['register', 'change-password', 'verify', 'logout']) {
      assert.equal((await app.post(route)).status, 401, route);
    }
    const status = await app.request('/api/auth/status');
    assert.equal(status.status, 200);
    const info = await status.json();
    assert.equal(info.enabled, true);
    assert.equal(info.configured, configured);
    assert.match(info.version, /^\d+\.\d+\.\d+/);
    assert.ok(!('root' in info) && !('binary' in info));
    const shell = await app.request('/chat');
    assert.equal(shell.headers.get('cache-control'), 'no-store');
    const markup = await shell.text();
    assert.match(markup, /id="loginForm" method="post"/);
    assert.doesNotMatch(markup, /goRegister|\/api\/auth\/register|localStorage\.setItem/);
    if (!configured) assert.equal((await app.post('login', app.admin)).status, 503);
  }
});

test('the explicit opt-out warns on every loopback startup and never grants management or forwarded access', async (t) => {
  const app = fixture(t, { NEUROSPLOIT_WEB_AUTH: 'none', NS_JWT_SECRET: undefined });
  for (let n = 1; n <= 2; n++) {
    await app.start();
    assert.equal(app.output.filter(line => line.includes('WARNING: console authentication is disabled')).length, n);
    assert.equal((await app.request('/api/budget')).status, 200);
    assert.equal((await (await app.request('/api/auth/status')).json()).enabled, false);
    assert.equal((await app.post('register', credentials())).status, 401);
    assert.equal((await app.request('/api/budget', { headers: { 'X-Forwarded-For': '127.0.0.1' } })).status, 401);
  }
  await app.start({ host: '0.0.0.0' });
  assert.ok(app.output.some(line => line.includes('ignored on a non-loopback bind')));
  assert.ok(app.output.some(line => /WARNING: non-loopback .*\(auth: JWT\)/.test(line)));
  assert.equal((await app.request('/api/budget')).status, 401);
});

test('enrollment never opens on an empty store and requires a current admin, not an operator', async (t) => {
  const app = fixture(t, { NS_DEFAULT_PASSWORD: undefined });
  await app.start();
  assert.equal((await (await app.request('/api/auth/status')).json()).no_users, true);
  assert.equal((await app.post('register', credentials())).status, 401);
  assert.ok(!fs.existsSync(app.authFile));

  app.setEnv({ NS_DEFAULT_PASSWORD: app.admin.password });
  await app.start();
  const admin = await login(app);
  assert.equal(admin.role, 'admin');
  assert.ok(!app.output.join('\n').includes(app.admin.password), 'bootstrap does not print the password');
  const account = credentials();
  const crossOrigin = { ...admin.cookie, Origin: 'https://example.invalid' };
  assert.equal((await app.post('register', account, crossOrigin)).status, 403);
  const enrolled = await app.post('register', { ...account, role: 'admin' }, admin.bearer);
  assert.equal(enrolled.status, 201);
  assert.equal((await enrolled.json()).role, 'operator');
  const operator = await login(app, account);
  assert.equal(operator.role, 'operator');
  assert.equal((await app.post('register', credentials(), operator.cookie)).status, 403);
});

test('existing scrypt password accounts can sign in and acquire a persisted session version', async (t) => {
  const app = fixture(t, { NS_DEFAULT_PASSWORD: undefined });
  const salt = randomBytes(16);
  const hash = scryptSync(app.admin.password, salt, 64);
  fs.mkdirSync(app.configDir, { mode: 0o700 });
  fs.writeFileSync(app.authFile, JSON.stringify([{
    username: app.admin.username, role: 'admin', password: `${salt.toString('hex')}:${hash.toString('hex')}`,
  }]), { mode: 0o600 });

  await app.start();
  const session = await login(app);
  assert.equal(session.role, 'admin');
  await app.start();
  assert.equal((await app.post('verify', undefined, session.cookie)).status, 200);
});

test('login issues a cookie and Bearer JWT that survive a server and module restart until expiry', async (t) => {
  const app = fixture(t);
  await app.start();
  const session = await login(app);
  assert.equal((await app.request('/api/budget', { headers: session.cookie })).status, 200);
  const store = fs.statSync(app.authFile);
  if (process.platform !== 'win32') assert.equal(store.mode & 0o777, 0o600);

  await app.start();
  assert.equal((await app.request('/api/budget', { headers: session.cookie })).status, 200);
  assert.equal((await app.post('verify', undefined, session.bearer)).status, 200);
  const shell = await app.request('/chat', { headers: session.cookie });
  assert.equal(shell.status, 200);
  assert.match(await shell.text(), /<script[^>]+src="[^"\n]*app\.js/);
  const malformed = { Authorization: session.bearer.Authorization.slice(0, -4) };
  assert.equal((await app.post('verify', undefined, malformed)).status, 401);

  const now = Date.now();
  t.mock.method(Date, 'now', () => now + 86_401_000);
  assert.equal((await app.request('/api/budget', { headers: session.cookie })).status, 401);
});

test('bad credentials return 401; the sixth failure is delayed and the socket-peer ceiling is enforced', async (t) => {
  const app = fixture(t);
  await app.start();
  const wrong = { username: app.admin.username, password: randomValue() };
  let fastest = Infinity;
  for (let i = 1; i <= 10; i++) {
    const at = performance.now();
    const attempt = i === 1 ? credentials() : wrong;
    const response = await app.post('login', attempt, { 'X-Forwarded-For': `192.0.2.${i}` });
    assert.equal(response.status, 401);
    assert.deepEqual(await response.json(), { error: 'invalid credentials' });
    assert.equal(response.headers.get('set-cookie'), null);
    const elapsed = performance.now() - at;
    if (i < 6) fastest = Math.min(fastest, elapsed);
    if (i === 6) assert.ok(elapsed >= 245 && elapsed - fastest >= 200, 'the sixth failure is slowed');
  }
  const throttled = await app.post('login', wrong);
  assert.equal(throttled.status, 429);
  assert.ok(Number(throttled.headers.get('retry-after')) > 0);
});

test('password rotation requires the current password and logout revokes all earlier cookies and Bearer JWTs', async (t) => {
  const app = fixture(t);
  await app.start();
  const before = await login(app);
  const another = await login(app);
  assert.ok(before.bearer.Authorization !== another.bearer.Authorization, 'independent logins issue distinct JWTs');
  const newPassword = randomValue();
  const change = (body) => app.post('change-password', body, before.cookie);
  assert.equal((await change({ newPassword })).status, 400);
  assert.equal((await change({ currentPassword: randomValue(), newPassword })).status, 401);
  const rotated = await change({ currentPassword: app.admin.password, newPassword });
  assert.equal(rotated.status, 200);
  const newCookie = { Cookie: sessionCookie(rotated.headers.get('set-cookie')) };
  assert.equal((await app.post('verify', undefined, newCookie)).status, 200);
  for (const headers of [before.cookie, before.bearer, another.cookie, another.bearer]) {
    assert.equal((await app.request('/api/budget', { headers })).status, 401);
  }
  assert.equal((await app.post('login', app.admin)).status, 401);
  const other = await login(app, { ...app.admin, password: newPassword });
  const revoked = await app.post('logout', undefined, other.bearer);
  assert.equal(revoked.status, 200);
  assert.ok(sessionCookie(revoked.headers.get('set-cookie'), { maxAge: 0 }) === 'ns_token=');
  for (const headers of [newCookie, other.cookie, other.bearer]) {
    assert.equal((await app.post('verify', undefined, headers)).status, 401);
  }
  await app.start();
  assert.equal((await app.post('verify', undefined, other.bearer)).status, 401);
  assert.equal((await login(app, { ...app.admin, password: newPassword })).role, 'admin');
});

test('rotating the signing key or losing the account store never restores the previous session', async (t) => {
  const app = fixture(t);
  await app.start();
  const previous = await login(app);
  app.setEnv({ NS_JWT_SECRET: randomValue() });
  await app.start();
  assert.equal((await app.post('verify', undefined, previous.bearer)).status, 401);
  const session = await login(app);
  fs.rmSync(app.authFile);
  assert.equal((await app.post('verify', undefined, session.cookie)).status, 401);
  await app.start();
  assert.ok(fs.existsSync(app.authFile), 'bootstrap recreated an account, not its sessions');
  assert.equal((await app.post('verify', undefined, session.cookie)).status, 401);
  const current = await login(app);
  fs.writeFileSync(app.authFile, '{');
  assert.equal((await app.post('verify', undefined, current.cookie)).status, 503);
});

test('cookie creation, renewal and clearing set Strict/HttpOnly and Secure only for trusted HTTPS', async (t) => {
  const app = fixture(t);
  await app.start();
  const forwardedHttps = { 'X-Forwarded-Proto': 'https' };
  await login(app, app.admin, { headers: forwardedHttps }); // Ignored without proxy opt-in.

  app.setEnv({ NEUROSPLOIT_WEB_TRUST_LOOPBACK_PROXY: '1' });
  const server = await app.start();
  await login(app);
  const secure = await login(app, app.admin, { headers: forwardedHttps, secure: true });

  // Exercise the native encrypted-socket and untrusted proxy cases on the real handler.
  for (const encrypted of [false, true]) {
    const req = Object.assign(Readable.from([JSON.stringify(app.admin)]), {
      method: 'POST', url: '/api/auth/login',
      headers: { 'content-type': 'application/json', 'x-forwarded-proto': 'https' },
      socket: { encrypted, remoteAddress: '192.0.2.1' },
    });
    let cookieHeader;
    await server.listeners('request')[0](req, {
      setHeader(name, value) { if (name === 'Set-Cookie') cookieHeader = value; },
      writeHead(status) { assert.equal(status, 200); },
      end() {},
    });
    sessionCookie(cookieHeader, { secure: encrypted });
  }

  const rotated = await app.post('change-password', {
    currentPassword: app.admin.password, newPassword: randomValue(),
  }, { ...forwardedHttps, ...secure.cookie });
  assert.equal(rotated.status, 200);
  const cookie = sessionCookie(rotated.headers.get('set-cookie'), { secure: true });
  const revoked = await app.post('logout', undefined, { ...forwardedHttps, Cookie: cookie });
  assert.equal(revoked.status, 200);
  assert.ok(sessionCookie(revoked.headers.get('set-cookie'), { secure: true, maxAge: 0 }) === 'ns_token=');
});

function browserCode(start, end) {
  const from = browserApp.indexOf(start);
  const to = browserApp.indexOf(end, from);
  assert.ok(from >= 0 && to > from);
  return browserApp.slice(from, to);
}
const apiCode = () => browserCode('async function apiFetch(', 'function sevRank(');

test('the SPA fetch wrapper uses same-origin cookies and redirects on an API 401', async (t) => {
  const app = fixture(t);
  await app.start();
  const window = { location: { href: '/' } };
  const api = runInNewContext(`${apiCode()}\napi`, {
    window,
    fetch(route, options) {
      assert.equal(options.credentials, 'same-origin');
      assert.ok(!new Headers(options.headers).has('Authorization'));
      return app.request(route, options);
    },
  });
  await assert.rejects(api('/api/budget'), /session expired/);
  assert.equal(window.location.href, '/login.html');
});

test('same-origin cookies authorize live SSE and xterm output; logout closes the open stream', async (t) => {
  const app = fixture(t);
  const jobs = path.join(app.configDir, 'web-jobs');
  fs.mkdirSync(jobs, { recursive: true });
  fs.writeFileSync(path.join(jobs, 'fixture.json'), JSON.stringify({
    id: 'fixture', done: true, feedTail: [{ type: 'log', line: 'fixture replay' }],
  }));
  const fakeBin = path.join(app.root, 'fixture-bin');
  fs.writeFileSync(fakeBin, 'not an executable');
  app.setEnv({ NEUROSPLOIT_BIN: fakeBin });
  t.mock.method(childProcess, 'execFileSync', () => 'fixture 1.0.0');
  const child = new EventEmitter();
  child.stdout = new PassThrough();
  child.stderr = new PassThrough();
  t.mock.method(childProcess, 'spawn', (file, args) => {
    assert.equal(file, fakeBin);
    assert.deepEqual(args, []);
    return child;
  });
  await app.start();

  const jobEvents = '/api/exploit/fixture/events';
  assert.equal((await app.request(jobEvents)).status, 401);
  const { cookie } = await login(app);
  const replay = await app.request(jobEvents, { headers: cookie });
  assert.equal(replay.status, 200);
  assert.match(replay.headers.get('content-type'), /^text\/event-stream/);
  const feed = await replay.text();
  assert.match(feed, /event: log\ndata: .*fixture replay/);
  assert.match(feed, /event: done\n/);

  const terminalWrites = [];
  const term = { xterm: { write: chunk => terminalWrites.push(chunk) } };
  const termWrite = browserApp.match(/^function termWrite\(s\).*$/m)?.[0];
  assert.ok(termWrite);
  const terminalCode = browserCode('async function termConnect()', 'async function termRestart()');
  await runInNewContext(`${apiCode()}\n${termWrite}\n${terminalCode}\ntermConnect()`, {
    term, termAlert: () => {}, termStatus: () => {},
    fetch: (route, options) => app.request(route, { ...options, headers: cookie }),
    EventSource: class {
      constructor(url) { this.url = url; this.listeners = {}; }
      addEventListener(name, fn) { this.listeners[name] = fn; }
    },
  });
  assert.ok(term.es, 'terminal opened its EventSource');
  assert.equal((await app.request(term.es.url)).status, 401);
  const stream = await app.request(term.es.url, { headers: cookie });
  assert.equal(stream.status, 200);
  assert.match(stream.headers.get('content-type'), /^text\/event-stream/);
  const reader = stream.body.pipeThrough(new TextDecoderStream()).getReader();
  const ansi = '\x1b[32mfixture terminal output\x1b[0m\r\n';
  child.stdout.write(Buffer.from(ansi));
  let buffer = '';
  let frame;
  while (!(frame = buffer.match(/^event: data\ndata: ([^\n]*)\n\n/m))) {
    const { value, done } = await reader.read();
    assert.equal(done, false, 'expected a terminal data frame');
    buffer += value;
  }
  term.es.listeners.data({ data: frame[1] });
  assert.deepEqual(terminalWrites, [ansi]);
  assert.equal((await app.post('logout', undefined, cookie)).status, 200);
  assert.equal((await reader.read()).done, true);
  assert.equal((await app.request(term.es.url, { headers: cookie })).status, 401);
});

test('a viewer account is read-only everywhere, not just in account management', async (t) => {
  // The store accepts `admin`, `operator` and `viewer`, and the token carries
  // the role, but the only role check in the console guarded account
  // management. A `viewer` could start a run, rewrite a provider key and
  // delete every run on the box — and the name is what an operator reads
  // before handing the account out.
  const app = fixture(t, { NS_DEFAULT_PASSWORD: undefined });
  const viewer = credentials();
  const salt = randomBytes(16);
  const hash = scryptSync(viewer.password, salt, 64);
  fs.mkdirSync(app.configDir, { mode: 0o700 });
  fs.writeFileSync(app.authFile, JSON.stringify([{
    username: viewer.username, role: 'viewer', password: `${salt.toString('hex')}:${hash.toString('hex')}`,
  }]), { mode: 0o600 });

  await app.start();
  const session = await login(app, viewer);
  assert.equal(session.role, 'viewer');

  // Reading is the whole point of the role.
  assert.equal((await app.request('/api/meta', { headers: session.cookie })).status, 200);
  assert.equal((await app.request('/api/agents', { headers: session.cookie })).status, 200);

  // Writing is not, whichever verb or route it arrives on.
  for (const [route, method] of [['/api/leads/generate', 'POST'], ['/api/runs', 'DELETE'], ['/api/keys', 'POST']]) {
    const response = await app.request(route, { method, body: {}, headers: session.cookie });
    assert.equal(response.status, 403, `${method} ${route}`);
    assert.match((await response.json()).error, /read-only/);
  }

  // But it must still be able to manage its own session, or a viewer could
  // neither rotate its password nor sign out.
  assert.equal((await app.post('verify', undefined, session.cookie)).status, 200);
  assert.equal((await app.post('change-password',
    { currentPassword: viewer.password, newPassword: randomValue() }, session.cookie)).status, 200);
});
