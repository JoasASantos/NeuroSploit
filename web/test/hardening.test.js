'use strict';

const assert = require('node:assert/strict');
const childProcess = require('node:child_process');
const { randomBytes, randomUUID, scryptSync } = require('node:crypto');
const { EventEmitter, once } = require('node:events');
const fs = require('node:fs');
const path = require('node:path');
const { PassThrough, Readable } = require('node:stream');
const { test } = require('node:test');

const web = path.resolve(__dirname, '..');
const randomValue = () => randomBytes(32).toString('base64url');

function storedUser(username, role, password) {
  const salt = randomBytes(16);
  return {
    username, role, sessionVersion: randomUUID(),
    password: `${salt.toString('hex')}:${scryptSync(password, salt, 64).toString('hex')}`,
  };
}

function fixture(t, overrides = {}) {
  const root = fs.mkdtempSync(path.join(__dirname, '.hardening-'));
  const serverFile = path.join(root, 'web', 'server.js');
  const configDir = path.join(root, '.neurosploit');
  fs.mkdirSync(path.join(root, 'web', 'public'), { recursive: true });
  for (const file of ['server.js', 'public/index.html', 'public/login.html']) {
    fs.copyFileSync(path.join(web, file), path.join(root, 'web', file));
  }
  const accounts = {
    admin: { username: randomUUID(), password: randomValue() },
    operator: { username: randomUUID(), password: randomValue() },
    viewer: { username: randomUUID(), password: randomValue() },
  };
  fs.mkdirSync(configDir, { mode: 0o700 });
  fs.writeFileSync(path.join(configDir, 'auth-users.json'), JSON.stringify([
    storedUser(accounts.admin.username, 'admin', accounts.admin.password),
    storedUser(accounts.operator.username, 'operator', accounts.operator.password),
    storedUser(accounts.viewer.username, 'viewer', accounts.viewer.password),
  ]), { mode: 0o600 });

  const fakeBin = path.join(root, 'fixture-bin');
  fs.writeFileSync(fakeBin, 'not an executable');
  const env = {
    NS_JWT_SECRET: randomValue(), NS_DEFAULT_PASSWORD: undefined,
    NEUROSPLOIT_WEB_HOST: undefined, NEUROSPLOIT_WEB_AUTH: undefined,
    NEUROSPLOIT_WEB_TRUSTED_HOSTS: undefined, NEUROSPLOIT_WEB_TRUST_LOOPBACK_PROXY: undefined,
    NEUROSPLOIT_WEB_JOB_TTL_MIN: undefined, NEUROSPLOIT_WEB_REPL_IDLE_MIN: undefined,
    NS_PG_USER: undefined, POSTGRES_USER: undefined, DATABASE_URL: undefined,
    NEUROSPLOIT_BIN: fakeBin, PATH: '',
    ...overrides,
  };
  const previous = Object.fromEntries(Object.keys(env).map((key) => [key, process.env[key]]));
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
    await (await request('/api/auth/status')).text(); // let account bootstrap settle
    return server;
  }
  function request(route, { method = 'GET', body, headers = {} } = {}) {
    const { port } = server.address();
    return fetch(`http://127.0.0.1:${port}${route}`, {
      method, headers: { ...(body === undefined ? {} : { 'Content-Type': 'application/json' }), ...headers },
      body: body === undefined ? undefined : JSON.stringify(body),
      signal: AbortSignal.timeout(5000),
    });
  }
  return { root, configDir, accounts, output, setEnv, start, request };
}

async function login(app, account) {
  const response = await app.request('/api/auth/login', { method: 'POST', body: account });
  assert.equal(response.status, 200);
  const { token, role } = await response.json();
  return { role, headers: { Authorization: `Bearer ${token}` } };
}

function fakeChild() {
  const child = new EventEmitter();
  child.stdout = new PassThrough();
  child.stderr = new PassThrough();
  child.stdin = new PassThrough();
  child.exitCode = null;
  child.killed = false;
  child.kills = [];
  child.kill = (sig) => {
    child.killed = true;
    child.kills.push(sig);
    return true;
  };
  return child;
}

// In-process request: lets tests set Host/Origin headers that fetch forbids.
async function inProcess(server, { route, method = 'GET', headers = {}, body, remoteAddress = '127.0.0.1' } = {}) {
  const result = { headers: {} };
  const req = Object.assign(Readable.from(body === undefined ? [] : [JSON.stringify(body)]), {
    method, url: route,
    headers: { ...(body === undefined ? {} : { 'content-type': 'application/json' }), ...headers },
    socket: { remoteAddress },
  });
  await server.listeners('request')[0](req, {
    setHeader(name, value) { result.headers[String(name).toLowerCase()] = value; },
    writeHead(status, extra) {
      result.status = status;
      for (const [k, v] of Object.entries(extra || {})) result.headers[String(k).toLowerCase()] = v;
    },
    end(text) { result.body = text ? JSON.parse(text) : undefined; },
  });
  return result;
}

test('security headers land on API responses; a rebound Host is 403 and trusted hosts pass', async (t) => {
  const app = fixture(t);
  const server = await app.start();
  const auth = await login(app, app.accounts.admin);

  const meta = await app.request('/api/meta', { headers: auth.headers });
  assert.equal(meta.status, 200);
  assert.equal(meta.headers.get('x-content-type-options'), 'nosniff');
  assert.equal(meta.headers.get('x-frame-options'), 'DENY');
  assert.equal(meta.headers.get('referrer-policy'), 'no-referrer');
  assert.match(meta.headers.get('content-security-policy') || '', /default-src 'self'/);
  assert.equal(meta.headers.get('cache-control'), 'no-store');

  assert.equal((await inProcess(server, { route: '/api/auth/status', headers: { host: 'evil.example' } })).status, 403);
  assert.equal((await inProcess(server, { route: '/api/auth/status', headers: { host: '127.0.0.1.evil.example' } })).status, 403);
  assert.equal((await inProcess(server, { route: '/api/auth/status', headers: { host: 'localhost:4173' } })).status, 200);
  assert.equal((await inProcess(server, { route: '/api/auth/status' })).status, 200, 'no Host header is allowed');
  const refused = await inProcess(server, { route: '/api/meta', headers: { host: 'evil.example' }, body: {} });
  assert.equal(refused.status, 403);
  assert.match(refused.body.error, /TRUSTED_HOSTS/);
});

test('NEUROSPLOIT_WEB_TRUSTED_HOSTS extends the allowlist and refuses a * entry', async (t) => {
  const app = fixture(t, { NEUROSPLOIT_WEB_TRUSTED_HOSTS: 'console.internal:4173' });
  const server = await app.start();
  assert.equal((await inProcess(server, { route: '/api/auth/status', headers: { host: 'console.internal:4173' } })).status, 200);
  assert.equal((await inProcess(server, { route: '/api/auth/status', headers: { host: 'console.internal:9999' } })).status, 403);

  const wildcard = fixture(t, { NEUROSPLOIT_WEB_TRUSTED_HOSTS: '*' });
  const server2 = await wildcard.start();
  assert.equal((await inProcess(server2, { route: '/api/auth/status', headers: { host: 'evil.example' } })).status, 403);
  assert.ok(wildcard.output.some((line) => line.includes('ignores "*"')));
});

test('cross-origin writes are 403 while a Bearer without Origin is allowed', async (t) => {
  const app = fixture(t);
  const server = await app.start();
  const auth = await login(app, app.accounts.admin);
  const json = { 'content-type': 'application/json' };

  const forged = await inProcess(server, {
    route: '/api/config/repos', method: 'POST', body: { name: 'forged' },
    headers: { ...json, host: '127.0.0.1:4173', origin: 'https://evil.example', authorization: auth.headers.Authorization },
  });
  assert.equal(forged.status, 403);
  assert.match(forged.body.error, /cross-origin/);

  const trusted = await inProcess(server, {
    route: '/api/config/repos', method: 'POST', body: { name: 'same-origin' },
    headers: { ...json, host: '127.0.0.1:4173', origin: 'http://127.0.0.1:4173', authorization: auth.headers.Authorization },
  });
  assert.equal(trusted.status, 200);

  const bearerNoOrigin = await app.request('/api/config/repos', { method: 'POST', body: { name: 'cli' }, headers: auth.headers });
  assert.equal(bearerNoOrigin.status, 200, 'missing Origin + Bearer is allowed');
});

test('a text/plain body is 415 before the handler runs; uploads keep their raw body policy', async (t) => {
  const app = fixture(t);
  await app.start();
  const auth = await login(app, app.accounts.admin);

  // Unauthenticated and mis-typed: refused as 415 before any handler (and
  // before the auth gate can 401 it).
  const plain = await app.request('/api/exploit', { method: 'POST', body: '{}', headers: { 'Content-Type': 'text/plain' } });
  assert.equal(plain.status, 415);
  assert.match((await plain.json()).error, /application\/json is required/);

  const authed = await app.request('/api/exploit', { method: 'POST', body: '{}', headers: { 'Content-Type': 'text/plain', ...auth.headers } });
  assert.equal(authed.status, 415);
  assert.deepEqual(await (await app.request('/api/exploit', { headers: auth.headers })).json(), [], 'the handler never ran');

  // Bodyless unsafe requests and raw uploads are not caught by the JSON rule.
  assert.notEqual((await app.request('/api/repl/unknown/stop', { method: 'POST', headers: auth.headers })).status, 415);
  const upload = await app.request('/api/upload?name=probe.bin', { method: 'POST', body: 'MZfixture', headers: { 'Content-Type': 'application/octet-stream', ...auth.headers } });
  assert.equal(upload.status, 200);
});

test('401 matrix: every route family refuses unauthenticated requests', async (t) => {
  const app = fixture(t);
  await app.start();
  const gets = [
    '/api', '/api/meta', '/api/agents', '/api/runs', '/api/runs/xyz', '/api/runs/xyz/asset/a',
    '/api/exploit', '/api/exploit/xyz', '/api/exploit/xyz/events', '/api/exploit/xyz/log',
    '/api/repl/xyz/events', '/api/issues', '/api/keys', '/api/providers', '/api/config/repos',
    '/api/config/domains', '/api/config/networks', '/api/config/integrations', '/api/config/settings',
    '/api/config/vault', '/api/config/guardrails', '/api/projects', '/api/chat', '/api/chat/xyz',
    '/api/cost', '/api/coverage', '/api/stats', '/api/budget', '/api/db/status', '/api/db/runs',
    '/api/db/stats', '/api/continuous', '/api/custom-providers', '/api/subscriptions',
    '/api/subscriptions/check', '/api/tools', '/api/c2/status', '/api/c2/listeners', '/api/c2/sessions',
    '/api/c2/payloads', '/api/c2/events', '/api/c2/policy', '/api/c2/tasks', '/api/phish/status',
    '/api/phish/phishlets', '/api/phish/campaigns', '/api/phish/captures', '/api/phish/events',
    '/api/phish/policy', '/api/phish/evilginx', '/api/neo4j/status', '/api/operator/mcp',
    '/api/operator/c2/sessions', '/api/mcp/servers',
  ];
  for (const route of gets) {
    assert.equal((await app.request(route)).status, 401, `GET ${route}`);
  }
  assert.equal((await app.request('/api/auth/status')).status, 200, 'status stays public');
  assert.equal((await app.request('/api/auth/login', { method: 'POST', body: { username: 'nobody', password: 'wrong' } })).status, 401, 'bad credentials are refused');
});

test('401 matrix: unauthenticated writes and deletes are refused too', async (t) => {
  const app = fixture(t);
  await app.start();
  const writes = [
    ['POST', '/api/exploit'], ['POST', '/api/repl'], ['POST', '/api/keys'], ['POST', '/api/keys/verify'],
    ['POST', '/api/keys/detect'], ['POST', '/api/leads/generate'], ['POST', '/api/leads/custom'],
    ['POST', '/api/runs/xyz/retest'], ['POST', '/api/upload'], ['POST', '/api/authorization/letter?name=x.pdf'],
    ['POST', '/api/exploit/xyz/input'], ['POST', '/api/repl/xyz/input'], ['POST', '/api/exploit/xyz/stop'],
    ['POST', '/api/exploit/xyz/resume'], ['POST', '/api/exploit/xyz/pause'], ['POST', '/api/exploit/xyz/continue'],
    ['POST', '/api/exploit/xyz/report'], ['POST', '/api/repl/xyz/stop'], ['POST', '/api/chat'],
    ['POST', '/api/c2/enable'], ['POST', '/api/c2/listeners'], ['POST', '/api/c2/payloads/beacon'],
    ['POST', '/api/c2/tasks'], ['POST', '/api/phish/enable'], ['POST', '/api/phish/install'],
    ['POST', '/api/phish/start'], ['POST', '/api/neo4j/up'], ['POST', '/api/runs/xyz/neo4j-sync'],
    ['POST', '/api/runs/xyz/graph'], ['POST', '/api/tools/install'], ['POST', '/api/tools/xyz/check'],
    ['POST', '/api/mcp/servers'], ['POST', '/api/mcp/servers/test'], ['POST', '/api/continuous/repos/x/scan'],
    ['POST', '/api/operator/mcp/probe'], ['POST', '/api/operator/c2/connect'], ['POST', '/api/projects'],
    ['POST', '/api/config/repos'], ['POST', '/api/config/domains'], ['POST', '/api/config/networks'],
    ['PUT', '/api/config/integrations/x'], ['PUT', '/api/config/settings'], ['PUT', '/api/config/vault'],
    ['PUT', '/api/config/guardrails'], ['PUT', '/api/projects/x'],
    ['DELETE', '/api/runs'], ['DELETE', '/api/runs/x'], ['DELETE', '/api/keys/x'],
    ['DELETE', '/api/leads/custom_x'], ['DELETE', '/api/config/repos/x'], ['DELETE', '/api/projects/x'],
    ['DELETE', '/api/chat/x'], ['DELETE', '/api/c2/sessions/x'], ['DELETE', '/api/phish/phishlets/x'],
    ['DELETE', '/api/custom-providers/x'], ['DELETE', '/api/operator/mcp/custom/x'],
  ];
  for (const [method, route] of writes) {
    assert.equal((await app.request(route, { method })).status, 401, `${method} ${route}`);
  }
});

test('tier table: stdin and bulk delete fail at R, D needs admin, W needs operator', async (t) => {
  const children = [];
  t.mock.method(childProcess, 'execFileSync', () => 'fixture 1.0.0');
  t.mock.method(childProcess, 'spawn', () => {
    const child = fakeChild();
    children.push(child);
    return child;
  });
  const app = fixture(t);
  await app.start();
  const viewer = await login(app, app.accounts.viewer);
  const operator = await login(app, app.accounts.operator);
  const admin = await login(app, app.accounts.admin);
  assert.equal(viewer.role, 'viewer');
  assert.equal(operator.role, 'operator');

  assert.equal((await app.request('/api/meta', { headers: viewer.headers })).status, 200, 'viewer reads');
  for (const [route, method] of [['/api/exploit/xyz/input', 'POST'], ['/api/runs', 'DELETE']]) {
    const response = await app.request(route, { method, body: { confirm: 'DELETE ALL' }, headers: viewer.headers });
    assert.equal(response.status, 403, `${method} ${route} at tier R`);
    assert.match((await response.json()).error, /read-only/);
  }

  const launch = await app.request('/api/exploit', { method: 'POST', body: { mode: 'run', target: 'tier.example' }, headers: operator.headers });
  assert.equal(launch.status, 200, 'operator launches (W)');

  const denied = await app.request('/api/runs', { method: 'DELETE', body: { confirm: 'DELETE ALL' }, headers: operator.headers });
  assert.equal(denied.status, 403, 'bulk delete (D) needs admin');
  assert.match((await denied.json()).error, /administrator/);
  assert.equal((await app.request('/api/meta', { headers: admin.headers })).status, 200);
});

test('redaction: GETs mask secrets, ?reveal=1 needs tier D, sentinels round-trip', async (t) => {
  const app = fixture(t);
  await app.start();
  const admin = await login(app, app.accounts.admin);
  const operator = await login(app, app.accounts.operator);
  const viewer = await login(app, app.accounts.viewer);
  const secret = `ghp_${'s'.repeat(20)}st4`;

  const put = await app.request('/api/config/integrations/fixture-int', {
    method: 'PUT', body: { enabled: true, config: { token: secret, url: 'https://api.example' } }, headers: admin.headers,
  });
  assert.equal(put.status, 200);
  assert.ok(!JSON.stringify(await put.json()).includes(secret), 'the write response is masked too');

  const masked = await (await app.request('/api/config/integrations', { headers: viewer.headers })).text();
  assert.ok(!masked.includes(secret), 'GET never contains the raw token/secret/pat');
  assert.match(masked, /"__masked__":true/);
  assert.match(masked, /"preview":"…sst4"/);
  assert.match(masked, /api\.example/, 'non-secret fields stay readable');

  for (const session of [viewer, operator]) {
    const reveal = await app.request('/api/config/integrations?reveal=1', { headers: session.headers });
    assert.equal(reveal.status, 403, `${session.role} cannot reveal`);
  }
  const revealed = await (await app.request('/api/config/integrations?reveal=1', { headers: admin.headers })).text();
  assert.ok(revealed.includes(secret), 'tier D reveals');

  // Round-trip: masked GET → PUT back with a changed field → secret preserved.
  const entries = JSON.parse(masked);
  entries[0].config.url = 'https://api.example/v2';
  assert.equal((await app.request('/api/config/integrations/fixture-int', {
    method: 'PUT', body: entries[0], headers: admin.headers,
  })).status, 200);
  const stored = JSON.parse(await (await app.request('/api/config/integrations?reveal=1', { headers: admin.headers })).text());
  assert.equal(stored[0].config.token, secret, 'sentinel PUT preserves the stored secret');
  assert.equal(stored[0].config.url, 'https://api.example/v2');

  // The vault masks every value; the same round-trip preserves them.
  assert.equal((await app.request('/api/config/vault', {
    method: 'PUT', body: { db: { password: 'vault-secret-9876', host: 'db.internal' } }, headers: admin.headers,
  })).status, 200);
  const vaultMasked = await (await app.request('/api/config/vault', { headers: operator.headers })).text();
  assert.ok(!vaultMasked.includes('vault-secret-9876'));
  assert.ok(!vaultMasked.includes('db.internal'));
  assert.match(vaultMasked, /"preview":"…9876"/);
  const vaultRoundTrip = JSON.parse(vaultMasked);
  vaultRoundTrip.db.note = 'kept';
  assert.equal((await app.request('/api/config/vault', { method: 'PUT', body: vaultRoundTrip, headers: admin.headers })).status, 200);
  const vaultStored = JSON.parse(await (await app.request('/api/config/vault?reveal=1', { headers: admin.headers })).text());
  assert.equal(vaultStored.db.password, 'vault-secret-9876');
  assert.equal(vaultStored.db.host, 'db.internal');
  assert.equal(vaultStored.db.note, 'kept');
});

test('idempotency: one key one job, mismatch 422, key-less duplicate 409', async (t) => {
  const children = [];
  t.mock.method(childProcess, 'execFileSync', () => 'fixture 1.0.0');
  t.mock.method(childProcess, 'spawn', () => {
    const child = fakeChild();
    children.push(child);
    return child;
  });
  const app = fixture(t);
  await app.start();
  const auth = await login(app, app.accounts.admin);
  const key = { 'Idempotency-Key': randomUUID() };

  const first = await app.request('/api/exploit', { method: 'POST', body: { mode: 'run', target: 'idem.example' }, headers: { ...auth.headers, ...key } });
  assert.equal(first.status, 200);
  const { id } = await first.json();
  const replay = await app.request('/api/exploit', { method: 'POST', body: { mode: 'run', target: 'idem.example' }, headers: { ...auth.headers, ...key } });
  assert.equal(replay.status, 200);
  assert.equal((await replay.json()).id, id, 'the stored response replays');
  assert.equal(children.length, 1, 'one key spawns one job');

  const mismatch = await app.request('/api/exploit', { method: 'POST', body: { mode: 'run', target: 'other.example' }, headers: { ...auth.headers, ...key } });
  assert.equal(mismatch.status, 422);
  assert.equal(children.length, 1);

  const dup = await app.request('/api/exploit', { method: 'POST', body: { mode: 'run', target: 'dup.example' }, headers: auth.headers });
  assert.equal(dup.status, 200);
  const duplicate = await app.request('/api/exploit', { method: 'POST', body: { mode: 'run', target: 'dup.example' }, headers: auth.headers });
  assert.equal(duplicate.status, 409);
  assert.deepEqual(await duplicate.json(), { error: 'already running', id: (await dup.json()).id });
  assert.equal(children.length, 2);
});

test('launch rate limit: 429 with Retry-After after 6 launches per minute', async (t) => {
  t.mock.method(childProcess, 'execFileSync', () => 'fixture 1.0.0');
  t.mock.method(childProcess, 'spawn', () => fakeChild());
  const app = fixture(t);
  await app.start();
  const auth = await login(app, app.accounts.admin);
  const statuses = [];
  let throttled;
  for (let i = 1; i <= 7; i++) {
    const response = await app.request('/api/exploit', { method: 'POST', body: { mode: 'run', target: `rl-${i}.example` }, headers: auth.headers });
    statuses.push(response.status);
    if (response.status === 429) throttled = response;
  }
  assert.deepEqual(statuses.slice(0, 6), [200, 200, 200, 200, 200, 200]);
  assert.equal(statuses[6], 429);
  assert.ok(Number(throttled.headers.get('retry-after')) > 0);
});

test('one request cannot delete runs without the confirm body', async (t) => {
  const app = fixture(t);
  await app.start();
  const auth = await login(app, app.accounts.admin);
  const runsDir = path.join(app.root, 'runs');
  for (const id of ['ns-fixture-a', 'ns-fixture-b']) {
    fs.mkdirSync(path.join(runsDir, id), { recursive: true });
    fs.writeFileSync(path.join(runsDir, id, 'findings.json'), '[]');
    fs.writeFileSync(path.join(runsDir, id, 'meta.json'), JSON.stringify({ target: 'fixture.example' }));
  }
  for (const body of [undefined, {}, { confirm: 'delete all' }]) {
    const response = await app.request('/api/runs', { method: 'DELETE', body, headers: auth.headers });
    assert.equal(response.status, 400, `body ${JSON.stringify(body)} is refused`);
  }
  assert.equal(fs.existsSync(path.join(runsDir, 'ns-fixture-a')), true, 'nothing was deleted');

  const confirmed = await app.request('/api/runs', { method: 'DELETE', body: { confirm: 'DELETE ALL' }, headers: auth.headers });
  assert.equal(confirmed.status, 200);
  assert.equal((await confirmed.json()).deleted, 2);
  assert.ok(!fs.existsSync(path.join(runsDir, 'ns-fixture-a')) && !fs.existsSync(path.join(runsDir, 'ns-fixture-b')));
});

test('50 concurrent config writes persist 50 entries and never leave a .tmp file', async (t) => {
  const app = fixture(t);
  await app.start();
  const auth = await login(app, app.accounts.admin);
  const responses = await Promise.all(Array.from({ length: 50 }, (_, i) =>
    app.request('/api/config/repos', { method: 'POST', body: { name: `repo-${i}` }, headers: auth.headers })));
  assert.ok(responses.every((r) => r.status === 200), 'every concurrent write is accepted');
  const repos = await (await app.request('/api/config/repos', { headers: auth.headers })).json();
  assert.equal(repos.length, 50, 'all 50 entries persisted — no dropped writes');
  assert.equal(new Set(repos.map((r) => r.name)).size, 50);
  const leftovers = fs.readdirSync(app.configDir).filter((f) => f.includes('.tmp-'));
  assert.deepEqual(leftovers, [], 'no .tmp orphans');
});

test('pruning: finished jobs are evicted with their file, idle REPL children are killed', async (t) => {
  const children = [];
  t.mock.method(childProcess, 'execFileSync', () => 'fixture 1.0.0');
  t.mock.method(childProcess, 'spawn', () => {
    const child = fakeChild();
    children.push(child);
    return child;
  });
  const app = fixture(t, { NEUROSPLOIT_WEB_JOB_TTL_MIN: '0.02', NEUROSPLOIT_WEB_REPL_IDLE_MIN: '0.02' });
  await app.start();
  const auth = await login(app, app.accounts.admin);

  const launch = await app.request('/api/exploit', { method: 'POST', body: { mode: 'run', target: 'prune.example' }, headers: auth.headers });
  const { id } = await launch.json();
  children[0].exitCode = 0;
  children[0].emit('close', 0); // finish the job
  assert.ok(fs.existsSync(path.join(app.configDir, 'web-jobs', `${id}.json`)), 'finished job is persisted');
  assert.equal((await app.request('/api/exploit', { headers: auth.headers })).status, 200);

  const repl = await app.request('/api/repl', { method: 'POST', headers: auth.headers });
  assert.equal(repl.status, 200);

  const deadline = Date.now() + 8000;
  for (;;) {
    const jobs = await (await app.request('/api/exploit', { headers: auth.headers })).json();
    const evicted = !jobs.some((j) => j.id === id) && !fs.existsSync(path.join(app.configDir, 'web-jobs', `${id}.json`));
    const killed = children.length > 1 && children[1].killed;
    if (evicted && killed) break;
    assert.ok(Date.now() < deadline, `pruning did not happen in time (evicted=${evicted}, killed=${killed})`);
    await new Promise((resolve) => setTimeout(resolve, 150));
  }
  assert.deepEqual(children[1].kills, ['SIGTERM'], 'the idle REPL child gets SIGTERM');
});

test('run state: a fresh CLI heartbeat is running in list, detail and stats; a stale one is interrupted', async (t) => {
  const app = fixture(t);
  const fresh = 'ns-1700000010000-fresh.example';
  const stale = 'ns-1700000000000-stale.example';
  const runsDir = path.join(app.root, 'runs');
  for (const id of [fresh, stale]) {
    const dir = path.join(runsDir, id);
    fs.mkdirSync(dir, { recursive: true });
    fs.writeFileSync(path.join(dir, 'status.json'), JSON.stringify({ state: 'running', target: id.replace(/^ns-\d+-/, '') }));
    fs.writeFileSync(path.join(dir, 'findings.json'), '[]');
    fs.writeFileSync(path.join(dir, 'meta.json'), '{}');
    fs.writeFileSync(path.join(dir, 'audit.jsonl'), '{}\n');
  }
  const old = new Date(Date.now() - 10 * 60 * 1000);
  fs.utimesSync(path.join(runsDir, stale, 'audit.jsonl'), old, old);
  fs.utimesSync(path.join(runsDir, stale), old, old);
  await app.start();
  const auth = await login(app, app.accounts.admin);

  const runs = await (await app.request('/api/runs', { headers: auth.headers })).json();
  assert.equal(runs.find((r) => r.id === fresh).state, 'running');
  assert.equal(runs.find((r) => r.id === stale).state, 'interrupted');

  const freshDetail = await (await app.request(`/api/runs/${fresh}`, { headers: auth.headers })).json();
  const staleDetail = await (await app.request(`/api/runs/${stale}`, { headers: auth.headers })).json();
  assert.equal(freshDetail.status.state, 'running', 'detail uses the same heartbeat rule as the sidebar');
  assert.equal(staleDetail.status.state, 'interrupted');

  const stats = await (await app.request('/api/stats', { headers: auth.headers })).json();
  assert.equal(stats.runs.find((r) => r.id === fresh).state, 'running');
  assert.equal(stats.runs.find((r) => r.id === stale).state, 'interrupted');
});

test('run state: a persisted interrupted job is not live, even over a fresh run heartbeat', async (t) => {
  const app = fixture(t);
  const rid = 'ns-1700000020000-persisted.example';
  const dir = path.join(app.root, 'runs', rid);
  fs.mkdirSync(dir, { recursive: true });
  fs.writeFileSync(path.join(dir, 'status.json'), JSON.stringify({ state: 'running', target: 'persisted.example' }));
  fs.writeFileSync(path.join(dir, 'findings.json'), '[]');
  fs.writeFileSync(path.join(dir, 'meta.json'), '{}');
  fs.writeFileSync(path.join(dir, 'audit.jsonl'), '{}\n');
  const jobsDir = path.join(app.configDir, 'web-jobs');
  fs.mkdirSync(jobsDir, { recursive: true });
  fs.writeFileSync(path.join(jobsDir, 'job-interrupted.json'), JSON.stringify({
    id: 'job-interrupted', runId: rid, target: 'persisted.example', name: 'persisted',
    interactive: true, done: false, findings: [], feedTail: [], savedAt: Date.now(),
    launch: { mode: 'run' },
  }));
  await app.start();
  const auth = await login(app, app.accounts.admin);

  const jobs = await (await app.request('/api/exploit', { headers: auth.headers })).json();
  const job = jobs.find((j) => j.id === 'job-interrupted');
  assert.equal(job.interrupted, true);
  assert.equal(job.state, 'interrupted');

  const runs = await (await app.request('/api/runs', { headers: auth.headers })).json();
  const listed = runs.find((r) => r.id === rid);
  assert.equal(listed.state, 'interrupted', 'persisted interrupted job is not live');
  assert.equal(listed.jobId, undefined, 'jobId is only advertised for a live owner');

  const detail = await (await app.request(`/api/runs/${rid}`, { headers: auth.headers })).json();
  assert.equal(detail.status.state, 'interrupted');
  const stats = await (await app.request('/api/stats', { headers: auth.headers })).json();
  assert.equal(stats.runs.find((r) => r.id === rid).state, 'interrupted');
});

test('SSE: live snapshots carry runId/phase changes and done carries a full snapshot', async (t) => {
  const children = [];
  t.mock.method(childProcess, 'execFileSync', () => 'fixture 1.0.0');
  t.mock.method(childProcess, 'spawn', () => {
    const child = fakeChild();
    children.push(child);
    return child;
  });
  const app = fixture(t);
  await app.start();
  const auth = await login(app, app.accounts.admin);
  const launch = await app.request('/api/exploit', {
    method: 'POST', body: { mode: 'run', target: 'sync.example' }, headers: auth.headers,
  });
  assert.equal(launch.status, 200);
  const { id } = await launch.json();
  assert.equal(children.length, 1);

  const sseRes = await app.request(`/api/exploit/${id}/events`, { headers: auth.headers });
  assert.equal(sseRes.status, 200);
  const reader = sseRes.body.getReader();
  const decoder = new TextDecoder();
  let buf = '';
  const queue = [];
  async function readWithTimeout(ms = 3000) {
    let timer;
    try {
      return await Promise.race([
        reader.read(),
        new Promise((_, reject) => { timer = setTimeout(() => reject(new Error('SSE timeout')), ms); }),
      ]);
    } finally { clearTimeout(timer); }
  }
  async function nextEvent() {
    for (;;) {
      while (buf.includes('\n\n')) {
        const frame = buf.slice(0, buf.indexOf('\n\n'));
        buf = buf.slice(buf.indexOf('\n\n') + 2);
        let type = 'message';
        let data = '';
        for (const line of frame.split('\n')) {
          if (line.startsWith('event:')) type = line.slice(6).trim();
          else if (line.startsWith('data:')) data += line.slice(5).trim();
        }
        if (data) return { type, data: JSON.parse(data) };
      }
      const chunk = await readWithTimeout();
      if (chunk.done) throw new Error('SSE closed early');
      buf += decoder.decode(chunk.value, { stream: true });
    }
  }

  const initial = await nextEvent();
  assert.equal(initial.type, 'snapshot');
  assert.equal(initial.data.runId, null);

  const rid = 'ns-1700000030000-sync.example';
  children[0].stdout.write('  · run id: ' + rid + '\n');
  children[0].stdout.write('selected 2 agent(s): a, b\n');
  let synced;
  for (let i = 0; i < 20 && !synced; i++) {
    const evt = await nextEvent();
    if (evt.type === 'snapshot' && evt.data.runId === rid && evt.data.agents === 2) synced = evt.data;
  }
  assert.ok(synced, 'a snapshot is pushed as soon as the runId/phase is known');
  assert.equal(synced.phase, 'planning');
  assert.equal(synced.agents, 2);

  children[0].stdout.write('  · phase complete — 1 validated finding(s)\n');
  let doneEvt;
  for (let i = 0; i < 20 && !doneEvt; i++) {
    const evt = await nextEvent();
    if (evt.type === 'done') doneEvt = evt.data;
  }
  assert.ok(doneEvt, 'done event delivered');
  assert.equal(doneEvt.done, true);
  assert.equal(doneEvt.state, 'complete');
  assert.ok(Array.isArray(doneEvt.findings), 'done carries the full job snapshot, not just exitCode');
  await reader.cancel().catch(() => {});
});
