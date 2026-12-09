'use strict';

const assert = require('node:assert/strict');
const { randomBytes } = require('node:crypto');
const { once } = require('node:events');
const fs = require('node:fs');
const http = require('node:http');
const { networkInterfaces } = require('node:os');
const path = require('node:path');
const { after, test } = require('node:test');

const fixtureRoot = fs.mkdtempSync(path.join(__dirname, '.bind-'));
after(() => fs.rmSync(fixtureRoot, { recursive: true, force: true }));
const fixtureWeb = path.join(fixtureRoot, 'web');
const fixtureServer = path.join(fixtureWeb, 'server.js');
const fixtureAuth = path.join(fixtureRoot, '.neurosploit', 'auth-users.json');
fs.mkdirSync(fixtureWeb);
fs.copyFileSync(path.join(__dirname, '..', 'server.js'), fixtureServer);

const consoleEnv = [
  'NEUROSPLOIT_WEB_HOST', 'NEUROSPLOIT_WEB_PORT', 'PORT', 'NEUROSPLOIT_BIN', 'PATH',
  'NS_JWT_SECRET', 'NS_PG_USER', 'POSTGRES_USER', 'DATABASE_URL',
];

function setConsoleEnv(env) {
  for (const name of consoleEnv) {
    if (env[name] === undefined) delete process.env[name];
    else process.env[name] = env[name];
  }
}

function setup(context, env = {}) {
  const previousEnv = Object.fromEntries(consoleEnv.map((name) => [name, process.env[name]]));
  setConsoleEnv(env);
  context.after(() => setConsoleEnv(previousEnv));

  const readFile = fs.promises.readFile;
  context.mock.method(fs.promises, 'readFile', (file, ...options) =>
    file === fixtureAuth ? Promise.resolve('[{}]') : readFile(file, ...options));

  const output = [];
  context.mock.method(console, 'log', (...args) => output.push(args.join(' ')));
  delete require.cache[fixtureServer];
  return { startServer: require(fixtureServer).startServer, output };
}

function stubListen(context, address) {
  return context.mock.method(http.Server.prototype, 'listen', function (...args) {
    this.address = () => ({ address, port: 43627 });
    args[2]();
    return this;
  });
}

function bannerUrl(output) {
  return output.join('\n').match(/web console → (http:\/\/\S+)/)?.[1];
}

async function requestMeta(server, remoteAddress, headers = {}) {
  let meta;
  await server.listeners('request')[0](
    { method: 'GET', url: '/api/meta', socket: { remoteAddress }, headers },
    {
      writeHead(statusCode) { assert.equal(statusCode, 200); },
      end(body) { meta = JSON.parse(body); },
    },
  );
  return meta;
}

test('import does not listen; unset host uses loopback and banner uses the assigned port', (context) => {
  const listen = stubListen(context, '127.0.0.1');
  const { startServer, output } = setup(context);
  assert.equal(listen.mock.callCount(), 0);
  startServer({ port: 0 });
  assert.equal(listen.mock.callCount(), 1);
  assert.deepEqual(listen.mock.calls[0].arguments.slice(0, 2), [0, '127.0.0.1']);
  assert.equal(bannerUrl(output), 'http://127.0.0.1:43627');
  assert.doesNotMatch(output.join('\n'), /WARNING:/);
});

test('banner brackets the resolved IPv6 address rather than printing the configured host', (context) => {
  const listen = stubListen(context, '::1');
  const { startServer, output } = setup(context, { NEUROSPLOIT_WEB_HOST: '0.0.0.0' });
  startServer({ port: 0, host: 'localhost' });
  assert.deepEqual(listen.mock.calls[0].arguments.slice(0, 2), [0, 'localhost']);
  assert.equal(bannerUrl(output), 'http://[::1]:43627');
  assert.doesNotMatch(output.join('\n'), /WARNING:/);
});

test('NEUROSPLOIT_WEB_HOST=0.0.0.0 is honored and warns on stdout when auth is off', (context) => {
  const listen = stubListen(context, '0.0.0.0');
  const { startServer, output } = setup(context, { NEUROSPLOIT_WEB_HOST: '0.0.0.0' });
  startServer({ port: 0 });
  assert.deepEqual(listen.mock.calls[0].arguments.slice(0, 2), [0, '0.0.0.0']);
  assert.equal(bannerUrl(output), 'http://0.0.0.0:43627');
  assert.match(output.join('\n'), /WARNING: non-loopback .*0\.0\.0\.0:43627 \(auth: none\)/);
});

test('/api/meta includes paths for loopback peers and omits them for non-loopback peers', async (context) => {
  stubListen(context, '0.0.0.0');
  const { startServer } = setup(context);
  const server = startServer({ port: 0, host: '0.0.0.0' });
  const local = await requestMeta(server, '127.0.0.1');
  assert.match(local.version, /^\d+\.\d+\.\d+/);
  assert.equal(local.root, fixtureRoot);
  assert.equal(local.binary, null);

  for (const address of ['127.2.3.4', '::1', '::ffff:127.0.0.1']) {
    assert.deepEqual(await requestMeta(server, address), local);
  }
  for (const address of ['192.0.2.1', '::ffff:192.0.2.1', '2001:db8::1', undefined]) {
    const meta = await requestMeta(server, address, { 'x-forwarded-for': '127.0.0.1' });
    assert.deepEqual(meta, { version: local.version });
  }
});

test('JWT mode is reported and unauthenticated metadata still returns only the version', async (context) => {
  stubListen(context, '0.0.0.0');
  const { startServer, output } = setup(context, { NS_JWT_SECRET: randomBytes(32).toString('hex') });
  const server = startServer({ port: 0, host: '0.0.0.0' });
  assert.match(output.join('\n'), /WARNING: non-loopback .*\(auth: JWT\)/);
  const local = await requestMeta(server, '127.0.0.1');
  assert.match(local.version, /^\d+\.\d+\.\d+/);
  assert.deepEqual(Object.keys(local), ['version']);
  assert.deepEqual(await requestMeta(server, '192.0.2.1'), local);
});

async function openListener(context, startServer) {
  const server = startServer({ port: 0 });
  try {
    await once(server, 'listening');
  } catch (error) {
    if (error.code !== 'EPERM') throw error;
    context.skip('TCP listen denied by the environment (EPERM)');
    return;
  }
  context.after(() => new Promise((resolve, reject) => {
    server.close((error) => error ? reject(error) : resolve());
  }));
  return server;
}

function nonLoopbackIPv4(context) {
  let interfaces;
  try { interfaces = networkInterfaces(); }
  catch (error) {
    if (error.info?.syscall !== 'uv_interface_addresses') throw error;
    context.skip('network interface enumeration denied by the environment');
    return;
  }
  const address = Object.values(interfaces).flat()
    .find((entry) => entry?.family === 'IPv4' && !entry.internal)?.address;
  if (!address) context.skip('no non-loopback IPv4 interface');
  return address;
}

function fetchMeta(host, port) {
  return new Promise((resolve, reject) => {
    const request = http.get({
      host, port, localAddress: host, path: '/api/meta', agent: false, signal: AbortSignal.timeout(3000),
    }, async (response) => {
      try {
        assert.equal(response.statusCode, 200);
        response.setEncoding('utf8');
        let body = '';
        for await (const chunk of response) body += chunk;
        resolve(JSON.parse(body));
      } catch (error) { reject(error); }
    });
    request.on('error', reject);
  });
}

test('TCP: the default binds only loopback and the banner matches server.address()', async (context) => {
  const { startServer, output } = setup(context);
  const server = await openListener(context, startServer);
  if (!server) return;
  const { address, port } = server.address();
  assert.equal(address, '127.0.0.1');
  assert.equal(bannerUrl(output), `http://${address}:${port}`);
  const local = await fetchMeta(address, port);
  assert.equal(local.root, fixtureRoot);
  assert.equal(local.binary, null);
  await context.test('refuses the non-loopback interface', async (peer) => {
    const host = nonLoopbackIPv4(peer);
    if (host) await assert.rejects(fetchMeta(host, port), { code: 'ECONNREFUSED' });
  });
});

test('TCP: wildcard opt-in warns and a non-loopback HTTP peer gets only the version', async (context) => {
  const { startServer, output } = setup(context, { NEUROSPLOIT_WEB_HOST: '0.0.0.0' });
  const server = await openListener(context, startServer);
  if (!server) return;
  const { address, port } = server.address();
  assert.equal(address, '0.0.0.0');
  assert.equal(bannerUrl(output), `http://${address}:${port}`);
  assert.match(output.join('\n'), /WARNING: non-loopback .*\(auth: none\)/);
  const { version } = await fetchMeta('127.0.0.1', port);
  await context.test('non-loopback socket receives version only', async (peer) => {
    const host = nonLoopbackIPv4(peer);
    if (host) assert.deepEqual(await fetchMeta(host, port), { version });
  });
});
