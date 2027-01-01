import './helpers.ts';
import { test } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { once } from 'node:events';
import { WebSocket } from 'ws';
import { run as sqlRun } from '../src/db.ts';
import { signToken } from '../src/security.ts';
import { attachBrowserBridge, browserConnected, disconnectBrowser } from '../src/browser-bridge.ts';
import { extensionKey, rotateExtensionKey, userOfExtensionKey } from '../src/extension-key.ts';

sqlRun("INSERT INTO users (id,email,name,password_hash,created_at) VALUES ('u_b','b@test.dev','B','x',0), ('u_c','c@test.dev','C','x',0)");

const server = http.createServer().listen(0, '127.0.0.1');
await once(server, 'listening');
attachBrowserBridge(server);
const base = `ws://127.0.0.1:${(server.address() as any).port}/ws/browser`;
test.after(() => server.close());

/** Connect and report how it went: 'open', or the HTTP status the server refused with. */
async function attempt(query: string, origin?: string): Promise<{ result: string; ws: WebSocket }> {
  const ws = new WebSocket(`${base}${query}`, origin ? { origin } : {});
  const result = await new Promise<string>((resolve) => {
    ws.once('open', () => resolve('open'));
    ws.once('unexpected-response', (_req, res) => resolve(String(res.statusCode)));
    ws.once('error', (e) => resolve(String(e.message)));
  });
  return { result, ws };
}

test('pairing keys are per account, stable, and change on request', () => {
  const k = extensionKey('u_b');
  assert.match(k, /^syx_[\w-]{32}$/);
  assert.equal(extensionKey('u_b'), k);
  assert.equal(userOfExtensionKey(k), 'u_b');
  assert.notEqual(extensionKey('u_c'), k);
  const next = rotateExtensionKey('u_b');
  assert.notEqual(next, k);
  assert.equal(userOfExtensionKey(k), null);
  assert.equal(userOfExtensionKey('syx_nope'), null);
});

test('a web page cannot pose as the extension, even with a key', async () => {
  const key = extensionKey('u_b');
  assert.equal((await attempt(`?token=${key}`, 'https://evil.example')).result, '403');
  assert.equal((await attempt(`?token=${key}`, 'http://localhost:3000')).result, '403');
});

test('the extension needs its pairing key (or a session token)', async () => {
  const origin = 'chrome-extension://abcdefghijklmnop';
  assert.equal((await attempt('', origin)).result, '401');
  assert.equal((await attempt('?token=syx_wrong', origin)).result, '401');

  const ok = await attempt(`?token=${extensionKey('u_b')}`, origin);
  assert.equal(ok.result, 'open');
  assert.ok(browserConnected('u_b'));
  assert.ok(!browserConnected('u_c'), "another account's runs can't use this browser");

  // A new key drops the connected extension.
  const closed = once(ok.ws, 'close');
  rotateExtensionKey('u_b');
  disconnectBrowser('u_b');
  const [code] = await closed;
  assert.equal(code, 4001);

  const session = await attempt(`?token=${signToken('u_c')}`, 'moz-extension://1234');
  assert.equal(session.result, 'open');
  assert.ok(browserConnected('u_c'));
  session.ws.close();
});

test('an extension that comes back unchanged after an update is not told to reload again', async () => {
  const origin = 'chrome-extension://abcdefghijklmnop';
  const connect = async (version: string) => {
    const { ws } = await attempt(`?token=${extensionKey('u_b')}`, origin);
    const got: any[] = [];
    ws.on('message', (d) => got.push(JSON.parse(String(d))));
    ws.send(JSON.stringify({ type: 'hello', version }));
    ws.send(JSON.stringify({ type: 'ping' }));
    while (!got.some((m) => m.type === 'pong')) await once(ws, 'message');
    ws.close();
    await once(ws, 'close');
    return got.filter((m) => m.type === 'version').length;
  };
  assert.equal(await connect('0.0.1'), 1, 'told once');
  assert.equal(await connect('0.0.1'), 0, 'a copy NeuroSploit cannot update would reload forever');
  assert.equal(await connect('0.0.2'), 1, 'another version is told again');
});
