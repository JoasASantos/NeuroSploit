import './helpers.ts';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { test } from 'node:test';

const D = await import('../src/dev-servers.ts');

const freePort = () =>
  new Promise<number>((resolve) => {
    const s = net.createServer().listen(0, '127.0.0.1', () => {
      const p = (s.address() as net.AddressInfo).port;
      s.close(() => resolve(p));
    });
  });

test('launch list: NeuroSploit and Claude Code formats, and detection from package.json', () => {
  assert.deepEqual(D.parseLaunch({ servers: [{ name: 'web', command: 'npm run dev', port: 5173, cwd: 'web' }] }), [{ name: 'web', command: 'npm run dev', cwd: 'web', port: 5173, url: undefined, env: undefined }]);
  const claude = D.parseLaunch({ version: '0.0.1', configurations: [{ name: 'backend', runtimeExecutable: 'npm', runtimeArgs: ['run', 'dev:api'], port: 8710 }] });
  assert.equal(claude[0].command, 'npm run dev:api');
  assert.equal(claude[0].port, 8710);
  assert.deepEqual(D.parseLaunch({ servers: [{ name: '', command: 'x' }, { name: 'a' }] }), [], 'needs a name and a command');

  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'syn-launch-'));
  fs.mkdirSync(path.join(dir, 'frontend'));
  fs.writeFileSync(path.join(dir, 'frontend', 'package.json'), JSON.stringify({ scripts: { dev: 'vite' }, devDependencies: { vite: '7' } }));
  fs.mkdirSync(path.join(dir, 'backend'));
  fs.writeFileSync(path.join(dir, 'backend', 'main.py'), 'from fastapi import FastAPI\napp = FastAPI()\n');
  const cfg = D.launchConfig(dir);
  assert.equal(cfg.source, 'detected');
  assert.deepEqual(cfg.servers.map((s) => [s.name, s.port]), [['backend', 8000], ['frontend', 5173]]);
});

test('a dev server starts, is found on its port, logs, and stops with its children; it cannot run outside the folder', { timeout: 30_000 }, async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'syn-dev-'));
  const port = await freePort();
  fs.writeFileSync(path.join(dir, 'srv.js'), `require('http').createServer((q,r)=>r.end('hello')).listen(${port},'127.0.0.1',()=>console.log('Local: http://localhost:${port}/'))`);
  const s = { name: 'app', command: `${JSON.stringify(process.execPath)} srv.js`, port };
  await D.startServer('u-dev', dir, s);
  let st = D.serverStatus('u-dev', dir, s);
  for (let i = 0; i < 40 && st.status !== 'running'; i++) {
    await new Promise((r) => setTimeout(r, 250));
    st = D.serverStatus('u-dev', dir, s);
  }
  assert.equal(st.status, 'running');
  assert.equal(await (await fetch(`http://127.0.0.1:${port}`)).text(), 'hello');
  assert.ok(D.serverLogs('u-dev', dir, 'app').some((l) => l.includes(`localhost:${port}`)));
  await assert.rejects(D.startServer('u-dev', dir, { name: 'other', command: 'true', port }), /already in use/);
  await D.stopServer('u-dev', dir, 'app');
  assert.equal(D.serverStatus('u-dev', dir, s).status, 'exited');
  await assert.rejects(fetch(`http://127.0.0.1:${port}`));
  await assert.rejects(D.startServer('u-dev', dir, { name: 'out', command: 'true', cwd: '../..' }), /must be inside/);
});
