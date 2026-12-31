import { DATA } from './helpers.ts';
import assert from 'node:assert/strict';
import { execFileSync, spawn } from 'node:child_process';
import { once } from 'node:events';
import fs from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { after, test } from 'node:test';

// A small "NeuroSploit" in its own repository, with an npm that does what the checked-out version says.
const git = (cwd: string, ...a: string[]) => execFileSync('git', ['-c', 'user.name=t', '-c', 'user.email=t@example.com', '-c', 'commit.gpgsign=false', '-c', 'tag.gpgsign=false', ...a], { cwd, encoding: 'utf8', stdio: 'pipe' }).trim();
const origin = path.join(DATA, 'origin'), bin = path.join(DATA, 'bin'), data = path.join(DATA, 'data');
for (const d of [origin, bin, data]) fs.mkdirSync(d);
new DatabaseSync(path.join(data, 'neurosploit.db')).exec('CREATE TABLE t (a)');
fs.writeFileSync(path.join(bin, 'npm'), `#!${process.execPath}
const fs = require('fs'), v = JSON.parse(fs.readFileSync('app.json', 'utf8')), cmd = process.argv.slice(2).join(' ');
fs.appendFileSync(process.env.CALLS, v.version + ' ' + cmd + '\\n');
if (cmd === 'run build' && v.build === false) { console.error('build broke'); process.exit(1); }
if (cmd === 'start') {
  if (v.start === false) process.exit(1);
  fs.appendFileSync(process.env.PIDS, process.pid + '\\n');
  require('http').createServer((q, r) => r.end(v.version)).listen(Number(process.env.PORT), '127.0.0.1');
}
`, { mode: 0o755 });
const release = (o: { version: string; build?: boolean; start?: boolean }) => {
  fs.writeFileSync(path.join(origin, 'app.json'), JSON.stringify(o));
  git(origin, 'add', '.');
  git(origin, 'commit', '-qm', o.version);
  git(origin, 'tag', `v${o.version}`);
};
git(origin, 'init', '-q', '-b', 'main');
release({ version: '1.0.0' });
const pids = path.join(DATA, 'pids');
after(() => {
  for (const p of fs.existsSync(pids) ? fs.readFileSync(pids, 'utf8').split('\n').filter(Boolean) : []) try { process.kill(Number(p)); } catch { /* already gone */ }
});

let n = 0;
async function update(tag: string, mode: 'prod' | 'dev', prepare?: (root: string) => void) {
  const root = path.join(DATA, `copy${++n}`), calls = path.join(DATA, `calls${n}`), statusFile = path.join(DATA, `status${n}.json`);
  git(DATA, 'clone', '-q', origin, root);
  git(root, 'reset', '-q', '--hard', 'v1.0.0');
  prepare?.(root);
  const probe = http.createServer().listen(0, '127.0.0.1');
  await once(probe, 'listening');
  const port = (probe.address() as any).port;
  await new Promise((r) => probe.close(r));
  const old = spawn(process.execPath, ['-e', 'setInterval(()=>{},1000)'], { stdio: 'ignore' });
  const up = spawn(process.execPath, ['--disable-warning=ExperimentalWarning', path.resolve(import.meta.dirname, '../src/updater.ts'), root, statusFile, String(old.pid), mode, tag], {
    env: { ...process.env, PATH: `${bin}${path.delimiter}${process.env.PATH}`, NEUROSPLOIT_DATA_DIR: data, PORT: String(port), HOST: '127.0.0.1', CALLS: calls, PIDS: pids }, stdio: 'inherit',
  });
  await once(up, 'exit');
  const oldStopped = old.signalCode !== null;
  old.kill();
  return {
    status: JSON.parse(fs.readFileSync(statusFile, 'utf8')), oldStopped,
    version: JSON.parse(fs.readFileSync(path.join(root, 'app.json'), 'utf8')).version,
    calls: fs.existsSync(calls) ? fs.readFileSync(calls, 'utf8').trim().split('\n') : [],
    serving: await fetch(`http://127.0.0.1:${port}/`).then((r) => r.text()).catch(() => null),
  };
}

test('an update installs the release, not what main holds after it, and starts it', { skip: process.platform === 'win32' }, async () => {
  release({ version: '1.1.0' });
  fs.writeFileSync(path.join(origin, 'app.json'), '{"version":"unreleased"}');
  git(origin, 'commit', '-qam', 'later work');
  const r = await update('v1.1.0', 'prod');
  assert.deepEqual([r.status.failed, r.version, r.serving, r.oldStopped], [undefined, '1.1.0', '1.1.0', true]);
  assert.ok(fs.readdirSync(path.join(data, 'backups')).some((f) => f.startsWith('before-update-')));
});

test('a release that does not build is undone and the running server is left alone', { skip: process.platform === 'win32' }, async () => {
  release({ version: '1.2.0', build: false });
  const r = await update('v1.2.0', 'prod');
  assert.match(r.status.error, /build broke.*previous version was put back/s);
  assert.deepEqual([r.version, r.oldStopped], ['1.0.0', false]);
  assert.deepEqual(r.calls.slice(-1), ['1.0.0 run build']);
});

test('a release that does not start is undone and the previous version is started again', { skip: process.platform === 'win32' }, async () => {
  release({ version: '1.3.0', start: false });
  const r = await update('v1.3.0', 'prod');
  assert.match(r.status.error, /did not start.*put back\.$/s);
  assert.deepEqual([r.version, r.serving], ['1.0.0', '1.0.0']);
});

test('local changes stop the update before anything is touched', { skip: process.platform === 'win32' }, async () => {
  const r = await update('v1.1.0', 'dev', (root) => fs.writeFileSync(path.join(root, 'app.json'), '{"version":"mine"}'));
  assert.match(r.status.error, /local changes/);
  assert.deepEqual([r.version, r.calls], ['mine', []]);
});
