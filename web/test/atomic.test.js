'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { test } = require('node:test');

const web = path.resolve(__dirname, '..');

function fixture(t) {
  const root = fs.mkdtempSync(path.join(__dirname, '.atomic-'));
  const serverFile = path.join(root, 'web', 'server.js');
  fs.mkdirSync(path.join(root, 'web'), { recursive: true });
  fs.copyFileSync(path.join(web, 'server.js'), serverFile);
  const api = require(serverFile);
  t.after(() => {
    delete require.cache[serverFile];
    fs.rmSync(root, { recursive: true, force: true });
  });
  return { root, api, state: (name) => path.join(root, name) };
}

const tmpLeft = (root) => fs.readdirSync(root).filter((f) => f.includes('.tmp-'));

test('atomicWriteSync rotates the previous content to .bak and leaves no tmp orphan', (t) => {
  const { api, state, root } = fixture(t);
  const p = state('state.json');
  api.atomicWriteSync(p, '["v1"]');
  api.atomicWriteSync(p, '["v2"]');
  assert.equal(fs.readFileSync(p, 'utf8'), '["v2"]');
  assert.equal(fs.readFileSync(`${p}.bak`, 'utf8'), '["v1"]');
  assert.deepEqual(tmpLeft(root), []);
});

test('readJson recovers a corrupt main from its .bak', (t) => {
  const { api, state } = fixture(t);
  const p = state('state.json');
  api.atomicWriteSync(p, '["v1"]');
  api.atomicWriteSync(p, '["v2"]');
  fs.writeFileSync(p, '{torn-main');
  assert.deepEqual(api.readJson(p, 'fallback'), ['v1']);
});

test('readJson recovers the rotation window where only .bak survives', (t) => {
  const { api, state } = fixture(t);
  const p = state('state.json');
  api.atomicWriteSync(p, '["v1"]');
  api.atomicWriteSync(p, '["v2"]');
  // kill -9 after the .bak rotation, before the rename-in.
  fs.renameSync(p, `${p}.bak`);
  assert.deepEqual(api.readJson(p, 'fallback'), ['v2'], 'a torn write never reads back as empty');
});

test('readJson quarantines corrupt state and warns naming the quarantined file', (t) => {
  const { api, state, root } = fixture(t);
  const p = state('state.json');
  api.atomicWriteSync(p, '["v1"]');
  api.atomicWriteSync(p, '["v2"]');
  fs.writeFileSync(p, '{torn-main');
  fs.writeFileSync(`${p}.bak`, '{torn-bak');
  const errors = [];
  t.mock.method(console, 'error', (...args) => errors.push(args.join(' ')));
  assert.equal(api.readJson(p, 'fallback'), 'fallback');
  const quarantined = fs.readdirSync(root).filter((f) => f.includes('.corrupt-'));
  assert.equal(quarantined.length, 2, 'both corrupt layers are quarantined (main and .bak)');
  assert.ok(quarantined.some((f) => f.startsWith('state.json.corrupt-')), 'main quarantined as <file>.corrupt-<ts>');
  assert.ok(!fs.existsSync(p) && !fs.existsSync(`${p}.bak`), 'quarantine moves the bytes out of the save path');
  assert.ok(
    quarantined.every((f) => errors.some((line) => line.includes(f))),
    'the warning names every quarantined file'
  );
  for (const line of errors) assert.match(line, /WARNING: corrupt state file quarantined/);
});

test('readJson gives the fallback when nothing is there and warns about nothing', (t) => {
  const { api, state, root } = fixture(t);
  const errors = [];
  t.mock.method(console, 'error', (...args) => errors.push(args.join(' ')));
  assert.equal(api.readJson(state('absent.json'), 'fallback'), 'fallback');
  assert.deepEqual(fs.readdirSync(root).filter((f) => f !== 'web'), [], 'nothing is created for absent state');
  assert.deepEqual(errors, []);
});

test('a mocked throw during atomicWriteSync leaves the previous file intact', (t) => {
  const { api, state, root } = fixture(t);
  const p = state('state.json');
  api.atomicWriteSync(p, '["v1"]');
  api.atomicWriteSync(p, '["v2"]');
  t.mock.method(fs, 'renameSync', () => { throw new Error('crash before rename'); });
  assert.throws(() => api.atomicWriteSync(p, '["v3"]'), /crash before rename/);
  assert.equal(fs.readFileSync(p, 'utf8'), '["v2"]');
  assert.equal(fs.readFileSync(`${p}.bak`, 'utf8'), '["v1"]');
  assert.deepEqual(tmpLeft(root), [], 'the failed write cleans up its tmp');
});

test('a mocked partial write during atomicWriteSync leaves the previous file intact', (t) => {
  const { api, state, root } = fixture(t);
  const p = state('state.json');
  api.atomicWriteSync(p, '["v1"]');
  t.mock.method(fs, 'writeFileSync', (fd, data) => {
    fs.writeSync(fd, String(data).slice(0, 2));
    throw new Error('torn mid-write');
  });
  assert.throws(() => api.atomicWriteSync(p, '["v2-longer"]'), /torn mid-write/);
  assert.equal(fs.readFileSync(p, 'utf8'), '["v1"]');
  assert.deepEqual(api.readJson(p, 'fallback'), ['v1'], 'the torn write never reads back as empty');
  assert.deepEqual(tmpLeft(root), []);
});
