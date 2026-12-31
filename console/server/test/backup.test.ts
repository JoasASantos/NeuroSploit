import { DATA } from './helpers.ts';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { test } from 'node:test';

delete process.env.NEUROSPLOIT_SECRET;
const { createBackup, restoreBackup, snapshotBeforeUpdate } = await import('../src/backup.ts');
const at = (...p: string[]) => path.join(DATA, ...p);
const open = () => {
  const db = new DatabaseSync(at('neurosploit.db'));
  db.exec('PRAGMA journal_mode=WAL');
  return db;
};
let db = open();
db.exec("CREATE TABLE runs (id TEXT, status TEXT, error TEXT, finished_at INTEGER); INSERT INTO runs VALUES ('r1','completed',NULL,1),('r2','running',NULL,NULL),('r3','waiting',NULL,NULL)");
fs.writeFileSync(at('secret.key'), 'key-1');
fs.mkdirSync(at('uploads', 'u1'), { recursive: true });
fs.writeFileSync(at('uploads', 'u1', 'a.txt'), 'first');
fs.mkdirSync(at('cli-mcp'));
fs.writeFileSync(at('cli-mcp', 'token.json'), 'x');
const file = at('backups', 'b.tgz');

test('a backup is taken while the database is open, with the files and the key', () => {
  const b = createBackup(DATA, file);
  assert.equal(b.hasKey, true);
  assert.equal(fs.statSync(file).mode & 0o777, 0o600);
  const names = spawnSync('tar', ['-tzf', file], { encoding: 'utf8' }).stdout;
  assert.match(names, /secret\.key/);
  assert.match(names, /uploads\/u1\/a\.txt/);
  assert.ok(!/cli-mcp|backups|-wal/.test(names));
  assert.throws(() => createBackup(DATA, file), /already exists/);
  assert.deepEqual(fs.readdirSync(at('backups')), ['b.tgz'], 'nothing left behind');
});

test('restoring is refused while NeuroSploit has the database open', () => {
  assert.throws(() => restoreBackup(DATA, file), /NeuroSploit is running/);
  assert.equal(db.prepare('SELECT count(*) n FROM runs').get()!.n, 3);
});

test('restoring brings everything back, keeps what was there, and does not redo runs in progress', () => {
  db.exec('DELETE FROM runs');
  db.close();
  fs.writeFileSync(at('uploads', 'u1', 'a.txt'), 'second');
  fs.writeFileSync(at('secret.key'), 'key-2');
  const { kept } = restoreBackup(DATA, file);
  assert.equal(fs.readFileSync(at('uploads', 'u1', 'a.txt'), 'utf8'), 'first');
  assert.equal(fs.readFileSync(at('secret.key'), 'utf8'), 'key-1');
  assert.equal(fs.readFileSync(path.join(kept!, 'uploads', 'u1', 'a.txt'), 'utf8'), 'second');
  db = open();
  assert.deepEqual(db.prepare('SELECT id, status FROM runs ORDER BY id').all().map((r) => `${r.id} ${r.status}`), ['r1 completed', 'r2 failed', 'r3 failed']);
  db.close();
});

test('a file that is not a backup, or is damaged, changes nothing', () => {
  const rows = () => {
    const d = new DatabaseSync(at('neurosploit.db'), { readOnly: true });
    try {
      return d.prepare('SELECT * FROM runs ORDER BY id').all();
    } finally {
      d.close();
    }
  };
  const before = rows();
  fs.writeFileSync(at('note.txt'), 'x');
  spawnSync('tar', ['-czf', at('backups', 'other.tgz'), '-C', DATA, './note.txt']);
  assert.throws(() => restoreBackup(DATA, at('backups', 'other.tgz')), /not a NeuroSploit backup/);
  const bad = at('bad');
  fs.mkdirSync(bad);
  fs.writeFileSync(path.join(bad, 'neurosploit-backup.json'), '{"hasKey":true}');
  fs.writeFileSync(path.join(bad, 'neurosploit.db'), 'not a database at all, only some text');
  spawnSync('tar', ['-czf', at('backups', 'bad.tgz'), '-C', bad, './neurosploit-backup.json', './neurosploit.db']);
  assert.throws(() => restoreBackup(DATA, at('backups', 'bad.tgz')));
  assert.deepEqual(rows(), before);
  assert.equal(fs.readFileSync(at('secret.key'), 'utf8'), 'key-1');
  assert.ok(!fs.readdirSync(at('backups')).some((n) => n.startsWith('.stage')));
});

test('only the last three copies made before updates are kept', () => {
  for (const d of ['01', '02', '03']) fs.writeFileSync(at('backups', `before-update-2020-01-${d}-00-00-00.db`), '');
  const latest = path.basename(snapshotBeforeUpdate(DATA));
  assert.deepEqual(fs.readdirSync(at('backups')).filter((n) => n.startsWith('before-update')).sort(), ['before-update-2020-01-02-00-00-00.db', 'before-update-2020-01-03-00-00-00.db', latest]);
});
