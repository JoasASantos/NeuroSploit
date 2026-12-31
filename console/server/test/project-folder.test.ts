import { DATA } from './helpers.ts';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { test } from 'node:test';

const db = await import('../src/db.ts');
const P = await import('../src/engine/project.ts');
const F = await import('../src/engine/project-folder.ts');

test('a project linked to a folder imports it, writes run changes back, and picks up edits made outside NeuroSploit', () => {
  const dir = fs.realpathSync(fs.mkdtempSync(path.join(DATA, 'linked-')));
  const w = (rel: string, s: string | Buffer) => (fs.mkdirSync(path.dirname(path.join(dir, rel)), { recursive: true }), fs.writeFileSync(path.join(dir, rel), s));
  w('package.json', '{"name":"app"}');
  w('src/index.ts', 'export const a = 1;\n');
  w('node_modules/x/index.js', 'module.exports = 1');
  w('.env', 'SECRET=1');
  w('logo.png', Buffer.from([0x89, 0x50, 0x4e, 0x47, 0, 0]));
  w('generated/out.txt', 'skip me');
  w('.gitignore', 'generated/\n*.log\n');
  w('debug.log', 'noise');

  db.run("INSERT INTO users (id,email,name,password_hash,created_at) VALUES ('pf1','pf@x.test','PF','x',0)");
  db.run("INSERT INTO projects (id,user_id,name,created_at,updated_at,folder) VALUES ('prj_pf1','pf1','Linked',0,0,?)", dir);
  const imported = P.syncFromFolder('prj_pf1', true)!;
  const paths = imported.map((c) => c.path).sort();
  assert.deepEqual(paths, ['.gitignore', 'package.json', 'src/index.ts']);
  const scan = F.scanFolder(dir);
  assert.ok(scan.skipped.some((s) => s.path === '.env' && s.why === 'secrets'), 'secrets are never imported');

  // A run changes a file and adds one: both land in the folder.
  P.applyWorkspaceChange('prj_pf1', { source: 'run', summary: 'Run', files: [{ path: 'src/index.ts', after: 'export const a = 2;\n' }, { path: 'src/new.ts', after: 'export {};\n' }] });
  assert.equal(fs.readFileSync(path.join(dir, 'src/index.ts'), 'utf8'), 'export const a = 2;\n');
  assert.ok(fs.existsSync(path.join(dir, 'src/new.ts')));
  // A run can't write outside the folder.
  assert.deepEqual(F.writeToFolder(dir, [{ path: '../escape.txt', after: 'x' }]).length, 1);
  assert.ok(!fs.existsSync(path.join(path.dirname(dir), 'escape.txt')));

  // Edited and deleted in an IDE: the next sync brings it in.
  fs.writeFileSync(path.join(dir, 'src/index.ts'), 'export const a = 3;\n');
  fs.unlinkSync(path.join(dir, 'src/new.ts'));
  const synced = P.syncFromFolder('prj_pf1', true)!;
  assert.deepEqual(synced.map((c) => `${c.kind} ${c.path}`).sort(), ['C src/index.ts', 'D src/new.ts']);
  assert.equal(db.get("SELECT content FROM project_files WHERE project_id='prj_pf1' AND path='src/index.ts'")?.content, 'export const a = 3;\n');
  // The .env file stays on disk: deletions only touch files NeuroSploit imported.
  assert.ok(fs.existsSync(path.join(dir, '.env')));
});

test('linking refuses the disk root and the home folder', () => {
  assert.throws(() => F.checkFolder('/'), /not the whole disk/);
  assert.throws(() => F.checkFolder(process.env.HOME || '/'), /not the whole disk/);
  assert.throws(() => F.checkFolder('/no/such/folder/xyz'), /not found/);
});
