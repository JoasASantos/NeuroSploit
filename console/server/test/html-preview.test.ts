import { DATA } from './helpers.ts';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { test } from 'node:test';
import express from 'express';

const { mcpPublic } = await import('../src/routes/mcp.ts');
const db = await import('../src/db.ts');
const A = await import('../src/engine/artifacts.ts');

test('HTML files preview with the files beside them, and nothing outside their folder', async () => {
  const dir = path.join(DATA, 'media', 'diag');
  fs.mkdirSync(path.join(dir, 'img'), { recursive: true });
  fs.writeFileSync(path.join(dir, 'd1.html'), '<!doctype html><link rel="stylesheet" href="_base.css"><img src="img/a.svg">');
  fs.writeFileSync(path.join(dir, '_base.css'), 'h1{color:red}');
  fs.writeFileSync(path.join(dir, 'img', 'a.svg'), '<svg xmlns="http://www.w3.org/2000/svg"/>');
  fs.writeFileSync(path.join(dir, '.env'), 'SECRET=1');
  fs.writeFileSync(path.join(DATA, 'media', 'outside.txt'), 'secret');
  db.run("INSERT INTO users (id,email,name,password_hash,created_at) VALUES ('hp1','hp@x.test','HP','x',0)");
  const id = A.registerArtifact({ userId: 'hp1', runId: null, file: path.join(dir, 'd1.html'), name: 'diag/d1.html' })!;
  const row = db.get('SELECT * FROM artifacts WHERE id=?', id) as any;
  assert.equal(row.mime, 'text/html');

  const app = express();
  app.use('/api', mcpPublic);
  const srv = app.listen(0);
  await new Promise((r) => srv.once('listening', r));
  const port = (srv.address() as any).port;
  try {
    const { signUrl } = await import('../src/security.ts');
    const s = signUrl(id);
    const base = `http://127.0.0.1:${port}/api/artifacts/${id}/site/${s.exp}/${s.sig}/`;
    const page = await fetch(base + 'd1.html');
    assert.equal(page.status, 200);
    assert.match(page.headers.get('content-security-policy') || '', /sandbox allow-scripts/);
    assert.match(page.headers.get('content-security-policy') || '', /connect-src 'none'/);
    assert.equal((await fetch(base + '_base.css')).status, 200);
    assert.equal((await fetch(base + 'img/a.svg')).status, 200);
    assert.equal((await fetch(base + '..%2Foutside.txt')).status, 403);
    assert.equal((await fetch(base + '.env')).status, 403);
    assert.notEqual((await fetch(base + '%2E%2E/outside.txt')).status, 200);
    assert.equal((await fetch(`http://127.0.0.1:${port}/api/artifacts/${id}/site/${s.exp}/AAAA/d1.html`)).status, 403);
  } finally {
    srv.close();
  }
});
