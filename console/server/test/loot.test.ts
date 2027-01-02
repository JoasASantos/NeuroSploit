/**
 * What a run brings back.
 *
 * The artifact table was written for a studio: it knew videos, pictures, sound and a handful of
 * document types, and anything else a tool produced was dropped on the floor. On an engagement that is
 * almost everything — a source map, an nmap XML, a credentials dump, an archive pulled off a host —
 * so a run would finish with four findings and an empty Files tab.
 *
 * These tests hold the two halves of the fix apart: what the artifact layer will keep, and the sweep
 * that hands it what a command left behind.
 */
import './helpers.ts';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { test } from 'node:test';

const A = await import('../src/engine/artifacts.ts');
const { OFFENSIVE_TOOLS } = await import('../src/tools/offensive.ts');
const E = await import('../src/offensive/engagement.ts');
const { run: q } = await import('../src/db.ts');

q("INSERT INTO users (id,email,name,password_hash,created_at) VALUES ('u_loot','loot@example.com','Loot','x',0)");
const U = 'u_loot';

const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'loot-'));
const write = (name: string, body = 'x') => {
  const f = path.join(tmp, name);
  fs.mkdirSync(path.dirname(f), { recursive: true });
  fs.writeFileSync(f, body);
  return f;
};

test('the files an engagement produces have a type, and are read or downloaded accordingly', () => {
  const run = 'run_types';
  A.registerArtifact({ userId: U, runId: run, file: write('app.js.map', '{"version":3}') });
  A.registerArtifact({ userId: U, runId: run, file: write('scan.xml', '<nmaprun/>') });
  A.registerArtifact({ userId: U, runId: run, file: write('backup.zip', 'PK') });
  const by = Object.fromEntries(A.artifactsOfRun(U, run).map((a) => [a.name, a]));

  assert.equal(by['app.js.map']?.kind, 'doc', 'a source map is read in the viewer, not offered as a download');
  assert.equal(by['scan.xml']?.kind, 'doc');
  assert.equal(by['backup.zip']?.kind, 'text', 'an archive is bytes: the viewer hands it over');
  assert.equal(by['backup.zip']?.mime, 'application/zip');
});

test('a file with no type is dropped on spec and kept when the agent asked for it', () => {
  const key = write('loot/id_rsa', '-----BEGIN OPENSSH PRIVATE KEY-----');
  assert.equal(A.registerArtifact({ userId: U, runId: 'run_keep', file: key }), null, 'sweeping a folder on spec stays choosy');

  const id = A.registerArtifact({ userId: U, runId: 'run_keep', file: key, keep: true });
  assert.ok(id, 'a file the agent went and got is kept whatever it is called');
  const [a] = A.artifactsOfRun(U, 'run_keep');
  assert.equal(a.mime, 'application/octet-stream');
  assert.equal(a.kind, 'text');
});

test('the media pipeline did not widen with the artifact table', () => {
  // isOutputFile is what a render step sweeps its working folder for. A shell script and a log in
  // there are its own scaffolding, not its output, and must not start being filed as deliverables.
  assert.equal(A.isOutputFile('cut.mp4'), true);
  assert.equal(A.isOutputFile('script.md'), true);
  assert.equal(A.isOutputFile('app.js.map'), false);
  assert.equal(A.isOutputFile('build.sh'), false);
  // mimeOf knows them, so a file that is served gets the right header.
  assert.equal(A.mimeOf('app.js.map'), 'application/json');
  assert.equal(A.mimeOf('dump.sql'), 'application/sql');
});

test('a folder is snapshotted whole, where the media sweep sees almost nothing', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'snap-'));
  fs.writeFileSync(path.join(dir, 'hosts'), '10.0.5.7');
  fs.writeFileSync(path.join(dir, 'scan.xml'), '<nmaprun/>');
  fs.mkdirSync(path.join(dir, 'dump'));
  fs.writeFileSync(path.join(dir, 'dump', 'users.csv'), 'a,b');

  const all = [...A.snapshotFiles(dir).keys()].map((f) => path.relative(dir, f)).sort();
  assert.deepEqual(all, ['dump/users.csv', 'hosts', 'scan.xml']);
  assert.deepEqual([...A.snapshotMedia(dir).keys()], [], 'none of it is media');
});

// ---------------------------------------------------------------------------------------------
// The sweep.

const eng = E.createEngagement({ userId: U, name: 'Loot', grant: { inScope: ['*.example.com'], outOfScope: [] } });
E.authorize({ engagementId: eng.id, ref: 'SOW-L', authorizedBy: 'Client', untilAt: Date.now() + 86_400_000, actorId: U, actor: 'Loot' });
const runTool = OFFENSIVE_TOOLS.find((t) => t.def.name === 'run_tool')!;

test('what a command writes in its folder becomes a file of the run', async () => {
  const opts = { userId: U, runId: 'run_sweep', engagementId: eng.id };
  const r: any = await runTool.run({ command: 'printf "<nmaprun/>" > scan.xml && printf "{}" > app.js.map' }, undefined, opts);
  assert.equal(r.exit, 0);
  assert.deepEqual([...r.files].sort(), ['app.js.map', 'scan.xml'], 'the tool says what it kept, so the agent knows it need not paste the file');

  const names = A.artifactsOfRun(U, 'run_sweep').map((a) => a.name).sort();
  assert.deepEqual(names, ['app.js.map', 'scan.xml']);
});

test('a command that writes nothing adds nothing, and one that rewrites a file is noticed again', async () => {
  const opts = { userId: U, runId: 'run_again', engagementId: eng.id };
  const quiet: any = await runTool.run({ command: 'echo only to the screen' }, undefined, opts);
  assert.equal(quiet.files, undefined, 'no files: the key is left out rather than sent as an empty list');

  const first: any = await runTool.run({ command: 'printf a > out.txt' }, undefined, opts);
  assert.deepEqual(first.files, ['out.txt']);
  // Same path, new contents: the artifact row is the same one, updated — not a second entry.
  const second: any = await runTool.run({ command: 'printf bbbb > out.txt' }, undefined, opts);
  assert.deepEqual(second.files, ['out.txt']);
  const rows = A.artifactsOfRun(U, 'run_again').filter((a) => a.name === 'out.txt');
  assert.equal(rows.length, 1);
  assert.equal(rows[0].size, 4, 'and it carries the size it has now');
});

// ---------------------------------------------------------------------------------------------
// A response too big to return.

test('a source map fetched over http_request is kept whole, not cut to six thousand characters', async () => {
  const http = await import('node:http');
  const map = JSON.stringify({ version: 3, sources: Array.from({ length: 900 }, (_, i) => `webpack:///src/secret/module-${i}.ts`) });
  assert.ok(map.length > 6000, 'the fixture has to be big enough to be cut');

  const server = http.createServer((_, res) => res.writeHead(200, { 'content-type': 'application/json' }).end(map));
  await new Promise<void>((r) => server.listen(0, '127.0.0.1', r));
  const port = (server.address() as any).port;
  try {
    const { TOOLS } = await import('../src/tools/index.ts');
    const tool = TOOLS.find((t) => t.def.name === 'http_request')!;
    const r: any = await tool.run({ url: `http://127.0.0.1:${port}/static/app.js.map` }, undefined, { userId: U, runId: 'run_http', allowPrivate: true } as any);

    assert.equal(r.body.length, 6000, 'the agent still gets only the start');
    assert.equal(r.truncated.of, map.length);
    assert.equal(r.savedTo, 'responses/app.js.map');

    const [a] = A.artifactsOfRun(U, 'run_http');
    assert.equal(a.kind, 'doc', 'and it is readable in the viewer');
    assert.equal(fs.readFileSync(a.location, 'utf8'), map, 'every source name is there, not the first few');
  } finally {
    server.close();
  }
});

test('a response that fits is returned as it always was', async () => {
  const http = await import('node:http');
  const server = http.createServer((_, res) => res.writeHead(200).end('ok'));
  await new Promise<void>((r) => server.listen(0, '127.0.0.1', r));
  const port = (server.address() as any).port;
  try {
    const { TOOLS } = await import('../src/tools/index.ts');
    const tool = TOOLS.find((t) => t.def.name === 'http_request')!;
    const r: any = await tool.run({ url: `http://127.0.0.1:${port}/` }, undefined, { userId: U, runId: 'run_http_small', allowPrivate: true } as any);
    assert.equal(r.body, 'ok');
    assert.equal(r.savedTo, undefined);
    assert.equal(r.truncated, undefined);
    assert.deepEqual(A.artifactsOfRun(U, 'run_http_small'), [], 'a small response is not a file');
  } finally {
    server.close();
  }
});
