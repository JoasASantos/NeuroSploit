import { DATA } from './helpers.ts';
import { test } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import { once } from 'node:events';
import { WebSocket } from 'ws';
import { run as sqlRun } from '../src/db.ts';
import { signToken } from '../src/security.ts';
import { attachTerminal, commonFolder, terminalFolder } from '../src/terminal/terminal.ts';

sqlRun("INSERT INTO users (id,email,name,password_hash,created_at) VALUES ('u_t','t@test.dev','T','x',0)");

test('the deepest folder shared by a run\'s files', () => {
  assert.equal(commonFolder(['/opt/Videos/canal/ep1/a.mp4', '/opt/Videos/canal/ep1/img/b.jpg', '/opt/Videos/canal/shorts/c.mp4']), '/opt/Videos/canal');
  assert.equal(commonFolder(['/opt/Videos/canal/ep1/a.mp4']), '/opt/Videos/canal/ep1');
  assert.equal(commonFolder(['/opt/a/x', '/Users/b/y']), null);
  assert.equal(commonFolder([]), null);
});

test('a run without a project opens where its files are', () => {
  const ep = path.join(DATA, 'videos', 'canal', 'ep1');
  fs.mkdirSync(path.join(ep, 'img'), { recursive: true });
  for (const f of ['final.mp4', 'img/a.jpg']) fs.writeFileSync(path.join(ep, f), 'x');
  sqlRun("INSERT INTO runs (id,user_id,workflow_name,trigger,status,graph_json,started_at) VALUES ('run_t','u_t','t','manual','completed','{}',0)");
  sqlRun("INSERT INTO artifacts (id,user_id,run_id,name,path,mime,size,created_at) VALUES ('a1','u_t','run_t','ep1/final.mp4',?,'video/mp4',1,0), ('a2','u_t','run_t','ep1/img/a.jpg',?,'image/jpeg',1,0)", path.join(ep, 'final.mp4'), path.join(ep, 'img/a.jpg'));
  assert.deepEqual(terminalFolder('u_t', 'run_t'), { dir: ep, why: "the run's files" });
  // Someone else's run tells nothing about its folders.
  assert.notEqual(terminalFolder('u_other', 'run_t').dir, ep);
});

test('the terminal runs commands in the run\'s folder and refuses anyone not signed in', { timeout: 20_000 }, async (t) => {
  const server = http.createServer().listen(0, '127.0.0.1');
  await once(server, 'listening');
  attachTerminal(server);
  t.after(() => server.close());
  const port = (server.address() as any).port;

  const denied = new WebSocket(`ws://127.0.0.1:${port}/ws/terminal?token=bad`);
  const [err] = await once(denied, 'error');
  assert.match(String(err.message), /401/);

  const ws = new WebSocket(`ws://127.0.0.1:${port}/ws/terminal?token=${signToken('u_t')}&runId=run_t&cols=80&rows=24`);
  let out = '';
  let cwd = '';
  ws.on('message', (raw) => {
    const m = JSON.parse(String(raw));
    if (m.t === 'out') out += m.d;
    if (m.t === 'cwd') cwd = m.d;
  });
  await once(ws, 'open');
  const closed = once(ws, 'close');
  const waitFor = async (re: RegExp) => {
    for (let i = 0; i < 150 && !re.test(out); i++) await new Promise((r) => setTimeout(r, 50));
    assert.match(out, re);
  };
  ws.send(JSON.stringify({ t: 'resize', cols: 120, rows: 40 }));
  ws.send(JSON.stringify({ t: 'in', d: 'echo "dir=$(pwd) cols=$(tput cols)"; exit\r' }));
  await waitFor(/cols=120/);
  assert.equal(cwd, path.join(DATA, 'videos', 'canal', 'ep1'));
  assert.ok(out.includes(`dir=${cwd} `), 'pwd is the run folder');
  await closed;
});
