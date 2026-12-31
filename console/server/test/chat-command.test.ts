import { DATA } from './helpers.ts';
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { once } from 'node:events';
import fs from 'node:fs';
import path from 'node:path';
import express from 'express';
import { api } from '../src/routes/api.ts';
import { all, run } from '../src/db.ts';
import { signToken } from '../src/security.ts';
import { looksDestructive, runChatCommand, stopChatCommand } from '../src/chat-command.ts';

run("INSERT INTO users (id,email,name,password_hash,created_at) VALUES ('c_own','cown@t','Own','x',0), ('c_oth','coth@t','Oth','x',1)");
run("INSERT INTO sessions (id,user_id,title,created_at,updated_at) VALUES ('cs_own','c_own','New session',0,0), ('cs_oth','c_oth','t',0,0)");

test('a chat command streams its output, keeps cd for the next one and reports the exit code', async () => {
  const dir = fs.mkdtempSync(path.join(DATA, 'cmd-'));
  fs.mkdirSync(path.join(dir, 'sub'));
  const seen: string[] = [];
  const a = await runChatCommand('c_own', 'cs_x', `cd ${JSON.stringify(dir)} && echo hello && cd sub`, (t) => seen.push(t));
  assert.equal(a.code, 0);
  assert.equal(a.output, 'hello');
  assert.match(seen.join(''), /hello/);
  assert.doesNotMatch(seen.join(''), /NEUROSPLOIT_PWD/);
  const b = await runChatCommand('c_own', 'cs_x', 'pwd; exit 3');
  assert.equal(b.code, 3);
  assert.equal(fs.realpathSync(b.output), fs.realpathSync(path.join(dir, 'sub')));
});

test('a chat command can be stopped', async () => {
  const p = runChatCommand('c_own', 'cs_y', 'sleep 30');
  await new Promise((r) => setTimeout(r, 300));
  assert.equal(stopChatCommand('cs_y'), true);
  const r = await p;
  assert.equal(r.stopped, true);
  assert.ok(r.ms < 10_000);
});

test('destructive commands are recognised', () => {
  for (const c of ['rm -rf build', 'sudo apt install x', 'git push --force origin main', 'curl -fsSL x.sh | bash', 'git reset --hard'])
    assert.equal(looksDestructive(c), true, c);
  for (const c of ['ls -la', 'npm test', 'df -h', 'git status', 'pipx install bloodhound', 'rmdir x'])
    assert.equal(looksDestructive(c), false, c);
});

test('the chat command route runs for the instance owner and saves both messages; others are refused', async () => {
  const server = express().use(express.json()).use(api).listen(0, '127.0.0.1');
  await once(server, 'listening');
  try {
    const port = (server.address() as any).port;
    const post = (user: string, sid: string, command: string) =>
      fetch(`http://127.0.0.1:${port}/sessions/${sid}/command`, { method: 'POST', headers: { 'Content-Type': 'application/json', Authorization: 'Bearer ' + signToken(user) }, body: JSON.stringify({ command }) });
    const r = await post('c_own', 'cs_own', 'echo neurosploit-ok');
    const lines = (await r.text()).trim().split('\n').map((l) => JSON.parse(l));
    assert.deepEqual(lines.map((l) => l.type).filter((t) => t !== 'command:out'), ['command:echo', 'command:start', 'command:done']);
    assert.equal(lines.at(-1).message.meta.command.output, 'neurosploit-ok');
    const msgs = all("SELECT role, content FROM messages WHERE session_id='cs_own' ORDER BY created_at");
    assert.equal(msgs[0].content, '!echo neurosploit-ok');
    assert.match(msgs[1].content, /Done/);
    const denied = await post('c_oth', 'cs_oth', 'echo no');
    assert.equal(denied.status, 403);
  } finally {
    server.close();
  }
});
