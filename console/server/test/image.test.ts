import { DATA } from './helpers.ts';
import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { run } from '../src/db.ts';
import { imageConfig, makeImages } from '../src/tools/image.ts';

// A Codex CLI stand-in: reports a thread id and saves a "generated" PNG where Codex keeps them.
const home = path.join(DATA, 'codex-home');
const bin = path.join(DATA, 'fake-codex.mjs');
fs.writeFileSync(bin, `#!/usr/bin/env node
import fs from 'node:fs';
import path from 'node:path';
const prompt = fs.readFileSync(0, 'utf8');
const dir = path.join(process.env.CODEX_HOME, 'generated_images', 'thr-1');
fs.mkdirSync(dir, { recursive: true });
fs.writeFileSync(path.join(dir, 'exec-a.png'), Buffer.from(prompt.includes('landscape') ? 'PNG-landscape' : 'PNG-other'));
console.log(JSON.stringify({ type: 'thread.started', thread_id: 'thr-1' }));
console.log(JSON.stringify({ type: 'item.completed', item: { type: 'agent_message', text: 'DONE' } }));
`, { mode: 0o755 });
process.env.CODEX_HOME = home;

run("INSERT INTO users (id,email,name,password_hash,created_at) VALUES ('u_img','i@t','I','x',0)");

test('with nothing chosen, images come from the Codex subscription', async () => {
  assert.equal(imageConfig('u_img'), null);
  run("INSERT INTO providers(id,user_id,name,kind,base_url,api_key_enc,models_json,created_at) VALUES('p_codex','u_img','Codex CLI','cli-codex',?,'','[]',0)", bin);
  const cfg = imageConfig('u_img')!;
  assert.equal(cfg.provider.id, 'p_codex');
  assert.equal(cfg.auto, true);
  const imgs = await makeImages(cfg.provider, cfg.model, 'a boat', '1536x1024', 1);
  assert.equal(Buffer.from(imgs[0].b64, 'base64').toString(), 'PNG-landscape');
  assert.equal(imgs[0].mime, 'image/png');
  // Switched off on purpose: no image tool, even with Codex connected.
  run("UPDATE users SET settings_json=? WHERE id='u_img'", JSON.stringify({ imageGen: { off: true } }));
  assert.equal(imageConfig('u_img'), null);
});

test('automatic image generation moves to the next provider when one fails, and the doctor shows it', async () => {
  const http = await import('node:http');
  const { encrypt } = await import('../src/security.ts');
  const { imageToolImpl, imageDoctor } = await import('../src/tools/image.ts');
  const srv = http.createServer((_q, r) => { r.writeHead(500, { 'content-type': 'application/json' }); r.end('{"error":{"message":"quota exceeded"}}'); }).listen(0, '127.0.0.1');
  await new Promise((r) => srv.once('listening', r));
  try {
    run("UPDATE users SET settings_json='{}' WHERE id='u_img'");
    run("INSERT INTO providers(id,user_id,name,kind,base_url,api_key_enc,models_json,created_at) VALUES('p_oai','u_img','OpenAI','openai',?,?,'[]',-1)", `http://127.0.0.1:${(srv.address() as any).port}/v1`, encrypt('sk-test'));
    const before = await imageDoctor('u_img', async () => ({ installed: true, auth: { ok: true, detail: 'ok' } }));
    assert.deepEqual(before.candidates.map((c: any) => [c.kind, c.inUse]), [['openai', true], ['cli-codex', false]]);
    const logs: string[] = [];
    const tool = imageToolImpl('u_img')!;
    const out: any = await tool.run({ prompt: 'a boat' }, undefined, { userId: 'u_img', onLog: (m: string) => logs.push(m) } as any);
    assert.match(out.model, /Codex/);
    assert.ok(logs.some((l) => /failed .*quota exceeded.*trying/i.test(l)));
    // The failing provider is skipped by the next automatic pick, and the doctor says why.
    const after = await imageDoctor('u_img', async () => ({ installed: true, auth: { ok: true, detail: 'ok' } }));
    assert.equal(after.candidates.find((c: any) => c.kind === 'openai').status, 'failing');
    assert.equal(after.candidates.find((c: any) => c.kind === 'cli-codex').inUse, true);
  } finally {
    srv.close();
  }
});
