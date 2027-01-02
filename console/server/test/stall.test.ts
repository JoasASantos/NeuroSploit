/**
 * A provider that answers and then says nothing.
 *
 * This is the failure that looks like no failure at all. The socket stays open, `reader.read()` waits
 * as long as it is held, and the run sits on Running with the step Queued, no tokens moving and
 * nothing on the canvas — indistinguishable from a hung console, and a working run somebody stops by
 * hand half an hour later.
 */
process.env.NEUROSPLOIT_STREAM_STALL_SECONDS = '1';
import './helpers.ts';
import assert from 'node:assert/strict';
import http from 'node:http';
import { test } from 'node:test';

const { run: q } = await import('../src/db.ts');
const { encrypt } = await import('../src/security.ts');
const { streamChat } = await import('../src/providers/llm.ts');
const { getProvider } = await import('../src/providers/registry.ts');

q("INSERT INTO users (id,email,name,password_hash,created_at) VALUES ('u_stall','s@example.com','S','x',0)");

/** A server that sends the SSE head, then one of `body`, then holds the connection open for ever. */
const serve = async (t: any, body: string) => {
  const conns: any[] = [];
  const srv = http.createServer((req, res) => {
    req.resume();
    res.writeHead(200, { 'content-type': 'text/event-stream' });
    if (body) res.write(body);
    conns.push(res); // never ended
  });
  await new Promise<void>((r) => srv.listen(0, '127.0.0.1', () => r()));
  t.after(() => { for (const c of conns) c.destroy(); srv.close(); });
  const id = `prv_stall_${Math.random().toString(36).slice(2, 8)}`;
  q('INSERT INTO providers (id,user_id,name,kind,base_url,api_key_enc,models_json,created_at) VALUES (?,?,?,?,?,?,?,?)',
    id, 'u_stall', 'Stall', 'custom-openai', `http://127.0.0.1:${(srv.address() as any).port}/v1`, encrypt('k'), JSON.stringify([{ id: 'm', name: 'm' }]), 0);
  return getProvider('u_stall', id)!;
};

test('a stream that goes silent fails instead of holding the step open', async (t) => {
  const p = await serve(t, '');
  const started = Date.now();
  await assert.rejects(
    () => streamChat(p, { model: 'm', messages: [{ role: 'user', content: 'hi' }] } as any),
    /sent nothing for 1s/,
    'the step has to be told, in words that say what the provider did',
  );
  // And it gave up on its own clock, not on the run's: a run limit is hours away.
  assert.ok(Date.now() - started < 10_000, 'it gave up in about a second, not eventually');
});

test('bytes reset the clock, so a slow answer is not cut off', async (t) => {
  /*
   * Two gaps of 700ms around a keep-alive, with the limit at 1s. The call lasts longer than the
   * limit and is never cut off, because the limit is on silence and not on duration — a model that
   * thinks for twenty minutes between tokens must not be killed for thinking.
   */
  const conns: any[] = [];
  const srv = http.createServer((req, res) => {
    req.resume();
    res.writeHead(200, { 'content-type': 'text/event-stream' });
    res.flushHeaders();
    conns.push(res);
    setTimeout(() => res.write(': keep-alive\n\n'), 700);
    setTimeout(() => res.end(`data: ${JSON.stringify({ choices: [{ delta: { content: 'alive' }, finish_reason: 'stop' }] })}\n\ndata: [DONE]\n\n`), 1400);
  });
  await new Promise<void>((r) => srv.listen(0, '127.0.0.1', () => r()));
  t.after(() => { for (const c of conns) c.destroy(); srv.close(); });
  q('INSERT INTO providers (id,user_id,name,kind,base_url,api_key_enc,models_json,created_at) VALUES (?,?,?,?,?,?,?,?)',
    'prv_slow', 'u_stall', 'Slow', 'custom-openai', `http://127.0.0.1:${(srv.address() as any).port}/v1`, encrypt('k'), JSON.stringify([{ id: 'm', name: 'm' }]), 0);

  const started = Date.now();
  const res = await streamChat(getProvider('u_stall', 'prv_slow')!, { model: 'm', messages: [{ role: 'user', content: 'hi' }] } as any);
  assert.equal(res.text, 'alive');
  assert.ok(Date.now() - started > 1000, 'the call outlived the stall limit and was right to');
});
