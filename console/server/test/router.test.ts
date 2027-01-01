import assert from 'node:assert/strict';
import http from 'node:http';
import { test } from 'node:test';
import './helpers.ts';
const { withKeys, restFor, keyHealth } = await import('../src/providers/router.ts');

const provider = (id: string, keys: string[]) => ({ id, userId: 'u', name: 'P', kind: 'custom-openai', baseUrl: '', apiKey: keys[0], headers: {}, models: [], keys: keys.slice(1).map((key, i) => ({ id: `k${i + 2}`, label: '', key })) }) as any;
const limit = () => Object.assign(new Error('429 Too many requests'), {});

test('calls at the same time go to different keys, and a conversation stays on its own', async () => {
  const p = provider('p1', ['a', 'b', 'c']);
  const used: string[] = [];
  const slow = (one: any) => new Promise<void>((r) => (used.push(one.apiKey), setTimeout(r, 20)));
  await Promise.all([1, 2, 3].map((n) => withKeys(p, `c${n}`, () => false, slow)));
  assert.deepEqual([...used].sort(), ['a', 'b', 'c']);
  const first = [...used];
  used.length = 0;
  for (const n of [2, 1, 3, 2]) await withKeys(p, `c${n}`, () => false, slow);
  assert.deepEqual(used, [first[1], first[0], first[2], first[1]]);
});

test('a key at its limit rests and the next one answers; other errors are not hidden', async () => {
  const p = provider('p2', ['a', 'b']);
  const used: string[] = [];
  const call = async (one: any) => { used.push(one.apiKey); if (one.apiKey === 'a') throw limit(); return 'ok'; };
  assert.equal(await withKeys(p, undefined, () => false, call), 'ok');
  assert.equal(await withKeys(p, undefined, () => false, call), 'ok');
  assert.deepEqual(used, ['a', 'b', 'b']);
  assert.ok(keyHealth('p2', 'main').restUntil! > Date.now());
  used.length = 0;
  await assert.rejects(withKeys(provider('p3', ['a', 'b']), undefined, () => false, async (one: any) => { used.push(one.apiKey); throw new Error('400 bad request'); }), /bad request/);
  assert.deepEqual(used, ['a']);
});

test('when every key is out the error is told, and nothing is asked twice in one answer', async () => {
  const used: string[] = [];
  const all = async (one: any) => { used.push(one.apiKey); throw limit(); };
  await assert.rejects(withKeys(provider('p4', ['a', 'b']), undefined, () => false, all), /429/);
  assert.deepEqual(used, ['a', 'b']);
  used.length = 0;
  await assert.rejects(withKeys(provider('p5', ['a', 'b']), undefined, () => true, all), /429/);
  assert.deepEqual(used, ['a']);
});

test('how long a key rests comes from the answer', () => {
  assert.equal(restFor(new Error('Rate limit reached. Please try again in 7.5s')), 7500);
  assert.equal(restFor(new Error('401 invalid api key')), 3_600_000);
  assert.equal(restFor(new Error('500 server error')), 0);
  assert.equal(restFor(new Error('The file has 429 lines')), 0);
});

test('through a real request: the second key takes over', async () => {
  const seen: string[] = [];
  const srv = http.createServer((req, res) => {
    seen.push(String(req.headers.authorization));
    if (seen.length === 1) return void res.writeHead(429, { 'content-type': 'application/json' }).end('{"error":{"message":"slow down"}}');
    res.writeHead(200, { 'content-type': 'text/event-stream' });
    res.end('data: {"choices":[{"delta":{"content":"hello"},"finish_reason":"stop"}]}\n\ndata: {"choices":[],"usage":{"prompt_tokens":5,"completion_tokens":1}}\n\ndata: [DONE]\n\n');
  });
  await new Promise<void>((r) => srv.listen(0, '127.0.0.1', r));
  const { streamChat } = await import('../src/providers/llm.ts');
  const { run } = await import('../src/db.ts');
  run('INSERT OR IGNORE INTO users (id,email,name,password_hash,created_at) VALUES (?,?,?,?,?)', 'u', 'r@test', 'R', 'x', 1);
  const r = await streamChat({ ...provider('p6', ['one', 'two']), baseUrl: `http://127.0.0.1:${(srv.address() as any).port}/v1` }, { model: 'm', system: '', messages: [{ role: 'user', content: 'hi' }] } as any);
  srv.close();
  assert.equal(r.text, 'hello');
  assert.deepEqual(seen, ['Bearer one', 'Bearer two']);
});
