import './helpers.ts';
import { test } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { finished, lineGraph, mockModel, type MockReply, type MockRequest } from './mock-model.ts';
import { contextBudget, fitConversation, fitResults, headline, leftOut, projectMap, recallPage, symbolsOf } from '../src/engine/context.ts';
import { runProjectTool } from '../src/engine/project.ts';
import { startRun } from '../src/engine/executor.ts';
import { streamChat } from '../src/providers/llm.ts';
import { costOf } from '../src/engine/pricing.ts';

test('symbols: what a file defines, in the languages people use', () => {
  const names = (p: string, c: string) => symbolsOf(p, c).map((s) => s.name);
  assert.deepEqual(names('a.ts', 'import x from "y";\nexport async function load() {}\nexport const MAX = 1;\nclass Box {}\n  const inner = 2;'), ['load', 'MAX', 'Box']);
  assert.deepEqual(names('a.py', 'class Car:\n    def drive(self):\n        pass\nasync def go():\n    pass'), ['Car', 'drive', 'go']);
  assert.deepEqual(names('a.go', 'type Server struct {\n}\nfunc (s *Server) Run() {}\nfunc main() {}'), ['Server', 'Run', 'main']);
  assert.deepEqual(names('a.rs', 'pub struct P;\npub async fn run() {}\nfn main() {}'), ['P', 'run', 'main']);
  assert.deepEqual(names('A.java', 'public class A {\n  public static void main(String[] a) {\n  }\n}'), ['A', 'main']);
  assert.deepEqual(names('a.c', 'static int add(int a, int b) {\n  return a;\n}\nint x = 1;'), ['add']);
  assert.deepEqual(names('photo.svg', '<svg/>'), []);
});

test('the map: small for a big project, with every folder and the files that matter', () => {
  const files = new Map<string, string>([['README.md', '# Shop\n'], ['src/db.ts', '/** Saves orders and customers. */\nexport function save() {}\n']]);
  for (let i = 0; i < 900; i++) files.set(`src/mod${i % 30}/f${i}.ts`, `import { save } from '../db';\nexport function f${i}() {}\n${'// filler\n'.repeat(80)}`);
  const map = projectMap(files);
  assert.ok(map.length < 11_500, String(map.length));
  assert.match(map, /src\/db\.ts {2}\(3 lines\) — Saves orders and customers\.\n {4}save/);
  assert.match(map, /README\.md/);
  assert.match(map, /Not listed one by one .*src\/mod\d+\/ \d+ files/);
  assert.equal(headline('a.ts', '// Copyright 2020 Someone. All rights.\n'), '');
  assert.match(runProjectTool(files, 'outline_file', { path: 'src/db.ts' }), /2 {2}save/);
});

test('earlier results: whole when they fit, and the longest shortened when they do not', () => {
  const parts = [{ id: 'step:a', title: '### A', text: 'short' }, { id: 'step:b', title: '### B', text: `BEGIN${'x'.repeat(50_000)}END` }];
  assert.deepEqual(fitResults(parts, 100_000), parts.map((p) => `${p.title}\n${p.text}`));
  const [a, b] = fitResults(parts, 10_000);
  assert.equal(a, '### A\nshort');
  assert.ok(b.length < 10_500 && b.includes('BEGIN') && b.endsWith('END') && b.includes('recall id="step:b"'));
  assert.equal(leftOut(b), 50_008 - 9995);
  // Read again in pages, nothing is missing.
  const one = recallPage(parts[1].text, { id: 'step:b' });
  assert.match(one, /start=30000/);
  assert.equal(one.split('\n[…')[0] + recallPage(parts[1].text, { id: 'step:b', start: 30_000 }), parts[1].text);
  assert.throws(() => recallPage(undefined, { id: 'nope' }), /Nothing is saved/);
});

test('a conversation over its budget: old tool results shrink; the task, the answers and the latest stay', () => {
  const msgs: any[] = [{ role: 'user', content: 'T'.repeat(9000) }];
  for (let i = 0; i < 20; i++) msgs.push({ role: 'assistant', content: `thinking ${i}`, toolCalls: [] }, { role: 'tool', content: `${i}:` + 'r'.repeat(10_000), trace: `trace_${i}` });
  const { messages, saved } = fitConversation(msgs, 40_000);
  assert.equal(messages.length, msgs.length);
  assert.equal(messages[0], msgs[0]);
  assert.deepEqual(messages.slice(-6), msgs.slice(-6));
  assert.ok(messages.filter((m) => m.role === 'assistant').every((m, i) => m.content === `thinking ${i}`));
  assert.match(messages[2].content, /recall id="trace_0"/);
  assert.ok(saved > 15_000);
  // It does not touch the conversation again until it has grown past the budget: the provider's cache stays good.
  assert.equal(fitConversation(messages, 40_000).messages, messages);
  assert.equal(fitConversation(msgs, 1_000_000).messages, msgs);
  assert.deepEqual([contextBudget('', undefined), contextBudget(50_000, 90_000), contextBudget('', 90_000), contextBudget(900_000, 0, 200_000), contextBudget(5, 0)], [120_000, 50_000, 90_000, 140_000, 20_000]);
});

/** One agent that reads 12 long files one by one, then reads the first again through recall. */
async function reading(user: string, contextTokens: number) {
  const base = Array.from({ length: 12 }, (_, i) => ({ path: `src/f${i}.ts`, content: `// SECRET-${i}\n${`const v${i} = 'some code on this line';\n`.repeat(390)}` }));
  let recalled = '';
  let n = 0;
  const reply = (r: MockRequest): MockReply => {
    if (r.system.includes('NEUROSPLOIT_DELIVERY_CHECK')) return '{"delivered": true}';
    if (n < 12) return { tool: 'read_file', args: { path: `src/f${n++}.ts` } };
    const id = JSON.stringify(r.messages).match(/recall id=\\+"(trace_[^"\\]+)/)?.[1];
    if (id && !recalled) return (recalled = id), { tool: 'recall', args: { id } };
    if (recalled) recalled = r.lastTool;
    return 'Read them all.';
  };
  const m = await mockModel(user, reply, { scriptMode: false });
  const g = lineGraph(m.providerId, [{ data: undefined }]);
  g.nodes[1].data = { ...g.nodes[1].data, instruction: 'Read every file.', outputFormat: 'code', providerId: m.providerId, model: 'm', maxSteps: 18, contextTokens, retries: 0 };
  const st = await finished(startRun({ userId: user, graph: g, workflowName: 'R', input: 'go', trigger: 'manual', base: { files: base, projectId: null } } as any));
  m.close();
  const sent = m.requests.filter((r) => !r.system.includes('NEUROSPLOIT_DELIVERY_CHECK')).map((r) => JSON.stringify(r.messages).length);
  return { st, recalled, total: sent.reduce((a, b) => a + b, 0), largest: Math.max(...sent), tools: m.requests[0].tools };
}

test('a run that reads a lot: fewer tokens sent, nothing lost, and the run says how many it saved', async () => {
  const [before, after] = [await reading('ctx1', 900_000), await reading('ctx2', 20_000)];
  assert.equal(before.st.status, 'completed', before.st.error);
  assert.equal(after.st.status, 'completed', after.st.error);
  console.log(`# sent in all: ${before.total} → ${after.total} characters; largest request: ${before.largest} → ${after.largest}`);
  assert.ok(after.total < before.total * 0.7, `${before.total} → ${after.total}`);
  assert.match(after.recalled, /SECRET-0/, 'the shortened file was read again in full');
  assert.equal(before.st.usage.saved, undefined);
  assert.ok(after.st.usage.saved > 10_000);
  assert.ok(after.tools.includes('recall') && after.tools.includes('outline_file'));
});

test('Claude: the conversation of an agent with tools is cached, and the cost counts reads and writes', async () => {
  const bodies: any[] = [];
  const srv = http.createServer((req, res) => {
    let b = '';
    req.on('data', (c) => (b += c)).on('end', () => {
      bodies.push(JSON.parse(b));
      res.writeHead(200, { 'content-type': 'text/event-stream' });
      const ev = (type: string, o: any) => res.write(`event: ${type}\ndata: ${JSON.stringify({ type, ...o })}\n\n`);
      ev('message_start', { message: { id: 'm', type: 'message', role: 'assistant', model: 'x', content: [], stop_reason: null, stop_sequence: null, usage: { input_tokens: 10, output_tokens: 1, cache_read_input_tokens: 1000, cache_creation_input_tokens: 200 } } });
      ev('content_block_start', { index: 0, content_block: { type: 'text', text: '' } });
      ev('content_block_delta', { index: 0, delta: { type: 'text_delta', text: 'hi' } });
      ev('content_block_stop', { index: 0 });
      ev('message_delta', { delta: { stop_reason: 'end_turn', stop_sequence: null }, usage: { output_tokens: 5 } });
      ev('message_stop', {});
      res.end();
    });
  });
  await new Promise<void>((r) => srv.listen(0, '127.0.0.1', () => r()));
  const p: any = { id: 'p', kind: 'anthropic', baseUrl: `http://127.0.0.1:${(srv.address() as any).port}`, apiKey: 'k', models: [] };
  const o = { model: 'claude-sonnet-5-6', messages: [{ role: 'user' as const, content: 'hi' }] };
  const r = await streamChat(p, { ...o, tools: [{ name: 't', description: 't', parameters: { type: 'object', properties: {} } }] });
  await streamChat(p, o);
  srv.close();
  assert.deepEqual(bodies.map((b) => b.cache_control), [{ type: 'ephemeral' }, undefined]);
  assert.deepEqual(r.usage, { input: 1210, output: 5, cached: 1000, written: 200 });
  assert.equal(costOf(r.usage, { input: 10, output: 100, cached: 1 } as any), (10 * 10 + 200 * 12.5 + 1000 * 1 + 5 * 100) / 1e6);
});
