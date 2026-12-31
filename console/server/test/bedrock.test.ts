import './helpers.ts';
import { test, before, after, beforeEach } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { crc32 } from 'node:zlib';
import { finished, lineGraph } from './mock-model.ts';
import { encrypt } from '../src/security.ts';
import { run as sqlRun } from '../src/db.ts';
import { startRun, cannotServe } from '../src/engine/executor.ts';
import { priceFor } from '../src/engine/pricing.ts';
import { bedrockHosts, RETRY_WAITS, signV4, toConverse } from '../src/providers/bedrock.ts';
import { listModels, streamChat } from '../src/providers/llm.ts';
import type { ProviderRecord } from '../src/types.ts';

// A stand-in for Bedrock that answers in AWS's binary event stream, cut in awkward places.
const u32 = (n: number) => { const b = Buffer.alloc(4); b.writeUInt32BE(n >>> 0); return b; };
function frame(headers: Record<string, string>, data: unknown): Buffer {
  const h = Buffer.concat(Object.entries(headers).map(([k, v]) => Buffer.concat([Buffer.from([k.length]), Buffer.from(k), Buffer.from([7, 0, v.length]), Buffer.from(v)])));
  const body = Buffer.from(JSON.stringify(data));
  const pre = Buffer.concat([u32(16 + h.length + body.length), u32(h.length)]);
  const start = Buffer.concat([pre, u32(crc32(pre)), h, body]);
  return Buffer.concat([start, u32(crc32(start))]);
}
const ev = (type: string, data: unknown) => frame({ ':event-type': type, ':content-type': 'application/json', ':message-type': 'event' }, data);
const text = (s: string, usage: object = { inputTokens: 10, outputTokens: 5, totalTokens: 15 }) => [
  ev('messageStart', { role: 'assistant' }), ...[...s].map((c) => ev('contentBlockDelta', { contentBlockIndex: 0, delta: { text: c } })),
  ev('contentBlockStop', { contentBlockIndex: 0 }), ev('messageStop', { stopReason: 'end_turn' }), ev('metadata', { usage, metrics: { latencyMs: 1 } })];
const tool = (name: string, input: string[]) => [
  ev('messageStart', { role: 'assistant' }),
  ev('contentBlockDelta', { contentBlockIndex: 0, delta: { reasoningContent: { text: 'Let me ' } } }), ev('contentBlockDelta', { contentBlockIndex: 0, delta: { reasoningContent: { text: 'look.' } } }), ev('contentBlockDelta', { contentBlockIndex: 0, delta: { reasoningContent: { signature: 'SIG' } } }),
  ev('contentBlockStart', { contentBlockIndex: 1, start: { toolUse: { toolUseId: 'tooluse_1', name } } }), ...input.map((x) => ev('contentBlockDelta', { contentBlockIndex: 1, delta: { toolUse: { input: x } } })),
  ev('messageStop', { stopReason: 'tool_use' }), ev('metadata', { usage: { inputTokens: 100, outputTokens: 20, totalTokens: 1120, cacheReadInputTokens: 1000 } })];

type Reply = Buffer[] | { status: number; type?: string; body: object };
let answer: (r: { url: string; body: any }) => Reply;
const seen: { url: string; body: any; auth: string }[] = [];
const srv = http.createServer((req, res) => {
  let b = '';
  req.on('data', (c) => (b += c));
  req.on('end', async () => {
    const r = { url: req.url!, body: b ? JSON.parse(b) : null };
    seen.push({ ...r, auth: String(req.headers.authorization) });
    const a = answer(r);
    if (!Array.isArray(a)) return void res.writeHead(a.status, { 'content-type': 'application/json', ...(a.type ? { 'x-amzn-errortype': `${a.type}:http://internal.amazon.com/` } : {}) }).end(JSON.stringify(a.body));
    res.writeHead(200, { 'content-type': 'application/vnd.amazon.eventstream' });
    const all = Buffer.concat(a);
    for (let i = 0; i < all.length; i += 97) { res.write(all.subarray(i, i + 97)); if (i % 970 === 0) await new Promise((x) => setImmediate(x)); }
    res.end();
  });
});
let p: ProviderRecord;
before(async () => {
  await new Promise<void>((r) => srv.listen(0, '127.0.0.1', () => r()));
  srv.unref();
  RETRY_WAITS.splice(0, 3, 5, 5, 5);
  p = { id: 'b', userId: 'u', name: 'Bedrock', kind: 'bedrock', baseUrl: `http://127.0.0.1:${(srv.address() as any).port}`, apiKey: 'bedrock-api-key-x', headers: {}, models: [] };
});
after(() => { srv.close(); });
beforeEach(() => { seen.length = 0; });
const TOOLS = [{ name: 'look', description: 'Look', parameters: { type: 'object', properties: { q: { type: 'string' } } } }];
const CLAUDE = 'us.anthropic.claude-sonnet-5-6';

test('requests are signed exactly like AWS\'s own library does', () => {
  // Reference values from botocore, with the example credentials AWS publishes.
  const o = { region: 'us-east-1', service: 'bedrock', keyId: 'AKIDEXAMPLEXXXXX', secret: 'wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY', date: new Date('2026-12-22T12:00:00Z') };
  const a = signV4({ ...o, method: 'POST', url: 'https://bedrock-runtime.us-east-1.amazonaws.com/model/us.anthropic.claude-haiku-4-5-20251001-v1%3A0/converse-stream', body: '{"a":"é"}', session: 'TOKEN/+=' });
  assert.match(a.authorization, /SignedHeaders=host;x-amz-date;x-amz-security-token, Signature=82438f182b729474cd4173ddd859ca92254f20bc38ffb5572c692f491fcbf86c$/);
  const b = signV4({ ...o, method: 'GET', url: 'https://bedrock.us-east-1.amazonaws.com/inference-profiles?type=SYSTEM_DEFINED&maxResults=1000&nextToken=a%2Fb%3D', body: '' });
  assert.match(b.authorization, /Signature=3ba3504a0173559dc159f5b0d18612d4bba03f2800599f503cf49a8f5650a2d7$/);
});

test('a region is enough; a VPC endpoint works too; anything else says so', () => {
  assert.deepEqual(bedrockHosts('eu-west-1'), { region: 'eu-west-1', runtime: 'https://bedrock-runtime.eu-west-1.amazonaws.com', control: 'https://bedrock.eu-west-1.amazonaws.com' });
  assert.equal(bedrockHosts('https://vpce-1.bedrock-runtime.ap-southeast-2.vpce.amazonaws.com/').region, 'ap-southeast-2');
  assert.throws(() => bedrockHosts('Virginia'), /not an AWS region/);
});

test('text, tools, reasoning and cached tokens come back right, and a turn is replayed to its own model as it was', async () => {
  answer = () => tool('look', ['{"q":', ' "ação"}']);
  const got: string[] = [];
  const r = await streamChat(p, { model: CLAUDE, system: 'S', messages: [{ role: 'user', content: 'hi' }], tools: TOOLS, temperature: 0.3, effort: 'high', onDelta: (d) => got.push(d) });
  assert.deepEqual(r.toolCalls, [{ id: 'tooluse_1', name: 'look', args: { q: 'ação' } }]);
  assert.deepEqual(r.usage, { input: 1100, output: 20, cached: 1000 });
  assert.equal(got.length, 0, 'reasoning is not shown as the answer');
  assert.equal(seen[0].url, `/model/${CLAUDE}/converse-stream`);
  assert.equal(seen[0].auth, 'Bearer bedrock-api-key-x');
  assert.deepEqual([seen[0].body.outputConfig, seen[0].body.inferenceConfig], [{ effort: 'high' }, undefined], 'Claude takes effort, not temperature');
  const history = [{ role: 'user' as const, content: 'hi' }, { role: 'assistant' as const, content: '', toolCalls: r.toolCalls, raw: r.raw }, { role: 'tool' as const, content: 'found', toolCallId: 'tooluse_1', toolName: 'look' }, { role: 'user' as const, content: 'go on' }];
  answer = () => text('Olá, é isso');
  const r2 = await streamChat(p, { model: CLAUDE, messages: history, tools: TOOLS, onDelta: (d) => got.push(d) });
  assert.equal(r2.text, 'Olá, é isso');
  assert.equal(got.join(''), r2.text);
  const [, mine, results] = seen[1].body.messages;
  assert.deepEqual(mine.content[0], { reasoningContent: { reasoningText: { text: 'Let me look.', signature: 'SIG' } } });
  assert.deepEqual(results.content.map((c: any) => Object.keys(c)[0]), ['toolResult', 'text', 'cachePoint'], 'one message, so turns alternate');
  // Another model gets no signed reasoning; without tools the exchange goes as text.
  assert.ok(!JSON.stringify(toConverse(history, 'us.amazon.nova-pro-v1:0', true)).includes('reasoning'));
  assert.ok(!/toolUse|toolResult/.test(JSON.stringify(toConverse(history, CLAUDE, false))));
});

test('a model that refuses a parameter is asked again without it, once', async () => {
  const model = 'mistral.old-v1:0';
  answer = ({ url, body }) => {
    if (body.inferenceConfig?.temperature !== undefined) return { status: 400, type: 'ValidationException', body: { message: 'temperature is not supported' } };
    if (body.system) return { status: 400, type: 'ValidationException', body: { message: "This model doesn't support system messages." } };
    if (url.endsWith('converse-stream')) return { status: 400, type: 'ValidationException', body: { message: "This model doesn't support tool use in streaming mode." } };
    return { status: 200, body: { output: { message: { role: 'assistant', content: [{ text: 'whole' }] } }, stopReason: 'end_turn', usage: { inputTokens: 1, outputTokens: 1 } } };
  };
  const ask = () => streamChat(p, { model, system: 'Be brief', messages: [{ role: 'user', content: 'hi' }], tools: TOOLS, temperature: 0.5 });
  assert.equal((await ask()).text, 'whole');
  assert.equal(seen.length, 4);
  assert.equal(seen[3].url, '/model/mistral.old-v1%3A0/converse');
  assert.match(seen[3].body.messages[0].content[0].text, /Be brief/);
  await ask();
  assert.equal(seen.length, 5, 'remembered');
});

test('what goes wrong is told apart: busy is retried, limits wait, a bad key or model lets another one take over', async () => {
  const ask = () => streamChat(p, { model: CLAUDE, messages: [{ role: 'user', content: 'hi' }] });
  let n = 0;
  answer = () => (++n < 3 ? { status: 429, type: 'ThrottlingException', body: { message: 'Too many requests' } } : text('ok'));
  assert.equal((await ask()).text, 'ok');
  const why = async (status: number, type: string, message: string) => { answer = () => ({ status, type, body: { message } }); return cannotServe(await ask().then(() => '', (e) => e.message)); };
  assert.equal(await why(429, 'ThrottlingException', 'Too many tokens per day'), 'limit');
  assert.equal(await why(403, 'ExpiredTokenException', 'The security token included in the request is expired'), 'account');
  assert.equal(await why(403, 'AccessDeniedException', "You don't have access to the model with the specified model ID."), 'model');
  assert.equal(await why(400, 'ValidationException', 'Invalid signature in thinking block'), null);
  answer = () => [...text('half').slice(0, 3), frame({ ':message-type': 'exception', ':exception-type': 'modelStreamErrorException' }, { message: 'boom' })];
  await assert.rejects(ask(), /modelStreamErrorException: boom/);
  answer = () => text('half').slice(0, 3);
  await assert.rejects(ask(), /cut off/, 'half an answer is never taken for a whole one');
  answer = () => { const f = text('x'); f[1] = Buffer.from(f[1]); f[1][f[1].length - 6] ^= 1; return f; };
  await assert.rejects(ask(), /damaged/);
});

test('models: chat models in service, cross-region versions included, a good default first', async () => {
  const fm = (modelId: string, x: object = {}) => ({ modelId, modelName: modelId, providerName: 'P', responseStreamingSupported: true, inferenceTypesSupported: ['ON_DEMAND'], modelLifecycle: { status: 'ACTIVE' }, ...x });
  const prof = (id: string, model: string) => ({ inferenceProfileId: id, inferenceProfileName: id, models: [{ modelArn: `arn:aws:bedrock:us-east-1::foundation-model/${model}` }] });
  answer = ({ url }) => {
    if (url.startsWith('/foundation-models')) return { status: 200, body: { modelSummaries: [fm('ai21.jamba'), fm('amazon.nova-pro-v1:0'), fm('anthropic.claude-sonnet-5-6', { inferenceTypesSupported: [] }), fm('old.model', { modelLifecycle: { status: 'LEGACY' } })] } };
    return { status: 200, body: url.includes('nextToken=t%2F2') ? { inferenceProfileSummaries: [prof('global.anthropic.claude-sonnet-5-6', 'anthropic.claude-sonnet-5-6')] } : { inferenceProfileSummaries: [prof('us.old.model', 'old.model'), prof(CLAUDE, 'anthropic.claude-sonnet-5-6')], nextToken: 't/2' } };
  };
  assert.deepEqual((await listModels(p)).map((m) => m.id), ['global.anthropic.claude-sonnet-5-6', CLAUDE, 'amazon.nova-pro-v1:0', 'ai21.jamba']);
  answer = () => ({ status: 403, type: 'UnrecognizedClientException', body: { message: 'The security token included in the request is invalid.' } });
  await assert.rejects(listModels(p), /Invalid API key/);
});

test('a whole run on Bedrock: the agent uses a tool, finishes, and the cost is known', { timeout: 30_000 }, async () => {
  sqlRun("INSERT INTO users (id,email,name,password_hash,settings_json,created_at) VALUES ('u_br','br@t','B','x','{}',0)");
  sqlRun("INSERT INTO providers (id,user_id,name,kind,base_url,api_key_enc,models_json,created_at) VALUES ('br','u_br','Bedrock','bedrock',?,?,?,0)", p.baseUrl, encrypt('AKIAABCDEFGHIJKLMNOP:secret/key+1'), JSON.stringify([{ id: CLAUDE, name: 'Sonnet' }]));
  answer = ({ body }) => {
    const all = JSON.stringify(body);
    if (all.includes('NEUROSPLOIT_DELIVERY_CHECK')) return text('{"delivered": true}');
    return all.includes('toolResult') ? text('The answer is 42.') : tool('dns_lookup', ['{"host":"localhost"}']);
  };
  const g = lineGraph('br', [{ model: CLAUDE, tools: ['dns_lookup'] }]);
  const st = await finished(startRun({ userId: 'u_br', graph: g, input: 'go', workflowName: 'B', trigger: 'manual' } as any));
  assert.equal(st.status, 'completed', st.error);
  assert.match(JSON.stringify(st.nodes), /The answer is 42/);
  assert.ok(seen.every((r) => /^AWS4-HMAC-SHA256 Credential=AKIAABCDEFGHIJKLMNOP\//.test(r.auth)));
  assert.ok((st.costUsd || 0) > 0);
});

test('Claude on Bedrock is priced: list price on global, 10% more in a region', () => {
  assert.equal(priceFor('global.anthropic.claude-sonnet-5-6')!.input, 2);
  assert.equal(priceFor('anthropic.claude-haiku-4-5-20251001-v1:0')!.input, 1);
  assert.ok(Math.abs(priceFor('eu.anthropic.claude-opus-4-6-v1')!.output - 27.5) < 1e-9);
  assert.equal(priceFor('amazon.nova-pro-v1:0'), null);
});
