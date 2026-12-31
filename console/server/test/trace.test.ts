import './helpers.ts';
import assert from 'node:assert/strict';
import http from 'node:http';
import { test } from 'node:test';
import { get, run as q } from '../src/db.ts';
import { encrypt } from '../src/security.ts';
import { finished, lineGraph, mockModel } from './mock-model.ts';

const { startRun } = (await import('../src/engine/executor.ts')) as any;
const { masker } = await import('../src/engine/mask.ts');
const { spansOf, startTrace } = await import('../src/engine/trace.ts');
const { exportSpans, otlpJson, otlpProto, saveTelemetry, telemetryOf, toOtlp, tracesUrl } = await import('../src/engine/telemetry.ts');

const user = (id: string) => q("INSERT INTO users (id,email,name,password_hash,created_at) VALUES (?,?,?,'x',0)", id, `${id}@t`, id);
const KEY = 'my-own-odd-provider-key-123';
const site = http.createServer((_q, r) => void r.writeHead(200, { 'content-type': 'text/plain' }).end(`page text ${KEY}`)).listen(0, '127.0.0.1');
site.unref();
const page = (q: string) => `http://127.0.0.1:${(site.address() as any).port}/${q}`;

test('secrets are hidden: stored ones by value, others by shape; ordinary text stays', () => {
  user('t1');
  q("INSERT INTO providers (id,user_id,name,kind,base_url,api_key_enc,models_json,created_at) VALUES ('pt1','t1','P','openai','',?,'[]',0)", encrypt(KEY));
  const m = masker('t1');
  for (const s of [`use ${KEY} now`, 'sk-proj-abcdefghij0123456789', 'Authorization: Bearer abcdefghijklmnop1234', 'postgres://admin:hunter22@db:5432/x', '{"password":"correct horse"}'.replace(' ', '-'), 'AKIAABCDEFGHIJKLMNOP', 'ghp_abcdefghijklmnopqrstuvwxyz0123', '-----BEGIN PRIVATE KEY-----\nabc\n-----END PRIVATE KEY-----'])
    assert.match(m(s), /••••/, s);
  for (const s of ['Read 14 files in 3.2s', 'https://example.com/a?page=2', 'max tokens: 8000', 'The secret of good bread is time'])
    assert.equal(m(s), s);
});

test('a run leaves a trace: steps, model calls with cost, tools under their step, no secrets', async () => {
  let calls = 0;
  const m = await mockModel('t2', (r) => (r.tools.includes('web_fetch') && !r.lastTool ? (calls++, { tool: 'web_fetch', args: { url: page(`?key=${KEY}`) } }) : 'four'), { allowPrivateNetwork: true });
  q("INSERT INTO providers (id,user_id,name,kind,base_url,api_key_enc,models_json,created_at) VALUES ('pt2','t2','P','openai','',?,'[]',1)", encrypt(KEY));
  const id = startRun({ userId: 't2', graph: lineGraph(m.providerId, [{ label: 'Adder', tools: ['web_fetch'] }, { label: 'Writer' }]), workflowName: 'Sums', input: 'go', trigger: 'manual' });
  const st = await finished(id);
  assert.equal(st.status, 'completed', st.error);
  assert.ok(calls);
  const spans = spansOf(id, 't2');
  const root = spans.find((s) => s.kind === 'run')!;
  const adder = spans.find((s) => s.name === 'Adder')!;
  const tool = spans.find((s) => s.kind === 'tool')!;
  assert.equal(root.status, 'ok');
  assert.equal(adder.parent, root.id);
  assert.equal(tool.parent, adder.id);
  assert.equal(tool.status, 'ok', tool.error);
  assert.match(String(tool.attrs.output), /page text ••••/);
  assert.ok(!JSON.stringify(spans).includes(KEY));
  const model = spans.filter((s) => s.kind === 'model');
  assert.equal(model.length, m.requests.length, 'every request is there');
  assert.equal(model[0].attrs.input, 100);
  assert.ok(model.every((s) => s.ended! >= s.started && spans.some((x) => x.id === s.parent && x.kind === 'step')));
  assert.ok(spans.every((s) => s.ended));
  assert.deepEqual(spansOf(id, 'someone-else'), []);
  m.close();
});

test('a failed step says why, and a trace cut by a restart is closed', async () => {
  const m = await mockModel('t3', () => { throw new Error('boom'); });
  const id = startRun({ userId: 't3', graph: lineGraph(m.providerId, [{}]), workflowName: 'F', input: 'go', trigger: 'manual' });
  await finished(id);
  const spans = spansOf(id, 't3');
  assert.equal(spans.find((s) => s.kind === 'run')!.status, 'error');
  assert.match(spans.find((s) => s.kind === 'model')!.error!, /500|boom/);
  startTrace({ runId: id, userId: 't3', name: 'F', trigger: 'manual', steps: { s1: 'One' } }).observe({ type: 'node:status', nodeId: 's1', status: 'running', ts: Date.now() });
  const again = startTrace({ runId: id, userId: 't3', name: 'F', trigger: 'manual', steps: {} });
  const cut = spansOf(id, 't3').filter((s) => s.error === 'Interrupted');
  assert.equal(cut.length, 2);
  assert.equal(spansOf(id, 't3').at(-1)!.attrs.attempt, 3);
  again.observe({ type: 'run:done', status: 'completed', ts: Date.now() });
  m.close();
});

test('addresses: the standard path is added, a full one is kept, plain http only at home', () => {
  assert.equal(tracesUrl('https://x.example.com:4318'), 'https://x.example.com:4318/v1/traces');
  assert.equal(tracesUrl('https://es.example.com/_otlp/v1/traces'), 'https://es.example.com/_otlp/v1/traces');
  assert.equal(tracesUrl('http://otel-collector:4318/'), 'http://otel-collector:4318/v1/traces');
  assert.throws(() => tracesUrl('http://x.example.com'), /https/);
  assert.throws(() => tracesUrl('https://a:b@x.example.com'), /header/);
});

/** Reads protobuf without a schema: field number → values. */
function read(b: Buffer): Record<number, any[]> {
  const out: Record<number, any[]> = {};
  let i = 0;
  const vi = () => { let v = 0n; for (let s = 0n; ; s += 7n) { const x = b[i++]; v |= BigInt(x & 127) << s; if (x < 128) return v; } };
  while (i < b.length) {
    const t = Number(vi()), w = t & 7;
    const v = w === 0 ? vi() : w === 1 ? b.subarray(i, (i += 8)) : (() => { const n = Number(vi()); return b.subarray(i, (i += n)); })();
    (out[t >> 3] ||= []).push(v);
  }
  assert.equal(i, b.length);
  return out;
}

test('protobuf and JSON carry the same span', () => {
  const span = { id: 'aabbccddeeff0011', parent: '1100ffeeddccbbaa', runId: 'run_1', kind: 'model' as const, name: 'm', nodeId: 's1', started: 1_800_000_000_000, ended: 1_800_000_001_500, status: 'error' as const, error: 'é ruim', attrs: { model: 'm', providerKind: 'openai', input: 300, costUsd: 0.25 }, events: [{ ts: 1_800_000_000_500, level: 'warn' as const, text: 'hm' }] };
  const o = [toOtlp(span, false)];
  const j = JSON.parse(otlpJson('svc', o)).resourceSpans[0].scopeSpans[0].spans[0];
  const p = read(read(read(read(otlpProto('svc', o))[1][0])[2][0])[2][0]);
  assert.equal(p[1][0].toString('hex'), j.traceId);
  assert.equal(p[2][0].toString('hex'), j.spanId);
  assert.equal(p[4][0].toString('hex'), j.parentSpanId);
  assert.equal(p[5][0].toString(), j.name);
  assert.equal(String(p[7][0].readBigUInt64LE()), j.startTimeUnixNano);
  assert.equal(String(p[8][0].readBigUInt64LE()), '1800000001500000000');
  assert.equal(p[9].length, j.attributes.length);
  const attrs = Object.fromEntries(p[9].map((x: Buffer) => { const kv = read(x), v = read(kv[2][0]); return [kv[1][0].toString(), v[1]?.[0].toString() ?? (v[3] ? Number(v[3][0]) : v[4][0].readDoubleLE())]; }));
  assert.equal(attrs['gen_ai.usage.input_tokens'], 300);
  assert.equal(attrs['workflow.cost.usd'], 0.25);
  assert.equal(read(p[15][0])[2][0].toString(), 'é ruim');
});

test('export: JSON when protobuf is refused, content only when asked, kept while the backend is down', async () => {
  const got: { type: string; auth: string; body: any }[] = [];
  let down = true;
  const srv = http.createServer((req, res) => {
    const c: Buffer[] = [];
    req.on('data', (x) => c.push(x)).on('end', () => {
      if (down) return void res.writeHead(503).end();
      if (req.headers['content-type'] !== 'application/json') return void res.writeHead(415).end();
      got.push({ type: String(req.headers['content-type']), auth: String(req.headers.authorization), body: JSON.parse(Buffer.concat(c).toString()) });
      res.writeHead(200).end('{}');
    });
  });
  await new Promise<void>((r) => srv.listen(0, '127.0.0.1', r));
  const m = await mockModel('t4', (r) => (r.tools.includes('web_fetch') && !r.lastTool ? { tool: 'web_fetch', args: { url: page('my-page') } } : 'ok'), { allowPrivateNetwork: true });
  const url = `http://127.0.0.1:${(srv.address() as any).port}`;
  saveTelemetry('t4', { url, enabled: true, headers: { Authorization: 'ApiKey abc' } });
  assert.ok(!get('SELECT telemetry_json FROM users WHERE id=?', 't4')!.telemetry_json.includes('abc'), 'stored encrypted');
  const id = startRun({ userId: 't4', graph: lineGraph(m.providerId, [{ tools: ['web_fetch'] }]), workflowName: 'E', input: 'go', trigger: 'manual' });
  await finished(id);
  await exportSpans();
  assert.match(telemetryOf('t4').error!, /503/);
  const waiting = telemetryOf('t4').waiting;
  assert.equal(waiting, spansOf(id, 't4').length);
  down = false;
  saveTelemetry('t4', {}); // as when the person corrects the settings: no waiting for the next try
  await exportSpans();
  assert.equal(telemetryOf('t4').waiting, 0);
  assert.equal(telemetryOf('t4').error, undefined);
  assert.equal(got[0].auth, 'ApiKey abc');
  const spans = got.flatMap((g) => g.body.resourceSpans[0].scopeSpans[0].spans);
  assert.equal(spans.length, waiting);
  assert.ok(spans.some((s: any) => s.name === 'execute_tool web_fetch'));
  assert.ok(!JSON.stringify(got).includes('my-page'), 'no content by default');
  await exportSpans();
  assert.equal(got.length, 1, 'nothing is sent twice');
  srv.close();
  m.close();
});
