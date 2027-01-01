/** Sends finished spans to an OpenTelemetry backend (a Collector, Elastic, OpenSearch Data Prepper…) over OTLP/HTTP. */
import { all, get, parse, run as sqlRun } from '../db.ts';
import { decrypt, encrypt } from '../security.ts';
import { dropOldSpans, spanOf, traceId, type Span } from './trace.ts';

interface Stored { enabled?: boolean; url?: string; headersEnc?: string; service?: string; content?: boolean; sentAt?: number; error?: string }
const stored = (userId: string): Stored => parse<Stored>(get('SELECT telemetry_json FROM users WHERE id=?', userId)?.telemetry_json, {});
const store = (userId: string, s: Stored) => sqlRun('UPDATE users SET telemetry_json=? WHERE id=?', JSON.stringify(s), userId);
const headersOf = (s: Stored): Record<string, string> => (s.headersEnc ? parse(decrypt(s.headersEnc), {}) : {});

/** The address spans go to: a bare host gets the standard path, a full traces address is used as it is. */
export function tracesUrl(raw: string): string {
  let u: URL;
  try {
    u = new URL(raw.trim());
  } catch {
    throw new Error('Enter a full address, such as https://collector.example.com:4318');
  }
  const h = u.hostname.replace(/^\[|\]$/g, '');
  const near = h === 'localhost' || h === '::1' || /^(127|10)\.|^192\.168\.|^172\.(1[6-9]|2\d|3[01])\./.test(h) || /\.(local|internal|localhost)$/.test(h) || !h.includes('.');
  if (u.protocol !== 'https:' && !(u.protocol === 'http:' && near)) throw new Error('Use https:// (http:// works only inside your own network)');
  if (u.username || u.password) throw new Error('Put the sign-in in a header, not in the address');
  if (!/\/traces\/?$|TraceService/.test(u.pathname)) u.pathname = `${u.pathname.replace(/\/$/, '')}/v1/traces`;
  return u.href;
}

export function telemetryOf(userId: string) {
  const s = stored(userId);
  return {
    enabled: !!s.enabled, url: s.url || '', service: s.service || 'neurosploit', content: !!s.content, headers: Object.keys(headersOf(s)), sentAt: s.sentAt, error: s.error,
    waiting: get('SELECT COUNT(*) AS n FROM spans WHERE user_id=? AND sent=0 AND ended IS NOT NULL', userId)!.n as number,
  };
}
export function saveTelemetry(userId: string, b: { enabled?: boolean; url?: string; service?: string; content?: boolean; headers?: Record<string, string> }) {
  const s = stored(userId);
  if (b.url !== undefined) s.url = b.url.trim() ? tracesUrl(b.url) : '';
  if (b.service !== undefined) s.service = b.service.trim();
  if (b.content !== undefined) s.content = b.content;
  if (b.headers) s.headersEnc = Object.keys(b.headers).length ? encrypt(JSON.stringify(b.headers)) : undefined;
  if (b.enabled !== undefined) {
    if (b.enabled && !s.url) throw new Error('Set the address first');
    // Turned off: what was waiting is not sent later.
    if (!b.enabled) sqlRun('UPDATE spans SET sent=2 WHERE user_id=? AND sent=0', userId);
    s.enabled = b.enabled;
  }
  delete s.error;
  retry.delete(userId);
  store(userId, s);
}

// ---------------------------------------------------------------- OTLP

type Val = string | number | boolean;
interface Otlp { traceId: string; spanId: string; parent: string | null; name: string; kind: number; start: number; end: number; attrs: Record<string, Val>; events: { ts: number; name: string; attrs: Record<string, Val> }[]; error?: string; failed: boolean }

/** Names follow OpenTelemetry's conventions for generative AI where there is one. */
export function toOtlp(s: Span, content: boolean): Otlp {
  const a = s.attrs;
  const attrs: Record<string, Val> = { 'workflow.run.id': s.runId };
  if (s.nodeId) attrs['workflow.step.id'] = s.nodeId;
  const put = (k: string, v: unknown) => v !== undefined && (attrs[k] = v as Val);
  let name = s.name;
  if (s.kind === 'model') {
    name = `chat ${a.model}`;
    put('gen_ai.operation.name', 'chat');
    put('gen_ai.provider.name', a.providerKind);
    put('gen_ai.request.model', a.model);
    put('gen_ai.usage.input_tokens', a.input);
    put('gen_ai.usage.output_tokens', a.output);
    put('gen_ai.usage.cache_read.input_tokens', a.cached);
    put('workflow.cost.usd', a.costUsd);
    put('workflow.model.purpose', a.purpose);
    put('workflow.model.effort', a.effort);
    put('workflow.model.first_token_ms', a.firstTokenMs);
  } else if (s.kind === 'tool') {
    name = `execute_tool ${s.name}`;
    put('gen_ai.operation.name', 'execute_tool');
    put('gen_ai.tool.name', s.name);
    put('workflow.tool.output_chars', a.outputChars);
    if (content) (put('gen_ai.tool.call.arguments', a.input), put('gen_ai.tool.call.result', a.output));
  } else if (s.kind === 'run') {
    name = `workflow ${s.name}`;
    put('workflow.name', s.name);
    put('workflow.id', a.workflowId);
    put('workflow.project.id', a.projectId);
    put('workflow.trigger', a.trigger);
    put('workflow.result', a.result);
    put('workflow.attempt', a.attempt);
  } else {
    name = `invoke_agent ${s.name}`;
    put('gen_ai.operation.name', 'invoke_agent');
    put('gen_ai.agent.name', s.name);
    put('gen_ai.request.model', a.model);
  }
  if (s.error) attrs['error.type'] = 'failed';
  return {
    traceId: traceId(s.runId), spanId: s.id, parent: s.parent, name, kind: s.kind === 'model' ? 3 : 1, start: s.started, end: s.ended!, attrs, failed: s.status === 'error', error: s.error,
    events: s.events.map((e) => ({ ts: e.ts, name: 'decision', attrs: { 'log.severity': e.level, message: e.text } })),
  };
}

const nanos = (ms: number) => BigInt(Math.round(ms)) * 1_000_000n;

export function otlpJson(service: string, spans: Otlp[]): string {
  const kv = (o: Record<string, Val>) => Object.entries(o).map(([key, v]) => ({ key, value: typeof v === 'string' ? { stringValue: v } : typeof v === 'boolean' ? { boolValue: v } : Number.isInteger(v) ? { intValue: String(v) } : { doubleValue: v } }));
  return JSON.stringify({
    resourceSpans: [{ resource: { attributes: kv({ 'service.name': service }) }, scopeSpans: [{ scope: { name: 'workflow-runs' }, spans: spans.map((s) => ({
      traceId: s.traceId, spanId: s.spanId, ...(s.parent ? { parentSpanId: s.parent } : {}), name: s.name, kind: s.kind, startTimeUnixNano: String(nanos(s.start)), endTimeUnixNano: String(nanos(s.end)),
      attributes: kv(s.attrs), events: s.events.map((e) => ({ timeUnixNano: String(nanos(e.ts)), name: e.name, attributes: kv(e.attrs) })), status: s.failed ? { code: 2, message: s.error || '' } : { code: 1 },
    })) }] }],
  });
}

/** The same as protobuf, which every OTLP receiver must read (opentelemetry/proto/trace/v1/trace.proto). */
export function otlpProto(service: string, spans: Otlp[]): Buffer {
  const varint = (n: bigint | number) => {
    let v = BigInt.asUintN(64, BigInt(n));
    const out: number[] = [];
    do {
      out.push(Number(v & 127n) | (v > 127n ? 128 : 0));
      v >>= 7n;
    } while (v);
    return Buffer.from(out);
  };
  const bytes = (f: number, b: Buffer) => Buffer.concat([varint((f << 3) | 2), varint(b.length), b]);
  const str = (f: number, s: string) => bytes(f, Buffer.from(s));
  const int = (f: number, n: bigint | number) => Buffer.concat([varint(f << 3), varint(n)]);
  const fixed = (f: number, n: bigint) => {
    const b = Buffer.alloc(8);
    b.writeBigUInt64LE(n);
    return Buffer.concat([varint((f << 3) | 1), b]);
  };
  const dbl = (f: number, n: number) => {
    const b = Buffer.alloc(8);
    b.writeDoubleLE(n);
    return Buffer.concat([varint((f << 3) | 1), b]);
  };
  const kv = (f: number, o: Record<string, Val>) => Buffer.concat(Object.entries(o).map(([k, v]) => bytes(f, Buffer.concat([str(1, k), bytes(2, typeof v === 'string' ? str(1, v) : typeof v === 'boolean' ? int(2, v ? 1 : 0) : Number.isInteger(v) ? int(3, v) : dbl(4, v))]))));
  const span = (s: Otlp) => Buffer.concat([
    bytes(1, Buffer.from(s.traceId, 'hex')), bytes(2, Buffer.from(s.spanId, 'hex')), ...(s.parent ? [bytes(4, Buffer.from(s.parent, 'hex'))] : []),
    str(5, s.name), int(6, s.kind), fixed(7, nanos(s.start)), fixed(8, nanos(s.end)), kv(9, s.attrs),
    ...s.events.map((e) => bytes(11, Buffer.concat([fixed(1, nanos(e.ts)), str(2, e.name), kv(3, e.attrs)]))),
    bytes(15, Buffer.concat([...(s.failed && s.error ? [str(2, s.error)] : []), int(3, s.failed ? 2 : 1)])),
  ]);
  return bytes(1, Buffer.concat([bytes(1, kv(1, { 'service.name': service })), bytes(2, Buffer.concat([bytes(1, str(1, 'workflow-runs')), ...spans.map((s) => bytes(2, span(s)))]))]));
}

async function post(s: Stored, spans: Otlp[]): Promise<void> {
  const service = s.service || 'neurosploit';
  const go = (type: string, body: Buffer | string) =>
    fetch(s.url!, { method: 'POST', headers: { ...headersOf(s), 'content-type': type }, body: body as any, redirect: 'error', signal: AbortSignal.timeout(15_000) }).catch((e) => {
      throw new Error(`Could not reach ${new URL(s.url!).host}: ${e?.cause?.code || e?.cause?.message || e?.message || e}`);
    });
  let r = await go('application/x-protobuf', otlpProto(service, spans));
  if (r.status === 415) r = await go('application/json', otlpJson(service, spans));
  if (r.ok) return;
  const hint = r.status === 401 || r.status === 403 ? '. Check the sign-in header' : r.status === 404 ? '. Check the path of the address' : '';
  throw new Error(`${new URL(s.url!).host} answered ${r.status}${hint}`);
}

/** One made-up span, to check the address and the sign-in. */
export async function testTelemetry(userId: string) {
  const s = stored(userId);
  if (!s.url) throw new Error('Set the address first');
  const at = Date.now();
  await post(s, [toOtlp({ id: 'a1b2c3d4e5f60718', parent: null, runId: `test-${at}`, kind: 'run', name: 'Connection test', nodeId: null, started: at - 1, ended: at, status: 'ok', attrs: { trigger: 'test' }, events: [] }, false)]);
  return s.url;
}

const BATCH = 200;
const retry = new Map<string, { at: number; wait: number }>();
/** Sends what is waiting. What cannot be delivered stays for a day, also across restarts. */
export async function exportSpans(): Promise<void> {
  for (const u of all("SELECT id FROM users WHERE json_extract(telemetry_json,'$.enabled')=1")) {
    if ((retry.get(u.id)?.at || 0) > Date.now()) continue;
    sqlRun('UPDATE spans SET sent=2 WHERE user_id=? AND sent=0 AND started<?', u.id, Date.now() - 86_400_000);
    for (;;) {
      const rows = all('SELECT * FROM spans WHERE user_id=? AND sent=0 AND ended IS NOT NULL ORDER BY ended LIMIT ?', u.id, BATCH);
      if (!rows.length) break;
      const s = stored(u.id);
      let error: string | undefined;
      try {
        await post(s, rows.map((r) => toOtlp(spanOf(r), !!s.content)));
        sqlRun(`UPDATE spans SET sent=1 WHERE sent=0 AND id IN (${rows.map(() => '?').join(',')})`, ...rows.map((r) => r.id));
        retry.delete(u.id);
      } catch (e: any) {
        error = String(e?.message || e).slice(0, 300);
        const wait = Math.min((retry.get(u.id)?.wait || 15_000) * 2, 600_000);
        retry.set(u.id, { at: Date.now() + wait, wait });
      }
      // The settings may have changed while the request was on its way.
      const nowSet = stored(u.id);
      if (nowSet.url === s.url) store(u.id, { ...nowSet, error, ...(error ? {} : { sentAt: Date.now() }) });
      if (error || rows.length < BATCH) break;
    }
  }
}

export function startTelemetry() {
  let busy = false;
  dropOldSpans();
  setInterval(() => dropOldSpans(), 6 * 3_600_000).unref();
  setInterval(() => {
    if (busy) return;
    busy = true;
    exportSpans().catch((e) => console.error('[telemetry]', e?.message || e)).finally(() => (busy = false));
  }, 5_000).unref();
}
