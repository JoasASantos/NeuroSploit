/**
 * Amazon Bedrock through the Converse API: one request format for every chat model it hosts (Claude, Nova,
 * Llama, Mistral, …). Plain HTTP: a Bedrock API key as a bearer token, or an IAM access key (Signature V4).
 */
import { createHash, createHmac } from 'node:crypto';
import { crc32 } from 'node:zlib';
import { recentImages } from '../tools/tool-images.ts';
import type { ChatMessage, ModelInfo, ProviderRecord, ToolCall } from '../types.ts';
import type { StreamOptions, StreamResult } from './llm.ts';

/** The provider's address: a region ("us-east-1"), or a full URL (a VPC endpoint). */
export function bedrockHosts(baseUrl: string): { region: string; runtime: string; control: string } {
  const b = baseUrl.trim().replace(/\/+$/, '');
  if (/^[a-z]{2}(-[a-z]+)+-\d+$/.test(b)) {
    const end = b.startsWith('cn-') ? 'amazonaws.com.cn' : 'amazonaws.com';
    return { region: b, runtime: `https://bedrock-runtime.${b}.${end}`, control: `https://bedrock.${b}.${end}` };
  }
  if (!/^https?:\/\//.test(b)) throw new Error(`"${b}" is not an AWS region. Use one such as us-east-1.`);
  const region = b.match(/\b[a-z]{2}(?:-[a-z]+)+-\d+\b/)?.[0] || 'us-east-1';
  return { region, runtime: b, control: b.replace('bedrock-runtime', 'bedrock') };
}

/** "us.anthropic.claude-sonnet-5-6" → "anthropic.claude-sonnet-5-6": the model behind a cross-region profile. */
export const bedrockBase = (id: string) => id.replace(/^.*\//, '').replace(/^(global|us-gov|us|eu|apac|jp|au|ca|sa|me|af|il|mx)\./, '');

// ---------------------------------------------------------------- signing and requests

const sha = (s: string) => createHash('sha256').update(s, 'utf8').digest('hex');
const mac = (k: string | Buffer, s: string) => createHmac('sha256', k).update(s, 'utf8').digest();
const enc = (s: string) => encodeURIComponent(s).replace(/[!'()*]/g, (c) => `%${c.charCodeAt(0).toString(16).toUpperCase()}`);

/** AWS Signature Version 4 for a request with a JSON body. Returns the headers to add. */
export function signV4(o: { method: string; url: string; body: string; region: string; service: string; keyId: string; secret: string; session?: string; date?: Date }): Record<string, string> {
  const u = new URL(o.url);
  const at = (o.date || new Date()).toISOString().replace(/[-:]|\.\d{3}/g, '');
  const day = at.slice(0, 8);
  const h: Record<string, string> = { host: u.host, 'x-amz-date': at, ...(o.session ? { 'x-amz-security-token': o.session } : {}) };
  const names = Object.keys(h).sort();
  const query = [...u.searchParams].map(([k, v]) => `${enc(k)}=${enc(v)}`).sort().join('&');
  // The path as sent is encoded once; what is signed is encoded once more.
  const path = u.pathname.split('/').map(enc).join('/');
  const canonical = [o.method, path, query, ...names.map((n) => `${n}:${h[n]}`), '', names.join(';'), sha(o.body)].join('\n');
  const scope = `${day}/${o.region}/${o.service}/aws4_request`;
  const key = mac(mac(mac(mac(`AWS4${o.secret}`, day), o.region), o.service), 'aws4_request');
  const sig = mac(key, ['AWS4-HMAC-SHA256', at, scope, sha(canonical)].join('\n')).toString('hex');
  const { host: _sentByFetch, ...send } = h;
  return { ...send, authorization: `AWS4-HMAC-SHA256 Credential=${o.keyId}/${scope}, SignedHeaders=${names.join(';')}, Signature=${sig}` };
}

/** What AWS says, in the words the rest of NeuroSploit uses to decide between waiting, another model, and asking the person. */
function explain(status: number, type: string, message: string, model?: string): string {
  const raw = `${type ? `${type}: ` : ''}${message || 'no details'}`;
  if (status === 401 || /IncompleteSignature/.test(type) || (status === 403 && /expired|UnrecognizedClient|InvalidSignature|security token|signature|api key|bearer token/i.test(raw)))
    return `Invalid API key: AWS refused the credential, or it expired (short-term Bedrock keys last up to 12 hours). ${status} ${raw}`;
  if (/on-demand throughput/i.test(message)) return `Model ${model} is not available on its own in this region: pick its cross-region version (the same name starting with us., eu. or global.). ${status} ${raw}`;
  if (status === 403 && model) return `No access to model ${model} with this AWS account or key. Turn it on in the Bedrock console, and allow bedrock:InvokeModelWithResponseStream. ${status} ${raw}`;
  if (status === 404 && model) return `Model ${model} not found in this region. ${status} ${raw}`;
  if (/throttl|too many (requests|tokens)/i.test(raw)) return `Rate limit reached on Amazon Bedrock. ${status} ${raw}`;
  return `${status} ${raw}`;
}

const pause = (ms: number, signal?: AbortSignal) => new Promise<void>((resolve, reject) => {
  if (signal?.aborted) return reject(signal.reason);
  const stop = () => { clearTimeout(t); reject(signal!.reason); };
  const t = setTimeout(() => { signal?.removeEventListener('abort', stop); resolve(); }, ms);
  signal?.addEventListener('abort', stop, { once: true });
});

/** Waits between tries when AWS is briefly out of capacity (its own SDKs do the same). */
export const RETRY_WAITS = [1000, 3000, 8000];

async function call(p: ProviderRecord, method: 'GET' | 'POST', url: string, body: unknown, model?: string, signal?: AbortSignal): Promise<Response> {
  const { region } = bedrockHosts(p.baseUrl);
  const text = body === undefined ? '' : JSON.stringify(body);
  const iam = p.apiKey.trim().match(/^((?:AKIA|ASIA)[A-Z0-9]{12,}):([^:\s]+)(?::(\S+))?$/);
  for (let i = 0; ; i++) {
    const auth = iam ? signV4({ method, url, body: text, region, service: 'bedrock', keyId: iam[1], secret: iam[2], session: iam[3] }) : { authorization: `Bearer ${p.apiKey.trim()}` };
    const res = await fetch(url, { method, headers: { ...p.headers, ...(text ? { 'content-type': 'application/json' } : {}), ...auth }, body: text || undefined, signal });
    if (res.ok) return res;
    const t = await res.text().catch(() => '');
    let j: any = {};
    try { j = JSON.parse(t); } catch { /* not JSON */ }
    const type = (res.headers.get('x-amzn-errortype') || j.__type || '').split(':')[0].replace(/^.*#/, '');
    const msg = String(j.message || j.Message || t.slice(0, 400));
    if (i < RETRY_WAITS.length && [429, 503].includes(res.status) && !/per day/i.test(msg)) { await pause(RETRY_WAITS[i], signal); continue; }
    throw new Error(explain(res.status, type, msg, model));
  }
}

// ---------------------------------------------------------------- models

export async function bedrockModels(p: ProviderRecord): Promise<ModelInfo[]> {
  const { control } = bedrockHosts(p.baseUrl);
  const signal = AbortSignal.timeout(30_000);
  const profiles = async () => {
    const out: any[] = [];
    let next = '';
    do {
      const j: any = await (await call(p, 'GET', `${control}/inference-profiles?maxResults=1000&type=SYSTEM_DEFINED${next ? `&nextToken=${enc(next)}` : ''}`, undefined, undefined, signal)).json();
      out.push(...(j.inferenceProfileSummaries || []));
      next = j.nextToken || '';
    } while (next && out.length < 5000);
    return out;
  };
  const base = async () => (await (await call(p, 'GET', `${control}/foundation-models?byOutputModality=TEXT`, undefined, undefined, signal)).json() as any).modelSummaries || [];
  const [pr, fm] = await Promise.allSettled([profiles(), base()]);
  if (pr.status === 'rejected' && fm.status === 'rejected') throw fm.reason;
  // Chat models still in service. A key may be allowed to read only one of the two lists.
  const chat = fm.status === 'fulfilled' ? new Map<string, any>(fm.value.filter((m: any) => m.responseStreamingSupported !== false && m.modelLifecycle?.status !== 'LEGACY').map((m: any) => [m.modelId, m])) : null;
  const out: ModelInfo[] = [];
  if (pr.status === 'fulfilled')
    for (const x of pr.value)
      if (!chat || (x.models || []).some((m: any) => chat.has(String(m.modelArn).split('/').pop()!))) out.push({ id: x.inferenceProfileId, name: x.inferenceProfileName || x.inferenceProfileId });
  for (const m of chat?.values() || []) if ((m.inferenceTypesSupported || []).includes('ON_DEMAND')) out.push({ id: m.modelId, name: `${m.providerName || ''} ${m.modelName || m.modelId}`.trim() });
  // The first one becomes the default of a new account: a capable, current model, not the first of the alphabet.
  const rank = (id: string) => [/claude-sonnet/, /claude-opus/, /claude/, /nova/].findIndex((r) => r.test(id)) + 1 || 9;
  return out.sort((a, b) => rank(a.id) - rank(b.id) || bedrockBase(b.id).localeCompare(bedrockBase(a.id), 'en', { numeric: true }) || a.id.localeCompare(b.id));
}

// ---------------------------------------------------------------- messages

const seesImages = (model: string) => /claude|nova/i.test(model);
/** Reasoning blocks are signed by the model that wrote them, so a turn is replayed as it was only to that model. */
interface Raw { bedrock: string; blocks: any[] }
const toolId = (s: string) => s.replace(/[^a-zA-Z0-9_.:-]/g, '_').slice(0, 64) || 'call';
const words = (s: string) => (s.trim() ? s : '...');

export function toConverse(all: ChatMessage[], model: string, tools: boolean): { role: 'user' | 'assistant'; content: any[] }[] {
  const out: { role: 'user' | 'assistant'; content: any[] }[] = [];
  for (const m of recentImages(all)) {
    const content: any[] = [];
    const raw = m.raw as Raw | undefined;
    if (m.role === 'tool') {
      const pics = seesImages(model) ? (m.images || []).map((i) => ({ image: { format: i.mime.replace(/^image\//, '').replace('jpg', 'jpeg'), source: { bytes: i.data } } })) : [];
      // Without tools in the request, Bedrock refuses tool blocks: the same exchange goes as text.
      if (tools) content.push({ toolResult: { toolUseId: toolId(m.toolCallId || ''), content: [{ text: words(m.content) }, ...pics] } });
      else content.push({ text: `Result of ${m.toolName || 'the tool'}:\n${words(m.content)}` }, ...pics);
    } else if (m.role === 'assistant') {
      if (tools && raw?.bedrock === model && raw.blocks.length) content.push(...raw.blocks);
      else {
        if (m.content.trim() || !m.toolCalls?.length) content.push({ text: words(m.content) });
        for (const c of m.toolCalls || []) content.push(tools ? { toolUse: { toolUseId: toolId(c.id), name: c.name, input: c.args } } : { text: `Called ${c.name} with ${JSON.stringify(c.args)}` });
      }
    } else content.push({ text: words(m.content) });
    const role = m.role === 'assistant' ? 'assistant' : 'user';
    // Turns have to alternate: all results of one turn, and what the person adds, are one message.
    const last = out.at(-1);
    if (last?.role === role) last.content.push(...content);
    else out.push({ role, content });
  }
  if (out[0]?.role === 'assistant') out.unshift({ role: 'user', content: [{ text: '...' }] });
  return out;
}

// ---------------------------------------------------------------- the event stream

/** AWS's binary framing: length, headers, payload, checksum. */
export async function* awsEvents(body: AsyncIterable<Uint8Array>): AsyncGenerator<{ headers: Record<string, string>; data: any }> {
  let buf = Buffer.alloc(0);
  for await (const chunk of body) {
    buf = Buffer.concat([buf, chunk]);
    while (buf.length >= 12) {
      const total = buf.readUInt32BE(0);
      if (total < 16 || total > 32 * 1024 * 1024) throw new Error('Amazon Bedrock sent a reply that could not be read. Retry the request.');
      if (buf.length < total) break;
      const msg = buf.subarray(0, total);
      if (crc32(msg.subarray(0, total - 4)) !== msg.readUInt32BE(total - 4)) throw new Error('The reply from Amazon Bedrock arrived damaged. Retry the request.');
      const end = 12 + msg.readUInt32BE(4);
      const headers: Record<string, string> = {};
      for (let i = 12; i < end; ) {
        const n = msg[i];
        const name = msg.toString('utf8', i + 1, i + 1 + n);
        const type = msg[i + 1 + n];
        i += 2 + n;
        const text = type === 6 || type === 7;
        const size = text ? msg.readUInt16BE(i) : [0, 0, 1, 2, 4, 8, 0, 0, 8, 16][type] ?? 0;
        if (text) i += 2;
        if (type === 7) headers[name] = msg.toString('utf8', i, i + size);
        i += size;
      }
      const text = msg.toString('utf8', end, total - 4);
      yield { headers, data: text ? JSON.parse(text) : {} };
      buf = buf.subarray(total);
    }
  }
  if (buf.length) throw new Error('The reply from Amazon Bedrock was cut off. Retry the request.');
}

function args(s: string): Record<string, any> {
  if (!s) return {};
  try {
    const v = JSON.parse(s);
    return v && typeof v === 'object' && !Array.isArray(v) ? v : { __invalid_json: s };
  } catch {
    return { __invalid_json: s };
  }
}

/** What each model turned out not to take, so it is asked once. */
const refuses = new Map<string, Set<'cache' | 'effort' | 'temperature' | 'system' | 'streamTools'>>();

export async function bedrockStream(p: ProviderRecord, o: StreamOptions, effort: boolean): Promise<StreamResult> {
  const { runtime } = bedrockHosts(p.baseUrl);
  const tools = o.tools || [];
  const no = refuses.get(o.model) || new Set();
  refuses.set(o.model, no);
  const claude = /claude/i.test(o.model);
  const build = () => {
    const messages = toConverse(o.messages, o.model, tools.length > 0);
    // What an agent with tools already sent is read from the cache instead of paid for again.
    if (claude && tools.length && !no.has('cache')) messages.at(-1)?.content.push({ cachePoint: { type: 'default' } });
    if (o.system && no.has('system')) messages[0]?.content.unshift({ text: `Instructions:\n${o.system}` });
    // Current Claude models refuse sampling parameters.
    const inferenceConfig = { ...(o.maxTokens ? { maxTokens: o.maxTokens } : {}), ...(o.temperature !== undefined && !claude && !no.has('temperature') ? { temperature: o.temperature } : {}) };
    return {
      messages,
      ...(o.system && !no.has('system') ? { system: [{ text: o.system }] } : {}),
      ...(Object.keys(inferenceConfig).length ? { inferenceConfig } : {}),
      ...(tools.length ? { toolConfig: { tools: tools.map((t) => ({ toolSpec: { name: t.name, description: t.description || t.name, inputSchema: { json: t.parameters } } })) } } : {}),
      ...(effort && o.effort && !no.has('effort') ? { outputConfig: { effort: o.effort } } : {}),
    };
  };
  let res: Response;
  let whole = false;
  for (;;) {
    whole = tools.length > 0 && no.has('streamTools');
    try {
      res = await call(p, 'POST', `${runtime}/model/${enc(o.model)}/${whole ? 'converse' : 'converse-stream'}`, build(), o.model, o.signal);
      break;
    } catch (e: any) {
      // Models differ in what they take: go on without the part this one refused.
      const m = String(e?.message || e);
      const drop = !/^400 /.test(m) ? null
        : /cache_?-?(point|control)|caching/i.test(m) && claude && tools.length ? 'cache'
        : /effort|outputConfig|output_config/i.test(m) && effort && o.effort ? 'effort'
        : /temperature/i.test(m) && o.temperature !== undefined ? 'temperature'
        : /system (prompt|message|instruction)/i.test(m) && o.system ? 'system'
        : /tool.{0,40}stream|stream.{0,40}tool/i.test(m) && tools.length ? 'streamTools' : null;
      if (!drop || no.has(drop)) throw e;
      no.add(drop);
    }
  }

  const blocks = new Map<number, any>();
  let stop = '';
  let usage: any = null;
  if (whole) {
    const j: any = await res.json();
    (j.output?.message?.content || []).forEach((b: any, i: number) => blocks.set(i, b.toolUse ? { toolUse: b.toolUse } : b));
    for (const b of blocks.values()) if (b.text) o.onDelta?.(b.text);
    stop = j.stopReason;
    usage = j.usage;
  } else {
    const inputs = new Map<number, string>();
    for await (const { headers, data } of awsEvents(res.body as any)) {
      const failed = headers[':exception-type'] || headers[':error-code'];
      if (failed) throw new Error(explain(/throttl/i.test(failed) ? 429 : /validation/i.test(failed) ? 400 : 500, failed, data.message || headers[':error-message'], o.model));
      const i = data.contentBlockIndex ?? 0;
      switch (headers[':event-type']) {
        case 'contentBlockStart':
          if (data.start?.toolUse) blocks.set(i, { toolUse: { toolUseId: data.start.toolUse.toolUseId, name: data.start.toolUse.name, input: {} } });
          break;
        case 'contentBlockDelta': {
          const d = data.delta || {};
          if (typeof d.text === 'string') {
            const b = blocks.get(i) || { text: '' };
            b.text += d.text;
            blocks.set(i, b);
            if (d.text) o.onDelta?.(d.text);
          } else if (d.toolUse) inputs.set(i, (inputs.get(i) || '') + (d.toolUse.input || ''));
          else if (d.reasoningContent) {
            const r = d.reasoningContent;
            const b = blocks.get(i) || { reasoningContent: r.redactedContent ? { redactedContent: '' } : { reasoningText: { text: '' } } };
            if (r.redactedContent) b.reasoningContent.redactedContent += r.redactedContent;
            else if (r.signature) b.reasoningContent.reasoningText.signature = r.signature;
            else b.reasoningContent.reasoningText.text += r.text || '';
            blocks.set(i, b);
          }
          break;
        }
        case 'messageStop':
          stop = data.stopReason;
          break;
        case 'metadata':
          usage = data.usage;
      }
    }
    if (!stop) throw new Error('The reply from Amazon Bedrock was cut off. Retry the request.');
    for (const [i, s] of inputs) if (blocks.get(i)?.toolUse) blocks.get(i).toolUse.input = args(s);
  }

  if (stop === 'guardrail_intervened' || stop === 'content_filtered') throw new Error(`The model declined this request (${stop === 'content_filtered' ? 'content filter' : 'a guardrail of your AWS account'}).`);
  if (stop.startsWith('malformed')) throw new Error(`The model wrote a reply that could not be read (${stop}). Retry the request.`);
  if (stop === 'model_context_window_exceeded') throw new Error('The conversation is longer than this model can read.');
  const list = [...blocks.entries()].sort((a, b) => a[0] - b[0]).map((x) => x[1]).filter((b) => b.text === undefined || b.text.trim());
  const toolCalls: ToolCall[] = list.filter((b) => b.toolUse).map((b) => ({ id: b.toolUse.toolUseId, name: b.toolUse.name, args: b.toolUse.input || {} }));
  if (toolCalls.length && stop === 'max_tokens') throw new Error('Tool input truncated at max_tokens.');
  const text = list.map((b) => b.text || '').join('');
  const cached = usage?.cacheReadInputTokens || 0;
  return {
    text,
    toolCalls,
    usage: { input: (usage?.inputTokens || 0) + cached + (usage?.cacheWriteInputTokens || 0), output: usage?.outputTokens || 0, ...(cached ? { cached } : {}), ...(usage?.cacheWriteInputTokens ? { written: usage.cacheWriteInputTokens } : {}) },
    raw: { bedrock: o.model, blocks: list } satisfies Raw,
    stopReason: stop,
  };
}
