#!/usr/bin/env node
/**
 * An MCP server for one HTTP API, over stdio. Needs Node.js 18 or later and nothing else.
 *
 * Only the line that starts with "const API" was made from the API's description: it is data, not code.
 * Settings come from environment variables:
 *   API_BASE_URL   where the API is, if not the address in the description
 *   and the sign-in variables listed in README.md
 */
import { createInterface } from 'node:readline';

const API = null; /* filled in when this file is made */

const MAX_ANSWER = 100_000;
const TIMEOUT_MS = 60_000;
const base = (process.env.API_BASE_URL || API.baseUrl || '').replace(/\/+$/, '');
const secrets = API.auth.flatMap((a) => a.env).map((k) => process.env[k]).filter((v) => v && v.length > 5);
const hide = (s) => secrets.reduce((t, v) => t.split(v).join('••••'), String(s));

/** The first way of signing in whose variables are all set. */
function signIn(op, headers, query) {
  if (!op.auth.length) return;
  const ready = op.auth.find((ids) => ids.every((id) => API.auth.find((a) => a.id === id).env.every((k) => process.env[k])));
  if (!ready) {
    const need = op.auth.map((ids) => ids.flatMap((id) => API.auth.find((a) => a.id === id).env).join(' and ')).join(', or ');
    throw new Error(`This tool needs a sign-in. Set ${need} in the environment of this MCP server.`);
  }
  for (const id of ready) {
    const a = API.auth.find((x) => x.id === id);
    const [one, two] = a.env.map((k) => process.env[k]);
    if (a.type === 'basic') headers.set('Authorization', `Basic ${Buffer.from(`${one}:${two}`).toString('base64')}`);
    else if (a.type === 'bearer') headers.set('Authorization', `Bearer ${one}`);
    else if (a.in === 'query') query.push([a.name, one]);
    else if (a.in === 'cookie') headers.append('Cookie', `${a.name}=${encodeURIComponent(one)}`);
    else headers.set(a.name, one);
  }
}

const text = (v) => (v !== null && typeof v === 'object' ? JSON.stringify(v) : String(v));

/** Nested data as "a[b][0]=c". */
const nested = (name, v) => (v === null || v === undefined ? [] : typeof v === 'object' ? Object.entries(v).flatMap(([k, x]) => nested(`${name}[${k}]`, x)) : [[name, String(v)]]);

function queryOf(p, v) {
  if (p.deep) return nested(p.name, v);
  if (Array.isArray(v)) return p.explode ? v.map((x) => [p.name, text(x)]) : [[p.name, v.map(text).join(p.separator || ',')]];
  if (v !== null && typeof v === 'object') return Object.entries(v).map(([k, x]) => [k, text(x)]);
  return [[p.name, text(v)]];
}

async function call(op, args) {
  if (!base) throw new Error('Set API_BASE_URL in the environment of this MCP server: the description of the API has no address.');
  const missing = [...op.params.filter((p) => p.required).map((p) => p.arg), ...(op.body?.required ? ['body'] : [])].filter((k) => args[k] === undefined || args[k] === null);
  if (missing.length) throw new Error(`Missing: ${missing.join(', ')}`);
  const headers = new Headers({ Accept: 'application/json, text/*;q=0.9, */*;q=0.5' });
  const query = [];
  let path = op.path;
  for (const p of op.params) {
    const v = args[p.arg];
    if (v === undefined || v === null) continue;
    if (p.in === 'path') {
      const s = Array.isArray(v) ? v.map(text).join(',') : text(v);
      // "." and ".." would point at another address of the API.
      if (!s || /^\.{1,2}$/.test(s)) throw new Error(`"${s}" cannot be used for ${p.arg}`);
      path = path.split(`{${p.name}}`).join(encodeURIComponent(s));
    } else if (p.in === 'query') query.push(...queryOf(p, v));
    else if (p.in === 'header') headers.set(p.name, Array.isArray(v) ? v.map(text).join(',') : text(v));
  }
  signIn(op, headers, query);
  let body;
  if (op.body && args.body !== undefined && args.body !== null) {
    if (op.body.type === 'application/x-www-form-urlencoded') body = new URLSearchParams(Object.entries(args.body).flatMap(([k, v]) => (op.body.deep?.includes(k) ? nested(k, v) : Array.isArray(v) ? v.map((x) => [k, text(x)]) : [[k, text(v)]]))).toString();
    else body = /json/.test(op.body.type) ? JSON.stringify(args.body) : text(args.body);
    headers.set('Content-Type', op.body.type);
  }
  const url = new URL(base + path);
  for (const [k, v] of query) url.searchParams.append(k, v);
  let res;
  let at = url;
  for (let hop = 0; ; hop++) {
    res = await fetch(at, { method: op.method, headers, body, redirect: 'manual', signal: AbortSignal.timeout(TIMEOUT_MS) });
    const to = res.status >= 300 && res.status < 400 && res.headers.get('location');
    if (!to) break;
    const next = new URL(to, at);
    // The sign-in is only for this API: it is never taken to another address.
    if (next.origin !== at.origin || !['GET', 'HEAD'].includes(op.method) || hop >= 4) return { text: `HTTP ${res.status}: the API points to ${next.origin}${next.pathname}. It was not followed.`, failed: true };
    at = next;
  }
  const type = res.headers.get('content-type') || '';
  let out;
  if (!type || /json|text|xml|javascript|csv|yaml|html/i.test(type)) out = await res.text();
  else out = `[${type}, ${(await res.arrayBuffer()).byteLength} bytes: not text, so it is not shown]`;
  if (out.length > MAX_ANSWER) out = `${out.slice(0, MAX_ANSWER)}\n[Cut: the answer has ${out.length} characters. Ask for less, for example with a filter or a page size.]`;
  if (!res.ok) return { text: `HTTP ${res.status} ${res.statusText}\n${out}`, failed: true };
  return { text: out || `HTTP ${res.status}, with no content`, failed: false };
}

const tools = API.operations.map((op) => ({
  name: op.name,
  description: op.description,
  inputSchema: {
    type: 'object',
    properties: Object.fromEntries([...op.params.map((p) => [p.arg, { ...p.schema, ...(p.description ? { description: p.description } : {}) }]), ...(op.body ? [['body', op.body.schema]] : [])]),
    required: [...op.params.filter((p) => p.required).map((p) => p.arg), ...(op.body?.required ? ['body'] : [])],
  },
  annotations: { readOnlyHint: ['GET', 'HEAD'].includes(op.method), destructiveHint: op.method === 'DELETE', openWorldHint: true },
}));

const VERSIONS = ['2025-06-18', '2025-03-26', '2024-11-05'];
async function answer(m) {
  switch (m.method) {
    case 'initialize':
      return { protocolVersion: VERSIONS.includes(m.params?.protocolVersion) ? m.params.protocolVersion : VERSIONS[0], capabilities: { tools: {} }, serverInfo: { name: API.title, version: API.version } };
    case 'ping':
      return {};
    case 'tools/list':
      return { tools };
    case 'tools/call': {
      const op = API.operations.find((o) => o.name === m.params?.name);
      if (!op) throw Object.assign(new Error(`Unknown tool: ${m.params?.name}`), { code: -32602 });
      try {
        const r = await call(op, m.params.arguments || {});
        return { content: [{ type: 'text', text: hide(r.text) }], ...(r.failed ? { isError: true } : {}) };
      } catch (e) {
        const why = e?.name === 'TimeoutError' ? `No answer within ${TIMEOUT_MS / 1000} seconds` : e?.cause?.code ? `Could not reach the API: ${e.cause.code}` : e?.message || e;
        return { content: [{ type: 'text', text: hide(why) }], isError: true };
      }
    }
    default:
      throw Object.assign(new Error(`Unknown method: ${m.method}`), { code: -32601 });
  }
}

const send = (o) => process.stdout.write(`${JSON.stringify({ jsonrpc: '2.0', ...o })}\n`);
createInterface({ input: process.stdin }).on('line', async (line) => {
  if (!line.trim()) return;
  let m;
  try {
    m = JSON.parse(line);
  } catch {
    return send({ id: null, error: { code: -32700, message: 'Not valid JSON' } });
  }
  if (m.id === undefined || !m.method) return; // a notification or an answer: nothing to say
  try {
    send({ id: m.id, result: await answer(m) });
  } catch (e) {
    send({ id: m.id, error: { code: e.code || -32603, message: hide(e.message) } });
  }
});
