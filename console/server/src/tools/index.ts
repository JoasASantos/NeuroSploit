import { browserConnected } from '../browser-bridge.ts';
import dns from 'node:dns/promises';
import fs from 'node:fs';
import net from 'node:net';
import path from 'node:path';
import tls from 'node:tls';
import { ARTIFACT_DIR, registerArtifact } from '../engine/artifacts.ts';
import type { ToolDef } from '../types.ts';

export interface ToolRunOpts {
  /** Let tools reach loopback, private and link-local addresses (off by default). */
  allowPrivate?: boolean;
  userId?: string;
  runId?: string;
  /**
   * The engagement this run belongs to.
   *
   * Offensive tools refuse to file anything without one — unless the operator has turned the
   * requirement off, in which case the run gets an implicit engagement so the work is still
   * recorded. See engagementOf in tools/offensive.ts.
   */
  engagementId?: string;
  /** Long-running tools stream progress lines here (shown in the run log). */
  onLog?: (line: string) => void;
}

export interface ToolImpl {
  def: ToolDef;
  category: 'web' | 'security' | 'data' | 'host' | 'mcp';
  label: string;
  run: (args: Record<string, any>, signal?: AbortSignal, opts?: ToolRunOpts) => Promise<unknown>;
  /** Its output comes from outside (web, third-party servers): labelled as data for the model. */
  untrusted?: boolean;
  /** MCP tools: the server they belong to. */
  server?: { readOnly?: boolean; id: string; slug: string; name: string; tool: string };
}

const MAX_OUT = 12000;
const UA = 'Mozilla/5.0 (compatible; NeuroSploitAgent/1.0)';

/** How much of a response body goes back to the agent. The rest is on disk. */
const BODY_SHOWN = 6000;

/**
 * Keep a response body that was too big to return, as a file of the run.
 *
 * A source map is the case this is for. It arrives as one line of several megabytes, the agent sees
 * the first six thousand characters of it, and the rest — every original file name, every path, often
 * the sources themselves — is thrown away at the end of the call. The agent then either gives up or
 * fetches it again with Range headers to page through it, which costs the target bandwidth and the
 * operator tokens to rebuild something we already had in memory.
 *
 * Best effort: a response that cannot be written is a response the agent still got the start of.
 */
function keepBody(url: string, body: string, opts: { userId?: string; runId?: string } | undefined): string | null {
  if (!opts?.userId || !opts.runId) return null;
  try {
    const dir = path.join(ARTIFACT_DIR, opts.runId, 'responses');
    fs.mkdirSync(dir, { recursive: true });
    const base = (path.basename(new URL(url).pathname) || new URL(url).hostname).replace(/[^\w.-]+/g, '-').slice(0, 80) || 'response';
    let file = path.join(dir, base);
    for (let i = 2; fs.existsSync(file); i++) file = path.join(dir, base.replace(/(\.[^.]+)?$/, `-${i}$1`));
    fs.writeFileSync(file, body);
    registerArtifact({ userId: opts.userId, runId: opts.runId, file, name: `responses/${path.basename(file)}`, source: 'response', keep: true });
    return `responses/${path.basename(file)}`;
  } catch {
    return null;
  }
}

export function stringifyResult(v: unknown): string {
  const s = typeof v === 'string' ? v : JSON.stringify(v, null, 2);
  return s.length > MAX_OUT ? s.slice(0, MAX_OUT) + `\n…[truncated ${s.length - MAX_OUT} chars]` : s;
}

export function htmlToText(html: string): string {
  return html
    .replace(/<script[\s\S]*?<\/script>/gi, ' ')
    .replace(/<style[\s\S]*?<\/style>/gi, ' ')
    .replace(/<(br|\/p|\/div|\/h\d|\/li|\/tr)>/gi, '\n')
    .replace(/<[^>]+>/g, ' ')
    .replace(/&nbsp;/g, ' ')
    .replace(/&amp;/g, '&')
    .replace(/&lt;/g, '<')
    .replace(/&gt;/g, '>')
    .replace(/&#39;|&apos;/g, "'")
    .replace(/&quot;/g, '"')
    .replace(/[ \t]+/g, ' ')
    .replace(/\n\s*\n+/g, '\n\n')
    .trim();
}

const normHost = (h: string) => String(h || '').trim().replace(/^https?:\/\//, '').split('/')[0].split(':')[0];
// ---------------------------------------------------------------- network guard
// Agents read untrusted text (web pages, files), which can try to steer them at internal services
// (SSRF). Unless the user allows it, tools only reach public addresses, checked again on every redirect.

const v4ToInt = (ip: string) => ip.split('.').reduce((n, o) => (n << 8) + Number(o), 0) >>> 0;
const V4_BLOCKED: [string, number][] = [
  ['0.0.0.0', 8], ['10.0.0.0', 8], ['100.64.0.0', 10], ['127.0.0.0', 8], ['169.254.0.0', 16], ['172.16.0.0', 12],
  ['192.0.0.0', 24], ['192.168.0.0', 16], ['198.18.0.0', 15], ['224.0.0.0', 4], ['240.0.0.0', 4],
];
export function isPrivateAddress(ip: string): boolean {
  const addr = ip.replace(/^\[|\]$/g, '').toLowerCase();
  const mapped = addr.match(/^::ffff:(\d+\.\d+\.\d+\.\d+)$/);
  if (mapped) return isPrivateAddress(mapped[1]);
  if (net.isIPv4(addr)) {
    const n = v4ToInt(addr);
    return V4_BLOCKED.some(([base, bits]) => (n >>> (32 - bits)) === (v4ToInt(base) >>> (32 - bits)));
  }
  if (net.isIPv6(addr)) return addr === '::' || addr === '::1' || /^f[cd]/.test(addr) || /^fe[89ab]/.test(addr) || addr.startsWith('ff');
  return false;
}

/** Throw unless every address `host` resolves to is public (or private access is allowed). */
export async function assertReachable(host: string, opts?: ToolRunOpts) {
  if (opts?.allowPrivate) return;
  const h = host.replace(/^\[|\]$/g, '');
  if (!h) throw new Error('No host given');
  if (/^localhost$|\.localhost$|\.local$|\.internal$/i.test(h)) throw new Error(`Blocked: ${h} is a local/internal name. Allow private networks in Settings to reach it.`);
  const addrs = net.isIP(h) ? [h] : (await dns.lookup(h, { all: true })).map((a) => a.address);
  const bad = addrs.find(isPrivateAddress);
  if (bad) throw new Error(`Blocked: ${h} resolves to a private/internal address (${bad}). Allow private networks in Settings to reach it.`);
}

/** fetch() that re-checks the destination on every redirect hop. */
export async function guardedFetch(url: string, init: RequestInit, opts?: ToolRunOpts, follow = true): Promise<Response> {
  let current = url;
  for (let hop = 0; hop < 6; hop++) {
    await assertReachable(new URL(current).hostname, opts);
    const res = await fetch(current, { ...init, redirect: 'manual' });
    const loc = res.headers.get('location');
    if (!follow || res.status < 300 || res.status >= 400 || !loc) return res;
    await res.body?.cancel();
    current = new URL(loc, current).toString();
  }
  throw new Error('Too many redirects');
}

const normUrl = (u: string) => (/^https?:\/\//i.test(String(u).trim()) ? String(u).trim() : `https://${String(u).trim()}`);

function timeoutSignal(ms: number, outer?: AbortSignal) {
  return outer ? AbortSignal.any([outer, AbortSignal.timeout(ms)]) : AbortSignal.timeout(ms);
}

function parsePorts(spec: string | number[] | undefined): number[] {
  const src = Array.isArray(spec) ? spec.join(',') : String(spec || '21,22,25,53,80,110,143,443,445,3306,3389,5432,6379,8080,8443');
  const set = new Set<number>();
  for (const part of src.split(',')) {
    const [a, b] = part.trim().split('-').map(Number);
    if (!Number.isFinite(a)) continue;
    const end = Number.isFinite(b) ? b : a;
    for (let p = a; p <= end && set.size < 1024; p++) if (p > 0 && p < 65536) set.add(p);
  }
  return [...set];
}

function probe(host: string, port: number, ms: number): Promise<{ port: number; open: boolean; banner?: string }> {
  return new Promise((resolve) => {
    const sock = net.connect({ host, port });
    let banner = '';
    let settled = false;
    const done = (open: boolean) => {
      if (settled) return;
      settled = true;
      sock.destroy();
      resolve({ port, open, ...(banner ? { banner: banner.slice(0, 120).trim() } : {}) });
    };
    sock.setTimeout(ms, () => done(false));
    sock.on('connect', () => setTimeout(() => done(true), 350)); // wait briefly for a banner
    sock.on('data', (d) => {
      banner += d.toString('utf8');
      done(true);
    });
    sock.on('error', () => done(false));
  });
}

const SERVICES: Record<number, string> = {
  21: 'ftp', 22: 'ssh', 23: 'telnet', 25: 'smtp', 53: 'dns', 80: 'http', 110: 'pop3', 143: 'imap', 443: 'https', 445: 'smb',
  587: 'submission', 993: 'imaps', 1433: 'mssql', 3306: 'mysql', 3389: 'rdp', 5432: 'postgres', 5900: 'vnc', 6379: 'redis',
  8080: 'http-alt', 8443: 'https-alt', 9200: 'elasticsearch', 27017: 'mongodb',
};

const SEC_HEADERS: { name: string; weight: number; tip: string }[] = [
  { name: 'strict-transport-security', weight: 20, tip: 'Enforce HTTPS with HSTS' },
  { name: 'content-security-policy', weight: 25, tip: 'Restrict script/style sources' },
  { name: 'x-content-type-options', weight: 10, tip: 'Set to nosniff' },
  { name: 'x-frame-options', weight: 10, tip: 'Prevent clickjacking (or CSP frame-ancestors)' },
  { name: 'referrer-policy', weight: 10, tip: 'Limit referrer leakage' },
  { name: 'permissions-policy', weight: 10, tip: 'Disable unused browser features' },
  { name: 'cross-origin-opener-policy', weight: 5, tip: 'Isolate browsing context' },
  { name: 'cross-origin-resource-policy', weight: 5, tip: 'Control cross-origin loads' },
  { name: 'cross-origin-embedder-policy', weight: 5, tip: 'Required for cross-origin isolation' },
];

export const TOOLS: ToolImpl[] = [
  {
    label: 'Web fetch',
    category: 'web',
    untrusted: true,
    def: {
      name: 'web_fetch',
      description: 'Fetch a web page and return its readable text content (HTML stripped). Use to read websites, docs, changelogs.',
      parameters: {
        type: 'object',
        properties: { url: { type: 'string', description: 'Absolute URL' }, max_chars: { type: 'number', description: 'Max characters (default 8000)' } },
        required: ['url'],
      },
    },
    async run(a, signal, opts) {
      const res = await guardedFetch(normUrl(a.url), { headers: { 'user-agent': UA }, signal: timeoutSignal(20000, signal) }, opts);
      const ct = res.headers.get('content-type') || '';
      const body = await res.text();
      const text = ct.includes('html') ? htmlToText(body) : body;
      const title = body.match(/<title[^>]*>([^<]*)<\/title>/i)?.[1]?.trim();
      const blocked = [401, 403, 406, 429, 503].includes(res.status) || (text.length < 1500 && /captcha|cloudflare|enable javascript|are you (a )?human|access denied|just a moment/i.test(`${title} ${text}`));
      return {
        url: res.url, status: res.status, title, content: text.slice(0, Number(a.max_chars) || 8000),
        ...(blocked && opts?.userId && browserConnected(opts.userId) ? { hint: "This site does not answer automated requests. If you have browser_control, open this address with it: it is the person's real browser." } : {}),
      };
    },
  },
  {
    label: 'HTTP request',
    category: 'web',
    untrusted: true,
    def: {
      name: 'http_request',
      description:
        'Perform an HTTP request and return status, headers and body. Supports any method, custom headers and a body. ' +
        `A body over ${BODY_SHOWN} characters is cut short in the answer and the whole of it is kept as a file of the run, named in savedTo — so fetching a source map or a large response once is enough.`,
      parameters: {
        type: 'object',
        properties: {
          url: { type: 'string' },
          method: { type: 'string', description: 'GET, POST, PUT, PATCH, DELETE, HEAD, OPTIONS' },
          headers: { type: 'object', description: 'Request headers' },
          body: { type: 'string', description: 'Raw request body' },
        },
        required: ['url'],
      },
    },
    async run(a, signal, opts) {
      const method = String(a.method || 'GET').toUpperCase();
      const started = Date.now();
      const res = await guardedFetch(
        normUrl(a.url),
        {
          method,
          headers: { 'user-agent': UA, ...(a.headers && typeof a.headers === 'object' ? a.headers : {}) },
          body: ['GET', 'HEAD'].includes(method) ? undefined : a.body,
          signal: timeoutSignal(20000, signal),
        },
        opts,
        false,
      );
      const body = method === 'HEAD' ? '' : await res.text();
      const saved = body.length > BODY_SHOWN ? keepBody(a.url, body, opts) : null;
      return {
        status: res.status,
        durationMs: Date.now() - started,
        headers: Object.fromEntries(res.headers),
        body: body.slice(0, BODY_SHOWN),
        ...(body.length > BODY_SHOWN
          ? {
              truncated: { shown: BODY_SHOWN, of: body.length },
              ...(saved ? { savedTo: saved, note: `The whole response is in this run's files as ${saved}. Read it from there rather than fetching it again in pieces.` } : {}),
            }
          : {}),
      };
    },
  },
  {
    label: 'DNS lookup',
    category: 'security',
    def: {
      name: 'dns_lookup',
      description: 'Resolve DNS records (A, AAAA, MX, TXT, NS, CNAME, CAA, SOA) for a hostname.',
      parameters: {
        type: 'object',
        properties: { host: { type: 'string' }, types: { type: 'array', items: { type: 'string' }, description: 'Record types; default all' } },
        required: ['host'],
      },
    },
    async run(a) {
      const host = normHost(a.host);
      const types: string[] = Array.isArray(a.types) && a.types.length ? a.types : ['A', 'AAAA', 'MX', 'TXT', 'NS', 'CNAME', 'CAA', 'SOA'];
      const out: Record<string, unknown> = { host };
      await Promise.all(
        types.map(async (t) => {
          try {
            out[t] = await dns.resolve(host, t as any);
          } catch (e: any) {
            if (e.code !== 'ENODATA' && e.code !== 'ENOTFOUND') out[t] = { error: e.code };
          }
        }),
      );
      return out;
    },
  },
  {
    label: 'Port scan',
    category: 'security',
    def: {
      name: 'port_scan',
      description:
        'TCP connect scan of a host (max 1024 ports). Only use against targets you are authorized to test. Ports like "22,80,443" or "1-1024".',
      parameters: {
        type: 'object',
        properties: { host: { type: 'string' }, ports: { type: 'string', description: 'Comma list and/or ranges' } },
        required: ['host'],
      },
    },
    async run(a, _signal, opts) {
      const host = normHost(a.host);
      await assertReachable(host, opts);
      const ports = parsePorts(a.ports);
      const results: { port: number; open: boolean; banner?: string }[] = [];
      const queue = [...ports];
      const started = Date.now();
      await Promise.all(
        Array.from({ length: Math.min(64, queue.length) }, async () => {
          while (queue.length) results.push(await probe(host, queue.shift()!, 1500));
        }),
      );
      const open = results.filter((r) => r.open).sort((x, y) => x.port - y.port);
      return {
        host,
        scanned: ports.length,
        durationMs: Date.now() - started,
        open: open.map((r) => ({ port: r.port, service: SERVICES[r.port] || 'unknown', ...(r.banner ? { banner: r.banner } : {}) })),
      };
    },
  },
  {
    label: 'TLS inspect',
    category: 'security',
    def: {
      name: 'tls_inspect',
      description: 'Inspect the TLS handshake and certificate of host:port (protocol, cipher, issuer, validity, SANs).',
      parameters: { type: 'object', properties: { host: { type: 'string' }, port: { type: 'number' } }, required: ['host'] },
    },
    async run(a, _signal, opts) {
      const host = normHost(a.host);
      await assertReachable(host, opts);
      const port = Number(a.port) || 443;
      return new Promise((resolve, reject) => {
        const sock = tls.connect({ host, port, servername: host, rejectUnauthorized: false, timeout: 10000 }, () => {
          const c = sock.getPeerCertificate();
          const validTo = c.valid_to ? new Date(c.valid_to) : null;
          resolve({
            host,
            port,
            authorized: sock.authorized,
            authorizationError: sock.authorizationError ? String(sock.authorizationError) : undefined,
            protocol: sock.getProtocol(),
            cipher: sock.getCipher(),
            subject: c.subject?.CN,
            issuer: [c.issuer?.O, c.issuer?.CN].filter(Boolean).join(' / '),
            validFrom: c.valid_from,
            validTo: c.valid_to,
            daysRemaining: validTo ? Math.round((validTo.getTime() - Date.now()) / 86400000) : undefined,
            san: c.subjectaltname?.split(', ').slice(0, 30),
            fingerprint256: c.fingerprint256,
          });
          sock.end();
        });
        sock.on('timeout', () => {
          sock.destroy();
          reject(new Error('TLS timeout'));
        });
        sock.on('error', reject);
      });
    },
  },
  {
    label: 'Security headers',
    category: 'security',
    def: {
      name: 'security_headers',
      description: 'Audit HTTP security headers of a URL and grade them (A–F), listing missing headers and cookie flags.',
      parameters: { type: 'object', properties: { url: { type: 'string' } }, required: ['url'] },
    },
    async run(a, signal, opts) {
      const res = await guardedFetch(normUrl(a.url), { headers: { 'user-agent': UA }, signal: timeoutSignal(20000, signal) }, opts);
      await res.body?.cancel();
      const h = res.headers;
      let score = 0;
      const present: Record<string, string> = {};
      const missing: string[] = [];
      for (const s of SEC_HEADERS) {
        const v = h.get(s.name);
        if (v) {
          score += s.weight;
          present[s.name] = v;
        } else missing.push(s.name);
      }
      const grade = score >= 90 ? 'A' : score >= 75 ? 'B' : score >= 55 ? 'C' : score >= 35 ? 'D' : 'F';
      const cookies = (h.getSetCookie?.() || []).map((c) => ({
        name: c.split('=')[0],
        secure: /;\s*secure/i.test(c),
        httpOnly: /;\s*httponly/i.test(c),
        sameSite: c.match(/samesite=(\w+)/i)?.[1] || null,
      }));
      return {
        url: res.url,
        status: res.status,
        grade,
        score,
        present,
        missing,
        recommendations: SEC_HEADERS.filter((s) => missing.includes(s.name)).map((s) => `${s.name}: ${s.tip}`),
        disclosure: Object.fromEntries(['server', 'x-powered-by', 'x-aspnet-version'].map((k) => [k, h.get(k)]).filter(([, v]) => v)),
        cookies,
      };
    },
  },
  {
    label: 'Subdomain enum',
    category: 'security',
    def: {
      name: 'subdomain_enum',
      description: 'Passive subdomain enumeration via certificate transparency logs (crt.sh).',
      parameters: { type: 'object', properties: { domain: { type: 'string' } }, required: ['domain'] },
    },
    async run(a, signal) {
      const domain = normHost(a.domain);
      const res = await fetch(`https://crt.sh/?q=%25.${encodeURIComponent(domain)}&output=json`, {
        headers: { 'user-agent': UA },
        signal: timeoutSignal(30000, signal),
      });
      if (!res.ok) throw new Error(`crt.sh responded ${res.status}`);
      const rows: any[] = await res.json();
      const subs = new Set<string>();
      for (const r of rows) for (const n of String(r.name_value || '').split('\n')) if (n.endsWith(domain) && !n.startsWith('*')) subs.add(n.toLowerCase());
      return { domain, count: subs.size, subdomains: [...subs].sort().slice(0, 300) };
    },
  },
];

export const toolByName = (name: string) => TOOLS.find((t) => t.def.name === name);

export function toolCatalog(list: ToolImpl[] = TOOLS) {
  return list.map((t) => ({
    name: t.def.name, label: t.label, category: t.category, description: t.def.description, parameters: t.def.parameters,
    ...(t.server ? { server: { id: t.server.id, slug: t.server.slug, name: t.server.name } } : {}),
  }));
}
