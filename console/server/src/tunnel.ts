/**
 * Remote access: reach NeuroSploit from outside this network through a tunnel, managed from Settings.
 * - Tailscale: `tailscale serve` — private to your tailnet (your own devices), HTTPS on *.ts.net.
 * - Cloudflare: `cloudflared tunnel` — a public https URL (a quick *.trycloudflare.com one, or your named tunnel).
 * - ngrok: `ngrok http` — a public https URL (needs an ngrok authtoken).
 * Every tunnel points at the remote port, so nothing arriving through it counts as a request from this machine.
 */
import { spawn, execFile, type ChildProcess } from 'node:child_process';
import { get, parse, run as sqlRun } from './db.ts';
import { decrypt, encrypt } from './security.ts';
import { resolveBin } from './providers/cli.ts';
import { getRemotePort } from './remote.ts';

export type TunnelKind = 'tailscale' | 'cloudflare' | 'ngrok';

interface TunnelSettings {
  kind?: TunnelKind;
  autoStart?: boolean;
  /** Cloudflare named tunnel token, ngrok authtoken (encrypted). */
  secretEnc?: Partial<Record<TunnelKind, string>>;
  /** ngrok reserved domain / cloudflare named-tunnel hostname. */
  url?: Partial<Record<TunnelKind, string>>;
  /** Who turned it on: their notification links follow the tunnel. */
  userId?: string;
}

const BINS: Record<TunnelKind, { bin: string; install: string; docs: string }> = {
  tailscale: { bin: 'tailscale', install: 'brew install tailscale  (or the Tailscale app)', docs: 'https://tailscale.com/kb/1312/serve' },
  cloudflare: { bin: 'cloudflared', install: 'brew install cloudflared', docs: 'https://developers.cloudflare.com/cloudflare-one/connections/connect-networks/' },
  ngrok: { bin: 'ngrok', install: 'brew install ngrok', docs: 'https://dashboard.ngrok.com/get-started/your-authtoken' },
};
const TAILSCALE_APP = '/Applications/Tailscale.app/Contents/MacOS/Tailscale';

let child: ChildProcess | null = null;
let state: { kind: TunnelKind | null; status: 'off' | 'starting' | 'on' | 'error'; url: string | null; error: string | null; log: string[] } = { kind: null, status: 'off', url: null, error: null, log: [] };

const owner = () => get("SELECT id, settings_json FROM users WHERE kind='user' ORDER BY created_at LIMIT 1");
function settings(): TunnelSettings {
  return parse<any>(owner()?.settings_json, {}).tunnel || {};
}
function saveSettings(t: TunnelSettings) {
  const o = owner();
  if (!o) return;
  const s = parse<any>(o.settings_json, {});
  sqlRun('UPDATE users SET settings_json=? WHERE id=?', JSON.stringify({ ...s, tunnel: t }), o.id);
}
/** Links in notifications and approval requests (of whoever turned the tunnel on) point at it while it is up. */
function setAppUrl(url: string | null) {
  const uid = settings().userId;
  const o = uid ? get('SELECT id, settings_json FROM users WHERE id=?', uid) : owner();
  if (!o) return;
  const s = parse<any>(o.settings_json, {});
  if (url) {
    if (!s.appUrl || s.appUrlFromTunnel) Object.assign(s, { appUrl: url, appUrlFromTunnel: true });
  } else if (s.appUrlFromTunnel) {
    delete s.appUrl;
    delete s.appUrlFromTunnel;
  }
  sqlRun('UPDATE users SET settings_json=? WHERE id=?', JSON.stringify(s), o.id);
}

const binOf = (k: TunnelKind) => resolveBin(BINS[k].bin) || (k === 'tailscale' && resolveBin(TAILSCALE_APP)) || null;

export function tunnelStatus() {
  const t = settings();
  return {
    ...state,
    log: state.log.slice(-12),
    port: getRemotePort(),
    autoStart: !!t.autoStart,
    preferred: t.kind || null,
    tools: (Object.keys(BINS) as TunnelKind[]).map((k) => ({ kind: k, installed: !!binOf(k), install: BINS[k].install, docs: BINS[k].docs, hasSecret: !!t.secretEnc?.[k], url: t.url?.[k] || '' })),
  };
}

const note = (line: string) => {
  const l = line.trim();
  if (!l) return;
  state.log = [...state.log, l.slice(0, 300)].slice(-40);
};

const run = (bin: string, args: string[], timeout = 20_000) =>
  new Promise<{ code: number | null; out: string }>((res) => execFile(bin, args, { timeout }, (err, stdout, stderr) => res({ code: err ? (err as any).code ?? 1 : 0, out: `${stdout}${stderr}` })));

export async function startTunnel(kind: TunnelKind, opts: { secret?: string; url?: string; autoStart?: boolean; userId?: string } = {}) {
  await stopTunnel();
  const bin = binOf(kind);
  if (!bin) throw new Error(`${BINS[kind].bin} is not installed. Install: ${BINS[kind].install}`);
  const t = settings();
  t.kind = kind;
  if (opts.autoStart !== undefined) t.autoStart = opts.autoStart;
  if (opts.userId) t.userId = opts.userId;
  if (opts.secret !== undefined) t.secretEnc = { ...t.secretEnc, [kind]: opts.secret ? encrypt(opts.secret) : undefined };
  if (opts.url !== undefined) t.url = { ...t.url, [kind]: opts.url.trim() };
  saveSettings(t);
  const secret = t.secretEnc?.[kind] ? decrypt(t.secretEnc[kind]!) : '';
  const fixedUrl = t.url?.[kind] || '';
  state = { kind, status: 'starting', url: null, error: null, log: [] };
  const target = `http://127.0.0.1:${getRemotePort()}`;

  if (kind === 'tailscale') {
    // `serve` runs in the background inside tailscaled; the URL is this machine's MagicDNS name.
    const r = await run(bin, ['serve', '--bg', '--yes', target]);
    note(r.out);
    if (r.code !== 0) return fail(/not logged in|NeedsLogin|logged out/i.test(r.out) ? 'Tailscale is not signed in: open the Tailscale app (or run `tailscale up`) first.' : r.out.trim().split('\n').pop() || 'tailscale serve failed');
    const st = await run(bin, ['status', '--json']);
    const name = String(parse<any>(st.out, {})?.Self?.DNSName || '').replace(/\.$/, '');
    return up(name ? `https://${name}` : null);
  }

  const args = kind === 'cloudflare'
    ? secret ? ['tunnel', '--no-autoupdate', 'run', '--token', secret] : ['tunnel', '--no-autoupdate', '--url', target]
    : ['http', target, '--log', 'stdout', '--log-format', 'json', ...(fixedUrl ? ['--url', fixedUrl] : [])];
  const env = { ...process.env, ...(kind === 'ngrok' && secret ? { NGROK_AUTHTOKEN: secret } : {}) };
  const c = spawn(bin, args, { env, stdio: ['ignore', 'pipe', 'pipe'] });
  child = c;
  const onLine = (buf: Buffer) => {
    for (const line of buf.toString().split('\n')) {
      if (!line.trim()) continue;
      let msg = line;
      if (kind === 'ngrok') {
        try {
          const j = JSON.parse(line);
          msg = `${j.lvl || ''} ${j.msg || ''} ${j.err && j.err !== '<nil>' ? j.err : ''} ${j.url || ''}`;
          if (j.url && /^https:/.test(j.url)) up(j.url);
          if (j.lvl === 'eror' || j.lvl === 'crit') state.error = String(j.err || j.msg);
        } catch {}
      } else {
        const m = line.match(/https:\/\/[a-z0-9-]+\.trycloudflare\.com/);
        if (m) up(m[0]);
        if (secret && /Registered tunnel connection/i.test(line)) up(fixedUrl || null);
      }
      note(msg);
    }
  };
  c.stdout!.on('data', onLine);
  c.stderr!.on('data', onLine);
  c.on('exit', (code) => {
    if (child !== c) return;
    child = null;
    if (state.status !== 'off') fail(state.error || (kind === 'ngrok' && /authtoken|ERR_NGROK_4018/i.test(state.log.join(' ')) ? 'ngrok needs your authtoken (dashboard.ngrok.com → Your Authtoken).' : `${BINS[kind].bin} stopped (exit ${code}). ${state.log.at(-1) || ''}`));
  });
  // Give it time to report its address.
  for (let i = 0; i < 60 && state.status === 'starting'; i++) await new Promise((r) => setTimeout(r, 250));
  if (state.status === 'starting') note('Still connecting…');
  return tunnelStatus();
}

function up(url: string | null) {
  state.status = 'on';
  state.url = url;
  state.error = null;
  if (url) setAppUrl(url);
  console.log(`[tunnel] ${state.kind} up${url ? ` at ${url}` : ''}`);
  return tunnelStatus();
}

function fail(error: string) {
  state.status = 'error';
  state.error = error;
  state.url = null;
  setAppUrl(null);
  console.error(`[tunnel] ${state.kind}: ${error}`);
  return tunnelStatus();
}

export async function stopTunnel(forget = false) {
  const kind = state.kind;
  state.status = 'off';
  if (child) {
    const c = child;
    child = null;
    c.kill('SIGTERM');
  }
  if (kind === 'tailscale') {
    const bin = binOf('tailscale');
    if (bin) note((await run(bin, ['serve', 'reset'])).out);
  }
  state = { kind: null, status: 'off', url: null, error: null, log: state.log };
  setAppUrl(null);
  if (forget) {
    const t = settings();
    t.autoStart = false;
    saveSettings(t);
  }
  return tunnelStatus();
}

/** At server start: bring back the tunnel that was on. */
export function autoStartTunnel() {
  const t = settings();
  if (t.autoStart && t.kind) startTunnel(t.kind).catch((e) => console.error('[tunnel]', e.message));
}
process.once('exit', () => child?.kill('SIGTERM'));
