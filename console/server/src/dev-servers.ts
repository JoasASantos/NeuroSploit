/**
 * Dev servers for the Preview tab: the apps a run builds (a frontend, a backend…) started and stopped on demand,
 * like an IDE's launch list. What to run comes from `.neurosploit/launch.json` in the run's folder (or Claude Code's
 * `.claude/launch.json`), else is guessed from the project (package.json scripts, Django, Flask/FastAPI…).
 *
 * Servers run on this machine with the user's rights, so only accounts allowed to run programs here may start them.
 */
import { spawn, type ChildProcess } from 'node:child_process';
import fs from 'node:fs';
import net from 'node:net';
import path from 'node:path';
import { detectStacks } from './engine/stacks.ts';
import { listForStacks } from './engine/sandbox.ts';

export interface LaunchServer {
  name: string;
  command: string;
  /** Folder to run in, relative to the run's folder. */
  cwd?: string;
  port?: number;
  /** Page to open once it's up (defaults to http://localhost:<port>). */
  url?: string;
  env?: Record<string, string>;
}

export interface LaunchConfig {
  dir: string;
  source: 'neurosploit' | 'claude' | 'detected' | 'none';
  file?: string;
  servers: LaunchServer[];
}

type Status = 'stopped' | 'starting' | 'running' | 'exited';
interface Proc {
  key: string;
  name: string;
  child: ChildProcess | null;
  status: Status;
  url: string | null;
  port: number | null;
  logs: string[];
  startedAt: number;
  exitCode: number | null;
}

const procs = new Map<string, Proc>();
const MAX_LOG = 800;
const keyOf = (userId: string, dir: string, name: string) => `${userId}\u0000${dir}\u0000${name}`;

const readJson = (file: string): any => {
  try {
    return JSON.parse(fs.readFileSync(file, 'utf8'));
  } catch {
    return null;
  }
};

const cleanName = (s: unknown) => String(s || '').trim().slice(0, 60);
const cleanPort = (p: unknown) => {
  const n = Number(p);
  return Number.isInteger(n) && n > 0 && n < 65536 ? n : undefined;
};
const quote = (a: string) => (/^[\w@%+=:,./-]+$/.test(a) ? a : `'${a.replace(/'/g, `'\\''`)}'`);

/** Accepts `{ servers: [...] }` (NeuroSploit) and `{ configurations: [...] }` (Claude Code's launch.json). */
export function parseLaunch(raw: any): LaunchServer[] {
  const list: any[] = Array.isArray(raw?.servers) ? raw.servers : Array.isArray(raw?.configurations) ? raw.configurations : [];
  const out: LaunchServer[] = [];
  for (const s of list.slice(0, 20)) {
    const name = cleanName(s?.name);
    const command = typeof s?.command === 'string' ? s.command : s?.runtimeExecutable ? [s.runtimeExecutable, ...(Array.isArray(s.runtimeArgs) ? s.runtimeArgs : [])].map(String).map(quote).join(' ') : '';
    if (!name || !command.trim()) continue;
    const env = s?.env && typeof s.env === 'object' ? Object.fromEntries(Object.entries(s.env).filter(([k, v]) => /^[A-Z_][A-Z0-9_]*$/i.test(k) && typeof v === 'string').slice(0, 50)) as Record<string, string> : undefined;
    out.push({ name, command: command.slice(0, 1000), cwd: typeof s?.cwd === 'string' ? s.cwd : undefined, port: cleanPort(s?.port), url: typeof s?.url === 'string' ? s.url : undefined, env });
  }
  return out;
}

/**
 * Guess what to run from the project's stacks (the same detection the checks and agents use): a Vite or Next.js
 * frontend, a Django/FastAPI/Flask, Rails, Laravel, Phoenix, Spring Boot, ASP.NET, Go or Rust backend, a static site…
 */
export function detectServers(dir: string): LaunchServer[] {
  const out: LaunchServer[] = [];
  for (const st of detectStacks(listForStacks(dir))) {
    if (!st.run) continue;
    const base = st.dir ? st.dir.split('/').pop()! : st.id === 'static' ? 'static' : 'app';
    const name = out.some((x) => x.name === base) ? `${base}-${st.id}` : base;
    out.push({ name, command: st.run.command, cwd: st.dir || undefined, port: st.run.port });
  }
  return out;
}

export function launchConfig(dir: string): LaunchConfig {
  for (const [rel, source] of [['.neurosploit/launch.json', 'neurosploit'], ['.claude/launch.json', 'claude']] as const) {
    const file = path.join(dir, rel);
    if (!fs.existsSync(file)) continue;
    return { dir, source, file, servers: parseLaunch(readJson(file)) };
  }
  const servers = detectServers(dir);
  return { dir, source: servers.length ? 'detected' : 'none', servers };
}

/** On either of this machine's own addresses: many dev servers listen on ::1 only. */
const portOpen = async (port: number) => (await Promise.all(['127.0.0.1', '::1'].map((h) => answers(port, h)))).includes(true);
const answers = (port: number, host: string) =>
  new Promise<boolean>((resolve) => {
    const s = net.connect({ port, host });
    const done = (ok: boolean) => {
      s.destroy();
      resolve(ok);
    };
    s.once('connect', () => done(true));
    s.once('error', () => done(false));
    s.setTimeout(800, () => done(false));
  });

const URL_IN_LOG = /(https?:\/\/(?:localhost|127\.0\.0\.1|0\.0\.0\.0|\[::1?\])(?::(\d{2,5}))?[^\s"'<>)]*)/i;
// eslint-disable-next-line no-control-regex
const stripAnsi = (s: string) => s.replace(/\u001b\[[0-9;?]*[ -/]*[@-~]/g, '');

export function serverStatus(userId: string, dir: string, s: LaunchServer) {
  const p = procs.get(keyOf(userId, dir, s.name));
  const port = p?.port ?? s.port ?? null;
  return {
    ...s,
    status: (p?.status || 'stopped') as Status,
    url: p?.url || s.url || (port ? `http://localhost:${port}` : null),
    port,
    exitCode: p?.exitCode ?? null,
    startedAt: p?.startedAt ?? null,
  };
}

export function serverLogs(userId: string, dir: string, name: string): string[] {
  return procs.get(keyOf(userId, dir, name))?.logs || [];
}

/** Start a server (no-op if it's already up). Resolves once it's starting; poll the status for "running". */
export async function startServer(userId: string, dir: string, s: LaunchServer): Promise<void> {
  const key = keyOf(userId, dir, s.name);
  const cur = procs.get(key);
  if (cur && (cur.status === 'starting' || cur.status === 'running')) return;
  const cwd = path.resolve(dir, s.cwd || '.');
  if (cwd !== dir && !cwd.startsWith(dir + path.sep)) throw new Error(`"${s.name}": its folder must be inside ${dir}`);
  if (!fs.existsSync(cwd)) throw new Error(`"${s.name}": folder ${cwd} does not exist`);
  if (s.port && (await portOpen(s.port))) throw new Error(`Port ${s.port} is already in use. Stop whatever runs there, or change the port in .neurosploit/launch.json.`);
  const win = process.platform === 'win32';
  const child = spawn(win ? process.env.ComSpec || 'cmd.exe' : process.env.SHELL || '/bin/sh', win ? ['/d', '/s', '/c', s.command] : ['-lc', s.command], {
    cwd,
    env: { ...process.env, ...(s.env || {}), ...(s.port ? { PORT: String(s.port) } : {}), BROWSER: 'none', FORCE_COLOR: '0' },
    detached: !win,
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  const p: Proc = { key, name: s.name, child, status: 'starting', url: s.url || null, port: s.port ?? null, logs: [`$ ${s.command}`, `  (in ${cwd})`], startedAt: Date.now(), exitCode: null };
  procs.set(key, p);
  const onData = (buf: Buffer) => {
    for (const raw of stripAnsi(buf.toString('utf8')).split(/\r?\n/)) {
      const line = raw.trimEnd();
      if (!line) continue;
      p.logs.push(line.slice(0, 2000));
      if (!s.url && !p.url) {
        const m = line.match(URL_IN_LOG);
        if (m) {
          p.url = m[1].replace('0.0.0.0', 'localhost').replace(/[.,;]+$/, '');
          if (m[2]) p.port = Number(m[2]);
        }
      }
    }
    if (p.logs.length > MAX_LOG) p.logs.splice(0, p.logs.length - MAX_LOG);
  };
  child.stdout?.on('data', onData);
  child.stderr?.on('data', onData);
  child.on('error', (e) => {
    p.logs.push(`Could not start: ${e.message}`);
    p.status = 'exited';
  });
  child.on('exit', (code, sig) => {
    p.exitCode = code;
    p.status = 'exited';
    p.child = null;
    p.logs.push(sig ? `Stopped (${sig})` : `Exited with code ${code}`);
  });
  // Up when its port answers (or, with no port known, when it prints its address).
  void (async () => {
    for (let i = 0; i < 600 && p.status === 'starting'; i++) {
      if (p.port && (await portOpen(p.port))) {
        p.status = 'running';
        p.url ||= `http://localhost:${p.port}`;
        return;
      }
      if (!p.port && p.url) {
        p.status = 'running';
        return;
      }
      await new Promise((r) => setTimeout(r, 500));
    }
  })();
}

const killTree = (child: ChildProcess, sig: NodeJS.Signals) => {
  try {
    if (process.platform !== 'win32' && child.pid) process.kill(-child.pid, sig);
    else child.kill(sig);
  } catch {}
};

export async function stopServer(userId: string, dir: string, name: string): Promise<void> {
  const p = procs.get(keyOf(userId, dir, name));
  if (!p?.child) return;
  const child = p.child;
  killTree(child, 'SIGTERM');
  await new Promise<void>((resolve) => {
    const t = setTimeout(() => {
      killTree(child, 'SIGKILL');
      resolve();
    }, 5000);
    child.once('exit', () => {
      clearTimeout(t);
      resolve();
    });
  });
}

/** NeuroSploit is shutting down: take every dev server with it. */
export function stopAllServers() {
  for (const p of procs.values()) if (p.child) killTree(p.child, 'SIGTERM');
}
process.once('exit', stopAllServers);
