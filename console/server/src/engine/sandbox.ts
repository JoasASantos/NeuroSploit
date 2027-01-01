/**
 * Running project code safely: commands execute in a throwaway Docker container that only sees the
 * project's working copy (mounted at /work), with CPU, memory, process and time limits. Without
 * Docker, agents get a clear error instead of running anything on the host.
 */
import { execFile, spawn } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import type { ToolDef } from '../types.ts';
import { detectStacks, IMAGES as STACK_IMAGES, runtimeOf, type Runtime } from './stacks.ts';

const IMAGES: Record<string, string> = STACK_IMAGES;
const MAX_OUT = 14_000;

let dockerCache: { ok: boolean; at: number; detail: string } | null = null;

/** Is a Docker daemon reachable? (cached for a minute) */
export function dockerStatus(): Promise<{ ok: boolean; detail: string }> {
  if (dockerCache && Date.now() - dockerCache.at < 60_000) return Promise.resolve(dockerCache);
  return new Promise((resolve) => {
    let done = false;
    const finish = (ok: boolean, detail: string) => {
      if (done) return;
      done = true;
      clearTimeout(timer);
      dockerCache = { ok, at: Date.now(), detail };
      resolve(dockerCache);
    };
    const child = execFile('docker', ['info', '--format', '{{.ServerVersion}}'], (err, stdout, stderr) => {
      const ok = !err && !!stdout.trim();
      finish(ok, ok ? `Docker ${stdout.trim()}` : (stderr || String(err?.message || 'docker not found')).split('\n')[0].slice(0, 200));
    });
    // A wedged Docker CLI (a hung plugin or daemon) can ignore SIGTERM and keep its output open, so execFile's own
    // timeout never calls back. Answer on our own clock and kill it hard.
    const timer = setTimeout(() => {
      try {
        child.kill('SIGKILL');
      } catch {
        /* already gone */
      }
      finish(false, 'Docker did not answer within 8 seconds (the Docker CLI or daemon is stuck — restart Docker Desktop)');
    }, 8000);
  });
}

/** The files of a working copy (a few levels deep), for stack detection. */
export function listForStacks(dir: string, maxDepth = 3): { list: string[]; read: (p: string) => string | undefined } {
  const list: string[] = [];
  const walk = (abs: string, rel: string, depth: number) => {
    if (depth > maxDepth || list.length > 5000) return;
    let entries: fs.Dirent[] = [];
    try {
      entries = fs.readdirSync(abs, { withFileTypes: true });
    } catch {
      return;
    }
    for (const e of entries) {
      if (e.name === 'node_modules' || e.name === '.git' || e.name === 'target' || e.name === 'build' || e.name === 'dist') continue;
      const r = rel ? `${rel}/${e.name}` : e.name;
      if (e.isDirectory()) walk(path.join(abs, e.name), r, depth + 1);
      else if (e.isFile()) list.push(r);
    }
  };
  walk(dir, '', 0);
  const read = (p: string) => {
    try {
      const full = path.join(dir, p);
      return fs.statSync(full).size < 512_000 ? fs.readFileSync(full, 'utf8') : '';
    } catch {
      return undefined;
    }
  };
  return { list, read };
}

/** Pick a toolchain from the project's files: the root's stack (or the first one found in its folders). */
export function detectRuntime(dir: string): Runtime {
  const stacks = detectStacks(listForStacks(dir));
  return stacks.length ? runtimeOf(stacks[0].id) : 'node';
}

export interface SandboxResult {
  exitCode: number | null;
  output: string;
  timedOut: boolean;
  durationMs: number;
}

/** Run one shell command in a container over `dir`. */
export function runInSandbox(o: {
  dir: string;
  command: string;
  runtime?: string;
  timeoutMs?: number;
  network?: boolean;
  signal?: AbortSignal;
}): Promise<SandboxResult> {
  const runtime = o.runtime && IMAGES[o.runtime] ? o.runtime : detectRuntime(o.dir);
  const image = IMAGES[runtime];
  const timeout = Math.min(Math.max(o.timeoutMs || 180_000, 5_000), 900_000);
  const name = `neurosploit-sbx-${Date.now().toString(36)}${Math.random().toString(36).slice(2, 6)}`;
  const args = [
    'run', '--rm', '--name', name,
    '--network', o.network === false ? 'none' : 'bridge',
    '--cpus', '2', '--memory', '2g', '--pids-limit', '512',
    '--security-opt', 'no-new-privileges', '--cap-drop', 'ALL',
    '-e', 'CI=1', '-e', 'npm_config_update_notifier=false', '-e', 'npm_config_fund=false', '-e', 'npm_config_audit=false',
    '-v', `${o.dir}:/work`, '-w', '/work',
    image, 'sh', '-lc', o.command,
  ];
  const started = Date.now();
  return new Promise((resolve) => {
    const child = spawn('docker', args, { stdio: ['ignore', 'pipe', 'pipe'] });
    let out = '';
    const take = (c: Buffer) => {
      out += c.toString('utf8');
      if (out.length > MAX_OUT * 4) out = out.slice(-MAX_OUT * 2);
    };
    child.stdout.on('data', take);
    child.stderr.on('data', take);
    let timedOut = false;
    const kill = () => execFile('docker', ['rm', '-f', name], () => {});
    const timer = setTimeout(() => {
      timedOut = true;
      kill();
    }, timeout);
    const onAbort = () => kill();
    o.signal?.addEventListener('abort', onAbort, { once: true });
    child.on('close', (code) => {
      clearTimeout(timer);
      o.signal?.removeEventListener('abort', onAbort);
      const text = out.length > MAX_OUT ? `…[${out.length - MAX_OUT} earlier characters cut]\n${out.slice(-MAX_OUT)}` : out;
      resolve({ exitCode: timedOut ? null : code, output: text.trimEnd(), timedOut, durationMs: Date.now() - started });
    });
    child.on('error', (e) => {
      clearTimeout(timer);
      resolve({ exitCode: null, output: `Could not start Docker: ${e.message}`, timedOut: false, durationMs: Date.now() - started });
    });
  });
}

export const RUN_TOOL_DEF: ToolDef = {
  name: 'run_command',
  description:
    'Run a shell command on the project in an isolated container (Linux, the project mounted at /work). The toolchain image is picked from the project\'s stack (Node, Bun, Deno, Python, Go, Rust, C/C++ with gcc, Java/Kotlin with Maven or Gradle, .NET, PHP, Ruby, Swift, Dart/Flutter, Elixir), or set runtime — e.g. "cpp" for gcc (install cmake with apt-get when the project uses it), "java" for Maven, "dotnet" for the .NET SDK. Use it to install dependencies, run the tests, a build, a linter or a script, and read the output to find and fix problems. Dependencies you install stay for later commands in this run. Nothing you create here changes the project — make changes with your file tools.',
  parameters: {
    type: 'object',
    properties: {
      command: { type: 'string', description: 'e.g. "npm install && npm test"' },
      runtime: { type: 'string', enum: Object.keys(STACK_IMAGES) },
      timeout_seconds: { type: 'number', description: 'default 180, max 900' },
    },
    required: ['command'],
  },
};

export const formatSandboxResult = (r: SandboxResult) =>
  `${r.timedOut ? 'TIMED OUT' : `exit code ${r.exitCode}`} · ${(r.durationMs / 1000).toFixed(1)}s\n${r.output || '(no output)'}`;

/**
 * Full machine access (/permissions): run one shell command straight on the host, in `dir`, as the user
 * NeuroSploit runs as. The process group is killed on timeout or when the run stops.
 */
export function runOnHost(o: { dir: string; command: string; timeoutMs?: number; signal?: AbortSignal }): Promise<SandboxResult> {
  const timeout = Math.min(Math.max(o.timeoutMs || 180_000, 5_000), 3_600_000);
  const shell = process.env.SHELL && fs.existsSync(process.env.SHELL) ? process.env.SHELL : '/bin/sh';
  const started = Date.now();
  return new Promise((resolve) => {
    const child = spawn(shell, ['-lc', o.command], { cwd: o.dir, env: { ...process.env, CI: '1' }, stdio: ['ignore', 'pipe', 'pipe'], detached: true });
    let out = '';
    const take = (c: Buffer) => {
      out += c.toString('utf8');
      if (out.length > MAX_OUT * 4) out = out.slice(-MAX_OUT * 2);
    };
    child.stdout.on('data', take);
    child.stderr.on('data', take);
    let timedOut = false;
    const kill = () => {
      try { process.kill(-child.pid!, 'SIGTERM'); } catch {}
      setTimeout(() => { try { process.kill(-child.pid!, 'SIGKILL'); } catch {} }, 3000).unref();
    };
    const timer = setTimeout(() => {
      timedOut = true;
      kill();
    }, timeout);
    o.signal?.addEventListener('abort', kill, { once: true });
    child.on('close', (code) => {
      clearTimeout(timer);
      o.signal?.removeEventListener('abort', kill);
      const text = out.length > MAX_OUT ? `…[${out.length - MAX_OUT} earlier characters cut]\n${out.slice(-MAX_OUT)}` : out;
      resolve({ exitCode: timedOut ? null : code, output: text.trimEnd(), timedOut, durationMs: Date.now() - started });
    });
    child.on('error', (e) => {
      clearTimeout(timer);
      resolve({ exitCode: null, output: `Could not start ${shell}: ${e.message}`, timedOut: false, durationMs: Date.now() - started });
    });
  });
}

export const HOST_RUN_TOOL_DEF: ToolDef = {
  name: 'run_command',
  description:
    "Run a shell command directly on the user's machine (full machine access is on for this run). It starts in the folder this run works in; use absolute paths or cd for anything elsewhere. Network, installed programs and every folder are available. If the task needs a command-line tool that is not installed, install it yourself — Homebrew, pipx/pip, npm, go install, cargo, apt, or the project's official GitHub release — preferring the official source, then check it runs. Never delete, overwrite or move the user's existing files unless the task asks for it.",
  parameters: {
    type: 'object',
    properties: {
      command: { type: 'string', description: 'e.g. "ls ~/Projects && git -C ~/Projects/app status"' },
      timeout_seconds: { type: 'number', description: 'default 180, max 3600' },
    },
    required: ['command'],
  },
};
