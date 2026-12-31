/**
 * Shell commands typed in the chat ("!ls -la", or "run npm test" understood by the planner).
 * They run on the machine NeuroSploit runs on, in the folder the chat's work lives in (the same one the
 * Terminal tab opens), for a person at that machine who may run programs on the host — the same rule
 * as the Terminal tab. `cd` sticks for the next command of the chat.
 */
import { spawn } from 'node:child_process';
import fs from 'node:fs';
import { get } from './db.ts';
import { terminalFolder } from './terminal/terminal.ts';

const MAX_OUTPUT = 200_000;
const TIMEOUT_MS = 10 * 60_000;
const PWD_MARK = '__NEUROSPLOIT_PWD__';

/** Where each chat's next command starts (a `cd` moves it). */
const cwdOf = new Map<string, string>();
/** Commands running now, per chat, so they can be stopped. */
const running = new Map<string, AbortController>();

const isDir = (p?: string) => !!p && fs.existsSync(p) && fs.statSync(p).isDirectory();

export function chatFolder(uid: string, sid: string): string {
  const kept = cwdOf.get(sid);
  if (isDir(kept)) return kept!;
  const run = get('SELECT id FROM runs WHERE session_id=? AND user_id=? ORDER BY started_at DESC LIMIT 1', sid, uid)?.id as string | undefined;
  return terminalFolder(uid, run).dir;
}

/** Commands that wipe, overwrite or push things: asked before they run when the planner proposed them. */
export function looksDestructive(cmd: string): boolean {
  return /(^|[\s;&|(])(sudo|rm\s+-[a-z]*[rf]|mkfs|dd\s+if=|shutdown|reboot|halt|diskutil\s+erase|chmod\s+-R|chown\s+-R|kill(all)?\s+-9)\b|git\s+(push\s+[^;&|]*(-f\b|--force)|reset\s+--hard|clean\s+-[a-z]*f)|>\s*\/(etc|usr|bin|System)\/|(curl|wget)[^|;&]*\|\s*(ba|z)?sh\b|:\(\)\s*\{/i.test(cmd);
}

const stripAnsi = (s: string) => s.replace(/\x1b\[[0-9;?]*[ -\/]*[@-~]|\x1b\][^\x07]*(\x07|\x1b\\)/g, '').replace(/\r(?!\n)/g, '\n');

export interface CommandResult {
  command: string;
  cwd: string;
  code: number | null;
  output: string;
  ms: number;
  truncated: boolean;
  stopped: boolean;
}

export function stopChatCommand(sid: string): boolean {
  const c = running.get(sid);
  c?.abort();
  return !!c;
}
export const chatCommandRunning = (sid: string) => running.has(sid);

export function runChatCommand(uid: string, sid: string, command: string, onOut?: (text: string) => void): Promise<CommandResult> {
  if (running.has(sid)) return Promise.reject(new Error('A command is already running in this chat — stop it first.'));
  const cwd = chatFolder(uid, sid);
  const ctrl = new AbortController();
  running.set(sid, ctrl);
  const shell = process.platform === 'win32' ? 'cmd.exe' : process.env.SHELL && fs.existsSync(process.env.SHELL) ? process.env.SHELL : '/bin/bash';
  const args = process.platform === 'win32' ? ['/d', '/s', '/c', `${command} & echo ${PWD_MARK}%CD%`] : ['-lc', `${command}\n__s=$?; printf '\\n${PWD_MARK}%s\\n' "$PWD"; exit $__s`];
  const started = Date.now();
  return new Promise((resolve) => {
    let out = '';
    let truncated = false;
    let stopped = false;
    const child = spawn(shell, args, { cwd, env: { ...process.env, TERM: 'dumb', NO_COLOR: '1', PWD: cwd }, stdio: ['ignore', 'pipe', 'pipe'], detached: process.platform !== 'win32' });
    const kill = () => {
      try {
        if (child.pid && process.platform !== 'win32') process.kill(-child.pid, 'SIGTERM');
        else child.kill('SIGTERM');
      } catch {}
    };
    const timer = setTimeout(() => {
      stopped = true;
      kill();
    }, TIMEOUT_MS);
    ctrl.signal.addEventListener('abort', () => {
      stopped = true;
      kill();
    });
    let pending = '';
    const take = (b: Buffer) => {
      const text = stripAnsi(b.toString('utf8'));
      if (out.length < MAX_OUTPUT) {
        out += text;
        if (out.length > MAX_OUTPUT) {
          out = out.slice(0, MAX_OUTPUT);
          truncated = true;
        }
      } else truncated = true;
      // Stream everything but the folder marker line.
      pending += text;
      const cut = pending.lastIndexOf('\n');
      if (cut >= 0) {
        const lines = pending.slice(0, cut + 1).split('\n').filter((l) => !l.startsWith(PWD_MARK)).join('\n');
        if (lines) onOut?.(lines);
        pending = pending.slice(cut + 1);
      }
    };
    child.stdout!.on('data', take);
    child.stderr!.on('data', take);
    const finish = (code: number | null) => {
      clearTimeout(timer);
      running.delete(sid);
      if (pending && !pending.startsWith(PWD_MARK)) onOut?.(pending);
      const m = out.match(new RegExp(`\\n?${PWD_MARK}(.*)\\s*$`));
      if (m) {
        const dir = m[1].trim();
        if (isDir(dir)) cwdOf.set(sid, dir);
        out = out.slice(0, m.index);
      }
      resolve({ command, cwd, code, output: out.replace(/\s+$/, ''), ms: Date.now() - started, truncated, stopped });
    };
    child.on('error', (e) => {
      out += String(e.message);
      finish(127);
    });
    child.on('close', (code) => finish(code));
  });
}
