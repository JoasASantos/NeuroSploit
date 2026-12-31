/**
 * The Terminal tab: a shell on the machine NeuroSploit runs on, opened in the folder the run works in.
 * Only for a person at that machine (loopback connection) who may run programs on the host.
 */
import { isLocalRequest } from '../remote.ts';
import type { Server } from 'node:http';
import { spawn, type ChildProcess } from 'node:child_process';
import { StringDecoder } from 'node:string_decoder';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { WebSocketServer, WebSocket } from 'ws';
import { all, DATA_DIR, get } from '../db.ts';
import { hostExecAllowed, onSignOut, readToken, type SignIn } from '../security.ts';
import { atLeast } from '../actor.ts';
import { mediaConfig } from '../tools/media.ts';

const HELPER = path.join(import.meta.dirname, 'pty-helper.py');
const MAX_PER_USER = 6;
/** By the person who opened them; `org` when it was in an organization. */
const open = new Map<string, Map<ChildProcess, string | null>>();

/** The deepest folder that holds every given path (null when they share only the filesystem root). */
export function commonFolder(paths: string[]): string | null {
  if (!paths.length) return null;
  let parts = path.dirname(paths[0]).split(path.sep);
  for (const p of paths.slice(1)) {
    const q = path.dirname(p).split(path.sep);
    let i = 0;
    while (i < parts.length && i < q.length && parts[i] === q[i]) i++;
    parts = parts.slice(0, i);
  }
  const dir = parts.join(path.sep);
  return dir && dir !== path.sep && parts.filter(Boolean).length >= 2 ? dir : null;
}

const isDir = (p?: string | null) => !!p && fs.existsSync(p) && fs.statSync(p).isDirectory();

/**
 * Where a run works: its project's checked-out repository, else the folder holding the files it made,
 * else the media output folder, else the home folder.
 */
export function terminalFolder(userId: string, runId?: string | null): { dir: string; why: string } {
  const run = runId ? get('SELECT id, session_id FROM runs WHERE id=? AND user_id=?', runId, userId) : undefined;
  const projectId = run?.session_id ? get('SELECT project_id FROM sessions WHERE id=?', run.session_id)?.project_id : undefined;
  if (projectId) {
    // A project linked to a folder works right there.
    const linked = get('SELECT folder FROM projects WHERE id=?', projectId)?.folder;
    if (linked && isDir(String(linked))) return { dir: String(linked), why: 'linked project folder' };
    const repo = path.join(DATA_DIR, 'repos', String(projectId).replace(/[^\w-]/g, ''));
    if (isDir(repo)) return { dir: repo, why: 'project repository' };
  }
  if (run) {
    const files = all("SELECT path FROM artifacts WHERE run_id=? AND user_id=? AND source<>'app-check' ORDER BY created_at DESC LIMIT 2000", run.id, userId)
      .map((a) => String(a.path))
      .filter((p) => !p.startsWith(path.join(DATA_DIR, 'artifacts')) && fs.existsSync(p));
    const dir = commonFolder(files);
    if (isDir(dir)) return { dir: dir!, why: "the run's files" };
  }
  try {
    const out = mediaConfig(userId).outputDir;
    if (isDir(out)) return { dir: out, why: 'media output folder' };
  } catch {}
  return { dir: os.homedir(), why: 'home folder' };
}

// Signing out everywhere also ends the shells those sign-ins opened.
onSignOut((actor, org) => {
  for (const [child, where] of open.get(actor) || []) if (!org || org === where) child.kill('SIGHUP');
});

export function attachTerminal(server: Server) {
  const wss = new WebSocketServer({ noServer: true, maxPayload: 1 << 20 });
  server.on('upgrade', (req, socket, head) => {
    const url = new URL(req.url || '/', `http://${req.headers.host}`);
    if (url.pathname !== '/ws/terminal') return;
    const s = readToken(url.searchParams.get('token') || '');
    const local = isLocalRequest(req);
    const refuse = (code: number, why: string) => {
      socket.write(`HTTP/1.1 ${code} ${why}\r\nConnection: close\r\n\r\n`);
      socket.destroy();
    };
    if (!s || 'left' in s) return refuse(401, 'Unauthorized');
    if (!local || !hostExecAllowed(s.userId) || (s.role && !atLeast(s.role, 'member'))) return refuse(403, 'Forbidden');
    if ((open.get(s.actor.id)?.size || 0) >= MAX_PER_USER) return refuse(429, 'Too Many Terminals');
    wss.handleUpgrade(req, socket, head, (ws) => start(ws, s, url.searchParams));
  });
}

function start(ws: WebSocket, { userId: uid, actor, org }: SignIn, q: URLSearchParams) {
  const send = (m: object) => ws.readyState === WebSocket.OPEN && ws.send(JSON.stringify(m));
  if (process.platform === 'win32') {
    send({ t: 'out', d: 'The terminal needs macOS or Linux.\r\n' });
    return ws.close();
  }
  const { dir, why } = terminalFolder(uid, q.get('runId'));
  const shell = process.env.SHELL && fs.existsSync(process.env.SHELL) ? process.env.SHELL : fs.existsSync('/bin/zsh') ? '/bin/zsh' : '/bin/bash';
  const cols = Math.min(Math.max(Number(q.get('cols')) || 100, 20), 500);
  const rows = Math.min(Math.max(Number(q.get('rows')) || 30, 5), 200);
  const child = spawn('python3', ['-I', HELPER, shell, String(cols), String(rows)], {
    cwd: dir,
    env: { ...process.env, TERM: 'xterm-256color', COLORTERM: 'truecolor', PWD: dir, NEUROSPLOIT_RUN_ID: q.get('runId') || '' },
    stdio: ['pipe', 'pipe', 'pipe', 'pipe'],
  });
  const mine = open.get(actor.id) || open.set(actor.id, new Map()).get(actor.id)!;
  mine.set(child, org);
  send({ t: 'cwd', d: dir, why });
  const decoder = new StringDecoder('utf8');
  child.stdout!.on('data', (b: Buffer) => send({ t: 'out', d: decoder.write(b) }));
  child.stderr!.on('data', (b: Buffer) => send({ t: 'out', d: b.toString('utf8') }));
  child.on('error', (e) => send({ t: 'out', d: `\r\nCould not start the terminal: ${e.message}\r\n` }));
  child.on('exit', () => {
    mine.delete(child);
    send({ t: 'exit' });
    ws.close();
  });
  const ctl = child.stdio[3] as NodeJS.WritableStream;
  ws.on('message', (raw) => {
    let m: any;
    try {
      m = JSON.parse(String(raw));
    } catch {
      return;
    }
    if (m.t === 'in' && typeof m.d === 'string') child.stdin!.write(m.d);
    else if (m.t === 'resize') ctl.write(`${Math.trunc(Number(m.cols))} ${Math.trunc(Number(m.rows))}\n`);
  });
  ws.on('close', () => {
    child.stdin!.end();
    setTimeout(() => !child.killed && child.exitCode === null && child.kill('SIGHUP'), 2000).unref();
  });
}
