/**
 * Bringing a VPN tunnel up from a profile in the arsenal.
 *
 * This is the one capability here that changes the machine rather than a target. A tunnel alters
 * what every process on this host can reach — every other run, every other person signed in, and
 * whatever else happens to be running — and it does so for as long as it is up. Nothing in an
 * engagement's scope grants that: scope says which hosts may be touched, not that the operating
 * system's routing table may be rewritten.
 *
 * So it is built with four properties, and each one is here because of that:
 *
 *   **Off unless switched on.** A separate setting, not covered by Local Toolbox, because "agents
 *   may run nmap" and "agents may reroute this machine" are different decisions.
 *
 *   **Never silent.** It goes through the gate as its own action class, which cannot be
 *   auto-approved, and the ledger keeps what was brought up and against which profile.
 *
 *   **One at a time.** A second tunnel over the first gives routes nobody can reason about, and the
 *   question "what can this machine reach right now" stops having an answer.
 *
 *   **It comes down.** When the run that raised it ends — finished, failed, cancelled — the tunnel
 *   goes with it. A tunnel that outlives its run is how a laptop ends up still inside a client's
 *   network on Saturday.
 *
 * Root is needed and is never asked for. If the server is not root and passwordless sudo is not
 * configured for the one binary, the attempt fails with the exact line to add. An agent is never
 * handed a password, and no prompt is ever answered on the person's behalf.
 */
import { execFile, spawn, type ChildProcess } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { promisify } from 'node:util';

import { hostcmdWhich as which } from './which.ts';

const run = promisify(execFile);

export class TunnelError extends Error {
  status = 400;
}

export type TunnelKind = 'openvpn' | 'wireguard';

export interface Tunnel {
  /** The artefact it was raised from. */
  profile: string;
  profileSha: string;
  kind: TunnelKind;
  /** The run that raised it, so it can be taken down with that run. */
  runId: string;
  userId: string;
  at: number;
  /** The interface, once it appears. Empty until then. */
  iface: string;
  pid: number | null;
}

/**
 * The one tunnel, if there is one.
 *
 * Module state rather than a table: a tunnel belongs to this process on this machine, and a row
 * surviving a restart would claim a tunnel that died with the process that held it.
 */
let current: Tunnel | null = null;
let child: ChildProcess | null = null;
let logPath = '';

export const tunnel = (): Tunnel | null => current;

/** What a profile is, from how it reads. Extensions lie; the contents do not. */
export function kindOfProfile(text: string, filename = ''): TunnelKind | null {
  const t = text.slice(0, 4000);
  if (/^\s*\[Interface\]/m.test(t) && /PrivateKey\s*=/.test(t)) return 'wireguard';
  if (/^\s*(client|remote|dev)\s+/m.test(t) || /<ca>/.test(t)) return 'openvpn';
  const ext = filename.toLowerCase().split('.').pop() ?? '';
  if (ext === 'ovpn') return 'openvpn';
  if (ext === 'wg') return 'wireguard';
  return null;
}

/**
 * What the profile will route, read out of it before anything is raised.
 *
 * Shown to the person when they are asked to approve. "Connect to this VPN?" is not a question
 * anybody can answer; "this will send 10.0.0.0/8 and 192.168.0.0/16 through vpn.client.example"
 * is. A profile that pushes a default route says so in the loudest terms the summary has, because
 * that one sends everything, including traffic to things that are not the client.
 */
export function summarise(text: string, kind: TunnelKind): { gateway: string; routes: string[]; everything: boolean } {
  const routes: string[] = [];
  let gateway = '';
  let everything = false;

  if (kind === 'openvpn') {
    gateway = /^\s*remote\s+(\S+)(?:\s+(\d+))?/m.exec(text)?.slice(1).filter(Boolean).join(':') ?? '';
    for (const m of text.matchAll(/^\s*route\s+(\S+)\s*(\S+)?/gm)) routes.push(m[2] ? `${m[1]}/${m[2]}` : m[1]);
    if (/redirect-gateway/.test(text)) everything = true;
  } else {
    gateway = /^\s*Endpoint\s*=\s*(\S+)/m.exec(text)?.[1] ?? '';
    for (const m of text.matchAll(/^\s*AllowedIPs\s*=\s*(.+)$/gm))
      for (const r of m[1].split(',').map((x) => x.trim()).filter(Boolean)) {
        routes.push(r);
        if (r === '0.0.0.0/0' || r === '::/0') everything = true;
      }
  }
  return { gateway, routes: [...new Set(routes)].slice(0, 24), everything };
}

/** The binary a kind needs, or a refusal naming what to install. */
function binaryFor(kind: TunnelKind): string {
  const name = kind === 'openvpn' ? 'openvpn' : 'wg-quick';
  const found = which(name);
  if (!found)
    throw new TunnelError(
      `${name} is not on this machine, so a ${kind} profile cannot be raised here. Install it (brew install ${kind === 'openvpn' ? 'openvpn' : 'wireguard-tools'}, or your package manager) and try again.`,
    );
  return found;
}

/**
 * Root, without ever asking for a password.
 *
 * Already root: run it directly. Otherwise `sudo -n`, which fails rather than prompting. An agent
 * must never be given a password and a prompt must never be answered for somebody — so when it
 * fails, the error is the sudoers line that fixes it, and the person decides whether to add it.
 */
function elevate(bin: string, args: string[]): { cmd: string; args: string[] } {
  if (typeof process.getuid === 'function' && process.getuid() === 0) return { cmd: bin, args };
  return { cmd: 'sudo', args: ['-n', bin, ...args] };
}

const sudoHelp = (bin: string) =>
  `Raising a tunnel needs root and this server is not root. Passwordless sudo was refused for ${bin}. ` +
  `Add one line with visudo — ${os.userInfo().username} ALL=(root) NOPASSWD: ${bin} — or run the console as root, ` +
  `or bring the tunnel up yourself and tell the agent it is up. NeuroSploit will not ask you for a password and will not answer a prompt for you.`;

export interface RaiseRequest {
  userId: string;
  runId: string;
  /** The arsenal artefact: its name, the file on disk, and its hash for the record. */
  profile: { name: string; path: string; sha256: string };
}

/** Bring the tunnel up. The caller has already asked the person; this does not ask. */
export async function raise(req: RaiseRequest): Promise<Tunnel> {
  if (current)
    throw new TunnelError(
      `A tunnel is already up, raised from @${current.profile} by run ${current.runId}. Take that one down first: two tunnels give routes nobody can reason about.`,
    );

  const text = fs.readFileSync(req.profile.path, 'utf8');
  const kind = kindOfProfile(text, req.profile.path);
  if (!kind) throw new TunnelError(`@${req.profile.name} does not read as an OpenVPN or WireGuard profile.`);
  const bin = binaryFor(kind);

  logPath = path.join(os.tmpdir(), `ns-tunnel-${Date.now()}.log`);
  const log = fs.openSync(logPath, 'w');

  const args = kind === 'openvpn'
    ? ['--config', req.profile.path, '--verb', '3']
    : ['up', req.profile.path];
  const { cmd, args: full } = elevate(bin, args);

  if (kind === 'wireguard') {
    // wg-quick exits once the interface is up, so it is awaited rather than held open.
    try {
      await run(cmd, full, { timeout: 45_000 });
    } catch (err: any) {
      fs.closeSync(log);
      if (/sudo: a password is required|a terminal is required/i.test(String(err?.stderr || '')))
        throw new TunnelError(sudoHelp(bin));
      throw new TunnelError(`wg-quick could not bring it up:\n${String(err?.stderr || err?.message || err).trim().slice(0, 500)}`);
    }
    current = { profile: req.profile.name, profileSha: req.profile.sha256, kind, runId: req.runId, userId: req.userId, at: Date.now(), iface: path.basename(req.profile.path).replace(/\.[^.]+$/, ''), pid: null };
    return current;
  }

  // OpenVPN stays in the foreground for the life of the tunnel, so it is held and watched.
  const proc = spawn(cmd, full, { stdio: ['ignore', log, log], detached: false });
  child = proc;
  current = { profile: req.profile.name, profileSha: req.profile.sha256, kind, runId: req.runId, userId: req.userId, at: Date.now(), iface: '', pid: proc.pid ?? null };

  proc.once('exit', () => {
    // It went away on its own — the far end dropped it, or the config was refused. Whatever the
    // reason, the record must not go on claiming a tunnel that is not there.
    child = null;
    current = null;
  });

  try {
    // Wait for openvpn to say it is up rather than guessing at a delay: a profile that is going to
    // be refused is refused in a second, and one that needs a slow handshake deserves the time.
    await waitForUp(45_000);
  } catch (err) {
    await lower().catch(() => {});
    const tail = readLog().slice(-700);
    if (/sudo: a password is required|a terminal is required/i.test(tail)) throw new TunnelError(sudoHelp(bin));
    throw new TunnelError(`The tunnel did not come up.\n${tail.trim() || String(err)}`);
  }

  current.iface = /TUN\/TAP device (\S+) opened/.exec(readLog())?.[1] ?? '';
  return current;
}

const readLog = () => {
  try {
    return logPath ? fs.readFileSync(logPath, 'utf8') : '';
  } catch {
    return '';
  }
};

function waitForUp(ms: number): Promise<void> {
  const started = Date.now();
  return new Promise((resolve, reject) => {
    const tick = () => {
      const text = readLog();
      if (/Initialization Sequence Completed/.test(text)) return resolve();
      if (/AUTH_FAILED|Exiting due to fatal error|Options error/.test(text)) return reject(new Error('refused'));
      if (!child) return reject(new Error('the process exited'));
      if (Date.now() - started > ms) return reject(new Error('timed out'));
      setTimeout(tick, 400);
    };
    tick();
  });
}

/** Take it down. Safe to call when nothing is up. */
export async function lower(): Promise<void> {
  const was = current;
  const proc = child;
  current = null;
  child = null;
  if (!was) return;

  if (was.kind === 'wireguard') {
    const bin = which('wg-quick');
    if (bin) {
      const { cmd, args } = elevate(bin, ['down', was.iface]);
      await run(cmd, args, { timeout: 30_000 }).catch(() => {});
    }
    return;
  }

  if (!proc?.pid) return;
  // SIGTERM first: openvpn tears its routes down on the way out, and killing it outright leaves
  // them behind — a machine with a dead tunnel's routes still in the table reaches nothing, and the
  // reason is not obvious to whoever finds it.
  const { cmd, args } = elevate('/bin/kill', ['-TERM', String(proc.pid)]);
  await run(cmd, args, { timeout: 10_000 }).catch(() => {
    try {
      proc.kill('SIGTERM');
    } catch { /* already gone */ }
  });
  await new Promise((r) => setTimeout(r, 1200));
}

/** Take down a tunnel this run raised. Called when a run ends, however it ends. */
export async function lowerForRun(runId: string): Promise<boolean> {
  if (!current || current.runId !== runId) return false;
  await lower();
  return true;
}
