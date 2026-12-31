/**
 * A browser of NeuroSploit's own: the Chrome (or Edge, Brave, Chromium) installed on this machine, started without a
 * window and with an empty profile, so it holds none of the person's sign-ins. It is driven over a pipe: no port is
 * opened that another program could connect to. Used to look at the apps a run builds.
 */
import { spawn, type ChildProcess } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

const newest = (dir: string, rel: string[]) => {
  try {
    const at = fs.readdirSync(dir).filter((d) => /^chromium-\d+$/.test(d)).sort((a, b) => Number(b.slice(9)) - Number(a.slice(9)));
    return at.flatMap((d) => rel.map((r) => path.join(dir, d, r)));
  } catch {
    return [];
  }
};

/** Where a usable browser is, or null. NEUROSPLOIT_CHROME names one; "off" turns this off. */
export function findChrome(): string | null {
  const set = process.env.NEUROSPLOIT_CHROME;
  if (set === 'off') return null;
  if (set) return fs.existsSync(set) ? set : null;
  const home = os.homedir();
  const onPath = (...names: string[]) => names.flatMap((n) => (process.env.PATH || '').split(path.delimiter).filter(Boolean).map((d) => path.join(d, n)));
  const list = process.platform === 'darwin'
    ? [
        ...['Google Chrome', 'Chromium', 'Microsoft Edge', 'Brave Browser'].flatMap((n) => ['/Applications', path.join(home, 'Applications')].map((d) => `${d}/${n}.app/Contents/MacOS/${n}`)),
        ...newest(path.join(home, 'Library/Caches/ms-playwright'), ['chrome-mac-arm64/Google Chrome for Testing.app/Contents/MacOS/Google Chrome for Testing', 'chrome-mac/Chromium.app/Contents/MacOS/Chromium']),
      ]
    : process.platform === 'win32'
      ? [process.env.PROGRAMFILES, process.env['PROGRAMFILES(X86)'], process.env.LOCALAPPDATA].filter(Boolean).flatMap((d) => ['Google/Chrome/Application/chrome.exe', 'Microsoft/Edge/Application/msedge.exe', 'BraveSoftware/Brave-Browser/Application/brave.exe'].map((r) => path.join(d!, r)))
      : [...onPath('google-chrome-stable', 'google-chrome', 'chromium', 'chromium-browser', 'microsoft-edge', 'brave-browser'), ...newest(path.join(home, '.cache/ms-playwright'), ['chrome-linux/chrome', 'chrome-linux64/chrome'])];
  return list.find((f) => fs.existsSync(f)) || null;
}

type Listener = (method: string, params: any, sessionId?: string) => void;

export interface Chrome {
  send(method: string, params?: Record<string, unknown>, sessionId?: string, ms?: number): Promise<any>;
  on(l: Listener): void;
  close(): Promise<void>;
}

const open = new Set<ChildProcess>();
process.once('exit', () => open.forEach((c) => c.kill('SIGKILL')));

export async function launchChrome(o: { proxy?: string; args?: string[] } = {}): Promise<Chrome> {
  const bin = findChrome();
  if (!bin) throw new Error('No Chrome, Edge, Brave or Chromium was found on this machine');
  const profile = fs.mkdtempSync(path.join(os.tmpdir(), 'neurosploit-chrome-'));
  const child = spawn(bin, [
    '--headless=new', '--remote-debugging-pipe', `--user-data-dir=${profile}`, '--no-first-run', '--no-default-browser-check',
    '--disable-background-networking', '--disable-component-update', '--disable-sync', '--disable-default-apps', '--mute-audio', '--hide-scrollbars',
    '--password-store=basic', '--use-mock-keychain', '--disable-quic', '--force-webrtc-ip-handling-policy=disable_non_proxied_udp',
    // Everything goes through the proxy, this machine's own addresses too.
    ...(o.proxy ? [`--proxy-server=${o.proxy}`, '--proxy-bypass-list=<-loopback>'] : []),
    ...(o.args || []), 'about:blank',
  ], { stdio: ['ignore', 'ignore', 'pipe', 'pipe', 'pipe'] });
  open.add(child);
  const waiting = new Map<number, { resolve: (v: any) => void; reject: (e: Error) => void; timer: NodeJS.Timeout }>();
  const listeners: Listener[] = [];
  let next = 0;
  let gone = '';
  let err = '';
  child.stderr!.on('data', (d) => (err = (err + d).slice(-2000)));
  const fail = (why: string) => {
    gone ||= why;
    for (const w of waiting.values()) clearTimeout(w.timer), w.reject(new Error(gone));
    waiting.clear();
  };
  const exited = new Promise<void>((resolve) => {
    child.once('exit', (code) => {
      open.delete(child);
      fail(`The browser closed (${code ?? 'killed'})${err ? `: ${err.trim().split('\n').at(-1)!.slice(0, 200)}` : ''}`);
      // Its helpers may still be writing for a moment.
      fs.rm(profile, { recursive: true, force: true, maxRetries: 5, retryDelay: 200 }, () => resolve());
    });
    child.once('error', (e) => (open.delete(child), fail(`The browser did not start: ${e.message}`), resolve()));
  });
  const input = child.stdio[3] as NodeJS.WritableStream;
  input.on('error', () => {});
  let chunks: Buffer[] = [];
  (child.stdio[4] as NodeJS.ReadableStream).on('data', (d: Buffer) => {
    for (let i; (i = d.indexOf(0)) >= 0; d = d.subarray(i + 1)) {
      const m = JSON.parse(Buffer.concat([...chunks, d.subarray(0, i)]).toString('utf8'));
      chunks = [];
      const w = m.id && waiting.get(m.id);
      if (w) {
        waiting.delete(m.id);
        clearTimeout(w.timer);
        if (m.error) w.reject(new Error(m.error.message));
        else w.resolve(m.result);
      } else if (m.method) for (const l of listeners) l(m.method, m.params, m.sessionId);
    }
    if (d.length) chunks.push(d);
  });
  const c: Chrome = {
    send: (method, params = {}, sessionId, ms = 15_000) => new Promise((resolve, reject) => {
      if (gone) return reject(new Error(gone));
      const id = ++next;
      const timer = setTimeout(() => (waiting.delete(id), reject(new Error(`The browser did not answer (${method})`))), ms);
      waiting.set(id, { resolve, reject, timer });
      input.write(`${JSON.stringify({ id, method, params, ...(sessionId ? { sessionId } : {}) })}\0`);
    }),
    on: (l) => void listeners.push(l),
    close: async () => {
      if (gone) return exited;
      c.send('Browser.close', {}, undefined, 3000).catch(() => {});
      const t = setTimeout(() => child.kill('SIGKILL'), 3000);
      await exited;
      clearTimeout(t);
    },
  };
  try {
    await c.send('Browser.getVersion', {}, undefined, 30_000);
  } catch (e) {
    child.kill('SIGKILL');
    throw e;
  }
  return c;
}
