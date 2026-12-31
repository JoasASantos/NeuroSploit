/**
 * The app a run built, started and used in a real browser. Before the delivery contract is judged, the app is opened
 * at desktop and phone size; what the browser saw (errors, empty pages, content that does not fit) becomes facts for
 * the verifier, which can then click, type and look for itself.
 *
 * Static pages are served from memory. Apps with a server run in containers, or on this machine only when the person
 * gave the chat full access. The browser has an empty profile and reaches nothing but the app and public addresses.
 */
import { execFile } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import net from 'node:net';
import path from 'node:path';
import { findChrome, launchChrome, type Chrome } from '../browser/chrome.ts';
import { here, startAppProxy, type Where } from '../browser/app-proxy.ts';
import { launchConfig, serverLogs, serverStatus, startServer, stopServer, type LaunchServer } from '../dev-servers.ts';
import type { ToolImpl } from '../tools/index.ts';
import { IMAGE } from '../tools/tool-images.ts';
import { ARTIFACT_DIR, mimeOf, registerArtifact, SHOT_SOURCE } from './artifacts.ts';
import type { AppState } from './reducer.ts';
import { detectRuntime, dockerStatus } from './sandbox.ts';
import { IMAGES } from './stacks.ts';
import type { Output } from './verify-contract.ts';

export const APP_TOOL = 'app_browser';
const VIEWS = {
  desktop: { width: 1280, height: 800, mobile: false },
  tablet: { width: 820, height: 1180, mobile: true },
  phone: { width: 390, height: 844, mobile: true },
} as const;
type View = keyof typeof VIEWS;

const PAGE_JS = path.resolve(import.meta.dirname, '../../../extension/page.js');
const START_MS = 240_000;
const sleep = (ms: number) => new Promise<void>((r) => setTimeout(r, ms));

// ---------------------------------------------------------------- running the app

interface Running {
  /** Addresses as the app knows them, the likeliest page first. */
  urls: string[];
  /** The app's port → where it really answers on this machine. */
  ports: Map<number, Where>;
  /** Why it stopped or did not start, if it did. */
  trouble?: () => Promise<string>;
  stop: () => Promise<void>;
}

/** Installs what the project declares, inside its own folder. Fixed text: nothing of the project is put in it. */
const INSTALL = [
  'if [ -f package.json ] && [ ! -d node_modules ]; then',
  '  if [ -f bun.lock ] || [ -f bun.lockb ]; then bun install; elif [ -f pnpm-lock.yaml ]; then corepack enable; pnpm install; elif [ -f yarn.lock ]; then corepack enable; yarn install; elif [ -f package-lock.json ]; then npm ci || npm install; else npm install; fi',
  'elif [ -f requirements.txt ] || [ -f pyproject.toml ] || ls *.py >/dev/null 2>&1; then',
  '  python3 -m venv .venv && . .venv/bin/activate; if [ -f requirements.txt ]; then pip install -q -r requirements.txt; elif [ -f pyproject.toml ]; then pip install -q . || true; fi',
  '  grep -rqi fastapi --include=*.py . && pip install -q uvicorn',
  'elif [ -f composer.json ] && [ ! -d vendor ]; then composer install --no-interaction -q',
  'elif [ -f Gemfile ]; then bundle install --quiet',
  'elif [ -f mix.exs ]; then mix local.hex --force && mix local.rebar --force && mix deps.get; fi',
].join('\n');

const TYPES: Record<string, string> = { html: 'text/html; charset=utf-8', htm: 'text/html; charset=utf-8', css: 'text/css; charset=utf-8', js: 'text/javascript; charset=utf-8', mjs: 'text/javascript; charset=utf-8', json: 'application/json', svg: 'image/svg+xml', wasm: 'application/wasm', woff2: 'font/woff2', woff: 'font/woff', ico: 'image/x-icon' };

/** The run's pages as a website: files written as code, and pictures and media saved next to them. */
async function serveFiles(files: Map<string, string>, outputs: Output[], html?: string): Promise<Running> {
  const pages = [...files.keys()].filter((p) => /\.html?$/i.test(p)).sort((a, b) => Number(!/(^|\/)index\.html?$/i.test(a)) - Number(!/(^|\/)index\.html?$/i.test(b)) || a.split('/').length - b.split('/').length || a.localeCompare(b));
  const srv = http.createServer((req, res) => {
    const p = path.posix.normalize(decodeURIComponent(new URL(req.url || '/', 'http://x').pathname)).replace(/^\/+/, '');
    const name = [p, `${p.replace(/\/$/, '')}/index.html`.replace(/^\//, ''), `${p}.html`].find((x) => files.has(x));
    const media = !name && p ? outputs.find((o) => o.file && (o.name === p || o.name.endsWith(`/${p}`) || path.basename(o.name) === path.basename(p))) : undefined;
    const send = (type: string, body: string | Buffer) => void res.writeHead(200, { 'content-type': type, 'cache-control': 'no-store' }).end(body);
    try {
      if (name) return send(TYPES[path.extname(name).slice(1).toLowerCase()] || 'text/plain; charset=utf-8', files.get(name)!);
      if (media) return send(mimeOf(media.file!) || 'application/octet-stream', fs.readFileSync(media.file!));
      if (!p && html) return send(TYPES.html, html);
    } catch { /* gone from the disk */ }
    // A browser asks for this by itself: its absence is not the app's error.
    res.writeHead(p === 'favicon.ico' ? 204 : 404).end();
  });
  await new Promise<void>((r) => srv.listen(0, '127.0.0.1', r));
  srv.unref();
  const port = (srv.address() as net.AddressInfo).port;
  const root = `http://localhost:${port}/`;
  return {
    urls: html && !pages.some((p) => /^index\.html?$/i.test(p)) ? [root] : pages.map((p) => root + p.split('/').map(encodeURIComponent).join('/')),
    ports: new Map([[port, { host: '127.0.0.1', port }]]),
    stop: async () => (srv.close(), srv.closeAllConnections()),
  };
}

const docker = (args: string[], ms = 60_000) => new Promise<{ ok: boolean; out: string }>((resolve) => {
  execFile('docker', args, { timeout: ms, killSignal: 'SIGKILL', maxBuffer: 4e6 }, (e, stdout, stderr) => resolve({ ok: !e, out: `${stdout}${stderr}`.trim() }));
});

/**
 * Each server in a container of its toolchain; all share one network, so a page finds its API at localhost as it does
 * on the developer's machine. A small container owns that network and passes connections on from outside, because dev
 * servers usually listen on localhost only. Nothing outlives half an hour.
 */
async function startContainers(dir: string, servers: LaunchServer[], signal: AbortSignal): Promise<Running> {
  const base = `neurosploit-app-${crypto.randomBytes(5).toString('hex')}`;
  const names = [`${base}-net`];
  const limits = (memory: string) => ['--memory', memory, '--pids-limit', '512', '--security-opt', 'no-new-privileges', '--cap-drop', 'ALL', '--label', 'neurosploit=app-check'];
  const ports = servers.map((s) => s.port!);
  const forward = `const n=require('net');${JSON.stringify(ports)}.forEach((p,i)=>n.createServer(c=>{const o=n.connect({port:p,host:'localhost',autoSelectFamily:true,lookup:(h,q,f)=>f(null,[{address:'127.0.0.1',family:4},{address:'::1',family:6}])});c.on('error',()=>o.destroy());o.on('error',()=>c.destroy());c.pipe(o);o.pipe(c)}).listen(20000+i,'0.0.0.0'))`;
  const stop = async () => void (await docker(['rm', '-f', ...names], 30_000));
  try {
    // The image may have to be downloaded first.
    const net0 = await docker(['run', '-d', '--name', names[0], ...limits('256m'), ...ports.flatMap((_, i) => ['-p', `127.0.0.1::${20000 + i}`]), IMAGES.node, 'timeout', '1800', 'node', '-e', forward], 300_000);
    if (!net0.ok) throw new Error(`The container did not start: ${net0.out.slice(-300)}`);
    const map = new Map<number, Where>();
    for (const [i, p] of ports.entries()) map.set(p, { host: '127.0.0.1', port: Number((await docker(['port', names[0], String(20000 + i)])).out.match(/:(\d+)\s*$/m)?.[1]) });
    for (const [i, s] of servers.entries()) {
      signal.throwIfAborted();
      const cwd = path.resolve(dir, s.cwd || '.');
      if (cwd !== dir && !cwd.startsWith(dir + path.sep)) throw new Error(`"${s.name}": its folder must be inside the project`);
      const name = `${base}-${i}`;
      names.push(name);
      const env = Object.entries({ PORT: String(s.port), BROWSER: 'none', CI: '1', ...(s.env || {}) }).flatMap(([k, v]) => ['-e', `${k}=${v}`]);
      const r = await docker(['run', '-d', '--name', name, '--network', `container:${names[0]}`, '--cpus', '2', ...limits('2g'), ...env, '-v', `${dir}:/work`, '-w', path.posix.join('/work', path.relative(dir, cwd).split(path.sep).join('/')), IMAGES[detectRuntime(cwd)], 'timeout', '1800', 'sh', '-c', `${INSTALL}\n${s.command}`], 600_000);
      if (!r.ok) throw new Error(`The container of "${s.name}" did not start: ${r.out.slice(-300)}`);
    }
    return {
      ports: map, stop,
      urls: servers.map((s) => s.url || `http://localhost:${s.port}/`),
      trouble: async () => {
        const out: string[] = [];
        for (const [i, s] of servers.entries()) {
          const st = await docker(['inspect', '-f', '{{.State.Running}} {{.State.ExitCode}}', `${base}-${i}`]);
          if (!st.out.startsWith('true')) out.push(`"${s.name}" (${s.command}) stopped with exit code ${st.out.split(' ')[1]}:\n${(await docker(['logs', '--tail', '40', `${base}-${i}`])).out.slice(-2000)}`);
        }
        return out.join('\n');
      },
    };
  } catch (e) {
    await stop();
    throw e;
  }
}

/** On this machine, with the dev servers of the Preview tab. Only for chats with full access. */
async function startOnHost(userId: string, dir: string, servers: LaunchServer[]): Promise<Running> {
  const ports = new Map<number, Where>();
  const stop = async () => void (await Promise.all(servers.map((s) => stopServer(userId, dir, s.name))));
  try {
    for (const s of servers) {
      await startServer(userId, dir, process.platform === 'win32' ? s : { ...s, command: `exec sh -c '${`${INSTALL}\n${s.command}`.replaceAll("'", `'\\''`)}'` });
      ports.set(s.port!, here(s.port!));
    }
  } catch (e) {
    await stop();
    throw e;
  }
  return {
    ports, stop, urls: servers.map((s) => s.url || `http://localhost:${s.port}/`),
    trouble: async () => servers.map((s) => ({ s, st: serverStatus(userId, dir, s) })).filter((x) => x.st.status === 'exited').map(({ s, st }) => `"${s.name}" stopped with exit code ${st.exitCode}:\n${serverLogs(userId, dir, s.name).slice(-40).join('\n').slice(-2000)}`).join('\n'),
  };
}

/** The first answer of an address through the app's real port: whether it is a page, or null while nobody answers. */
const probe = (url: string, ports: Map<number, Where>) => new Promise<{ status: number; html: boolean } | null>((resolve) => {
  const u = new URL(url);
  const req = http.get({ ...ports.get(Number(u.port) || 80), path: u.pathname + u.search, headers: { host: u.host, accept: 'text/html' }, timeout: 15_000 }, (r) => {
    r.resume();
    resolve({ status: r.statusCode || 0, html: /text\/html/.test(String(r.headers['content-type'])) || ((r.statusCode || 0) >= 300 && (r.statusCode || 0) < 400) });
  });
  req.on('timeout', () => req.destroy());
  req.on('error', () => resolve(null));
});

// ---------------------------------------------------------------- the browser

interface Shot { id: string; name: string; view: string; url: string }

class AppBrowser {
  shots: Shot[] = [];
  /** Things done on request, not by the first look. */
  used = 0;
  private view: View = 'desktop';
  private world = 0;
  private frame = '';
  private errors: string[] = [];
  private failed = new Map<string, { url: string; method: string }>();
  private asked: string[] = [];
  private queue: Promise<unknown> = Promise.resolve();
  private chrome: Chrome;
  private session: string;
  private home: string;
  private ports: Map<number, Where>;
  private save: (png: string, name: string) => string | null;

  constructor(chrome: Chrome, session: string, home: string, ports: Map<number, Where>, save: (png: string, name: string) => string | null) {
    this.chrome = chrome;
    this.session = session;
    this.home = home;
    this.ports = ports;
    this.save = save;
    chrome.on((m, p, s) => {
      if (s === this.session) this.event(m, p);
      // Only one page is watched: a new tab is noted, not left running.
      else if (m === 'Target.targetCreated' && p.targetInfo.type === 'page' && p.targetInfo.openerId) {
        this.asked.push(`new tab: ${p.targetInfo.url || 'about:blank'}`);
        chrome.send('Target.closeTarget', { targetId: p.targetInfo.targetId }).catch(() => {});
      }
    });
  }

  private cdp(method: string, params: Record<string, unknown> = {}, ms?: number) {
    return this.chrome.send(method, params, this.session, ms);
  }

  private own(url: string) {
    try {
      const u = new URL(url);
      return ['localhost', '127.0.0.1', '[::1]'].includes(u.hostname) && this.ports.has(Number(u.port) || 80);
    } catch {
      return false;
    }
  }

  private event(method: string, p: any) {
    const add = (text: string) => { if (this.errors.length < 60 && !this.errors.includes(text)) this.errors.push(text.slice(0, 500)); };
    if (method === 'Runtime.exceptionThrown') add(`Uncaught: ${p.exceptionDetails.exception?.description?.split('\n').slice(0, 2).join(' ') || p.exceptionDetails.text}`);
    else if (method === 'Runtime.consoleAPICalled' && p.type === 'error') add(`console.error: ${p.args.map((a: any) => a.value ?? a.description ?? '').join(' ')}`);
    else if (method === 'Network.requestWillBeSent') this.failed.set(p.requestId, { url: p.request.url, method: p.request.method });
    else if (method === 'Network.responseReceived' && p.response.status >= 400) add(`${p.response.status} ${this.failed.get(p.requestId)?.method || 'GET'} ${p.response.url}`);
    else if (method === 'Network.loadingFailed' && !p.canceled && p.blockedReason !== 'inspector') add(`Failed to load ${this.failed.get(p.requestId)?.url || 'a file'}: ${p.errorText}`);
    else if (method === 'Page.javascriptDialogOpening') {
      this.asked.push(`${p.type}: ${p.message}`.slice(0, 300));
      this.cdp('Page.handleJavaScriptDialog', { accept: true, promptText: p.defaultPrompt || '' }).catch(() => {});
    } else if (method === 'Page.frameNavigated' && !p.frame.parentId) (this.frame = p.frame.id), (this.world = 0);
    else if (method === 'Fetch.requestPaused') {
      // Trying the app must not send anything to the outside world: other sites can only be read.
      const ok = ['GET', 'HEAD', 'OPTIONS'].includes(p.request.method) || this.own(p.request.url);
      if (!ok) add(`Not sent (this check never sends data to other sites): ${p.request.method} ${p.request.url}`);
      this.cdp(ok ? 'Fetch.continueRequest' : 'Fetch.failRequest', { requestId: p.requestId, ...(ok ? {} : { errorReason: 'BlockedByClient' }) }).catch(() => {});
    }
  }

  async start() {
    await this.chrome.send('Target.setDiscoverTargets', { discover: true });
    for (const d of ['Page', 'Runtime', 'Network']) await this.cdp(`${d}.enable`);
    await this.cdp('Fetch.enable', { patterns: [{ urlPattern: '*' }] });
    this.frame = (await this.cdp('Page.getFrameTree')).frameTree.frame.id;
  }

  async size(view: View) {
    this.view = view;
    const v = VIEWS[view];
    await this.cdp('Emulation.setDeviceMetricsOverride', { width: v.width, height: v.height, deviceScaleFactor: 1, mobile: v.mobile });
    await this.cdp('Emulation.setTouchEmulationEnabled', { enabled: v.mobile });
  }

  async open(to = this.home) {
    const url = new URL(to, this.home).toString();
    if (!this.own(url)) throw new Error(`Only the app can be opened here (${new URL(this.home).origin})`);
    const r = await this.cdp('Page.navigate', { url }, 60_000);
    if (r.errorText) throw new Error(`The page did not open: ${r.errorText}`);
    await this.settle();
  }

  /** Until the page is loaded and nothing changes any more, or a few seconds pass. */
  async settle(ms = 8000) {
    const end = Date.now() + ms;
    let before = '';
    await sleep(150);
    while (Date.now() < end) {
      const r = await this.cdp('Runtime.evaluate', { expression: 'document.readyState + document.getElementsByTagName("*").length + ":" + (document.body?.innerText.length || 0) + location.href', returnByValue: true }).catch(() => null);
      const now = String(r?.result?.value || '');
      if (now.startsWith('complete') && now === before) return;
      before = now;
      await sleep(300);
    }
  }

  /** Run a page helper, in a world the page's own code cannot touch. */
  async page(command: string, args: Record<string, unknown> = {}): Promise<any> {
    for (let attempt = 0; ; attempt++) {
      try {
        if (!this.world) {
          const { executionContextId } = await this.cdp('Page.createIsolatedWorld', { frameId: this.frame, worldName: 'neurosploit' });
          await this.cdp('Runtime.evaluate', { expression: fs.readFileSync(PAGE_JS, 'utf8'), contextId: executionContextId });
          this.world = executionContextId;
        }
        const r = await this.cdp('Runtime.evaluate', { expression: `__neurosploit6(${JSON.stringify(command)}, ${JSON.stringify(args)})`, contextId: this.world, awaitPromise: true, returnByValue: true }, 25_000);
        if (r.exceptionDetails) throw new Error(r.exceptionDetails.text);
        const v = r.result?.value;
        if (v?.error) throw Object.assign(new Error(v.error), { answer: true });
        return v;
      } catch (e: any) {
        // The page was replaced while asking.
        if (e.answer || attempt || !/context|navigat|frame/i.test(e.message)) throw e;
        this.world = 0;
        await this.settle(3000);
      }
    }
  }

  async shot(name: string, full = false) {
    const v = VIEWS[this.view];
    const clip = full ? { x: 0, y: 0, width: v.width, height: Math.min(4000, (await this.page('layout')).height), scale: 1 } : undefined;
    const { data } = await this.cdp('Page.captureScreenshot', { format: 'png', ...(clip ? { clip, captureBeyondViewport: true } : {}) }, 30_000);
    const clean = name.toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '').slice(0, 40) || this.view;
    let unique = clean;
    for (let i = 2; this.shots.some((s) => s.name === unique); i++) unique = `${clean}-${i}`;
    const id = this.shots.length < 40 ? this.save(data, unique) : null;
    if (id) this.shots.push({ id, name: unique, view: this.view, url: (await this.page('viewport')).url });
    return { name: unique, data: data as string };
  }

  takeErrors() {
    const e = [...this.errors, ...this.asked.map((a) => (a.startsWith('new tab: ') ? `The page opened a ${a} (closed by this check; use open to look at it)` : `The page asked (answered yes) — ${a}`))];
    this.errors = [];
    this.asked = [];
    return e;
  }

  private async click(a: Record<string, any>) {
    const p = await this.page('point', { ...a, pressing: true });
    const send = (type: string, more = {}) => this.cdp('Input.dispatchMouseEvent', { type, x: p.x, y: p.y, button: 'left', clickCount: 1, ...more });
    await send('mouseMoved', { button: 'none' });
    if (a.command === 'hover') return { over: p.name };
    await send('mousePressed', { buttons: 1 });
    await send('mouseReleased');
    await this.settle(5000);
    return { clicked: p.name || p.role, ...(p.covered ? { warning: `"${p.covered}" was on top of it and took the click` } : {}) };
  }

  private async press(a: Record<string, any>) {
    if (a.ref || a.target || a.selector) await this.page('focus', a);
    const key = String(a.key || 'Enter');
    const code = ({ Enter: 13, Tab: 9, Escape: 27, Backspace: 8, ArrowLeft: 37, ArrowUp: 38, ArrowRight: 39, ArrowDown: 40, ' ': 32, Space: 32 } as Record<string, number>)[key] || (key.length === 1 ? key.toUpperCase().charCodeAt(0) : 0);
    if (!code) throw new Error(`Unknown key "${key}"`);
    const text = key === 'Enter' ? '\r' : key === 'Space' ? ' ' : key.length === 1 ? key : undefined;
    const k = { key: key === 'Space' ? ' ' : key, code: /^[a-z]$/i.test(key) ? `Key${key.toUpperCase()}` : /^\d$/.test(key) ? `Digit${key}` : key === ' ' ? 'Space' : key, windowsVirtualKeyCode: code };
    await this.cdp('Input.dispatchKeyEvent', { type: text ? 'keyDown' : 'rawKeyDown', ...k, ...(text ? { text } : {}) });
    await this.cdp('Input.dispatchKeyEvent', { type: 'keyUp', ...k });
    await this.settle(5000);
    return { pressed: key };
  }

  private async act(a: Record<string, any>): Promise<unknown> {
    const at = async (o: any) => {
      const errors = this.takeErrors();
      const v = await this.page('viewport');
      return { ...o, page: { title: v.title, url: v.url, size: this.view }, ...(errors.length ? { errors } : {}) };
    };
    switch (a.command) {
      case 'open':
        await this.open(a.url || undefined);
        return at({ ok: true });
      case 'size':
        if (!(a.size in VIEWS)) throw new Error(`size is one of: ${Object.keys(VIEWS).join(', ')}`);
        await this.size(a.size);
        await this.open((await this.page('viewport')).url);
        return at({ ok: true, layout: await this.page('layout') });
      case 'click': case 'hover': return at(await this.click(a));
      case 'press': return at(await this.press(a));
      case 'type': return at(await this.page('type', { ...a, clear: a.clear !== false }));
      case 'fill_form': return at(await this.page('fill_form', a));
      case 'screenshot': {
        const s = await this.shot(String(a.name || this.view), a.full === true);
        return { ...(await at({ screenshot: s.name })), [IMAGE]: { mime: 'image/png', data: s.data } };
      }
      case 'errors': return at({ note: this.errors.length ? undefined : 'No new errors since the last command' });
      case 'elements': case 'text': case 'find': case 'scroll': case 'wait_for': case 'extract': case 'layout':
        return at(await this.page(a.command === 'text' ? 'get_page_text' : a.command, { ...a }));
      default: throw new Error(`Unknown command: ${a.command}`);
    }
  }

  tool(): ToolImpl {
    return {
      label: 'App browser', category: 'web', untrusted: true,
      def: {
        name: APP_TOOL,
        description: 'Use the app this run built, in a real browser where it is open right now. elements lists what can be used (each with a ref); click, type, fill_form and press use a ref or target (the text it shows). Every answer includes new page errors. screenshot shows you the page and keeps the picture as evidence: give it a name that says what it shows. size switches between desktop, tablet and phone and loads the page again. open goes to another address of the app. What you do changes only this copy of the app.',
        parameters: {
          type: 'object',
          properties: {
            command: { type: 'string', enum: ['open', 'elements', 'text', 'click', 'hover', 'type', 'fill_form', 'press', 'scroll', 'find', 'wait_for', 'extract', 'screenshot', 'size', 'layout', 'errors'] },
            url: { type: 'string', description: 'For open: a path such as "/settings" (default: the first page)' },
            ref: { type: 'string' }, target: { type: 'string', description: 'The text a button, link or field shows' }, selector: { type: 'string', description: 'CSS selector' },
            text: { type: 'string', description: 'Text to type, find, wait for, or filter elements by' },
            clear: { type: 'boolean', description: 'false adds to what a field has instead of replacing it' },
            fields: { type: 'array', description: 'For fill_form: [{ "target": "Email", "value": "ana@example.com" }]', items: { type: 'object' } },
            key: { type: 'string', description: 'For press: Enter, Escape, Tab, ArrowDown…' },
            to: { type: 'string', enum: ['top', 'bottom', 'element'] }, by: { type: 'number' }, seconds: { type: 'number' },
            rows: { type: 'string' }, fields_of_rows: { type: 'object' },
            size: { type: 'string', enum: Object.keys(VIEWS) },
            name: { type: 'string', description: 'For screenshot: a short name, e.g. "task added"' },
            full: { type: 'boolean', description: 'For screenshot: the whole page, not only what is visible' },
          },
          required: ['command'],
        },
      },
      // One thing at a time, also when a model asks for several together.
      run: (args) => {
        const a: Record<string, any> = { ...args, ...(args.fields_of_rows ? { fields: args.fields_of_rows } : {}) };
        const turn = this.queue.catch(() => {}).then(() => this.act(a));
        this.queue = turn;
        return turn.then((v) => (this.used++, v));
      },
    };
  }

  /** The look every app gets, whatever the model does afterwards. */
  async firstLook(round: string): Promise<string[]> {
    const facts: string[] = [];
    for (const view of ['desktop', 'phone'] as const) {
      await this.size(view);
      await this.open();
      const l = await this.page('layout');
      const s = await this.shot(`${view}${round}`);
      const errors = this.takeErrors();
      const v = VIEWS[view];
      facts.push(`- ${view} (${v.width}×${v.height}), screenshot "${s.name}": title "${l.title}", ${l.characters} characters of text, ${l.drawn} pictures or drawings.${!l.characters && !l.drawn ? ' THE PAGE IS EMPTY.' : ''}${l.contentWidth > l.width + 2 ? ` The content is ${l.contentWidth} pixels wide and does not fit${l.wide.length ? ` (${l.wide.join(', ')})` : ''}.` : ''}${l.broken.length ? ` Pictures that did not load: ${l.broken.join(', ')}.` : ''}${errors.length ? `\n  Errors: ${errors.slice(0, 12).join('\n  ')}` : ' No errors.'}`);
      this.seen.push(...errors.filter((e) => !this.seen.includes(e)));
    }
    await this.size('desktop');
    await this.open();
    this.takeErrors();
    return facts;
  }
  seen: string[] = [];
}

// ---------------------------------------------------------------- putting it together

export interface AppCheck {
  /** For the verifier's known facts. */
  facts: string;
  state: AppState;
  tool?: ToolImpl;
  /** Whether the verifier did something in the app (not only the first look). */
  used: () => boolean;
  shots: () => Shot[];
  close: () => Promise<void>;
}

const nothing = (facts: string, state: AppState): AppCheck => ({ facts, state, used: () => false, shots: () => [], close: async () => {} });

/**
 * Start and open what the run built. Null when there is nothing with a page. Never throws for an app that does not
 * work: that is a finding.
 */
export async function openApp(o: {
  runId: string; userId: string; files: Map<string, string>; outputs: Output[]; html?: string;
  /** A copy of the project on disk, for apps with a server. */
  copy: () => string;
  fullAccess?: boolean; round?: number; signal: AbortSignal; log: (m: string, level?: 'info' | 'warn') => void;
}): Promise<AppCheck | null> {
  const hasPage = !!o.html || [...o.files.keys()].some((p) => /\.html?$/i.test(p) && !p.startsWith('acceptance/'));
  const programs = [...o.files.keys()].some((p) => /(^|\/)(package\.json|launch\.json|manage\.py|composer\.json|Gemfile|mix\.exs|pom\.xml|build\.gradle(\.kts)?|go\.mod|Cargo\.toml|pubspec\.yaml)$|\.(py|csproj)$/i.test(p));
  if (!hasPage && !programs) return null;
  let servers: LaunchServer[] = [];
  let dir = '';
  if (programs) {
    dir = o.copy();
    const config = launchConfig(dir);
    // A page that needs no program is served from here.
    servers = config.servers.filter((s) => s.port && !(config.source === 'detected' && s.command.startsWith('python3 -m http.server'))).slice(0, 4);
  }
  if (!servers.length && !hasPage) return null;
  const not = (why: string) => {
    o.log(`The app was not opened in a browser: ${why}`, 'warn');
    return nothing(`- The app was NOT opened in a browser: ${why}. Do not claim to have used it.`, { status: 'not_opened', why, errors: [], shots: [] });
  };
  if (!findChrome()) return not('no Chrome, Edge, Brave or Chromium was found on the NeuroSploit machine');
  const inDocker = servers.length > 0 && (await dockerStatus()).ok;
  if (servers.length && !inDocker && !o.fullAccess) return not('it needs a server, and Docker is not running, so there is nowhere safe to start it');

  let app: Running | null = null;
  let proxy: Awaited<ReturnType<typeof startAppProxy>> | null = null;
  let chrome: Chrome | null = null;
  const close = async () => {
    o.signal.removeEventListener('abort', onAbort);
    await chrome?.close().catch(() => {});
    proxy?.close();
    await app?.stop().catch(() => {});
  };
  const onAbort = () => void close();
  try {
    app = servers.length ? await (inDocker ? startContainers(dir, servers, o.signal) : startOnHost(o.userId, dir, servers)) : await serveFiles(o.files, o.outputs, o.html);
    o.signal.addEventListener('abort', onAbort, { once: true });
    // Every server up, or one of them down for good.
    const answers = new Map<string, { status: number; html: boolean }>();
    for (const end = Date.now() + START_MS; answers.size < app.urls.length; ) {
      o.signal.throwIfAborted();
      for (const u of app.urls) if (!answers.has(u)) { const r = await probe(u, app.ports); if (r) answers.set(u, r); }
      if (answers.size === app.urls.length) break;
      const trouble = await app.trouble?.();
      if (trouble || Date.now() > end) {
        const why = trouble || `${app.urls.filter((u) => !answers.has(u)).join(', ')} did not answer within ${START_MS / 60_000} minutes`;
        o.log('The app did not start', 'warn');
        await close();
        return nothing(`- The app was started and DID NOT WORK:\n${why}`, { status: 'failed', why: why.slice(0, 1500), errors: [], shots: [] });
      }
      await sleep(700);
    }
    const home = app.urls.find((u) => { const r = answers.get(u)!; return r.html && r.status < 400; }) || app.urls.find((u) => answers.get(u)!.html);
    if (!home) {
      const facts = `- The app was started and answers, but has no page to open: ${app.urls.map((u) => `${u} → ${answers.get(u)!.status}`).join(', ')}.`;
      await close();
      return nothing(facts, { status: 'no_page', errors: [], shots: [] });
    }
    proxy = await startAppProxy(app.ports);
    chrome = await launchChrome({ proxy: proxy.url });
    await chrome.send('Browser.setDownloadBehavior', { behavior: 'deny' }).catch(() => {});
    const { targetId } = await chrome.send('Target.createTarget', { url: 'about:blank' });
    const { sessionId } = await chrome.send('Target.attachToTarget', { targetId, flatten: true });
    // Each look keeps its own pictures: a later one must not replace the evidence of an earlier one.
    const folder = path.join(ARTIFACT_DIR, o.runId.replace(/[^\w-]/g, ''), `app-check-${Date.now().toString(36)}`);
    const save = (png: string, name: string) => {
      fs.mkdirSync(folder, { recursive: true });
      const file = path.join(folder, `${name}.png`);
      fs.writeFileSync(file, Buffer.from(png, 'base64'));
      return registerArtifact({ userId: o.userId, runId: o.runId, file, source: SHOT_SOURCE });
    };
    const b = new AppBrowser(chrome, sessionId, home, app.ports, save);
    await b.start();
    const look = await b.firstLook(o.round ? `-again${o.round > 1 ? o.round : ''}` : '');
    o.log(`The app was opened in a browser${b.seen.length ? `: ${b.seen.length} error(s) on the page` : ' without errors'}`, b.seen.length ? 'warn' : 'info');
    const others = app.urls.filter((u) => u !== home).slice(0, 12);
    return {
      facts: [`- The app was started and opened in a real browser at ${home}. It is still open: use ${APP_TOOL} to try it.${others.length ? ` Also there: ${others.join(', ')}.` : ''}`, ...look].join('\n'),
      state: { status: 'opened', url: home, errors: b.seen.slice(0, 20), shots: b.shots.map(({ id, name, view }) => ({ id, name, view })) },
      tool: b.tool(), used: () => b.used > 0, shots: () => b.shots, close,
    };
  } catch (e: any) {
    await close();
    o.signal.throwIfAborted();
    return not(String(e?.message || e).slice(0, 500));
  }
}

/** What the verifier is told about using the app. */
export const APP_BRIEF = [
  `The app is open in a browser: use it with ${APP_TOOL}, like a person who just received it. This is the best proof there is for anything with a screen.`,
  '- For every item with a screen, do what its criteria say: click the buttons, fill in the forms, and check that the page changed as promised. Try one wrong input where it matters. Look at desktop and phone size.',
  '- Take a named screenshot of each result that proves (or disproves) something, and look at it: text cut off, things on top of each other or unreadable colours are defects when they get in the way of using it.',
  '- An error on the page fails an item only when it breaks something the item promises. Data the app sends to other sites is held back by this check: that is not the app\'s fault.',
  '- In the JSON, add to each item you tried in the app: "used":true, and "screenshots":["names of the screenshots that show it"].',
].join('\n');
