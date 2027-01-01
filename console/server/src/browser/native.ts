/**
 * A browser of this instance's own, driven by the agents.
 *
 * The console used to reach a browser only through an extension in the operator's Chrome. For offensive work
 * that is the wrong browser: it carries the operator's sign-ins, their cookies and their history, and
 * pointing it at a target means every request to that target leaves with whatever that profile happens to
 * hold. Here each run gets its own headless browser with an empty profile, started and killed by the server.
 * It knows nothing, so it cannot leak anything, and what it does carry — a session it was given, a cookie a
 * target set — belongs to the engagement and dies with the run.
 *
 * The page-side helpers are the same file the extension injects (`extension/page.js`), so the commands an
 * agent already knows behave the same here. What differs is underneath: clicks and keys are dispatched as
 * real input events through the debugger rather than synthesised in the page, which is both closer to a
 * person and harder for a target to tell apart from one.
 */
import fs from 'node:fs';
import path from 'node:path';
import { findChrome, launchChrome, type Chrome } from './chrome.ts';

const PAGE_JS = path.resolve(import.meta.dirname, '../../../extension/page.js');
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

/** Whether this machine has a browser to drive at all. */
export const nativeBrowserAvailable = () => findChrome() !== null;

interface Tab {
  targetId: string;
  session: string;
  /** The isolated world page.js lives in, per frame. 0 when it must be made again. */
  world: number;
  frame: string;
  url: string;
  title: string;
  console: string[];
  /** A question the page asked that nobody has answered yet. */
  dialog: { type: string; message: string } | null;
}

const KEYS: Record<string, number> = {
  Enter: 13, Tab: 9, Escape: 27, Backspace: 8, Delete: 46, ArrowLeft: 37, ArrowUp: 38,
  ArrowRight: 39, ArrowDown: 40, Home: 36, End: 35, PageUp: 33, PageDown: 34, ' ': 32, Space: 32,
};

export class NativeBrowser {
  private chrome: Chrome;
  private tabs = new Map<number, Tab>();
  private order: number[] = [];
  private nextId = 1;
  private current = 0;
  /** Queue: one command at a time, so a click and the screenshot after it cannot interleave. */
  private queue: Promise<unknown> = Promise.resolve();
  lastUsed = Date.now();

  private constructor(chrome: Chrome) {
    this.chrome = chrome;
    chrome.on((method, p, session) => this.event(method, p, session));
  }

  static async start(o: { proxy?: string } = {}) {
    const b = new NativeBrowser(await launchChrome({ proxy: o.proxy }));
    await b.chrome.send('Target.setDiscoverTargets', { discover: true });
    return b;
  }

  close() {
    return this.chrome.close();
  }

  // ---------------------------------------------------------------- events

  private tabBySession(session?: string) {
    if (!session) return null;
    for (const t of this.tabs.values()) if (t.session === session) return t;
    return null;
  }

  private event(method: string, p: any, session?: string) {
    const t = this.tabBySession(session);
    if (!t) return;
    if (method === 'Runtime.consoleAPICalled') {
      const text = `${p.type}: ${p.args.map((a: any) => a.value ?? a.description ?? '').join(' ')}`;
      if (t.console.length < 500) t.console.push(text.slice(0, 1000));
    } else if (method === 'Runtime.exceptionThrown') {
      const d = p.exceptionDetails;
      if (t.console.length < 500) t.console.push(`error: ${d.exception?.description?.split('\n')[0] || d.text}`.slice(0, 1000));
    } else if (method === 'Page.javascriptDialogOpening') {
      /*
       * The page asked something. It is answered "no" and the question is handed back, because a model that
       * clicks through a confirmation it never read is how a run deletes something. Saying yes takes a
       * second call that quotes the question.
       */
      t.dialog = { type: p.type, message: String(p.message ?? '') };
      this.cdp(t, 'Page.handleJavaScriptDialog', { accept: false }).catch(() => {});
    } else if (method === 'Page.frameNavigated' && !p.frame.parentId) {
      t.frame = p.frame.id;
      t.world = 0;
      t.url = p.frame.url;
    }
  }

  // ---------------------------------------------------------------- tabs

  private cdp(t: Tab, method: string, params: Record<string, unknown> = {}, ms?: number) {
    return this.chrome.send(method, params, t.session, ms);
  }

  private tab(id?: number): Tab {
    const key = id || this.current;
    const t = key && this.tabs.get(key);
    if (!t) throw new Error(id ? `This run has no tab ${id}.` : 'No page is open yet. Use navigate with a url first.');
    return t;
  }

  private async openTab(url = 'about:blank'): Promise<number> {
    const { targetId } = await this.chrome.send('Target.createTarget', { url: 'about:blank' }, undefined, 30_000);
    const { sessionId } = await this.chrome.send('Target.attachToTarget', { targetId, flatten: true }, undefined, 30_000);
    const t: Tab = { targetId, session: sessionId, world: 0, frame: '', url: 'about:blank', title: '', console: [], dialog: null };
    const id = this.nextId++;
    this.tabs.set(id, t);
    this.order.push(id);
    this.current = id;
    for (const d of ['Page', 'Runtime', 'Network']) await this.cdp(t, `${d}.enable`);
    t.frame = (await this.cdp(t, 'Page.getFrameTree')).frameTree.frame.id;
    if (url && url !== 'about:blank') await this.navigate(t, url);
    return id;
  }

  private async closeTab(id: number) {
    const t = this.tab(id);
    await this.chrome.send('Target.closeTarget', { targetId: t.targetId }).catch(() => {});
    this.tabs.delete(id);
    this.order = this.order.filter((x) => x !== id);
    if (this.current === id) this.current = this.order.at(-1) ?? 0;
  }

  // ---------------------------------------------------------------- page

  private async navigate(t: Tab, url: string) {
    const r = await this.cdp(t, 'Page.navigate', { url }, 60_000);
    if (r.errorText) throw new Error(`The page did not open: ${r.errorText}`);
    t.world = 0;
    await this.settle(t);
    return this.where(t);
  }

  /** Until the page is loaded and stops changing, or a few seconds pass. */
  private async settle(t: Tab, ms = 8000) {
    const end = Date.now() + ms;
    let before = '';
    await sleep(120);
    while (Date.now() < end) {
      const r = await this.cdp(t, 'Runtime.evaluate', {
        expression: 'document.readyState + document.getElementsByTagName("*").length + ":" + (document.body?.innerText.length || 0) + location.href',
        returnByValue: true,
      }).catch(() => null);
      const now = String(r?.result?.value || '');
      if (now.startsWith('complete') && now === before) return;
      before = now;
      await sleep(250);
    }
  }

  private async where(t: Tab) {
    const r = await this.cdp(t, 'Runtime.evaluate', { expression: '({u:location.href,t:document.title})', returnByValue: true }).catch(() => null);
    t.url = r?.result?.value?.u ?? t.url;
    t.title = r?.result?.value?.t ?? t.title;
    return { url: t.url, title: t.title };
  }

  /** Run a page helper in a world the page's own scripts cannot reach or overwrite. */
  private async page(t: Tab, command: string, args: Record<string, unknown> = {}): Promise<any> {
    for (let attempt = 0; ; attempt++) {
      try {
        if (!t.world) {
          const { executionContextId } = await this.cdp(t, 'Page.createIsolatedWorld', { frameId: t.frame, worldName: 'neurosploit' });
          await this.cdp(t, 'Runtime.evaluate', { expression: fs.readFileSync(PAGE_JS, 'utf8'), contextId: executionContextId });
          t.world = executionContextId;
        }
        const r = await this.cdp(t, 'Runtime.evaluate', {
          expression: `__neurosploit6(${JSON.stringify(command)}, ${JSON.stringify(args)})`,
          contextId: t.world, awaitPromise: true, returnByValue: true,
        }, 25_000);
        if (r.exceptionDetails) throw new Error(r.exceptionDetails.text);
        const v = r.result?.value;
        if (v?.error) throw Object.assign(new Error(v.error), { answer: true });
        return v;
      } catch (e: any) {
        // The page was replaced while we were asking it something.
        if (e.answer || attempt || !/context|navigat|frame/i.test(e.message)) throw e;
        t.world = 0;
        await this.settle(t, 3000);
      }
    }
  }

  // ---------------------------------------------------------------- input

  private async mouse(t: Tab, a: Record<string, any>) {
    const byPoint = typeof a.x === 'number' && typeof a.y === 'number';
    const p = byPoint ? { x: a.x, y: a.y, name: `(${a.x}, ${a.y})`, covered: '' } : await this.page(t, 'point', { ...a, pressing: true });
    const button = a.button || 'left';
    const send = (type: string, more: Record<string, unknown> = {}) =>
      this.cdp(t, 'Input.dispatchMouseEvent', { type, x: p.x, y: p.y, button, clickCount: 1, ...more });

    await send('mouseMoved', { button: 'none' });
    if (a.command === 'hover') return { over: p.name, ...(await this.where(t)) };

    if (a.command === 'drag') {
      const to = typeof a.to_x === 'number' ? { x: a.to_x, y: a.to_y } : null;
      if (!to) throw new Error('drag needs to_x and to_y');
      await send('mousePressed', { buttons: 1 });
      await this.cdp(t, 'Input.dispatchMouseEvent', { type: 'mouseMoved', x: to.x, y: to.y, button, buttons: 1 });
      await this.cdp(t, 'Input.dispatchMouseEvent', { type: 'mouseReleased', x: to.x, y: to.y, button, clickCount: 1 });
      await this.settle(t, 4000);
      return { dragged: p.name, to, ...(await this.where(t)) };
    }

    const count = Math.min(3, Math.max(1, Number(a.count) || 1));
    for (let i = 1; i <= count; i++) {
      await send('mousePressed', { buttons: button === 'right' ? 2 : 1, clickCount: i });
      await send('mouseReleased', { clickCount: i });
    }
    await this.settle(t, 5000);
    return { clicked: p.name || p.role || 'the page', ...(p.covered ? { warning: `"${p.covered}" was on top of it and took the click` } : {}), ...(await this.where(t)) };
  }

  private async key(t: Tab, a: Record<string, any>) {
    if (a.ref || a.target || a.selector) await this.page(t, 'focus', a);
    const key = String(a.key || 'Enter');
    const code = KEYS[key] ?? (key.length === 1 ? key.toUpperCase().charCodeAt(0) : 0);
    if (!code) throw new Error(`Unknown key "${key}".`);
    const text = key === 'Enter' ? '\r' : key === 'Space' ? ' ' : key.length === 1 ? key : undefined;
    const k = {
      key: key === 'Space' ? ' ' : key,
      code: /^[a-z]$/i.test(key) ? `Key${key.toUpperCase()}` : /^\d$/.test(key) ? `Digit${key}` : key === ' ' ? 'Space' : key,
      windowsVirtualKeyCode: code,
    };
    await this.cdp(t, 'Input.dispatchKeyEvent', { type: text ? 'keyDown' : 'rawKeyDown', ...k, ...(text ? { text } : {}) });
    await this.cdp(t, 'Input.dispatchKeyEvent', { type: 'keyUp', ...k });
    await this.settle(t, 5000);
    return { pressed: key, ...(await this.where(t)) };
  }

  // ---------------------------------------------------------------- commands

  /** One command at a time: a click and the screenshot that reads its result must not interleave. */
  run(command: string, args: Record<string, any> = {}): Promise<any> {
    const next = this.queue.then(() => this.exec(command, args), () => this.exec(command, args));
    this.queue = next.catch(() => {});
    return next;
  }

  private async exec(command: string, a: Record<string, any>): Promise<any> {
    this.lastUsed = Date.now();

    if (command === 'tabs_create') return { tabId: await this.openTab(String(a.url || 'about:blank')) };
    if (command === 'tabs_list')
      return {
        tabs: await Promise.all(this.order.map(async (id) => ({ tabId: id, current: id === this.current, ...(await this.where(this.tabs.get(id)!)) }))),
      };
    if (command === 'tabs_find') {
      const q = String(a.text || '').toLowerCase();
      const all = await Promise.all(this.order.map(async (id) => ({ tabId: id, ...(await this.where(this.tabs.get(id)!)) })));
      return { tabs: all.filter((t) => !q || `${t.title} ${t.url}`.toLowerCase().includes(q)) };
    }
    if (command === 'use_tab') {
      this.tab(Number(a.tabId));
      this.current = Number(a.tabId);
      return { tabId: this.current, ...(await this.where(this.tab())) };
    }
    if (command === 'tabs_close') {
      await this.closeTab(Number(a.tabId) || this.current);
      return { closed: true, tabs: this.order.length };
    }

    if (command === 'navigate') {
      const url = String(a.url || '').trim();
      if (!url) throw new Error('navigate needs a url.');
      // An address already open is reused, so a run does not collect a tab per visit.
      if (!a.reload) {
        for (const id of this.order) if (this.tabs.get(id)!.url === url) { this.current = id; return { tabId: id, ...(await this.where(this.tab(id))) }; }
      }
      if (!this.current) return { tabId: await this.openTab(url), ...(await this.where(this.tab())) };
      return { tabId: this.current, ...(await this.navigate(this.tab(), url)) };
    }

    const t = this.tab(Number(a.tabId) || undefined);

    /*
     * A question the page asked is answered before anything else is attempted, because until it is answered
     * the page is frozen and every other command would time out against a modal nobody can see.
     */
    if (t.dialog) {
      const asked = t.dialog;
      if (String(a.accept_dialog || '').trim() && String(a.accept_dialog).trim() === asked.message.trim()) {
        await this.cdp(t, 'Page.handleJavaScriptDialog', { accept: true, promptText: String(a.dialog_text ?? '') }).catch(() => {});
        t.dialog = null;
        await this.settle(t, 5000);
      } else {
        t.dialog = null;
        return { asked: asked.message, type: asked.type, answered: 'no', note: 'The page asked this and was told no. To say yes, repeat the command with accept_dialog set to the exact question.' };
      }
    }

    if (command === 'screenshot') {
      const { data } = await this.cdp(t, 'Page.captureScreenshot', { format: 'png' }, 30_000);
      return { dataUrl: `data:image/png;base64,${data}`, ...(await this.where(t)) };
    }

    if (command === 'execute_js') {
      const r = await this.cdp(t, 'Runtime.evaluate', { expression: String(a.code || ''), awaitPromise: true, returnByValue: true }, 30_000);
      if (r.exceptionDetails) throw new Error(r.exceptionDetails.exception?.description?.split('\n')[0] || r.exceptionDetails.text);
      return { result: r.result?.value ?? r.result?.description ?? null, ...(await this.where(t)) };
    }

    if (command === 'read_console') {
      const re = a.pattern ? new RegExp(String(a.pattern), 'i') : null;
      const lines = t.console.filter((l) => !re || re.test(l));
      if (a.clear) t.console = [];
      return { lines: lines.slice(-200), total: lines.length };
    }

    // Real input beats synthesised events: closer to a person, and it reaches what the page listens for.
    if (command === 'click' || command === 'hover' || command === 'drag') return this.mouse(t, { ...a, command });
    if (command === 'press') return this.key(t, a);

    if (command === 'wait_for') {
      const r = await this.page(t, 'wait_for', a);
      return { ...r, ...(await this.where(t)) };
    }

    // Everything else is a question for the page itself.
    return this.page(t, command, a);
  }
}

// ---------------------------------------------------------------- sessions

/** One browser per run. A run that never opens one never starts a browser. */
const sessions = new Map<string, { b: NativeBrowser; starting?: Promise<NativeBrowser> }>();
const IDLE_MS = 10 * 60 * 1000;

export async function browserFor(key: string, o: { proxy?: string } = {}): Promise<NativeBrowser> {
  const have = sessions.get(key);
  if (have) return have.starting ? have.starting : have.b;
  const starting = NativeBrowser.start(o);
  sessions.set(key, { b: null as unknown as NativeBrowser, starting });
  try {
    const b = await starting;
    sessions.set(key, { b });
    return b;
  } catch (e) {
    sessions.delete(key);
    throw e;
  }
}

export async function closeBrowserFor(key: string) {
  const s = sessions.get(key);
  if (!s) return;
  sessions.delete(key);
  try {
    await (s.starting ? s.starting.then((b) => b.close()) : s.b?.close());
  } catch {
    /* it was already gone */
  }
}

/** A browser nobody has used for ten minutes is a browser holding a target's cookies for no reason. */
const sweep = setInterval(() => {
  for (const [key, s] of sessions) if (s.b && Date.now() - s.b.lastUsed > IDLE_MS) void closeBrowserFor(key);
}, 60_000);
sweep.unref?.();
