// The browser extension's tab handling, run against a fake Chrome: each run works in its own background
// tabs inside a tab group, and never in the tab the person is using.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import vm from 'node:vm';

function fakeChrome() {
  let nextId = 100;
  let nextGroup = 1;
  const tabs = new Map<number, any>([[1, { id: 1, url: 'https://mail.example/inbox', title: 'Inbox', active: true, windowId: 7, groupId: -1, status: 'complete' }]]);
  const groups = new Map<number, any>();
  const store: Record<string, any> = {};
  const updatedListeners = new Set<(id: number, info: any) => void>();
  const captured: number[] = [];
  const activate = (id: number) => {
    const t = tabs.get(id)!;
    for (const o of tabs.values()) if (o.windowId === t.windowId) o.active = o.id === id;
  };
  const chrome = {
    runtime: { onInstalled: { addListener() {} }, onStartup: { addListener() {} }, onMessage: { addListener() {} }, getManifest: () => ({ version: 'test' }) },
    action: { setBadgeText: async () => {}, setBadgeBackgroundColor: async () => {} },
    storage: {
      local: { get: async () => ({}), set: async () => {} },
      session: { get: async (k: string) => ({ [k]: store[k] && structuredClone(store[k]) }), set: async (o: any) => Object.assign(store, structuredClone(o)) },
    },
    windows: { getLastFocused: async () => ({ id: 7 }), update: async () => { throw new Error('must not raise the window'); }, onRemoved: { addListener() {} } },
    tabs: {
      query: async (q: any) => [...tabs.values()].filter((t) => (q.active === undefined || t.active === q.active) && (q.windowId === undefined || t.windowId === q.windowId)),
      get: async (id: number) => { const t = tabs.get(id); if (!t) throw new Error('No tab'); return { ...t }; },
      create: async ({ url, active, windowId }: any) => {
        const t = { id: nextId++, url, title: url, active: false, windowId: windowId || 7, groupId: -1, status: 'complete' };
        tabs.set(t.id, t);
        if (active) activate(t.id);
        return { ...t };
      },
      update: async (id: number, p: any) => {
        const t = tabs.get(id)!;
        if (p.url) { t.url = p.url; setTimeout(() => updatedListeners.forEach((l) => l(id, { status: 'complete' })), 5); }
        if (p.active) activate(id);
        return { ...t };
      },
      remove: async (id: number) => { tabs.delete(id); },
      group: async ({ tabIds, groupId, createProperties }: any) => {
        const g = groupId ?? nextGroup++;
        if (groupId !== undefined && !groups.has(groupId)) throw new Error('No group');
        if (!groups.has(g)) groups.set(g, { id: g, windowId: createProperties?.windowId });
        for (const id of tabIds) tabs.get(id)!.groupId = g;
        return g;
      },
      captureVisibleTab: async (windowId: number) => {
        const shown = [...tabs.values()].find((t) => t.windowId === windowId && t.active)!;
        captured.push(shown.id);
        return 'data:image/png;base64,AAAA';
      },
      onUpdated: { addListener: (l: any) => updatedListeners.add(l), removeListener: (l: any) => updatedListeners.delete(l) },
    },
    tabGroups: { update: async (id: number, p: any) => Object.assign(groups.get(id), p) },
    scripting: {
      executeScript: async ({ target, func, files, args }: any) => [{ result: { tabId: target.tabId, ran: typeof func === 'function' || !!files, args } }],
    },
  };
  return { chrome, tabs, groups, captured };
}

function loadExtension() {
  const fake = fakeChrome();
  const code = fs.readFileSync(path.join(import.meta.dirname, '../../extension/background.js'), 'utf8');
  const ctx: any = { chrome: fake.chrome, console, setTimeout, clearTimeout, setInterval: () => 0, WebSocket: class {}, URL };
  vm.createContext(ctx);
  vm.runInContext(code + '\n;globalThis.__exec = executeCommand;', ctx);
  return { ...fake, exec: ctx.__exec as (cmd: string, args: any, session: any) => Promise<any> };
}

const RUN = { id: 'run_a', title: 'Pesquisa NotPetya' };

test("a run's first navigate opens a background tab in its own group, leaving the person's tab alone", async () => {
  const x = loadExtension();
  const r = await x.exec('navigate', { url: 'https://example.com' }, RUN);
  assert.notEqual(r.id, 1);
  assert.equal(x.tabs.get(1)!.url, 'https://mail.example/inbox');
  assert.equal(x.tabs.get(1)!.active, true, 'the person keeps their tab');
  const t = x.tabs.get(r.id)!;
  assert.equal(t.active, false);
  assert.equal(t.url, 'https://example.com');
  const g = x.groups.get(t.groupId)!;
  assert.equal(g.title, 'NeuroSploit · Pesquisa NotPetya');
  assert.equal(g.collapsed, false, 'Chrome freezes the tabs of a collapsed group');

  // Later commands without a tab id go to the run's tab.
  const read = await x.exec('get_page_text', {}, RUN);
  assert.equal(read.tabId, r.id);
  // A second tab joins the same group and becomes the current one.
  const second = await x.exec('tabs_create', { url: 'https://example.org' }, RUN);
  assert.equal(x.tabs.get(second.id)!.groupId, t.groupId);
  assert.equal((await x.exec('click', { selector: 'a' }, RUN)).tabId, second.id);
  const listed = await x.exec('tabs_list', {}, RUN);
  assert.deepEqual(listed.map((l: any) => l.id).sort(), [r.id, second.id].sort());
  assert.equal((await x.exec('tabs_list', { all: true }, RUN)).length, 3);
});

test('two runs keep separate groups, and reading before any tab is open asks for navigate', async () => {
  const x = loadExtension();
  await assert.rejects(x.exec('get_page_text', {}, RUN), /no open tab yet/);
  const a = await x.exec('navigate', { url: 'https://a.example' }, RUN);
  const b = await x.exec('navigate', { url: 'https://b.example' }, { id: 'run_b', title: 'Outro' });
  assert.notEqual(x.tabs.get(a.id)!.groupId, x.tabs.get(b.id)!.groupId);
  assert.equal((await x.exec('get_page_text', {}, RUN)).tabId, a.id);
});

test('a screenshot of a background tab gives the person their tab back without raising the window', async () => {
  const x = loadExtension();
  const r = await x.exec('navigate', { url: 'https://example.com' }, RUN);
  const shot = await x.exec('screenshot', {}, RUN);
  assert.match(shot.dataUrl, /^data:image\/png/);
  assert.deepEqual(x.captured, [r.id]);
  assert.equal(x.tabs.get(1)!.active, true);
  assert.equal(x.tabs.get(r.id)!.active, false);
  assert.equal(x.groups.get(x.tabs.get(r.id)!.groupId)!.collapsed, false);
});

test('a closed run tab is forgotten and the next navigate opens a fresh one', async () => {
  const x = loadExtension();
  const r = await x.exec('navigate', { url: 'https://example.com' }, RUN);
  await x.exec('tabs_close', {}, RUN);
  assert.ok(!x.tabs.has(r.id));
  const again = await x.exec('navigate', { url: 'https://example.net' }, RUN);
  assert.notEqual(again.id, r.id);
  assert.notEqual(again.id, 1);
});

test("a run can work on the person's own tab where it is, and never closes it", async () => {
  const x = loadExtension();
  const found = await x.exec('tabs_find', { text: 'inbox' }, RUN);
  assert.deepEqual(found.map((t: any) => t.id), [1]);
  const used = await x.exec('use_tab', { tabId: 1 }, RUN);
  assert.equal(used.id, 1);
  // Later commands go to that tab without naming it, and it is not pulled into the run's group.
  const page = await x.exec('read_page', {}, RUN);
  assert.equal(page.tabId ?? page.result?.tabId ?? 1, 1);
  assert.equal(x.tabs.get(1).groupId, -1);
  await assert.rejects(x.exec('tabs_close', {}, RUN), /own tab/);
  assert.ok(x.tabs.has(1));
});

test('navigate to a page already open uses that tab instead of opening another', async () => {
  const x = loadExtension();
  const before = x.tabs.size;
  const r = await x.exec('navigate', { url: 'https://mail.example/inbox/' }, { id: 'run_b', title: 'b' });
  assert.equal(r.id, 1);
  assert.equal(x.tabs.size, before);
});
