/**
 * NeuroSploit Browser Control — background service worker.
 *
 * Maintains a WebSocket connection to the NeuroSploit API server and executes
 * browser-control commands (navigate, read_page, click, screenshot, etc.)
 * on behalf of running workflows.
 *
 * Compatible with Chrome (Manifest V3) and Firefox (Manifest V3).
 */

let ws = null;
let serverUrl = 'ws://127.0.0.1:8787/ws/browser';
let token = '';
let reconnectTimer = null;

// ---------------------------------------------------------------- storage

let authFailed = false;

async function loadConfig() {
  const cfg = await chrome.storage.local.get(['serverUrl', 'token']);
  if (cfg.serverUrl) serverUrl = cfg.serverUrl;
  if (cfg.token) token = cfg.token;
  // The .zip from Settings comes paired: take its server address and pairing key on first use.
  if (!token) {
    try {
      const bundled = await (await fetch(chrome.runtime.getURL('config.json'))).json();
      if (bundled.serverUrl) serverUrl = bundled.serverUrl;
      if (bundled.token) token = bundled.token;
      await chrome.storage.local.set({ serverUrl, token });
    } catch {} // a folder loaded by hand has no config.json: paste the key in the popup
  }
}

// ---------------------------------------------------------------- WebSocket

function connect() {
  if (ws && ws.readyState <= WebSocket.OPEN) return;
  clearTimeout(reconnectTimer);

  const url = token ? `${serverUrl}?token=${encodeURIComponent(token)}` : serverUrl;
  ws = new WebSocket(url);
  let opened = false;

  ws.onopen = () => {
    opened = true;
    authFailed = false;
    console.log('[neurosploit] connected to', serverUrl);
    setBadge('ON', '#22c55e');
    send({ type: 'hello', agent: 'neurosploit-extension', version: chrome.runtime.getManifest().version });
  };

  ws.onmessage = async (evt) => {
    let msg;
    try { msg = JSON.parse(evt.data); } catch { return; }
    if (msg.type === 'version') return maybeUpdate(msg.latest);
    if (msg.type === 'task:update') return taskUpdate(msg);
    if (msg.type === 'workflows') return void chrome.runtime.sendMessage(msg).catch(() => {});
    if (msg.type === 'command') {
      try {
        const result = await inTurn(msg.session?.id, () => executeCommand(msg.command, msg.args || {}, msg.session || null));
        send({ type: 'result', id: msg.id, result });
      } catch (e) {
        send({ type: 'result', id: msg.id, error: e.message });
      }
    }
  };

  ws.onclose = (e) => {
    console.log('[neurosploit] disconnected');
    ws = null;
    // Refused before opening, or told the key changed: a missing or wrong pairing key. Wait to be configured.
    if (!token || e.code === 4001) {
      authFailed = true;
      setBadge('KEY', '#f59e0b');
      return;
    }
    if (!opened) authFailed = true;
    setBadge(authFailed ? 'KEY' : 'OFF', authFailed ? '#f59e0b' : '#6b7280');
    reconnectTimer = setTimeout(connect, authFailed ? 30000 : 5000);
  };

  ws.onerror = () => ws?.close();
}

function send(obj) {
  if (ws?.readyState === WebSocket.OPEN) ws.send(JSON.stringify(obj));
}

function disconnect() {
  clearTimeout(reconnectTimer);
  if (ws) { ws.onclose = null; ws.close(); ws = null; }
  setBadge('OFF', '#6b7280');
}

function setBadge(text, color) {
  chrome.action.setBadgeText({ text }).catch(() => {});
  chrome.action.setBadgeBackgroundColor({ color }).catch(() => {});
}

// ---------------------------------------------------------------- self-update
// NeuroSploit tells the extension which version ships in its folder. Loaded unpacked from that folder (the
// recommended install), the extension reloads itself to pick up new files: no reinstall.

const newer = (a, b) => {
  const x = String(a).split('.').map(Number), y = String(b).split('.').map(Number);
  for (let i = 0; i < 3; i++) if ((x[i] || 0) !== (y[i] || 0)) return (x[i] || 0) > (y[i] || 0);
  return false;
};

async function maybeUpdate(latest) {
  const mine = chrome.runtime.getManifest().version;
  if (!latest || !newer(latest, mine)) return chrome.storage.local.remove('updateAvailable');
  let self = null;
  try { self = await chrome.management.getSelf(); } catch {}
  // Reloaded for this version already and still the old one: the files here are not the ones NeuroSploit updates.
  const { reloadedFor } = await chrome.storage.local.get('reloadedFor');
  if (self?.installType === 'development' && reloadedFor !== latest) {
    await chrome.storage.local.set({ reloadedFor: latest });
    console.log(`[neurosploit] updating ${mine} → ${latest}`);
    chrome.runtime.reload();
    return;
  }
  // Installed some other way (e.g. from a .zip folder elsewhere): say so in the popup.
  await chrome.storage.local.set({ updateAvailable: latest });
}

// ---------------------------------------------------------------- tasks from the task bar
// The task bar (task.html) sends a prompt; NeuroSploit plans and runs it as a chat and streams progress back.

const TASK_KEY = 'neurosploitTask';

async function startTask({ prompt, tabId, followUp, steps, workflowId }) {
  if (ws?.readyState !== WebSocket.OPEN) throw new Error('Not connected to NeuroSploit');
  let tab = null;
  if (tabId) {
    try {
      const t = await chrome.tabs.get(tabId);
      if (/^https?:/.test(t.url || '')) tab = { id: t.id, url: t.url, title: t.title };
    } catch {}
  }
  const prev = (await chrome.storage.session.get(TASK_KEY))[TASK_KEY];
  const id = 't' + Date.now().toString(36);
  const task = { id, prompt, tab, sessionId: followUp ? prev?.sessionId : undefined, updates: [], stage: 'sent' };
  await chrome.storage.session.set({ [TASK_KEY]: task });
  send({ type: 'task', id, prompt, tab, sessionId: task.sessionId, steps, workflowId });
  return task;
}

async function taskUpdate(msg) {
  const task = (await chrome.storage.session.get(TASK_KEY))[TASK_KEY];
  if (!task || task.id !== msg.id) return;
  if (msg.sessionId) task.sessionId = msg.sessionId;
  if (msg.runId) task.runId = msg.runId;
  if (msg.path) task.path = msg.path;
  task.stage = msg.stage;
  // What needs an answer now, if anything.
  task.ask = msg.ask || null;
  task.updates = [...task.updates, { stage: msg.stage, text: msg.text, step: msg.step, at: Date.now() }].slice(-40);
  await chrome.storage.session.set({ [TASK_KEY]: task });
  chrome.runtime.sendMessage({ type: 'task:changed', task }).catch(() => {});
  if (msg.ask) setBadge('?', '#f59e0b');
  else if (!['done', 'error'].includes(msg.stage)) setBadge('ON', '#22c55e');
  if (['done', 'error'].includes(msg.stage)) setBadge(msg.stage === 'done' ? '✓' : '!', msg.stage === 'done' ? '#22c55e' : '#ef4444');
}

// ---------------------------------------------------------------- showing a task
// The person does a task once; what they click, type and choose becomes the plan of a workflow. Only in the tab they
// chose (and tabs opened from it), only between Record and Done, and never what is typed in private fields.

const REC_KEY = 'neurosploitRecording';
const recordingNow = async () => (await chrome.storage.session.get(REC_KEY))[REC_KEY] || null;
let recordTurn = Promise.resolve();
/** Change the recording, one change at a time. */
const editRecording = (change) => (recordTurn = recordTurn.catch(() => {}).then(async () => {
  const rec = await recordingNow();
  if (!rec) return null;
  change(rec);
  await chrome.storage.session.set({ [REC_KEY]: rec });
  chrome.runtime.sendMessage({ type: 'record:changed', count: rec.steps.length }).catch(() => {});
  return rec;
}));

async function recordIn(tabId, on) {
  const target = { tabId, allFrames: true };
  await chrome.scripting.executeScript({ target, files: ['page.js'], injectImmediately: true });
  await chrome.scripting.executeScript({ target, func: (x) => globalThis.__neurosploit6?.('record', { on: x }), args: [on], injectImmediately: true });
}

async function startRecording(tabId) {
  const tab = await chrome.tabs.get(tabId);
  if (!/^https?:/.test(tab.url || '')) throw new Error('Open the page where the task starts first');
  await chrome.storage.session.set({ [REC_KEY]: { tabs: [tabId], steps: [{ do: 'open', url: tab.url, title: tab.title }] } });
  await recordIn(tabId, true);
  setBadge('REC', '#ef4444');
  await chrome.windows.update(tab.windowId, { focused: true }).catch(() => {});
}

async function stopRecording() {
  await recordTurn.catch(() => {});
  const rec = await recordingNow();
  await chrome.storage.session.remove(REC_KEY);
  setBadge(ws?.readyState === WebSocket.OPEN ? 'ON' : 'OFF', ws?.readyState === WebSocket.OPEN ? '#22c55e' : '#6b7280');
  for (const id of rec?.tabs || []) await recordIn(id, false).catch(() => {});
  return rec?.steps || [];
}

function recordStep(step, tabId) {
  return editRecording((rec) => {
    if (!rec.tabs.includes(tabId) || rec.steps.length >= 200) return;
    const last = rec.steps.at(-1);
    // The same field again: only what it ended with matters.
    if (last && last.do === step.do && ['type', 'choose', 'set'].includes(step.do) && last.name === step.name && last.url === step.url) rec.steps.pop();
    rec.steps.push({ ...step, at: Date.now() });
  });
}
chrome.tabs.onUpdated.addListener(async (id, info, tab) => {
  if (info.status !== 'complete') return;
  const rec = await recordingNow();
  if (!rec?.tabs.includes(id)) return;
  await recordIn(id, true).catch(() => {});
  const last = rec.steps.at(-1);
  // A page reached by a click just now is that click's result; any other was opened by the person.
  if (tab?.url && last?.url !== tab.url && !(last?.at && Date.now() - last.at < 8000)) recordStep({ do: 'open', url: tab.url, title: tab.title }, id);
});
chrome.tabs.onCreated?.addListener(async (tab) => {
  if (tab.openerTabId) await editRecording((rec) => { if (rec.tabs.includes(tab.openerTabId)) rec.tabs.push(tab.id); });
});

/** NeuroSploit's web address, from the extension's server address. */
function webUrl(p = '') {
  try {
    const u = new URL(serverUrl);
    return `${u.protocol === 'wss:' ? 'https:' : 'http:'}//${u.host}${p}`;
  } catch { return 'http://127.0.0.1:8787' + p; }
}

let taskWindowId = null;
/** The compact task bar, in its own small window, about the tab the person is on. */
async function openTaskBar() {
  let tab = null;
  try { [tab] = await chrome.tabs.query({ active: true, lastFocusedWindow: true }); } catch {}
  if (taskWindowId != null) {
    try { await chrome.windows.update(taskWindowId, { focused: true }); return; } catch { taskWindowId = null; }
  }
  let left, top;
  try {
    const w = await chrome.windows.getLastFocused({ windowTypes: ['normal'] });
    left = Math.round(w.left + (w.width - 640) / 2);
    top = w.top + 90;
  } catch {}
  const win = await chrome.windows.create({ url: `task.html${tab?.id ? `?tab=${tab.id}` : ''}`, type: 'popup', width: 640, height: 200, ...(left != null ? { left, top } : {}) });
  taskWindowId = win.id;
}
chrome.windows.onRemoved.addListener((id) => { if (id === taskWindowId) taskWindowId = null; });
chrome.commands?.onCommand.addListener((c) => { if (c === 'open-task-bar') openTaskBar(); });

// ---------------------------------------------------------------- command dispatcher

/** One command at a time for each run: agents that work side by side share its tabs. */
const turns = new Map();
function inTurn(id, work) {
  if (!id) return work();
  const mine = (turns.get(id) || Promise.resolve()).catch(() => {}).then(work);
  turns.set(id, mine);
  mine.catch(() => {}).finally(() => turns.get(id) === mine && turns.delete(id));
  return mine;
}

async function executeCommand(cmd, args, session) {
  // Every command except listing and opening runs in a tab: the one asked for, else the run's own tab.
  if (!['tabs_list', 'tabs_create', 'tabs_close', 'tabs_find'].includes(cmd)) {
    args = { ...args, tabId: await resolveTab(args, session, cmd === 'navigate') };
    await wake(args.tabId);
    // Positions are given in the pixels of the last screenshot, which may be smaller than the page.
    if (args.x != null || args.to_x != null) {
      const k = (await shotScales())[args.tabId] || 1;
      for (const f of ['x', 'y', 'to_x', 'to_y']) if (args[f] != null) args[f] = Number(args[f]) / k;
    }
  }
  switch (cmd) {
    case 'tabs_find':
      return findTabs(args, session);
    case 'use_tab': {
      const t = await chrome.tabs.get(args.tabId);
      return { id: t.id, url: t.url, title: t.title, note: 'This run now works on this tab; it stays where it is.' };
    }
    case 'tabs_list':
      return listTabs(args, session);
    case 'tabs_create':
      return createTab(args, session);
    case 'tabs_close':
      return closeTab(args, session);
    case 'navigate':
      return navigate(args);
    case 'screenshot':
      return screenshot(args);
    case 'execute_js':
      return executeJs(args);
    case 'read_console':
      return readConsole(args);
    case 'hover':
    case 'drag':
      return mouse(cmd, args);
    case 'click':
      // By name: page events, which work in any tab. By position, or another button: the real mouse.
      return args.x != null || (args.button && args.button !== 'left') || Number(args.count) > 1 ? mouse('click', args) : act('click', args);
    case 'press':
      return pressKey(args);
    case 'type':
      return typeText(args);
    case 'form_input':
      return act('type', { ...args, text: args.value ?? args.text, clear: true });
    case 'fill_form':
      return fillForm(args);
    case 'attach_file':
      return act('attach_file', args);
    default:
      if (PAGE_COMMANDS.includes(cmd)) return act(cmd, args);
      throw new Error(`Unknown command: ${cmd}`);
  }
}

// ---------------------------------------------------------------- tab operations

// ---------------------------------------------------------------- run sessions
// Each run gets its own background tabs, kept together in a tab group named after the workflow. Which tabs
// belong to which run is kept in session storage, so it survives the service worker being put to sleep.

const SESSION_KEY = 'neurosploitSessions';
const canGroup = () => !!(chrome.tabs.group && chrome.tabGroups);

async function loadSessions() {
  const store = chrome.storage.session || chrome.storage.local;
  return (await store.get(SESSION_KEY))[SESSION_KEY] || {};
}

async function saveSessions(all) {
  const store = chrome.storage.session || chrome.storage.local;
  await store.set({ [SESSION_KEY]: all });
}

async function tabExists(id) {
  try { await chrome.tabs.get(id); return true; } catch { return false; }
}

/** The run's tabs that are still open (closed ones are forgotten). */
async function sessionOf(session) {
  if (!session?.id) return null;
  const all = await loadSessions();
  const s = all[session.id] || { title: session.title, tabs: [], current: null, groupId: null, adopted: [] };
  const alive = [];
  for (const id of s.tabs) if (await tabExists(id)) alive.push(id);
  s.tabs = alive;
  s.adopted = (s.adopted || []).filter((id) => alive.includes(id));
  if (!alive.includes(s.current)) s.current = alive[alive.length - 1] ?? null;
  s.title = session.title || s.title;
  return s;
}

async function storeSession(session, s) {
  const all = await loadSessions();
  all[session.id] = s;
  // Forget runs whose tabs are all gone.
  for (const [k, v] of Object.entries(all)) if (k !== session.id && !v.tabs?.length) delete all[k];
  await saveSessions(all);
}

/** Put a tab in the run's group. The group stays open: Chrome freezes the tabs of a collapsed one, and the work with them. */
async function addToGroup(s, tabId) {
  if (!canGroup()) return;
  try {
    if (s.groupId != null) {
      try {
        await chrome.tabs.group({ groupId: s.groupId, tabIds: [tabId] });
        return;
      } catch { s.groupId = null; } // the group was closed: make a new one
    }
    const tab = await chrome.tabs.get(tabId);
    s.groupId = await chrome.tabs.group({ tabIds: [tabId], createProperties: { windowId: tab.windowId } });
    await chrome.tabGroups.update(s.groupId, { title: `NeuroSploit · ${(s.title || 'run').slice(0, 40)}`, color: 'purple', collapsed: false });
  } catch (e) {
    console.warn('[neurosploit] tab group unavailable:', e.message);
  }
}

/** A new background tab for the run, in its group, in the window the person last used. */
async function openRunTab(session, s, url, active = false) {
  let windowId;
  try { windowId = (await chrome.windows.getLastFocused({ windowTypes: ['normal'] })).id; } catch {}
  const { watch } = await chrome.storage.local.get('watch');
  const tab = await chrome.tabs.create({ url: url || 'about:blank', active: !!active || !!watch, ...(windowId ? { windowId } : {}) });
  if (s) {
    s.tabs.push(tab.id);
    s.current = tab.id;
    await addToGroup(s, tab.id);
    if (session) await storeSession(session, s);
  }
  return tab;
}

/**
 * Which tab a command acts on: the tab it names, else the run's current tab, else a new background tab
 * for the run. Never the tab the person happens to be looking at.
 */
async function resolveTab(args, session, forNavigate) {
  if (args.tabId) {
    if (!(await tabExists(args.tabId))) throw new Error(`Tab ${args.tabId} is not open`);
    if (session) await adoptTab(session, args.tabId);
    return args.tabId;
  }
  if (!session) return activeTabId(); // a caller outside any run (older servers)
  const s = await sessionOf(session);
  if (s.current) return s.current;
  if (!forNavigate) throw new Error('This run has no open tab yet: use navigate with a url (it opens one in the background), or use_tab with a tabId from tabs_find.');
  // A tab of the person's that already shows this exact page is used where it is, instead of opening another.
  if (args.url) {
    const same = (await chrome.tabs.query({})).find((t) => t.url && sameUrl(t.url, args.url));
    if (same) return adoptTab(session, same.id);
  }
  return (await openRunTab(session, s, 'about:blank')).id;
}

const sameUrl = (a, b) => {
  try {
    const x = new URL(a), y = new URL(b);
    return x.origin === y.origin && x.pathname.replace(/\/$/, '') === y.pathname.replace(/\/$/, '') && x.search === y.search;
  } catch { return false; }
};

/**
 * Work on a tab of the person's (named by the run, or the tab a task was typed on): it becomes the run's current
 * tab but stays where it is — not moved into the run's group — and the run may not close it.
 */
async function adoptTab(session, tabId) {
  const s = await sessionOf(session);
  if (!s.tabs.includes(tabId)) {
    s.tabs.push(tabId);
    s.adopted = [...new Set([...(s.adopted || []), tabId])];
  }
  s.current = tabId;
  await storeSession(session, s);
  return tabId;
}

/** Open tabs whose title or address contains the text (all of them without text). */
async function findTabs({ text = '' }, session) {
  const s = session ? await sessionOf(session) : null;
  const q = String(text).toLowerCase();
  return (await chrome.tabs.query({}))
    .filter((t) => !q || `${t.title} ${t.url}`.toLowerCase().includes(q))
    .slice(0, 30)
    .map((t) => ({ id: t.id, url: t.url, title: t.title, active: t.active, thisRun: !!s?.tabs.includes(t.id) }));
}

async function listTabs({ all = false } = {}, session) {
  const s = session ? await sessionOf(session) : null;
  const tabs = await chrome.tabs.query({});
  const mine = new Set(s?.tabs || []);
  return tabs
    .filter((t) => all || !s || mine.has(t.id))
    .map((t) => ({ id: t.id, url: t.url, title: t.title, thisRun: mine.has(t.id), current: s?.current === t.id, windowId: t.windowId }));
}

async function createTab({ url, active = false }, session) {
  const s = session ? await sessionOf(session) : null;
  const tab = await openRunTab(session, s, url, active);
  // The new tab may have finished loading before we start listening: check its status too.
  if (url) await waitForLoad(tab.id, 20000, true).catch(() => {});
  const t = await chrome.tabs.get(tab.id);
  return { id: t.id, url: t.url, title: t.title };
}

async function closeTab({ tabId }, session) {
  const s = session ? await sessionOf(session) : null;
  const id = tabId || s?.current;
  if (!id) throw new Error('No tab to close');
  // A run closes the tabs it opened, never the person's own tabs it was working on.
  if (s?.adopted?.includes(id)) throw new Error("That is the person's own tab: leave it open.");
  await chrome.tabs.remove(id);
  if (s) {
    s.tabs = s.tabs.filter((t) => t !== id);
    if (s.current === id) s.current = s.tabs[s.tabs.length - 1] ?? null;
    await storeSession(session, s);
  }
  return { ok: true };
}

// ---------------------------------------------------------------- navigation

async function navigate({ tabId, url, reload }) {
  if (!url) throw new Error('navigate needs a url');
  const tid = tabId;
  // Already there (an adopted tab on this page): no reload, so nothing the person typed is lost.
  const cur = await chrome.tabs.get(tid);
  if (!reload && cur.url && sameUrl(cur.url, url) && cur.status === 'complete') return { id: tid, url: cur.url, title: cur.title };
  // Listen before navigating, so a fast page load is not missed.
  const loaded = waitForLoad(tid, 15000);
  if (reload && cur.url && sameUrl(cur.url, url)) await chrome.tabs.reload(tid);
  else await chrome.tabs.update(tid, { url });
  // Some pages never stop loading (ads, live content): what is there can already be read.
  const slow = await loaded.then(() => false, () => true);
  const tab = await chrome.tabs.get(tid);
  if (slow && (!tab.url || tab.url === 'about:blank')) throw new Error('The page did not answer in time');
  return { id: tid, url: tab.url, title: tab.title, ...(slow ? { note: 'Still loading in the background; what is there can be read' } : {}) };
}

function waitForLoad(tabId, timeout = 15000, checkNow = false) {
  return new Promise((resolve, reject) => {
    if (checkNow) chrome.tabs.get(tabId).then((t) => {
      if (t.status === 'complete') { clearTimeout(timer); chrome.tabs.onUpdated.removeListener(listener); resolve(); }
    }, () => {});
    const timer = setTimeout(() => { chrome.tabs.onUpdated.removeListener(listener); reject(new Error('Navigation timed out')); }, timeout);
    function listener(id, info) {
      if (id === tabId && info.status === 'complete') {
        clearTimeout(timer);
        chrome.tabs.onUpdated.removeListener(listener);
        resolve();
      }
    }
    chrome.tabs.onUpdated.addListener(listener);
  });
}

// ---------------------------------------------------------------- in the page
// page.js is added to a tab when a run first acts on it, and stays until the page is left.

const PAGE_COMMANDS = ['elements', 'describe', 'click', 'type', 'press', 'point', 'scroll', 'wait_for', 'read_page', 'get_page_text', 'find', 'extract'];

/** Commands that act on one element: it may be inside an embedded frame, or not there yet. */
const ON_ELEMENT = ['describe', 'click', 'type', 'press', 'point', 'focus', 'scroll', 'read_page', 'attach_file', 'extract'];
/** How long an element named by an agent may take to appear. */
const APPEAR_MS = 4000;
const pause = (ms) => new Promise((r) => setTimeout(r, ms));

/** Run a page helper in some frames of a tab: [{ frameId, result }], the page itself first. */
async function ask(tabId, where, command, args) {
  const target = { tabId, ...where };
  await chrome.scripting.executeScript({ target, files: ['page.js'], injectImmediately: true });
  const out = await chrome.scripting.executeScript({ target, func: (c, a) => globalThis.__neurosploit6?.(c, a), args: [command, args], injectImmediately: true });
  return out.map((x) => ({ frameId: x.frameId || 0, result: x.result })).sort((x, y) => x.frameId - y.frameId);
}

/** Refs in embedded frames say which frame they are in: f12.e3. */
const marked = (frameId, o) => (frameId && o?.ref ? { ...o, ref: `f${frameId}.${o.ref}` } : o);

async function inPage(tabId, command, args) {
  // Remember the page's messages from now on, for read_console.
  await watchConsole(tabId);
  const inFrame = String(args.ref || '').match(/^f(\d+)\.(e\d+)$/);
  const where = inFrame ? { frameIds: [Number(inFrame[1])] } : {};
  const own = inFrame ? { ...args, ref: inFrame[2] } : args;
  const named = own.ref || own.target || own.selector || own.rows || ['attach_file', 'extract'].includes(command);
  const first = async () => {
    try {
      return (await ask(tabId, where, command, own))[0]?.result;
    } catch (e) {
      if (inFrame) return { error: `Element ${args.ref} is no longer on the page: list the elements again`, missing: true };
      throw new Error(`This page cannot be controlled (browser pages, the extension store and PDF viewers are off limits): ${e.message}`);
    }
  };
  let r = await first();
  if (named && ON_ELEMENT.includes(command)) {
    // Pages fill in little by little: look again for a moment, in embedded frames too, before saying it is not there.
    for (const end = Date.now() + APPEAR_MS; r?.missing && !own.ref && Date.now() < end; ) {
      const seen = await ask(tabId, { allFrames: true }, 'describe', own).catch(() => []);
      const at = command === 'extract' && !own.rows ? null : seen.find((x) => x.frameId && x.result && !x.result.missing && !x.result.why);
      if (at) {
        if (command === 'point') throw new Error('It is inside an embedded frame: take a screenshot and use x and y');
        r = marked(at.frameId, (await ask(tabId, { frameIds: [at.frameId] }, command, own))[0]?.result);
        break;
      }
      await pause(300);
      r = await first();
    }
  } else if (['elements', 'find', 'get_page_text'].includes(command)) r = await withFrames(tabId, command, own, r);
  if (inFrame) r = marked(Number(inFrame[1]), r);
  if (!r) return { ok: true, note: 'The page changed while this ran: read it again' };
  if (r.error && command !== 'describe') throw new Error(r.error);
  return r;
}

/** Add what embedded frames hold (forms, editors and checkouts are often in one). */
async function withFrames(tabId, command, args, main) {
  if (!main || main.error) return main;
  const views = await ask(tabId, { allFrames: true }, 'viewport', {}).catch(() => []);
  // Invisible frames belong to ads and trackers.
  const frames = views.filter((v) => v.frameId && v.result?.width > 60 && v.result?.height > 25).slice(0, 12).map((v) => v.frameId);
  if (!frames.length) return main;
  for (const { frameId, result } of await ask(tabId, { frameIds: frames }, command, args).catch(() => [])) {
    if (!result || result.error) continue;
    if (command === 'get_page_text') {
      if (result.text?.trim()) main.text = `${main.text || ''}\n\n[Embedded frame: ${result.url}]\n${result.text}`.slice(0, 120000);
      continue;
    }
    const list = command === 'elements' ? 'elements' : 'hits';
    if (!result[list]?.length) continue;
    main[list] = [...(main[list] || []), ...result[list].map((o) => ({ ...marked(frameId, o), frame: result.url?.slice(0, 120) }))].slice(0, 400);
    main.count = (main.count || 0) + result.count;
  }
  return main;
}

/** After something that may open another page: wait for it, so the next command sees the new page. */
async function settle(tabId, before) {
  for (let i = 0; i < 6; i++) {
    await new Promise((r) => setTimeout(r, 120));
    const t = await chrome.tabs.get(tabId).catch(() => null);
    if (!t) return null;
    if (t.status === 'loading') {
      await waitForLoad(tabId, 12000, true).catch(() => {});
      return chrome.tabs.get(tabId);
    }
    if (t.url !== before) return t;
  }
  return null;
}

/** What a click or key may lead to: another page, a question from the page, a new tab. Told to the agent. */
async function acting(tabId, args, work) {
  const before = (await chrome.tabs.get(tabId)).url;
  await answerDialogs(tabId, args);
  opening.set(tabId, { at: Date.now(), tab: null });
  const { opens, ...r } = await work();
  const t = await settle(tabId, before);
  const dialogs = await askedByPage(tabId);
  let opened = opening.get(tabId)?.tab || null;
  opening.delete(tabId);
  // A link meant for a new tab: opened in the background, in the run's group.
  if (opens && !opened) opened = await openFrom(tabId, opens);
  return {
    ...r, ...(t ? { title: t.title, url: t.url, navigated: t.url !== before } : {}),
    ...(dialogs.length ? { dialogs, note: 'The page asked this and the answer was no. To say yes, do the same again with accept_dialog set to the exact question.' } : {}),
    ...(opened ? { opened, note: 'It opened in a new tab, which is now the run\'s current tab. use_tab goes back to the other one.' } : {}),
  };
}

async function act(command, args) {
  const { tabId, ...rest } = args;
  if (!['click', 'press'].includes(command)) return inPage(tabId, command, rest);
  return acting(tabId, args, () => inPage(tabId, command, rest));
}

async function fillForm({ tabId, fields }) {
  if (!Array.isArray(fields) || !fields.length) throw new Error('fill_form needs fields: [{ "target": "Email", "value": "…" }]');
  const done = [];
  for (const f of fields.slice(0, 60)) {
    const field = f.target || f.ref || f.selector;
    try {
      done.push({ field, ...(await inPage(tabId, 'type', { ref: f.ref, target: f.target, selector: f.selector, text: String(f.value ?? f.text ?? ''), clear: true })) });
    } catch (e) {
      throw new Error(`${e.message} (${done.length} of ${fields.length} fields were filled: ${done.map((d) => d.field).join(', ') || 'none'})`);
    }
  }
  return { filled: done.length, fields: done.map(({ title, url, ...d }) => d) };
}

// Tabs that a run's click opens belong to the run.
const opening = new Map(); // tab being worked on → { at, tab }

async function sessionWith(tabId) {
  return Object.entries(await loadSessions()).find(([, s]) => s.tabs?.includes(tabId));
}

async function takeTab(openerId, tab) {
  const [id, s] = (await sessionWith(openerId)) || [];
  if (!s) return;
  if (!s.tabs.includes(tab.id)) s.tabs.push(tab.id);
  s.current = tab.id;
  await addToGroup(s, tab.id);
  await storeSession({ id, title: s.title }, s);
}

async function openFrom(openerId, url) {
  const [id, s] = (await sessionWith(openerId)) || [];
  const tab = await openRunTab(id ? { id, title: s.title } : null, s || null, url);
  await waitForLoad(tab.id, 15000, true).catch(() => {});
  const t = await chrome.tabs.get(tab.id);
  return { tabId: t.id, url: t.url, title: t.title };
}

chrome.tabs.onCreated?.addListener(async (tab) => {
  const from = opening.get(tab.openerTabId);
  if (!from || Date.now() - from.at > 15000) return;
  from.tab = { tabId: tab.id, url: tab.pendingUrl || tab.url };
  await takeTab(tab.openerTabId, tab);
});

// Questions a page asks with confirm() and prompt() stop everything until someone answers. While a run acts, they
// are answered for it: no, unless the agent named the question. At any other time they work as always.
async function answerDialogs(tabId, { accept_dialog = null, dialog_text = '' }) {
  await chrome.scripting.executeScript({
    target: { tabId, allFrames: true }, world: 'MAIN', injectImmediately: true, args: [accept_dialog == null ? null : String(accept_dialog), String(dialog_text)],
    func: (accept, text) => {
      const plain = (s) => String(s ?? '').replace(/\s+/g, ' ').trim();
      const first = !window.__neurosploitAsk;
      window.__neurosploitAsk = { until: Date.now() + 15000, accept: accept == null ? null : plain(accept), text, seen: [] };
      if (!first) return;
      for (const type of ['alert', 'confirm', 'prompt']) {
        const original = window[type];
        window[type] = function (message, ...rest) {
          const g = window.__neurosploitAsk;
          if (!g || Date.now() > g.until) return original.call(window, message, ...rest);
          const yes = type === 'alert' || (g.accept !== null && g.accept === plain(message));
          g.seen.push({ type, message: plain(message).slice(0, 1000), answer: type === 'alert' ? 'ok' : yes ? 'yes' : 'no' });
          return type === 'confirm' ? yes : type === 'prompt' ? (yes ? g.text : null) : undefined;
        };
      }
    },
  }).catch(() => {});
}

async function askedByPage(tabId) {
  const out = await chrome.scripting.executeScript({
    target: { tabId, allFrames: true }, world: 'MAIN', injectImmediately: true,
    func: () => { const g = window.__neurosploitAsk; if (!g) return []; g.until = 0; return g.seen; },
  }).catch(() => []);
  return out.flatMap((x) => (Array.isArray(x.result) ? x.result : []));
}

// ---------------------------------------------------------------- real mouse, keyboard and pictures
// Chrome's own input and capture for one tab (the debugger API; Chrome shows a bar while it is in use). Used for what
// page events cannot do: a position on the page, hovering, dragging, keys, a background screenshot, code on strict
// sites. Let go after a few idle seconds. Without it (Firefox, DevTools open on the tab), page events are used.

const held = new Map(); // tabId → timer
const within = (p, ms, what) => Promise.race([p, new Promise((_, no) => setTimeout(() => no(new Error(`${what} did not answer`)), ms))]);

async function cdp(tabId, method, params = {}, ms = 5000) {
  if (!chrome.debugger) throw new Error('No debugger here');
  const target = { tabId };
  if (!held.has(tabId)) {
    try { await chrome.debugger.attach(target, '1.3'); } catch (e) {
      // Ours from before the service worker slept: go on with it. Someone else's: the command below fails.
      if (!/already attached/i.test(e.message)) throw e;
    }
    held.set(tabId, 0);
    // A background tab takes input as if it had the focus.
    await within(chrome.debugger.sendCommand(target, 'Emulation.setFocusEmulationEnabled', { enabled: true }), 3000, 'The tab').catch(() => {});
  }
  clearTimeout(held.get(tabId));
  try {
    return await within(chrome.debugger.sendCommand(target, method, params), ms, method);
  } finally {
    held.set(tabId, setTimeout(() => { held.delete(tabId); chrome.debugger.detach(target).catch(() => {}); }, 8000));
  }
}
chrome.debugger?.onDetach.addListener(({ tabId }) => { clearTimeout(held.get(tabId)); held.delete(tabId); });

/** Chrome drops or freezes tabs nobody looks at: bring a dropped one back, and keep this one. */
async function wake(tabId) {
  const t = await chrome.tabs.get(tabId);
  const { watch } = await chrome.storage.local.get('watch');
  if (watch && !t.active) await chrome.tabs.update(tabId, { active: true }).catch(() => {});
  if (t.discarded) {
    await chrome.tabs.reload(tabId);
    await waitForLoad(tabId, 15000, true).catch(() => {});
  }
  if (t.autoDiscardable) await chrome.tabs.update(tabId, { autoDiscardable: false }).catch(() => {});
}

const SCALE_KEY = 'neurosploitShots';
const shotScales = async () => (await chrome.storage.session?.get(SCALE_KEY))?.[SCALE_KEY] || {};

/** A picture of the tab, at most 1280 pixels wide. PNG: Codex misjudges positions in the JPEG version of the same picture. */
async function shoot(tabId) {
  // Attaching first: Chrome's bar can change the size of the page.
  const { cssVisualViewport: view } = await cdp(tabId, 'Page.getLayoutMetrics');
  const v = await inPage(tabId, 'viewport', {});
  const k = Math.min(1, 1280 / v.width, 1280 / v.height);
  const { data } = await cdp(tabId, 'Page.captureScreenshot', { format: 'png', clip: { x: view.pageX, y: view.pageY, width: v.width, height: v.height, scale: k / v.dpr } }, 10000);
  await chrome.storage.session.set({ [SCALE_KEY]: { ...(await shotScales()), [tabId]: k } });
  return { dataUrl: `data:image/png;base64,${data}`, width: Math.round(v.width * k), height: Math.round(v.height * k), title: v.title, url: v.url };
}

const BUTTONS = { left: 1, right: 2, middle: 4 };

async function mouse(kind, args) {
  const { tabId } = args;
  const button = BUTTONS[args.button] ? args.button : 'left';
  if (/^f\d+\./.test(args.ref || '')) throw new Error('This is inside an embedded frame: take a screenshot and use x and y');
  const p = await inPage(tabId, 'point', { ...args, pressing: kind === 'click' });
  const send = (type, at, extra = {}) => cdp(tabId, 'Input.dispatchMouseEvent', { type, x: at.x, y: at.y, pointerType: 'mouse', ...extra });
  let real = true;
  try { await send('mouseMoved', p); } catch { real = false; }
  if (kind === 'drag') {
    if (args.to_x == null || args.to_y == null) throw new Error('drag needs to_x and to_y');
    const to = { x: args.to_x, y: args.to_y };
    if (!real) return inPage(tabId, 'drag_events', { from: { x: p.x, y: p.y }, to });
    await send('mousePressed', p, { button: 'left', buttons: 1, clickCount: 1 });
    try {
      for (let i = 1; i <= 12; i++) await send('mouseMoved', { x: p.x + ((to.x - p.x) * i) / 12, y: p.y + ((to.y - p.y) * i) / 12 }, { button: 'left', buttons: 1 });
    } finally {
      await send('mouseReleased', to, { button: 'left', clickCount: 1 });
    }
    await inPage(tabId, 'point', to).catch(() => {});
    return { ok: true, from: [p.x, p.y], to: [to.x, to.y] };
  }
  if (kind === 'hover') {
    if (!real) throw new Error('The real mouse is not available in this tab (DevTools may be open on it)');
    return { ok: true, over: p.name, role: p.role };
  }
  if (!real) {
    if (button !== 'left' || Number(args.count) > 1) throw new Error('The real mouse is not available in this tab (DevTools may be open on it)');
    return act('click', args);
  }
  const times = Math.min(3, Math.max(1, Number(args.count) || 1));
  return acting(tabId, args, async () => {
    for (let i = 1; i <= times; i++) {
      await send('mousePressed', p, { button, buttons: BUTTONS[button], clickCount: i });
      await send('mouseReleased', p, { button, clickCount: i });
    }
    return { ok: true, clicked: p.name || p.role, at: [Math.round(p.x), Math.round(p.y)], ...(p.covered ? { warning: `"${p.covered}" was on top of it and took the click` } : {}), title: p.title, url: p.url, navigated: false };
  });
}

const KEYS = { Enter: [13, '\r'], Tab: [9], Escape: [27], Backspace: [8], Delete: [46], ArrowLeft: [37], ArrowUp: [38], ArrowRight: [39], ArrowDown: [40], Home: [36], End: [35], PageUp: [33], PageDown: [34], ' ': [32, ' '], Space: [32, ' '] };

async function pressKey(args) {
  const { tabId } = args;
  const key = String(args.key || 'Enter');
  const [code, text] = KEYS[key] || (key.length === 1 ? [key.toUpperCase().charCodeAt(0), key] : []);
  // Keys for an embedded frame go to it as page events.
  if (!code || /^f\d+\./.test(args.ref || '')) return act('press', args);
  // Nothing was pressed yet if this fails: page events can take over without pressing twice.
  try {
    if (args.ref || args.selector || args.target) await inPage(tabId, 'focus', args);
    await cdp(tabId, 'Page.getLayoutMetrics');
  } catch (e) {
    if (/no longer on the page|Nothing on the page|No element|Several things/.test(e.message)) throw e;
    return act('press', args);
  }
  const k = { key: key === 'Space' ? ' ' : key, code: key.length === 1 && /[a-z]/i.test(key) ? `Key${key.toUpperCase()}` : key === ' ' ? 'Space' : key, windowsVirtualKeyCode: code };
  return acting(tabId, args, async () => {
    await cdp(tabId, 'Input.dispatchKeyEvent', { type: text ? 'keyDown' : 'rawKeyDown', ...k, ...(text ? { text } : {}) });
    await cdp(tabId, 'Input.dispatchKeyEvent', { type: 'keyUp', ...k });
    return { ok: true, key };
  });
}

/** Type into the element named, else where the focus is (after a click by position: canvas editors, frames). */
async function typeText(args) {
  if (args.ref || args.selector || args.target) return act('type', args);
  const { ref } = await inPage(args.tabId, 'focused', {});
  if (ref) return act('type', { ...args, ref });
  await cdp(args.tabId, 'Input.insertText', { text: String(args.text ?? '') });
  return { ok: true, note: 'Typed where the focus is; take a screenshot to check it' };
}

async function evaluate(tabId, code) {
  const run = (expression) => cdp(tabId, 'Runtime.evaluate', { expression, awaitPromise: true, returnByValue: true, userGesture: false, allowUnsafeEvalBlockedByCSP: true }, 15000);
  let r = await run(code);
  if (r.exceptionDetails && /SyntaxError/.test(r.exceptionDetails.exception?.description || '')) r = await run(`(async()=>{${code}\n})()`);
  if (r.exceptionDetails) return { error: (r.exceptionDetails.exception?.description || r.exceptionDetails.text).split('\n')[0] };
  const v = r.result?.value;
  return { result: typeof v === 'string' ? v.slice(0, 50000) : v === undefined ? r.result?.description || 'undefined' : JSON.stringify(v).slice(0, 50000) };
}

// ---------------------------------------------------------------- screenshot

async function screenshot({ tabId }) {
  const tid = tabId;
  // Chrome: straight from the tab, in the background too, sized so that its pixels are the positions click takes.
  const real = await shoot(tid).catch(() => null);
  if (real) return real;
  // Firefox captures a background tab directly.
  if (typeof browser !== 'undefined' && browser.tabs?.captureTab) return { dataUrl: await browser.tabs.captureTab(tid, { format: 'png' }) };
  const tab = await chrome.tabs.get(tid);
  if (tab.active) return { dataUrl: await chrome.tabs.captureVisibleTab(tab.windowId, { format: 'png' }) };
  // Chrome only captures what is shown: show the tab for a moment (without raising its window), then give the
  // person their tab back and fold the run's group again.
  const [previous] = await chrome.tabs.query({ active: true, windowId: tab.windowId });
  await chrome.tabs.update(tid, { active: true });
  try {
    await new Promise((r) => setTimeout(r, 350));
    return { dataUrl: await chrome.tabs.captureVisibleTab(tab.windowId, { format: 'png' }) };
  } finally {
    if (previous?.id && previous.id !== tid) await chrome.tabs.update(previous.id, { active: true }).catch(() => {});
    if (canGroup() && tab.groupId != null && tab.groupId >= 0) chrome.tabGroups.update(tab.groupId, { collapsed: false }).catch(() => {});
  }
}

// ---------------------------------------------------------------- JS execution

async function executeJs({ tabId, code }) {
  await watchConsole(tabId);
  // In the page's own world: the extension's may not evaluate code. Some sites forbid it there too.
  const results = await chrome.scripting.executeScript({
    target: { tabId },
    world: 'MAIN',
    injectImmediately: true,
    func: async (c) => {
      try {
        let v;
        // Code written as a function body ("return …") runs as one.
        try { v = await (0, eval)(c); } catch (e) { if (!(e instanceof SyntaxError)) throw e; v = await (0, eval)(`(async()=>{${c}\n})()`); }
        return { result: typeof v === 'string' ? v : v === undefined ? 'undefined' : JSON.stringify(v)?.slice(0, 50000) ?? String(v) };
      } catch (e) {
        return { error: e.message, blocked: /unsafe-eval|Content Security Policy|TrustedScript|Trusted Type/i.test(e.message) };
      }
    },
    args: [String(code || '')],
  });
  const r = results[0]?.result;
  if (r?.blocked) {
    // The site forbids evaluating code in the page: ask the browser itself to run it.
    const out = await evaluate(tabId, String(code || '')).catch(() => null);
    if (!out) throw new Error('This site does not allow running code. Use elements, click, type and read_page instead.');
    if (out.error) throw new Error(out.error);
    return out;
  }
  if (r?.error) throw new Error(r.error);
  return r || { result: 'undefined' };
}

// ---------------------------------------------------------------- the page's console
// Kept in the page, only in tabs a run works on.

async function watchConsole(tabId) {
  await chrome.scripting.executeScript({
    target: { tabId },
    world: 'MAIN',
    injectImmediately: true,
    func: () => {
      if (window.__neurosploitLog) return;
      const log = (window.__neurosploitLog = []);
      const add = (level, args) => {
        const text = args.map((a) => { try { return a instanceof Error ? `${a.name}: ${a.message}` : typeof a === 'string' ? a : JSON.stringify(a); } catch { return String(a); } }).join(' ');
        log.push(`[${level}] ${text.slice(0, 2000)}`);
        if (log.length > 300) log.shift();
      };
      for (const level of ['log', 'info', 'warn', 'error', 'debug']) {
        const original = console[level];
        console[level] = function (...args) { add(level, args); return original.apply(console, args); };
      }
      addEventListener('error', (e) => add('error', [`Uncaught ${e.message} (${e.filename}:${e.lineno})`]));
      addEventListener('unhandledrejection', (e) => add('error', ['Unhandled rejection:', e.reason]));
    },
  }).catch(() => {});
}

async function readConsole({ tabId, pattern, clear = false }) {
  await watchConsole(tabId);
  const [r] = await chrome.scripting.executeScript({ target: { tabId }, world: 'MAIN', func: (c) => { const l = [...(window.__neurosploitLog || [])]; if (c) window.__neurosploitLog.length = 0; return l; }, args: [!!clear] });
  let logs = r?.result || [];
  if (pattern) { const re = new RegExp(pattern, 'i'); logs = logs.filter((l) => re.test(l)); }
  return { logs: logs.slice(-100), note: logs.length ? undefined : 'Nothing logged since this run first worked on the page. To see messages from loading, use navigate with reload.' };
}

// ---------------------------------------------------------------- helpers

async function activeTabId() {
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  if (!tab?.id) throw new Error('No active tab');
  return tab.id;
}

// ---------------------------------------------------------------- lifecycle

chrome.runtime.onInstalled.addListener(() => {
  loadConfig().then(connect);
});

chrome.runtime.onStartup.addListener(() => {
  loadConfig().then(connect);
});

// Chrome stops this worker when it is idle, and with it the connection. The alarm starts it again; every start connects.
loadConfig().then(connect);
chrome.alarms?.create('neurosploit', { periodInMinutes: 0.5 });
chrome.alarms?.onAlarm.addListener(() => { if (token && ws?.readyState !== WebSocket.OPEN) connect(); });

// Keep alive (service workers get killed after 30s of inactivity in MV3).
setInterval(() => {
  if (!token) return;
  if (!ws || ws.readyState !== WebSocket.OPEN) connect();
  else send({ type: 'ping' });
}, 25000);

// Messages from popup.
chrome.runtime.onMessage.addListener((msg, _sender, sendResponse) => {
  if (msg.type === 'getStatus') {
    chrome.storage.local.get('updateAvailable').then(({ updateAvailable }) =>
      sendResponse({ connected: ws?.readyState === WebSocket.OPEN, serverUrl, needsKey: !token || authFailed, version: chrome.runtime.getManifest().version, updateAvailable: updateAvailable || null, webUrl: webUrl() }));
    return true;
  }
  if (msg.type === 'task:open') {
    openTaskBar().then(() => sendResponse({ ok: true }), (e) => sendResponse({ error: e.message }));
    return true;
  }
  if (msg.type === 'task:start') {
    startTask(msg).then((task) => sendResponse({ task }), (e) => sendResponse({ error: e.message }));
    return true;
  }
  if (msg.type === 'task:decide' || msg.type === 'task:stop') {
    send({ ...msg });
    sendResponse({ ok: ws?.readyState === WebSocket.OPEN });
    return true;
  }
  if (msg.type === 'record:step') {
    recordStep(msg.step, _sender.tab?.id);
    return;
  }
  if (msg.type === 'record:start') {
    startRecording(msg.tabId).then(() => sendResponse({ ok: true }), (e) => sendResponse({ error: e.message }));
    return true;
  }
  if (msg.type === 'record:stop') {
    stopRecording().then((steps) => sendResponse({ steps }));
    return true;
  }
  if (msg.type === 'workflows:get') {
    send({ type: 'workflows' });
    return;
  }
  if (msg.type === 'task:get') {
    Promise.all([chrome.storage.session.get(TASK_KEY), recordingNow()]).then(([r, rec]) => sendResponse({ task: r[TASK_KEY] || null, recording: rec ? rec.steps.length : null, webUrl: webUrl() }));
    return true;
  }
  if (msg.type === 'open:neurosploit') {
    chrome.tabs.create({ url: webUrl(msg.path || '') });
    sendResponse({ ok: true });
    return true;
  }
  if (msg.type === 'configure') {
    serverUrl = msg.serverUrl || serverUrl;
    token = msg.token || '';
    chrome.storage.local.set({ serverUrl, token });
    disconnect();
    connect();
    sendResponse({ ok: true });
    return true;
  }
  if (msg.type === 'disconnect') {
    disconnect();
    sendResponse({ ok: true });
    return true;
  }
  if (msg.type === 'connect') {
    loadConfig().then(connect);
    sendResponse({ ok: true });
    return true;
  }
});
