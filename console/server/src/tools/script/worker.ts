/**
 * Runs one agent script (see ./run.ts) in QuickJS compiled to WebAssembly, on its own thread.
 *
 * The script is written by a model that may have read hostile text, so it gets no Node at all: no files, network,
 * processes, timers or modules. QuickJS is a separate JavaScript engine inside a WebAssembly memory; the only way
 * out is `post`, which asks the main thread to run a tool the step already has.
 */
import { parentPort, workerData } from 'node:worker_threads';
import variant from '@jitl/quickjs-wasmfile-release-sync';
import { newQuickJSWASMModuleFromVariant, type QuickJSHandle } from 'quickjs-emscripten-core';

const port = parentPort!;
const { code, tools, store, sliceMs, cpuMs, memoryBytes } = workerData as {
  code: string; tools: string[]; store: string; sliceMs: number; cpuMs: number; memoryBytes: number;
};

/** The script's side of the API. `post` is captured here and removed from the globals. */
const PRELUDE = String.raw`(function (names, storeJson) {
  const post = globalThis.__post;
  delete globalThis.__post;
  const pending = new Map();
  let seq = 0;
  const text = (v) => {
    if (typeof v === 'string') return v;
    if (v instanceof Error) return v.name + ': ' + v.message;
    if (v === undefined) return 'undefined';
    if (typeof v === 'function') return '[function ' + (v.name || 'anonymous') + ']';
    const s = JSON.stringify(v, (_, x) => (typeof x === 'bigint' ? String(x) : x instanceof Map ? [...x] : x instanceof Set ? [...x] : x instanceof Error ? x.name + ': ' + x.message : x), 2);
    return s === undefined ? String(v) : s;
  };
  const ask = (kind, a, b) => new Promise((resolve, reject) => {
    const id = ++seq;
    pending.set(id, { resolve, reject });
    post(kind, id, a, b);
  });
  const clean = (n) => String(n).replace(/^mcp__neurosploit__/, '');
  const known = new Set(names);
  const call = async (name, args = {}) => {
    const n = clean(name);
    if (!known.has(n)) throw new Error('No tool "' + n + '" in this step. Available: ' + names.join(', '));
    if (args === null || typeof args !== 'object' || Array.isArray(args)) throw new TypeError(n + ' takes one object with its arguments');
    return ask('call', n, JSON.stringify(args));
  };
  const def = (k, v) => Object.defineProperty(globalThis, k, { value: v, writable: false, configurable: false, enumerable: false });
  def('call', call);
  def('tools', new Proxy(Object.freeze({}), {
    get: (_, k) => (typeof k === 'symbol' || k === 'then' ? undefined : (args) => call(k, args)),
    has: (_, k) => known.has(clean(k)),
    ownKeys: () => [...names],
    getOwnPropertyDescriptor: () => ({ enumerable: true, configurable: true }),
  }));
  const print = (...a) => post('log', 0, a.map(text).join(' '), '');
  def('print', print);
  def('console', Object.freeze({ log: print, info: print, warn: print, error: print, debug: print }));
  def('sleep', (ms) => ask('sleep', String(Math.max(0, Number(ms) || 0)), ''));
  def('parallel', async (items, fn, limit = 4) => {
    const list = [...items], out = new Array(list.length), max = Math.max(1, Math.min(16, Number(limit) || 4));
    let next = 0, failed = false, error;
    await Promise.all(Array.from({ length: Math.min(max, list.length) }, async () => {
      while (next < list.length && !failed) {
        const i = next++;
        try { out[i] = await fn(list[i], i); } catch (e) { if (!failed) { failed = true; error = e; } }
      }
    }));
    if (failed) throw error;
    return out;
  });
  const store = JSON.parse(storeJson);
  Object.defineProperty(globalThis, 'store', { get: () => store, set: () => { throw new TypeError('Set properties on store (store.x = ...), do not replace it'); } });
  const saved = () => { try { return JSON.stringify(store); } catch { return ''; } };
  return {
    deliver(id, ok, json) {
      const p = pending.get(id);
      if (!p) return;
      pending.delete(id);
      if (ok) p.resolve(json === '' ? undefined : JSON.parse(json));
      else p.reject(new Error(json));
    },
    run(promise) {
      promise.then(
        (v) => post('done', 0, v === undefined ? '' : text(v), saved()),
        (e) => post('fail', 0, e instanceof Error ? e.name + ': ' + e.message + (e.stack ? '\n' + e.stack : '') : 'Thrown: ' + text(e), saved()),
      ).catch((e) => post('fail', 0, 'The returned value could not be converted to text: ' + e.message, saved()));
    },
  };
})`;

let finished = false;
let inFlight = 0;
const end = (kind: 'done' | 'fail', text: string, saved = '') => {
  if (finished) return;
  finished = true;
  port.postMessage({ kind, text: kind === 'fail' && /^InternalError: interrupted/.test(text) ? overtime() : text, store: saved });
};

const quickjs = await newQuickJSWASMModuleFromVariant(variant as any);
const runtime = quickjs.newRuntime();
runtime.setMemoryLimit(memoryBytes);
runtime.setMaxStackSize(512 * 1024);
let sliceEnd = 0;
let cpu = 0;
runtime.setInterruptHandler(() => Date.now() > sliceEnd);
const vm = runtime.newContext();

const overtime = () => `The script computed for more than ${Math.round(sliceMs / 1000)} s without waiting for a tool, or for more than ${Math.round(cpuMs / 1000)} s in total (an endless loop?). Work on less data at a time.`;
const isInterrupt = (e: any) => /interrupted/i.test(String(e?.message || e));
const describe = (e: any) => (isInterrupt(e) ? overtime() : typeof e === 'object' && e ? `${e.name || 'Error'}: ${e.message || ''}${e.stack ? `\n${e.stack}` : ''}` : String(e));

/** Enter the VM: run `fn`, then every job it queued, within one CPU slice. */
function enter(fn: () => void) {
  if (finished) return;
  const start = Date.now();
  sliceEnd = start + Math.min(sliceMs, Math.max(1, cpuMs - cpu));
  try {
    fn();
    while (!finished && runtime.hasPendingJob()) {
      const r = runtime.executePendingJobs(200);
      if (r.error) {
        const e = r.error.context.dump(r.error);
        r.error.dispose();
        end('fail', describe(e));
      } else r.dispose();
      if (Date.now() > sliceEnd) end('fail', overtime());
    }
  } catch (e) {
    end('fail', describe(e));
  }
  cpu += Date.now() - start;
  if (!finished && inFlight === 0) end('fail', 'The script is waiting for something that never finishes (a promise nobody resolves). Only tool calls and sleep() can be waited for.');
}

const post = vm.newFunction('post', (kindH: QuickJSHandle, idH: QuickJSHandle, aH: QuickJSHandle, bH: QuickJSHandle) => {
  const kind = vm.getString(kindH), id = vm.getNumber(idH), a = vm.getString(aH), b = vm.getString(bH);
  if (kind === 'done' || kind === 'fail') end(kind, a, b);
  else {
    if (kind !== 'log') inFlight++;
    port.postMessage({ kind, id, a, b });
  }
});
vm.setProp(vm.global, '__post', post);
post.dispose();

sliceEnd = Date.now() + sliceMs;
const prelude = vm.unwrapResult(vm.evalCode(PRELUDE, 'neurosploit.js'));
const names = vm.unwrapResult(vm.evalCode(`(${JSON.stringify(tools)})`));
const storeText = vm.newString(store);
const control = vm.unwrapResult(vm.callFunction(prelude, vm.undefined, names, storeText));
const deliver = vm.getProp(control, 'deliver');
const run = vm.getProp(control, 'run');

port.on('message', (m: { id: number; ok: boolean; json: string }) => {
  inFlight--;
  enter(() => {
    const id = vm.newNumber(m.id), json = vm.newString(m.json);
    const r = vm.callFunction(deliver, vm.undefined, id, m.ok ? vm.true : vm.false, json);
    id.dispose();
    json.dispose();
    if (r.error) {
      const e = vm.dump(r.error);
      r.error.dispose();
      end('fail', describe(e));
    } else r.value.dispose();
  });
});

enter(() => {
  // On one line with the wrapper, so line numbers in errors are the script's own.
  const r = vm.evalCode(`(async () => { ${code}\n})()`, 'script.js');
  if (r.error) {
    const e = vm.dump(r.error);
    r.error.dispose();
    return end('fail', describe(e));
  }
  const started = vm.callFunction(run, vm.undefined, r.value);
  r.value.dispose();
  if (started.error) {
    const e = vm.dump(started.error);
    started.error.dispose();
    end('fail', describe(e));
  } else started.value.dispose();
});
