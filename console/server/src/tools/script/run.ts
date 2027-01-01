/**
 * Script mode: an agent writes one JavaScript program that makes many tool calls (loops, filters, parallel work)
 * instead of asking for them one by one and re-reading the whole conversation after each.
 *
 * This is the trusted side: it starts the isolated engine (./worker.ts), runs the tools the script asks for through
 * the step's own dispatcher (same tools, permissions, network policy, log and resume records), and enforces limits.
 */
import { Worker } from 'node:worker_threads';
import type { ToolDef } from '../../types.ts';

export const SCRIPT_TOOL = 'run_script';

export const SCRIPT_LIMITS = {
  codeChars: 100_000,
  calls: 300,
  /** Tool calls running at the same time. */
  concurrent: 6,
  /** Computing without waiting for a tool, and in total. */
  sliceMs: 10_000,
  cpuMs: 60_000,
  memoryBytes: 192 * 1024 * 1024,
  /** One tool result handed to the script. */
  resultChars: 4_000_000,
  logChars: 200_000,
  storeChars: 1_000_000,
  defaultSeconds: 1800,
  maxSeconds: 6 * 3600,
};
/** What the model reads back, whatever the script printed. */
const OUTPUT_CHARS = 12_000;

export const SCRIPT_TOOL_DEF: ToolDef = {
  name: SCRIPT_TOOL,
  description: [
    'Run one JavaScript program that calls your other tools. Use it when the work needs several related calls: the same operation over many files or items, reading a lot but needing only a part of it, independent calls that can run at once, or a sequence you already know. Only what the program prints or returns comes back to you, so filter there instead of reading everything. For a single call, or when you must look at a result before deciding, call the tool directly.',
    'The code is the body of an async function (plain JavaScript; use await and return):',
    '- await tools.<tool_name>({...}) — any of your other tools, same arguments. It resolves to the full result: an object when the tool returns JSON, else a string (reading a file gives its text). It throws when the tool fails. A program run by run_media_pipeline that fails does not throw: check .exitCode.',
    '- await parallel(items, async (item, i) => …, limit = 4) — results in order. At most 6 calls run at once; renders and commands run fewer.',
    '- await sleep(ms) — to poll a job. print(...) — add to the output. store — an object kept for your next run_script calls in this step.',
    'There is no file system, network, process, require or import: everything goes through tools. Catch errors you can handle and report them; never print success without checking it. Every call is recorded, and finished renders and generations are reused if the step is resumed.',
    'Example: const { entries } = await tools.run_media_pipeline({ program: "list_dir", path: "show/audio" }); const bad = await parallel(entries.filter((f) => f.includes(".wav")), async (f) => { const r = await tools.run_media_pipeline({ program: "ffprobe", args: ["-v", "error", "show/audio/" + f.split(" ")[0]] }); return r.exitCode ? f : null; }); return bad.filter(Boolean);',
  ].join('\n'),
  parameters: {
    type: 'object',
    properties: {
      title: { type: 'string', description: 'What it does, in a few words (shown to the person)' },
      code: { type: 'string', description: 'The program: the body of an async function' },
      timeout_seconds: { type: 'number', description: `Time limit, tool calls included (default ${SCRIPT_LIMITS.defaultSeconds}, at most ${SCRIPT_LIMITS.maxSeconds})` },
    },
    required: ['code'],
  },
};

export const SCRIPT_HINT = `You also have ${SCRIPT_TOOL}, which runs a JavaScript program that calls your tools. Before you start calling tools, look at how many calls the work needs. If it is more than about three that you can already foresee (every file in a folder, a list of items, reading a lot to extract a little, polling a job, a known sequence), write one ${SCRIPT_TOOL} program that makes them all, and let it count, filter and compute: do not read many files one by one or estimate what a program can work out exactly. Call tools directly for one-off calls, or when you must see a result before deciding what to do next.`;

export interface ScriptRun {
  ok: boolean;
  /** What the script returned, or why it failed. */
  text: string;
  logs: string;
  store: string;
  /** Why it was cut short, if it was. */
  stopped?: 'time' | 'cancelled';
  /** Calls the script started and did not wait for (they were left to finish). */
  unawaited: number;
}

/** Models often wrap code in a Markdown fence. */
export const unfence = (code: string) => code.trim().match(/^```[a-z]*\n([\s\S]*?)\n?```$/i)?.[1] ?? code;

/** Limits how many jobs run at once, overall and per lane (e.g. one command, two renders). */
function limiter(total: number) {
  const running = new Map<string, number>();
  let active = 0;
  const queue: { key: string; max: number; go: () => void }[] = [];
  const pump = () => {
    for (let i = 0; i < queue.length && active < total; ) {
      const j = queue[i];
      if ((running.get(j.key) || 0) >= j.max) {
        i++;
        continue;
      }
      queue.splice(i, 1);
      active++;
      running.set(j.key, (running.get(j.key) || 0) + 1);
      j.go();
    }
  };
  return {
    acquire: (key: string, max: number) => new Promise<void>((go) => {
      queue.push({ key, max, go });
      pump();
    }),
    release: (key: string) => {
      active--;
      running.set(key, running.get(key)! - 1);
      pump();
    },
  };
}

export async function runScript(o: {
  code: string;
  /** Names the script may call. */
  tools: string[];
  /** Runs one tool; what it throws is thrown in the script. */
  call: (name: string, args: Record<string, unknown>, signal: AbortSignal) => Promise<unknown>;
  /** How many calls of this kind may run at once (key = kind). */
  lane?: (name: string, args: Record<string, unknown>) => { key: string; max: number };
  store?: string;
  timeoutMs?: number;
  signal?: AbortSignal;
  limits?: Partial<typeof SCRIPT_LIMITS>;
}): Promise<ScriptRun> {
  const lim = { ...SCRIPT_LIMITS, ...o.limits };
  const code = unfence(String(o.code || ''));
  const fail = (text: string): ScriptRun => ({ ok: false, text, logs: '', store: o.store || '{}', unawaited: 0 });
  if (!code.trim()) return fail('No code to run');
  if (code.length > lim.codeChars) return fail(`The program is too long (${code.length} characters, at most ${lim.codeChars})`);
  o.signal?.throwIfAborted();

  const allowed = new Set(o.tools);
  const stop = new AbortController();
  const slots = limiter(lim.concurrent);
  const inFlight = new Set<Promise<void>>();
  const timers = new Set<NodeJS.Timeout>();
  let logs = '';
  let cut = false;
  let calls = 0;
  let open = true;

  const worker = new Worker(new URL('./worker.ts', import.meta.url), {
    workerData: { code, tools: o.tools, store: o.store || '{}', sliceMs: lim.sliceMs, cpuMs: lim.cpuMs, memoryBytes: lim.memoryBytes },
    // It needs nothing from this process: no environment (keys), no arguments, no inherited streams.
    env: {},
    argv: [],
    execArgv: ['--disable-warning=ExperimentalWarning'],
    stdin: false,
    resourceLimits: { maxOldGenerationSizeMb: 256 },
  });
  const reply = (id: number, ok: boolean, json: string) => {
    if (open) worker.postMessage({ id, ok, json });
  };

  const runCall = async (id: number, name: string, argsJson: string) => {
    if (!allowed.has(name)) return reply(id, false, `No tool "${name}" in this step`);
    if (++calls > lim.calls) return reply(id, false, `This program made more than ${lim.calls} tool calls: split the work into several programs`);
    const args = JSON.parse(argsJson) as Record<string, unknown>;
    const lane = o.lane?.(name, args) || { key: 'any', max: lim.concurrent };
    await slots.acquire(lane.key, lane.max);
    try {
      // Queued calls do not start once the script is over.
      if (!open) return;
      const v = await o.call(name, args, stop.signal);
      const json = v === undefined ? '' : JSON.stringify(v) ?? '';
      if (json.length > lim.resultChars) return reply(id, false, `The result of ${name} is too large (${json.length} characters): ask the tool for less at a time`);
      reply(id, true, json);
    } catch (e: any) {
      reply(id, false, String(e?.message || e).slice(0, 20_000));
    } finally {
      slots.release(lane.key);
    }
  };

  let result: Pick<ScriptRun, 'ok' | 'text' | 'store' | 'stopped'>;
  let onAbort = () => {};
  let deadline: NodeJS.Timeout | undefined;
  try {
    result = await new Promise((resolve) => {
      const quit = (stopped: 'time' | 'cancelled', text: string) => {
        stop.abort(new Error(text));
        resolve({ ok: false, text, store: '', stopped });
      };
      const ms = Math.min(Math.max(o.timeoutMs || lim.defaultSeconds * 1000, 100), lim.maxSeconds * 1000);
      deadline = setTimeout(() => quit('time', `The program reached its time limit of ${Math.round(ms / 1000)} s and was stopped. Calls that were running may have finished: check before repeating them.`), ms);
      onAbort = () => quit('cancelled', 'The run was stopped');
      o.signal?.addEventListener('abort', onAbort, { once: true });
      worker.on('message', (m: any) => {
        if (!open) return;
        if (m.kind === 'done' || m.kind === 'fail') return resolve({ ok: m.kind === 'done', text: m.text, store: m.store });
        if (m.kind === 'log') {
          if (logs.length < lim.logChars) logs += (logs ? '\n' : '') + m.a.slice(0, lim.logChars - logs.length);
          else cut = true;
          return;
        }
        if (m.kind === 'sleep') {
          const t = setTimeout(() => {
            timers.delete(t);
            reply(m.id, true, '');
          }, Math.min(Number(m.a) || 0, lim.maxSeconds * 1000));
          timers.add(t);
          return;
        }
        const p: Promise<void> = runCall(m.id, m.a, m.b).finally(() => inFlight.delete(p));
        inFlight.add(p);
      });
      worker.on('error', (e: any) => resolve({ ok: false, text: /memory/i.test(String(e?.message)) ? 'The program ran out of memory: work on less data at a time' : `The script engine stopped: ${e?.message || e}`, store: '' }));
      worker.on('exit', () => resolve({ ok: false, text: 'The script engine stopped unexpectedly', store: '' }));
    });
  } finally {
    open = false;
    clearTimeout(deadline);
    for (const t of timers) clearTimeout(t);
    o.signal?.removeEventListener('abort', onAbort);
    void worker.terminate();
  }
  // A call already running is never dropped half-way (it may be a render or a paid request): wait for it, or for
  // its own cancellation when the script was stopped.
  const unawaited = result.stopped ? 0 : inFlight.size;
  if (inFlight.size) {
    let grace: NodeJS.Timeout | undefined;
    const settled = Promise.allSettled([...inFlight]);
    const giveUp = new Promise<void>((r) => {
      if (stop.signal.aborted) grace = setTimeout(r, 5000);
      else o.signal?.addEventListener('abort', () => (stop.abort(), (grace = setTimeout(r, 5000))), { once: true });
    });
    await Promise.race([settled, giveUp]);
    clearTimeout(grace);
  }
  if (cut) logs += '\n…[more output not kept]';
  const store = result.store && result.store.length <= lim.storeChars ? result.store : o.store || '{}';
  const lost = result.store && result.store.length > lim.storeChars ? `\n(store was not saved: it is over ${lim.storeChars} characters)` : '';
  return { ...result, logs: logs + lost, store, unawaited };
}

export interface ScriptCall {
  name: string;
  args: Record<string, unknown>;
  /** Why it failed (thrown, or a program that exited with an error). */
  failed?: string;
  reused?: boolean;
}

const clip = (s: string, max: number) => (s.length <= max ? s : `${s.slice(0, Math.floor(max * 0.75))}\n…[${s.length - max} characters left out: print less, or filter]…\n${s.slice(-Math.floor(max * 0.25))}`);

/** What the model reads: the output, the result, and an account of the calls — failures included even if the script hid them. */
export function scriptReport(r: ScriptRun, calls: ScriptCall[], ms: number): string {
  const by = new Map<string, { n: number; failed: number }>();
  for (const c of calls) {
    const k = by.get(c.name) || { n: 0, failed: 0 };
    k.n++;
    if (c.failed) k.failed++;
    by.set(c.name, k);
  }
  const failed = calls.filter((c) => c.failed);
  const reused = calls.filter((c) => c.reused).length;
  const body = [r.logs, r.text && (r.ok ? (r.logs ? `Returned: ${r.text}` : r.text) : r.text)].filter(Boolean).join('\n\n');
  return [
    clip(body || '(the program printed and returned nothing)', OUTPUT_CHARS),
    `[${calls.length} tool call${calls.length === 1 ? '' : 's'}${by.size ? `: ${[...by].map(([k, v]) => `${k} ×${v.n}${v.failed ? ` (${v.failed} failed)` : ''}`).join(', ')}` : ''}${reused ? ` · ${reused} reused from before` : ''} · ${(ms / 1000).toFixed(1)} s]`,
    failed.length ? `Calls that failed:\n${failed.slice(0, 8).map((c) => `- ${c.name} ${JSON.stringify(c.args).slice(0, 160)}: ${c.failed!.slice(0, 300)}`).join('\n')}${failed.length > 8 ? `\n- …and ${failed.length - 8} more` : ''}` : '',
    r.unawaited ? `${r.unawaited} call(s) were started without await; they were left to finish, but the program did not see their results.` : '',
  ].filter(Boolean).join('\n\n');
}
