/**
 * The engine's tool catalogue, as the console sees it.
 *
 * The Rust CLI knows about 240 tools and whether each one is on this machine. The console asks it, and
 * everything here exists because of how the v4 console asked it badly (issue #169):
 *
 *   - **Every request spawned the CLI.** `GET /api/tools` shelled out each time: 0.3 s warm, 3.3 s cold,
 *     slower on a USB stick or behind antivirus. The catalogue changes when the binary changes, so it is
 *     read once and kept, keyed on the binary's path and mtime — a rebuild invalidates it, a page reload
 *     does not.
 *   - **There was no timeout.** A hung CLI left the page on "Loading…" for ever, with nothing to retry.
 *     Every call here has a deadline and a timeout is an error with words in it.
 *   - **The CLI's banner leaked into the error.** `[auto] toolbox doctrine enabled` and four more lines
 *     are printed before any output, and the whole thing was being thrown at the user as the message.
 *     They are stripped here, once, rather than in each caller.
 *   - **A check that failed was shown as "missing".** The engine answers `{installed: false, error: "no
 *     container runtime found"}`, and the error was dropped on the floor, so "Docker is not installed"
 *     read as "ffuf is not installed". The error is carried through.
 *
 * Running the CLI is host execution, so every caller must already have checked `hostExecAllowed`.
 */
import { execFile } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { hostcmdWhich } from './which.ts';

/** How long the engine gets. A catalogue read is fast; a check can install nothing, so neither is slow. */
const LIST_TIMEOUT = 25_000;
const CHECK_TIMEOUT = 30_000;
/** Checking everything probes a version per installed tool, so it gets its own, longer deadline. */
const CHECK_ALL_TIMEOUT = 120_000;
/** Above this many, one `--all` beats one process per tool. Measured: 240 in about ten seconds. */
const ALL_THRESHOLD = 4;

export interface Tool {
  id: string;
  name: string;
  binary: string;
  category: string;
  intrusive?: boolean;
  requiresRoot?: boolean;
  installHint?: string;
}

export interface ToolCheck {
  tool: string;
  installed: boolean;
  version?: string;
  /** Why the check itself could not be made — not why the tool is missing. */
  error?: string;
}

export class ToolboxError extends Error {
  status: number;
  constructor(message: string, status = 500) {
    super(message);
    this.status = status;
  }
}

/** Where the engine is. `NEUROSPLOIT_BIN` wins, then PATH, then the repository's own build. */
export function enginePath(): string | null {
  const named = process.env.NEUROSPLOIT_BIN?.trim();
  if (named) return fs.existsSync(named) ? named : null;
  const onPath = hostcmdWhich('neurosploit');
  if (onPath) return onPath;
  for (const rel of ['../../../../neurosploit-rs/target/release/neurosploit', '../../../../neurosploit-rs/target/debug/neurosploit']) {
    const p = path.resolve(import.meta.dirname, rel);
    if (fs.existsSync(p)) return p;
  }
  return null;
}

/**
 * The engine's banner.
 *
 * It prints five or so `  [auto] …` lines before anything else, on stdout, and they are not part of any
 * answer. Issue #169 was a user being shown all of them above the one sentence that mattered.
 */
export const stripBanner = (s: string): string =>
  s
    // Colour codes first. A tool that thinks it is talking to a terminal colours its output, and those
    // bytes reached the page as `[1;34musage:`. The engine strips them at the source now; this is here
    // because an older engine build is still a thing people have installed.
    // eslint-disable-next-line no-control-regex
    .replace(/\u001b\[[0-9;?]*[ -\/]*[@-~]|\u001b\][^\u0007\u001b]*(?:\u0007|\u001b\\)/g, '')
    .split('\n')
    .filter((l) => !/^\s*\[(auto|info|warn)\]/i.test(l))
    .join('\n')
    .trim();

/** Run the engine, with a deadline, and give back output that has no banner in it. */
function run(args: string[], timeout: number): Promise<{ code: number; out: string; err: string }> {
  const bin = enginePath();
  if (!bin) throw new ToolboxError('The NeuroSploit engine is not on this machine. Install it, or set NEUROSPLOIT_BIN to where it is.', 503);
  return new Promise((resolve, reject) => {
    execFile(bin, args, { timeout, maxBuffer: 16 * 1024 * 1024, killSignal: 'SIGKILL' }, (e: any, stdout, stderr) => {
      const out = stripBanner(String(stdout ?? ''));
      const err = stripBanner(String(stderr ?? ''));
      // A timeout is the one failure the old console could not report, because it never had one.
      if (e?.killed || e?.signal === 'SIGKILL')
        return reject(new ToolboxError(`The engine did not answer within ${Math.round(timeout / 1000)}s (\`neurosploit ${args.join(' ')}\`). It may be installing something; try again.`, 504));
      resolve({ code: e?.code ?? 0, out, err });
    });
  });
}

/** The first JSON value in some output, because the engine prints prose around it on a bad day. */
function parseJson<T>(text: string, what: string): T {
  const start = text.search(/[[{]/);
  if (start < 0) throw new ToolboxError(`The engine did not return ${what}: ${text.slice(0, 300) || '(nothing)'}`);
  try {
    return JSON.parse(text.slice(start)) as T;
  } catch {
    throw new ToolboxError(`The engine's ${what} could not be read: ${text.slice(start, start + 300)}`);
  }
}

// ---------------------------------------------------------------- the catalogue

let cache: { key: string; at: number; tools: Tool[] } | null = null;

/** What identifies this build of the engine: a rebuild changes it, a page reload does not. */
function cacheKey(): string {
  const bin = enginePath();
  if (!bin) return 'none';
  try {
    const s = fs.statSync(bin);
    return `${bin}:${s.mtimeMs}:${s.size}`;
  } catch {
    return bin;
  }
}

/**
 * Every tool the engine knows about.
 *
 * Read once per build of the engine. The catalogue is a property of the binary, so caching it for the
 * process's life is not a staleness risk: if the binary changes, the key changes with it.
 */
export async function catalogue(): Promise<Tool[]> {
  const key = cacheKey();
  if (cache?.key === key) return cache.tools;
  const { out, err, code } = await run(['tools', 'list', '--json'], LIST_TIMEOUT);
  if (code !== 0 && !out) throw new ToolboxError(err || 'The engine could not list its tools.');
  const raw = parseJson<any>(out, 'a tool list');
  const rows: any[] = Array.isArray(raw) ? raw : (raw.tools ?? raw.items ?? []);
  const tools = rows.map((t) => ({
    id: String(t.id ?? t.tool ?? ''),
    name: String(t.name ?? t.id ?? ''),
    binary: String(t.binary ?? ''),
    category: String(t.category ?? 'other'),
    intrusive: !!t.intrusive,
    requiresRoot: !!(t.requires_root ?? t.requiresRoot),
    installHint: t.install_hint ?? t.installHint ?? undefined,
  })).filter((t) => t.id);
  cache = { key, at: Date.now(), tools };
  return tools;
}

/** Forget the catalogue, for when the operator has just installed the engine somewhere new. */
export const forgetCatalogue = () => void (cache = null);

// ---------------------------------------------------------------- checks

/**
 * Whether these tools are on this machine.
 *
 * The engine answers per tool, and a tool can fail to be *checked* as well as fail to be present —
 * asking about a sandboxed tool with no container runtime is a failure of the check, not a verdict
 * about the tool. Both come back, separately, so the page can say which it is.
 */
export async function check(ids: string[], opts: { sandbox?: boolean } = {}): Promise<ToolCheck[]> {
  const wanted = [...new Set(ids.map((s) => String(s).trim()).filter(Boolean))].slice(0, 300);
  if (!wanted.length) return [];

  /*
   * One process, however many tools.
   *
   * The engine takes a list now (issue #167 — it used to take one id, which is why the old console
   * spawned sixty processes for one click). An engine built before that rejects the list, so the
   * fallback asks for everything in one run and keeps what was asked about: 240 in about ten seconds,
   * still one process. The extra answers are discarded rather than cached as facts nobody asked to learn.
   */
  const sandbox = opts.sandbox ? ['--sandbox'] : [];
  const rowsOf = async (args: string[], timeout: number) => {
    const { out, err, code } = await run(args, timeout);
    if (code !== 0 && !out) throw new ToolboxError(err || 'The engine could not check these tools.');
    const raw = parseJson<any>(out, 'a check result');
    return (Array.isArray(raw) ? raw : (raw.checks ?? raw.tools ?? [])) as any[];
  };

  let rows: any[];
  try {
    rows = await rowsOf(['tools', 'check', ...wanted, '--json', ...sandbox], wanted.length > ALL_THRESHOLD ? CHECK_ALL_TIMEOUT : CHECK_TIMEOUT);
  } catch (e: any) {
    // A timeout is a timeout whichever form we used; only a refusal of the arguments is worth retrying.
    if (e instanceof ToolboxError && e.status === 504) throw e;
    rows = await rowsOf(['tools', 'check', '--all', '--json', ...sandbox], CHECK_ALL_TIMEOUT);
  }

  const byId = new Map(
    rows.map((r) => [
      String(r.tool ?? r.id ?? ''),
      { tool: String(r.tool ?? r.id ?? ''), installed: !!r.installed, version: r.version || undefined, error: r.error || undefined },
    ]),
  );
  // A tool the engine said nothing about is not "missing": it is unanswered, and saying so is the
  // difference between "install this" and "something went wrong here".
  return wanted.map((id) => byId.get(id) ?? { tool: id, installed: false, error: 'The engine did not answer for this tool.' });
}
