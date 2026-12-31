/**
 * run_media_pipeline: lets agents run a small allowlist of media programs on the NeuroSploit host — Python scripts
 * from folders the user chose (by default the canal-dark-cyber skill's scripts), ffmpeg/ffprobe, and
 * Playwright's browser installer — writing into a configurable output folder (e.g. ~/Videos).
 *
 * Off by default (Settings → Media pipeline). No shell is involved: arguments are passed as an array, scripts
 * must be files directly inside an allowed folder, and paths in ffmpeg arguments must stay inside the output
 * folder or the script folders. Output streams into the run log; new media files become run artifacts.
 */
import { spawn } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { userSettings } from '../providers/registry.ts';
import { resolveBin, SEARCH_PATH } from '../providers/cli.ts';
import { hostExecAllowed } from '../security.ts';
import { all } from '../db.ts';
import { registerArtifact, snapshotMedia } from '../engine/artifacts.ts';
import type { ToolImpl, ToolRunOpts } from './index.ts';

export const MEDIA_TOOL = 'run_media_pipeline';

/** A progress line: ffmpeg's frame=/size= status or a tqdm-style percentage bar. */
export const PROGRESS_LINE = /^(frame=\s*\d|size=\s*\d.*time=)|\d{1,3}%\|/;
// What the person reads: the script's own arguments, without the interpreter's flags or the script's full path.
const args2text = (p: { argv: string[] }) => {
  const i = p.argv.findIndex((x) => x.endsWith('.py') && x.includes('/'));
  return (i >= 0 ? p.argv.slice(i + 1) : p.argv).join(' ');
};

export interface MediaSettings {
  enabled?: boolean;
  outputDir?: string;
  /** More folders agents may write to and run programs in (e.g. another channel's ~/Videos). */
  extraOutputDirs?: string[];
  scriptDirs?: string[];
  /** Folders read_file / list_dir may also read (never write): a skill's config, rules, earlier episodes. */
  readDirs?: string[];
  timeoutMinutes?: number;
}
export const MEDIA_DEFAULTS = {
  outputDir: '~/Videos',
  scriptDirs: ['~/.claude/skills/canal-dark-cyber/scripts'],
  timeoutMinutes: 120,
};
const MAX_TIMEOUT_MIN = 12 * 60;
const MAX_RESULT = 8000;

export const expandHome = (p: string) => (p === '~' ? os.homedir() : p.startsWith('~/') ? path.join(os.homedir(), p.slice(2)) : p);

export function mediaConfig(userId: string) {
  const m: MediaSettings = (userSettings(userId) as any).mediaPipeline || {};
  const configured = (Array.isArray(m.scriptDirs) && m.scriptDirs.length ? m.scriptDirs : MEDIA_DEFAULTS.scriptDirs).map((d) => path.resolve(expandHome(String(d))));
  // Skills imported with their folder bring their scripts/ along; a skill installed for Claude Code
  // (~/.claude/skills/<name>/scripts) does too, even when it was imported without its folder.
  const fromSkills = all('SELECT name, dir FROM skills WHERE user_id=?', userId).flatMap((r) => {
    const out: string[] = [];
    if (r.dir) out.push(path.join(r.dir, 'scripts'));
    if (/^[\w.-]+$/.test(String(r.name || ''))) {
      const cc = path.join(os.homedir(), '.claude', 'skills', String(r.name), 'scripts');
      if (fs.existsSync(cc)) out.push(cc);
    }
    return out;
  });
  const dirs = [...new Set([...configured, ...fromSkills])];
  // Read-only: the folders of imported skills (their references) and the ones the user listed.
  const real = (d: string) => {
    try {
      return fs.realpathSync(d);
    } catch {
      return d;
    }
  };
  const readDirs = [
    ...new Set([
      ...(Array.isArray(m.readDirs) ? m.readDirs : []).map((d) => path.resolve(expandHome(String(d)))),
      ...all("SELECT dir FROM skills WHERE user_id=? AND dir IS NOT NULL AND dir != ''", userId).map((r) => path.resolve(String(r.dir))),
    ]),
  ].map(real);
  return {
    enabled: m.enabled === true && hostExecAllowed(userId),
    allowed: hostExecAllowed(userId),
    outputDir: path.resolve(expandHome(m.outputDir || MEDIA_DEFAULTS.outputDir)),
    /** Every folder agents may write to: the output folder first, then the extra ones. */
    writeDirs: [...new Set([m.outputDir || MEDIA_DEFAULTS.outputDir, ...(Array.isArray(m.extraOutputDirs) ? m.extraOutputDirs : [])].map((d) => path.resolve(expandHome(String(d)))))],
    scriptDirs: dirs,
    readDirs,
    timeoutMinutes: Math.min(Math.max(Number(m.timeoutMinutes) || MEDIA_DEFAULTS.timeoutMinutes, 1), MAX_TIMEOUT_MIN),
  };
}

export function listScripts(dirs: string[]): { name: string; dir: string; path: string }[] {
  const out: { name: string; dir: string; path: string }[] = [];
  for (const dir of dirs) {
    try {
      for (const f of fs.readdirSync(dir).sort()) if (/^[\w.-]+\.py$/.test(f) && fs.statSync(path.join(dir, f)).isFile()) out.push({ name: f, dir, path: path.join(dir, f) });
    } catch {}
  }
  return out.slice(0, 200);
}

/** What the Settings page shows. */
export function mediaStatus(userId: string) {
  const c = mediaConfig(userId);
  return {
    ...c,
    scripts: listScripts(c.scriptDirs).map((s) => s.path),
    programs: Object.fromEntries(['python3', 'uv', 'uvx', 'ffmpeg', 'ffprobe'].map((b) => [b, resolveBin(b)])),
    outputExists: fs.existsSync(c.outputDir),
  };
}

const inside = (p: string, root: string) => p === root || p.startsWith(root + path.sep);

/** Reject arguments that point outside the folders the tool may touch. */
function checkPaths(args: string[], roots: string[], cwd: string) {
  for (const a of args) {
    if (/(^|[\\/=:'"])\.\.([\\/]|$)/.test(a)) throw new Error(`Argument "${a.slice(0, 80)}" uses "..": paths must stay inside the output or script folders`);
    // Absolute paths anywhere in the argument (also inside filter strings like movie=/x.png or subtitles='/x.srt').
    for (const m of a.matchAll(/(?:^|[=:'",\s])((?:~|\/)[^'",:;\s]*)/g)) {
      const raw = m[1];
      if ((raw === '/' && a !== '/') || raw.startsWith('//')) continue; // a lone slash (ratios) or a URL's //host
      const p = path.resolve(cwd, expandHome(raw));
      if (!roots.some((r) => inside(p, r))) throw new Error(`Path ${raw} is outside the allowed folders (${roots.join(', ')})`);
    }
    if (/^(file|concat|subfile|pipe|fd|unix|tcp|udp|rtmp|rtsp):/i.test(a) && !/^file:/.test(a)) throw new Error(`Protocol in "${a.slice(0, 40)}" is not allowed`);
  }
}

interface Plan {
  bin: string;
  argv: string[];
  label: string;
  /** Working folder when not the output folder (cwd: "script"). */
  cwd?: string;
}

function plan(userId: string, a: Record<string, any>): Plan {
  const c = mediaConfig(userId);
  const program = String(a.program || '');
  const args: string[] = (Array.isArray(a.args) ? a.args : typeof a.args === 'string' && a.args ? [a.args] : []).map(String);
  // Skills write "python3 -I x.py": a model copying that often passes "-I" as the script's first argument.
  if (program === 'script') while (args.length && /^-[IuBEsS]+$/.test(args[0])) args.shift();
  if (args.length > 400 || args.some((x) => x.length > 8000)) throw new Error('Too many or too long arguments');
  const roots = [...c.writeDirs, ...c.scriptDirs, ...c.scriptDirs.map((d) => path.dirname(d))];
  const uv = resolveBin('uv');
  if (program === 'script') {
    const name = String(a.script || '').replace(/^.*\bscripts\//, ''); // tolerate "scripts/x.py" / "~/.claude/skills/<s>/scripts/x.py"
    if (!/^[\w.-]+\.py$/.test(name)) throw new Error('script must be a .py file name from the allowed folders, e.g. "render.py"');
    const found = listScripts(c.scriptDirs).find((s) => s.name === name);
    if (!found) throw new Error(`No script "${name}" in ${c.scriptDirs.join(', ')}. Available: ${listScripts(c.scriptDirs).map((s) => s.name).join(', ') || '(none)'}`);
    const real = fs.realpathSync(found.path);
    if (!c.scriptDirs.some((d) => inside(real, fs.existsSync(d) ? fs.realpathSync(d) : d))) throw new Error('Script resolves outside its folder');
    checkPaths(args, roots, c.outputDir);
    // Like the skill's own commands: `python3 -I x.py`, or `uv run --python 3.12 --with playwright python -I x.py`.
    const pyVer = a.python ? String(a.python) : '';
    if (pyVer && !/^3\.\d{1,2}$/.test(pyVer)) throw new Error('python must look like "3.12"');
    const withPkgs: string[] = (Array.isArray(a.with) ? a.with : a.with ? [a.with] : []).map(String);
    if (withPkgs.some((p) => !/^[A-Za-z0-9][A-Za-z0-9._-]*(\[[A-Za-z0-9,_-]+\])?([<>=!~]=?[A-Za-z0-9.*]+)?$/.test(p)) || withPkgs.length > 10) throw new Error('with: package names only, e.g. ["playwright"]');
    const inlineMeta = /^# \/\/\/ script$/m.test(fs.readFileSync(real, 'utf8').slice(0, 4000));
    if (uv && (pyVer || withPkgs.length || inlineMeta)) {
      const argv = inlineMeta && !withPkgs.length ? ['run', ...(pyVer ? ['--python', pyVer] : []), real, ...args] : ['run', ...(pyVer ? ['--python', pyVer] : []), ...withPkgs.flatMap((p) => ['--with', p]), 'python', '-I', real, ...args];
      return { bin: uv, argv, label: `uv run ${name}`, cwd: a.cwd === 'script' ? path.dirname(real) : undefined };
    }
    if (withPkgs.length && !uv) throw new Error('uv is needed to run with extra packages (install uv)');
    const py = resolveBin('python3') || resolveBin('python');
    if (!py) throw new Error('python3 is not installed on the host');
    return { bin: py, argv: ['-I', real, ...args], label: `python3 ${name}`, cwd: a.cwd === 'script' ? path.dirname(real) : undefined };
  }
  if (program === 'ffmpeg' || program === 'ffprobe') {
    const bin = resolveBin(program);
    if (!bin) throw new Error(`${program} is not installed on the host`);
    checkPaths(args, roots, c.outputDir);
    const argv = program === 'ffmpeg' && !args.includes('-y') && !args.includes('-n') ? ['-hide_banner', '-nostdin', '-y', ...args] : ['-hide_banner', ...args];
    return { bin, argv, label: program };
  }
  if (program === 'playwright_install') {
    const browsers = args.length ? args : ['chromium'];
    if (!browsers.every((b) => ['chromium', 'firefox', 'webkit', 'chrome', '--with-deps'].includes(b))) throw new Error('playwright_install accepts only: chromium, firefox, webkit, chrome, --with-deps');
    const uvx = resolveBin('uvx');
    if (uvx) return { bin: uvx, argv: ['playwright', 'install', ...browsers], label: 'uvx playwright install' };
    if (uv) return { bin: uv, argv: ['run', '--with', 'playwright', 'playwright', 'install', ...browsers], label: 'uv run playwright install' };
    const py = resolveBin('python3');
    if (!py) throw new Error('uv / python3 not installed');
    return { bin: py, argv: ['-m', 'playwright', 'install', ...browsers], label: 'python3 -m playwright install' };
  }
  throw new Error('program must be one of: script, ffmpeg, ffprobe, playwright_install, write_file, read_file, list_dir, disk_free');
}

/** A path inside the output folder (relative, or absolute inside it); for reading, also inside a read-only folder. */
function outPath(c: ReturnType<typeof mediaConfig>, raw: unknown, forWrite = true): string {
  const rel = String(raw || '').trim();
  if (!rel) throw new Error('path is required (relative to the media output folder, e.g. "canal-dark/05-tema/roteiro.md")');
  const abs = path.resolve(c.outputDir, expandHome(rel));
  if (c.writeDirs.some((d) => inside(abs, d))) return abs;
  if (!forWrite) {
    // Symlinks resolved first, so a link inside a read-only folder can't point anywhere else.
    let real = abs;
    try {
      real = fs.realpathSync(abs);
    } catch {}
    if (c.readDirs.some((d) => inside(real, d))) return real;
    if (c.readDirs.length) throw new Error(`Path must be inside the media output folders (${c.writeDirs.join(', ')}) or a read-only folder: ${c.readDirs.join(', ')}`);
  }
  throw new Error(`Path must stay inside the media output folders (${c.writeDirs.join(', ')})`);
}

/** write_file / read_file / list_dir: text files of an episode (roteiro.md, cenas.json, diagramas/*.html, QA reports). */
function fileOp(userId: string, a: Record<string, any>, opts?: ToolRunOpts): unknown {
  const c = mediaConfig(userId);
  const p = outPath(c, a.path, a.program === 'write_file');
  if (a.program === 'write_file') {
    const content = String(a.content ?? '');
    if (content.length > 2_000_000) throw new Error('File too large (max 2 MB of text)');
    if (isMediaPath(p)) throw new Error('write_file is for text files; media files come from scripts or generate_image');
    fs.mkdirSync(path.dirname(p), { recursive: true });
    fs.writeFileSync(p, content);
    if (opts?.userId) registerArtifact({ userId: opts.userId, runId: opts.runId, file: p, name: (inside(p, c.outputDir) ? path.relative(c.outputDir, p) : p), source: 'agent' });
    opts?.onLog?.(`Wrote ${(inside(p, c.outputDir) ? path.relative(c.outputDir, p) : p)} (${content.length.toLocaleString('en')} chars)`);
    return { written: (inside(p, c.outputDir) ? path.relative(c.outputDir, p) : p), chars: content.length };
  }
  const shown = inside(p, c.outputDir) ? path.relative(c.outputDir, p) : p;
  if (a.program === 'read_file') {
    if (!fs.existsSync(p) || !fs.statSync(p).isFile()) throw new Error(`No file ${shown}`);
    if (isMediaPath(p)) return { file: shown, size: fs.statSync(p).size, note: 'binary media file (not shown)' };
    const text = fs.readFileSync(p, 'utf8');
    return text.length > 60_000 ? `${text.slice(0, 60_000)}\n…[${text.length - 60_000} more characters]` : text;
  }
  // list_dir
  if (!fs.existsSync(p)) return { path: shown || '.', exists: false };
  const out: string[] = [];
  const walk = (d: string, depth: number) => {
    for (const e of fs.readdirSync(d, { withFileTypes: true }).sort((x, y) => x.name.localeCompare(y.name))) {
      if (e.name.startsWith('.') || out.length > 400) continue;
      const full = path.join(d, e.name);
      out.push(`${path.relative(p, full)}${e.isDirectory() ? '/' : ` (${fs.statSync(full).size} B)`}`);
      if (e.isDirectory() && depth < 2) walk(full, depth + 1);
    }
  };
  walk(p, 0);
  return { path: shown || '.', entries: out };
}
const isMediaPath = (p: string) => /\.(mp4|m4v|mov|webm|mkv|wav|mp3|m4a|aac|ogg|flac|opus|png|jpe?g|gif|webp)$/i.test(p);

async function execute(userId: string, a: Record<string, any>, signal?: AbortSignal, opts?: ToolRunOpts): Promise<unknown> {
  const c = mediaConfig(userId);
  if (!c.enabled) throw new Error('The media pipeline is turned off (Settings → Media pipeline).');
  if (['write_file', 'read_file', 'list_dir'].includes(String(a.program))) return fileOp(userId, a, opts);
  if (a.program === 'disk_free') return diskFree(userId, a);
  const first: any = await runProgram(userId, a, signal, opts);
  // A script that needs a package the host Python lacks: run it again with uv providing that package.
  const missing = first?.exitCode && /ModuleNotFoundError: No module named '([\w.]+)'/.exec(String(first.output || ''))?.[1]?.split('.')[0];
  if (a.program === 'script' && missing && !(Array.isArray(a.with) ? a.with : a.with ? [a.with] : []).length && resolveBin('uv') && !signal?.aborted) {
    const pkg = PIP_NAME[missing] || missing;
    opts?.onLog?.(`${a.script} needs the Python package "${pkg}" — running it again with uv providing it`);
    const again: any = await runProgram(userId, { ...a, with: [pkg] }, signal, opts);
    return { ...again, note: `Ran with uv --with ${pkg}, because the host Python has no "${missing}" module.` };
  }
  return first;
}

/** Free space where the output goes, so a step can check it has room before a long render. */
function diskFree(userId: string, a: Record<string, any>) {
  const c = mediaConfig(userId);
  const target = a.path ? outPath(c, a.path, false) : c.outputDir;
  let dir = target;
  while (!fs.existsSync(dir) && path.dirname(dir) !== dir) dir = path.dirname(dir);
  const st = fs.statfsSync(dir);
  const gb = (n: number) => Math.round((n / 1024 ** 3) * 10) / 10;
  return { path: target, freeGB: gb(st.bavail * st.bsize), totalGB: gb(st.blocks * st.bsize) };
}

/** Import names whose pip package is named differently. */
const PIP_NAME: Record<string, string> = { PIL: 'pillow', cv2: 'opencv-python', yaml: 'pyyaml', bs4: 'beautifulsoup4', sklearn: 'scikit-learn', dotenv: 'python-dotenv', docx: 'python-docx', pptx: 'python-pptx', fitz: 'pymupdf', moviepy: 'moviepy' };

function runProgram(userId: string, a: Record<string, any>, signal?: AbortSignal, opts?: ToolRunOpts): Promise<unknown> {
  const c = mediaConfig(userId);
  const p = plan(userId, a);
  try { fs.mkdirSync(c.outputDir, { recursive: true }); } catch {}
  const logDir = path.join(c.outputDir, '.neurosploit-logs');
  try { fs.mkdirSync(logDir, { recursive: true }); } catch {}
  const logFile = path.join(logDir, `${new Date().toISOString().replace(/[:.]/g, '-')}-${p.label.replace(/[^\w.-]+/g, '_')}.log`);
  const noop = { write(_: string) {}, end() {} };
  let log: fs.WriteStream | typeof noop;
  try {
    const ws = fs.createWriteStream(logFile);
    ws.on('error', () => {});
    log = ws;
  } catch {
    log = noop;
  }
  const cwd = p.cwd || c.outputDir;
  log.write(`$ ${p.bin} ${p.argv.join(' ')}\n(cwd ${cwd})\n\n`);
  const timeoutMs = Math.min(Number(a.timeout_minutes) || c.timeoutMinutes, MAX_TIMEOUT_MIN) * 60_000;
  // Deep enough for <episode>/imagens/<scene>/<file> under folders like canal-dark/.
  const before = new Map<string, number>();
  for (const d of c.writeDirs) for (const [k, v] of snapshotMedia(d, 8, true)) before.set(k, v);
  const started = Date.now();
  opts?.onLog?.(`▶ ${p.label} ${args2text(p)}`.slice(0, 300));

  return new Promise((resolve, reject) => {
    const child = spawn(p.bin, p.argv, {
      cwd,
      env: { ...process.env, PATH: SEARCH_PATH.join(path.delimiter), OUTPUT_DIR: c.outputDir, NEUROSPLOIT_OUTPUT_DIR: c.outputDir, PYTHONUNBUFFERED: '1', NO_COLOR: '1' },
      stdio: ['ignore', 'pipe', 'pipe'],
      detached: true, // own process group: a timeout or cancel stops everything it started
    });
    let tail = '';
    let pending = '';
    let lastFlush = 0;
    let lastProgress = 0;
    const flush = (force = false) => {
      if (!pending || (!force && Date.now() - lastFlush < 1500)) return;
      lastFlush = Date.now();
      const lines = pending.split(/\r?\n|\r/).map((l) => l.trim()).filter(Boolean);
      pending = '';
      // ffmpeg rewrites its progress line with \r: keep only the latest few lines per flush. Progress lines
      // (ffmpeg frame=/size=, tqdm bars) go to the run log at most every 20 s so they don't push out the rest.
      for (const l of lines.slice(-4)) {
        if (PROGRESS_LINE.test(l)) {
          if (!force && Date.now() - lastProgress < 20_000) continue;
          lastProgress = Date.now();
        }
        opts?.onLog?.(l.slice(0, 300));
      }
    };
    const take = (d: Buffer) => {
      const s = d.toString('utf8');
      log.write(s);
      tail = (tail + s).slice(-MAX_RESULT * 2);
      pending += s;
      flush();
    };
    child.stdout.on('data', take);
    child.stderr.on('data', take);
    let timedOut = false;
    const kill = () => {
      try {
        process.kill(-child.pid!, 'SIGTERM');
        setTimeout(() => {
          try {
            process.kill(-child.pid!, 'SIGKILL');
          } catch {}
        }, 5000).unref();
      } catch {}
    };
    const timer = setTimeout(() => {
      timedOut = true;
      kill();
    }, timeoutMs);
    const onAbort = () => kill();
    signal?.addEventListener('abort', onAbort, { once: true });
    child.on('error', (e) => {
      clearTimeout(timer);
      log.end();
      reject(new Error(`Could not start ${p.label}: ${e.message}`));
    });
    child.on('close', (code) => {
      clearTimeout(timer);
      signal?.removeEventListener('abort', onAbort);
      flush(true);
      log.end(`\n[exit ${code}${timedOut ? ', timed out' : ''} after ${((Date.now() - started) / 1000).toFixed(1)}s]\n`);
      const after = new Map<string, number>();
      for (const d of c.writeDirs) for (const [k, v] of snapshotMedia(d, 8, true)) after.set(k, v);
      const rel = (f: string) => (inside(f, c.outputDir) ? path.relative(c.outputDir, f) : f);
      // The same file seen through a linked folder counts once (the output folder's path wins: it is listed first).
      const real = new Set<string>();
      const produced = [...after].filter(([f, m]) => before.get(f) !== m).map(([f]) => f).filter((f) => {
        let r = f;
        try { r = fs.realpathSync(f); } catch {}
        if (real.has(r)) return false;
        real.add(r);
        return true;
      });
      if (opts?.userId) for (const f of produced.slice(0, 2000)) registerArtifact({ userId: opts.userId, runId: opts.runId, file: f, name: rel(f), source: 'media' });
      if (produced.length) opts?.onLog?.(`Saved ${produced.length} file(s): ${produced.slice(0, 5).map(rel).join(', ')}${produced.length > 5 ? '…' : ''}`);
      const text = tail.length > MAX_RESULT ? `…[earlier output cut; full log: ${logFile}]\n${tail.slice(-MAX_RESULT)}` : tail;
      resolve({
        command: p.label,
        exitCode: timedOut ? null : code,
        timedOut,
        durationSeconds: Math.round((Date.now() - started) / 1000),
        outputDir: c.outputDir,
        newFiles: produced.map(rel),
        log: logFile,
        output: text.trim() || '(no output)',
      });
    });
  });
}

/** The tool as this user sees it (its description lists the scripts available). */
export function mediaToolImpl(userId: string): ToolImpl | null {
  const c = mediaConfig(userId);
  if (!c.enabled) return null;
  const scripts = listScripts(c.scriptDirs).map((s) => s.name);
  return {
    label: 'Media pipeline',
    category: 'host',
    def: {
      name: MEDIA_TOOL,
      description:
        `Run a media production step on the host machine and wait for it (long jobs are fine; output streams to the run log). ` +
 `program "script" runs one of the allowed Python scripts with python3 -I (or uv run when python/with are given or the script declares inline metadata); "ffmpeg"/"ffprobe" run those with the given args; "playwright_install" installs a browser for scripts that use Playwright. ` +
        `The working folder is the media output folder (${c.outputDir}), also given to scripts as $OUTPUT_DIR: write results there with relative paths. ` +
        (c.writeDirs.length > 1 ? `These folders are writable too (use absolute paths): ${c.writeDirs.slice(1).join(', ')}. ` : '') +
        `"disk_free" reports the free space (GB) of the output folder, or of "path". ` +
        `Paths outside these folders or the script folders are refused. New video/audio/image files are saved as artifacts of the run. ` +
        `write_file / read_file / list_dir work on text files inside the output folder: write an episode's roteiro.md, cenas.json, diagramas/*.html there before running the scripts that read them, and read reports such as qa/relatorio.md. ` +
        (c.readDirs.length ? `read_file / list_dir can also read (not write) absolute paths inside: ${c.readDirs.join(', ')} (skill folders, channel config). ` : '') +
        `Every call is a full model turn: put related steps in one script or one ffmpeg command instead of many small calls, and list a folder once instead of again after each step. ` +
        `Available scripts: ${scripts.join(', ') || '(none found)'}.`,
      parameters: {
        type: 'object',
        properties: {
          program: { type: 'string', enum: ['script', 'ffmpeg', 'ffprobe', 'playwright_install', 'write_file', 'read_file', 'list_dir', 'disk_free'] },
          path: { type: 'string', description: 'For write_file / read_file / list_dir: path relative to the output folder, e.g. "canal-dark/05-tema/roteiro.md"' },
          content: { type: 'string', description: 'For write_file: the full text to write (UTF-8)' },
          script: { type: 'string', description: 'For program "script": the file name, e.g. "render.py"' },
          python: { type: 'string', description: 'Python version for uv, e.g. "3.12" (when a skill says `uv run --python 3.12 …`)' },
          with: { type: 'array', items: { type: 'string' }, description: 'Extra packages for uv, e.g. ["playwright"] (when a skill says `--with playwright`)' },
          cwd: { type: 'string', enum: ['output', 'script'], description: 'Working folder: the output folder (default) or the script’s own folder (when a skill says `cd …/scripts && …`; then give paths as absolute paths inside the output folder)' },
          args: { type: 'array', items: { type: 'string' }, description: 'Arguments, one per item (no shell quoting needed)' },
          timeout_minutes: { type: 'number', description: `Default ${c.timeoutMinutes}, max ${MAX_TIMEOUT_MIN}` },
        },
        required: ['program'],
      },
    },
    run: (args, signal, opts) => execute(userId, args, signal, { ...opts, userId }),
  };
}

export const __test = { checkPaths, plan };
