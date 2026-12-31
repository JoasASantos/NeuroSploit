/**
 * Every project workspace is also a git repository (DATA_DIR/repos/<projectId>): each change to the
 * shared code becomes a commit, the history can be pushed to GitHub or any Git remote, and an
 * existing repository can be imported into a project.
 */
import { execFile } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { all, DATA_DIR, get, parse, run as sqlRun } from '../db.ts';
import { decrypt, encrypt } from '../security.ts';

const REPOS = path.join(DATA_DIR, 'repos');

export interface GitSettings {
  remoteUrl?: string;
  branch?: string;
  autoPush?: boolean;
  /** When the last pull request was opened from here. */
  lastPullAt?: number;
  tokenEnc?: string;
  lastPush?: { at: number; ok: boolean; sha?: string; error?: string };
}

const repoDir = (projectId: string) => path.join(REPOS, projectId.replace(/[^\w-]/g, ''));

export function git(args: string[], cwd: string, timeout = 120_000, extraEnv: Record<string, string> = {}): Promise<string> {
  return new Promise((resolve, reject) => {
    execFile(
      'git',
      args,
      {
        cwd,
        timeout,
        maxBuffer: 32 << 20,
        // Never prompt for credentials; never pick up the host user's git config for commits.
        env: { ...process.env, GIT_TERMINAL_PROMPT: '0', GIT_CONFIG_NOSYSTEM: '1', HOME: os.tmpdir(), ...extraEnv },
      },
      (err, stdout, stderr) => (err ? reject(new Error(scrub(String(stderr || err.message).trim()))) : resolve(stdout)),
    );
  });
}

/** Remove credentials from anything we show (git echoes URLs in errors). */
const scrub = (s: string) => s.replace(/(https?:\/\/)[^@/\s]+@/g, '$1***@');

export function gitSettings(projectId: string): GitSettings {
  return parse<GitSettings>(get('SELECT git_json FROM projects WHERE id=?', projectId)?.git_json, {});
}
function saveGitSettings(projectId: string, g: GitSettings) {
  sqlRun('UPDATE projects SET git_json=? WHERE id=?', JSON.stringify(g), projectId);
}

export function publicGitSettings(projectId: string) {
  const g = gitSettings(projectId);
  return { remoteUrl: g.remoteUrl || '', branch: g.branch || 'main', autoPush: !!g.autoPush, hasToken: !!g.tokenEnc, lastPush: g.lastPush || null };
}

export function updateGitSettings(projectId: string, b: { remoteUrl?: string; branch?: string; autoPush?: boolean; token?: string | null }) {
  const g = gitSettings(projectId);
  if (b.remoteUrl !== undefined && b.remoteUrl.trim() !== (g.remoteUrl || '')) {
    g.remoteUrl = b.remoteUrl.trim();
    delete g.lastPush; // a different remote: the old push status no longer applies
  }
  if (b.branch !== undefined) g.branch = b.branch.trim() || 'main';
  if (b.autoPush !== undefined) g.autoPush = b.autoPush;
  if (b.token === null) delete g.tokenEnc;
  else if (b.token) g.tokenEnc = encrypt(b.token.trim());
  saveGitSettings(projectId, g);
  return publicGitSettings(projectId);
}

async function ensureRepo(projectId: string): Promise<string> {
  const dir = repoDir(projectId);
  if (!fs.existsSync(path.join(dir, '.git'))) {
    fs.mkdirSync(dir, { recursive: true });
    await git(['init', '-q', '-b', 'main'], dir);
    await git(['config', 'user.name', 'NeuroSploit'], dir);
    await git(['config', 'user.email', 'neurosploit@localhost'], dir);
    await git(['config', 'commit.gpgsign', 'false'], dir);
  }
  return dir;
}

/** Make the repo's working tree equal to the workspace, then commit. Returns the new commit (or null). */
async function commitNow(projectId: string, message: string): Promise<string | null> {
  const dir = await ensureRepo(projectId);
  const files = all('SELECT path, content FROM project_files WHERE project_id=?', projectId);
  const want = new Set<string>();
  for (const f of files) {
    const target = path.resolve(dir, f.path);
    if (!target.startsWith(dir + path.sep) || f.path.split('/').includes('.git')) continue;
    want.add(f.path);
    fs.mkdirSync(path.dirname(target), { recursive: true });
    if (!fs.existsSync(target) || fs.readFileSync(target, 'utf8') !== f.content) fs.writeFileSync(target, f.content);
  }
  const tracked = (await git(['ls-files', '-z'], dir)).split('\0').filter(Boolean);
  for (const p of tracked) if (!want.has(p)) fs.rmSync(path.join(dir, p), { force: true });
  await git(['add', '-A'], dir);
  if (!(await git(['status', '--porcelain'], dir)).trim()) return null;
  await git(['commit', '-q', '-m', message.slice(0, 2000) || 'Update'], dir);
  return (await git(['rev-parse', '--short', 'HEAD'], dir)).trim();
}

// One queue per project so commits and pushes never overlap.
const queues = new Map<string, Promise<unknown>>();
function enqueue<T>(projectId: string, job: () => Promise<T>): Promise<T> {
  const prev = queues.get(projectId) || Promise.resolve();
  const next = prev.catch(() => {}).then(job);
  queues.set(projectId, next);
  return next;
}

/** Called after every workspace change: commit it, and push if the project auto-pushes. */
export function recordCommit(projectId: string, message: string) {
  enqueue(projectId, async () => {
    const sha = await commitNow(projectId, message);
    if (sha && gitSettings(projectId).autoPush && gitSettings(projectId).remoteUrl) await pushNow(projectId);
  }).catch((e) => console.error('[git]', projectId, e.message));
}

export function remoteUrl(g: GitSettings): string {
  const url = (g.remoteUrl || '').trim();
  if (!/^(https:\/\/|file:\/\/|\/)/.test(url)) throw new Error('Use an https:// remote URL (e.g. https://github.com/you/repo.git).');
  if (/^https:\/\/[^/]*@/.test(url)) throw new Error('Put the token in the token field, not in the URL.');
  return url;
}

/** The token travels as an HTTP header set through the environment — never in argv or the URL. */
export function authEnv(g: GitSettings): Record<string, string> {
  const token = decrypt(g.tokenEnc);
  if (!token) return {};
  return {
    GIT_CONFIG_COUNT: '1',
    GIT_CONFIG_KEY_0: 'http.extraHeader',
    GIT_CONFIG_VALUE_0: `Authorization: Basic ${Buffer.from(`x-access-token:${token}`).toString('base64')}`,
  };
}

async function pushNow(projectId: string) {
  const g = gitSettings(projectId);
  const dir = await ensureRepo(projectId);
  const branch = g.branch || 'main';
  try {
    await commitNow(projectId, 'Sync');
    await git(['push', '-q', remoteUrl(g), `HEAD:refs/heads/${branch}`], dir, 180_000, authEnv(g));
    const sha = (await git(['rev-parse', '--short', 'HEAD'], dir)).trim();
    saveGitSettings(projectId, { ...gitSettings(projectId), lastPush: { at: Date.now(), ok: true, sha } });
    return { ok: true, sha };
  } catch (e: any) {
    const error = scrub(String(e.message)).slice(0, 500);
    saveGitSettings(projectId, { ...gitSettings(projectId), lastPush: { at: Date.now(), ok: false, error } });
    throw new Error(error);
  }
}

export const pushProject = (projectId: string) => enqueue(projectId, () => pushNow(projectId));

/** Recent commits of the project's repository. */
export async function projectLog(projectId: string, limit = 50) {
  const dir = repoDir(projectId);
  if (!fs.existsSync(path.join(dir, '.git'))) return [];
  try {
    const out = await git(['log', `-n${limit}`, '--pretty=format:%h%x1f%ct%x1f%s', '--shortstat'], dir);
    const commits: { sha: string; at: number; message: string; stat: string }[] = [];
    for (const block of out.split('\n')) {
      if (block.includes('\x1f')) {
        const [sha, ct, message] = block.split('\x1f');
        commits.push({ sha, at: Number(ct) * 1000, message, stat: '' });
      } else if (block.trim() && commits.length) commits[commits.length - 1].stat = block.trim();
    }
    return commits;
  } catch {
    return [];
  }
}

/** Make sure a project that already has files also has a repository with them committed. */
export const ensureProjectRepo = (projectId: string) =>
  enqueue(projectId, async () => {
    if (!fs.existsSync(path.join(repoDir(projectId), '.git')) && get('SELECT 1 AS ok FROM project_files WHERE project_id=? LIMIT 1', projectId)) {
      await commitNow(projectId, 'Project files so far');
    }
  });

const SKIP = new Set(['.git', 'node_modules', 'dist', 'build', '.next', 'vendor', '__pycache__', '.venv', 'target', 'coverage']);

/** Clone a repository (shallow) and return its text files, for importing into a project. */
export async function readRemoteRepo(url: string, opts: { branch?: string; token?: string } = {}) {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'neurosploit-import-'));
  try {
    const g: GitSettings = { remoteUrl: url, tokenEnc: opts.token ? encrypt(opts.token) : undefined };
    const args = ['clone', '-q', '--depth', '1', ...(opts.branch ? ['--branch', opts.branch] : []), remoteUrl(g), tmp];
    await git(args, os.tmpdir(), 300_000, authEnv(g));
    const files: { path: string; content: string }[] = [];
    let skipped = 0;
    const walk = (dir: string, rel: string) => {
      for (const e of fs.readdirSync(dir, { withFileTypes: true })) {
        const r = rel ? `${rel}/${e.name}` : e.name;
        if (e.isDirectory()) {
          if (!SKIP.has(e.name)) walk(path.join(dir, e.name), r);
        } else if (e.isFile()) {
          const full = path.join(dir, e.name);
          const size = fs.statSync(full).size;
          if (size > 1_000_000 || files.length >= 2000) {
            skipped++;
            continue;
          }
          const buf = fs.readFileSync(full);
          if (buf.includes(0)) {
            skipped++;
            continue;
          }
          files.push({ path: r, content: buf.toString('utf8') });
        }
      }
    };
    walk(tmp, '');
    return { files, skipped };
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
}
