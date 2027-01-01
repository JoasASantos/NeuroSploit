/**
 * Applies a NeuroSploit update outside the server process, so a restart in the middle (node --watch picking up
 * the pulled files, or the old server exiting) never cuts it short. Run detached by POST /update/apply:
 *   node updater.ts <root> <statusFile> <parentPid> <prod|dev> <release tag>
 * Steps: refuse local changes → copy the database → fast-forward to the release → npm install → build the web app →
 * restart and see that it answers. If any step after the download fails, the previous version is put back.
 * Progress goes to the status file, which GET /update/status reads (it survives the restart).
 */
import { spawnSync, spawn } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { dataDir, snapshotBeforeUpdate } from './backup.ts';

const [root, statusFile, parentPid, mode, tag] = process.argv.slice(2);
const win = process.platform === 'win32';
const npm = win ? 'npm.cmd' : 'npm';
const log: string[] = [];

function status(step: string, extra: Record<string, unknown> = {}) {
  fs.writeFileSync(statusFile, JSON.stringify({ step, log: log.slice(-40), at: Date.now(), ...extra }));
}

function run(label: string, cmd: string, args: string[], timeoutMs: number): string {
  status(label);
  const r = spawnSync(cmd, args, { cwd: root, encoding: 'utf8', timeout: timeoutMs, shell: win, env: { ...process.env, npm_config_yes: 'true' } });
  const out = `${r.stdout || ''}${r.stderr || ''}`.trim();
  log.push(`$ ${cmd} ${args.join(' ')}`, ...out.split('\n').slice(-15));
  if (r.error) throw new Error(`${label}: ${r.error.message}`);
  if (r.status !== 0) throw new Error(`${label} failed (exit ${r.status}): ${out.split('\n').slice(-3).join(' ')}`);
  return out;
}

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));
const running = (pid: number) => {
  try {
    process.kill(pid, 0);
    return true;
  } catch {
    return false;
  }
};

function build() {
  run('Installing dependencies', npm, ['install', '--no-audit', '--no-fund'], 600_000);
  run('Building the web app', npm, ['run', 'build'], 600_000);
}

function start() {
  const out = fs.openSync(path.join(path.dirname(statusFile), 'server.log'), 'a');
  const child = spawn(npm, ['start'], { cwd: root, detached: true, stdio: ['ignore', out, out], shell: win });
  child.on('error', () => {}); // seen as "did not answer"
  child.unref();
  return child;
}

/** Whether the server just started answers within a minute (any HTTP answer: older versions have no /health). */
async function answers(child: ReturnType<typeof start>): Promise<boolean> {
  const host = ['0.0.0.0', '::', undefined, ''].includes(process.env.HOST) ? '127.0.0.1' : process.env.HOST;
  const deadline = Date.now() + 60_000;
  while (Date.now() < deadline) {
    await sleep(500);
    if (child.exitCode !== null || !child.pid) return false;
    const r = await fetch(`http://${host}:${Number(process.env.PORT) || 8787}/api/health`, { signal: AbortSignal.timeout(3000) }).catch(() => null);
    if (r && r.status < 500) return true;
  }
  return false;
}

async function stop(child: ReturnType<typeof start>) {
  if (!child.pid) return;
  if (win) spawnSync('taskkill', ['/pid', String(child.pid), '/T', '/F']);
  else try { process.kill(-child.pid, 'SIGTERM'); } catch { /* already gone */ }
  await sleep(1500);
}

let before = '';
let changed = false;
let stopped = false;
let fresh: ReturnType<typeof start> | undefined;
try {
  const dirty = run('Checking for local changes', 'git', ['status', '--porcelain', '--untracked-files=no'], 20_000);
  if (dirty) throw new Error(`There are local changes in NeuroSploit's files, so the update was not applied (to keep your work): ${dirty.split('\n').slice(0, 5).join(', ')}. Commit or stash them, then try again.`);
  if (!/^v[\w.-]+$/.test(tag || '')) throw new Error('The latest release is not known. Check for updates, then try again.');
  before = run('Checking the current version', 'git', ['rev-parse', 'HEAD'], 20_000);
  // The release itself, not whatever main holds by now. --force: a release may be published again on a newer commit.
  run('Downloading the new version', 'git', ['fetch', '--force', '--no-tags', 'origin', `refs/tags/${tag}:refs/tags/${tag}`], 120_000);
  if (spawnSync('git', ['merge-base', '--is-ancestor', `refs/tags/${tag}`, 'HEAD'], { cwd: root }).status === 0) {
    status('done', { done: true, upToDate: true, message: 'Already on the latest version.' });
    process.exit(0);
  }
  status('Saving a copy of the database');
  snapshotBeforeUpdate(dataDir());
  changed = true;
  run('Applying the new version', 'git', ['merge', '--ff-only', `refs/tags/${tag}`], 60_000);
  build();

  if (mode === 'dev') {
    // node --watch restarts the server on its own; touch the entry so it reloads with the new dependencies too.
    const entry = path.join(root, 'server/src/index.ts');
    const now = new Date();
    fs.utimesSync(entry, now, now);
    status('done', { done: true, message: 'Updated. The dev server is reloading.' });
    process.exit(0);
  }

  status('Restarting NeuroSploit');
  stopped = true;
  try { process.kill(Number(parentPid), 'SIGTERM'); } catch { /* already gone */ }
  // Wait for the old server to let go of its port, then start the new one detached, logging to data/.
  for (const deadline = Date.now() + 15_000; Date.now() < deadline && running(Number(parentPid)); ) await sleep(300);
  if (running(Number(parentPid))) throw new Error('The running server did not stop.');
  fresh = start();
  if (!(await answers(fresh))) throw new Error('The new version did not start. See data/server.log.');
  status('done', { done: true, message: 'Updated and restarted.' });
  process.exit(0);
} catch (e: any) {
  const error = e.message || String(e);
  if (!changed) {
    status('failed', { done: true, failed: true, error });
    process.exit(1);
  }
  let back = 'The previous version was put back.';
  try {
    if (fresh) await stop(fresh);
    // The tree was clean before the update, so this only undoes what the update did.
    run('Going back to the previous version', 'git', ['reset', '--hard', before], 60_000);
    build();
    if (stopped && !(await answers(start()))) back = 'The previous version was put back but did not start: start NeuroSploit by hand. See data/server.log.';
  } catch (e2: any) {
    back = `Going back also failed (${e2.message}). From the NeuroSploit folder, run: git reset --hard ${before.slice(0, 12)} && npm install && npm run build && npm start`;
  }
  status('failed', { done: true, failed: true, error: `${error} ${back}` });
  process.exit(1);
}
