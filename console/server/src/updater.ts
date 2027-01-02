/**
 * Applies a NeuroSploit update outside the server process, so a restart in the middle (node --watch picking up
 * the pulled files, or the old server exiting) never cuts it short. Run detached by POST /update/apply:
 *   node updater.ts <root> <statusFile> <parentPid> <prod|dev> <release tag>
 * Steps: refuse local changes → copy the database → fast-forward to the release → npm install → build the web app →
 * take the engine binary from the release rather than rebuilding it → restart and see that it answers. If any step after the download fails, the previous version is put back.
 * Progress goes to the status file, which GET /update/status reads (it survives the restart).
 */
import { spawnSync, spawn } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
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
/**
 * Replace the engine binary with the one this release built.
 *
 * The console updates by fast-forwarding to the tag, which brings the Rust *source* — and building it
 * takes minutes and a toolchain the machine may not have. The release already contains a compiled
 * binary for every platform, so it is fetched instead, verified against the release's own SHA256SUMS,
 * and swapped in.
 *
 * Best effort on purpose. The console update has already succeeded by the time this runs, and the old
 * engine still works, so a failure here is a warning in the log rather than a rollback of everything.
 */
async function updateEngine(release: string) {
  const plat = { darwin: 'macos', linux: 'linux', win32: 'windows' }[process.platform as string];
  const arch = { x64: 'x64', arm64: 'arm64' }[process.arch as string];
  if (!plat || !arch) return;

  // Where the engine lives for this install. `root` is the console workspace, and the
  // engine is built in the repository above it — `root/neurosploit-rs` never existed,
  // which is why this returned early and the engine was silently never updated.
  const exeName = process.platform === 'win32' ? 'neurosploit.exe' : 'neurosploit';
  const dir = [path.join(root, '..', 'neurosploit-rs', 'target', 'release'), path.join(root, 'neurosploit-rs', 'target', 'release')]
    .find((d) => fs.existsSync(path.join(d, exeName)));
  if (!dir) return; // Nothing to replace: this install does not carry the engine.
  const exe = path.join(dir, exeName);

  status('Updating the engine');
  const base = `https://github.com/JoasASantos/NeuroSploit/releases/download/${release}`;
  const name = `neurosploit-${release}-${plat}-${arch}.${plat === 'windows' ? 'zip' : 'tar.gz'}`;
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'ns-engine-'));
  try {
    const got = await fetch(`${base}/${name}`, { signal: AbortSignal.timeout(300_000) });
    if (!got.ok) throw new Error(`no asset ${name} (${got.status})`);
    const bytes = Buffer.from(await got.arrayBuffer());

    // The same rule as the installers: a binary that does not match its published hash is not ours.
    const sums = await fetch(`${base}/SHA256SUMS`, { signal: AbortSignal.timeout(30_000) })
      .then((r) => (r.ok ? r.text() : ''))
      .catch(() => '');
    const want = new RegExp(`([0-9a-f]{64})\\s+\\*?${name.replace(/[.*+?^$()|[\]\\]/g, '\\$&')}(\\s|$)`).exec(sums)?.[1];
    const got256 = crypto.createHash('sha256').update(bytes).digest('hex');
    if (want && want !== got256) throw new Error(`checksum mismatch (${got256.slice(0, 16)}… vs ${want.slice(0, 16)}…)`);
    if (!want) log.push(`engine: ${release} publishes no checksum; sha256 ${got256}`);

    const archive = path.join(tmp, name);
    fs.writeFileSync(archive, bytes);
    if (name.endsWith('.zip')) run('Unpacking the engine', 'tar', ['-xf', archive, '-C', tmp], 120_000);
    else run('Unpacking the engine', 'tar', ['-xzf', archive, '-C', tmp], 120_000);

    const found = findEngine(tmp);
    if (!found) throw new Error('no neurosploit binary in the archive');
    fs.mkdirSync(dir, { recursive: true });
    // Write beside it and rename: a half-copied binary must never be the one that is there.
    const staged = `${exe}.new`;
    fs.copyFileSync(found, staged);
    fs.chmodSync(staged, 0o755);
    fs.renameSync(staged, exe);
    log.push(`engine: updated to ${release}`);
  } catch (e: any) {
    // The console is already on the new version; say what did not follow it.
    log.push(`engine: not updated (${e?.message || e}). The console is new, the engine is not: reinstall it with install-cli.sh, or build it with \`cargo build --release\` in neurosploit-rs/.`);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
}

/** The binary inside an unpacked release, whatever folder it ended up in. */
function findEngine(dir: string): string | null {
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      const deeper = findEngine(full);
      if (deeper) return deeper;
    } else if (entry.name === 'neurosploit' || entry.name === 'neurosploit.exe') {
      return full;
    }
  }
  return null;
}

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
  await updateEngine(tag);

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
