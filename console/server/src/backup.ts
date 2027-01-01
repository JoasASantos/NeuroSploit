/**
 * Backups of everything NeuroSploit keeps: the database (copied consistently while the server runs), the encryption key,
 * uploads, run files, project repositories and imported skills, in one .tgz.
 * Imports nothing that opens the database: these also run next to a live server, and before an update.
 */
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';

const DB = 'neurosploit.db';
const MARK = 'neurosploit-backup.json';
export const dataDir = () => process.env.NEUROSPLOIT_DATA_DIR || path.resolve(import.meta.dirname, '../../data');

/** Rebuilt by itself, or not the data of this instance: old copies, sign-in files of a call in progress, logs. */
const skipped = (name: string) => name === 'backups' || name === 'cli-mcp' || name === 'cli-workspace' || name === 'update-status.json' || name.startsWith(DB) || /\.(db|log)$/.test(name) || name.startsWith('.');

/** To the millisecond: two copies made one after the other must not share a name. */
const stamp = () => new Date().toISOString().slice(0, 23).replace(/[T:.]/g, '-');

function tar(args: string[]): string {
  // COPYFILE_DISABLE: no ._ files from macOS.
  const r = spawnSync('tar', args, { encoding: 'utf8', maxBuffer: 256 * 1024 * 1024, env: { ...process.env, COPYFILE_DISABLE: '1' } });
  if (r.error) throw new Error(`tar could not run: ${r.error.message}`);
  if (r.status !== 0) throw new Error(`tar failed: ${(r.stderr || '').trim().split('\n').slice(-3).join(' ')}`);
  return r.stdout;
}

/** A consistent copy of the database, safe while the server is writing to it. */
export function snapshotDb(dir: string, dest: string) {
  const src = path.join(dir, DB);
  if (!fs.existsSync(src)) throw new Error(`There is no database in ${dir}`);
  const db = new DatabaseSync(src, { readOnly: true });
  try {
    db.prepare('VACUUM INTO ?').run(dest);
  } catch (e) {
    fs.rmSync(dest, { force: true });
    throw e;
  } finally {
    db.close();
  }
  fs.chmodSync(dest, 0o600);
}

export function createBackup(dir: string, out?: string): { file: string; bytes: number; hasKey: boolean } {
  const folder = path.join(dir, 'backups');
  fs.mkdirSync(folder, { recursive: true, mode: 0o700 });
  const file = path.resolve(out || path.join(folder, `neurosploit-${stamp()}.tgz`));
  if (fs.existsSync(file)) throw new Error(`${file} already exists`);
  const stage = fs.mkdtempSync(path.join(folder, '.stage-'));
  const part = `${file}.part`;
  try {
    snapshotDb(dir, path.join(stage, DB));
    const names = fs.readdirSync(dir).filter((n) => !skipped(n));
    const hasKey = names.includes('secret.key') && !process.env.NEUROSPLOIT_SECRET;
    fs.writeFileSync(path.join(stage, MARK), JSON.stringify({ createdAt: new Date().toISOString(), hasKey }));
    fs.closeSync(fs.openSync(part, 'wx', 0o600)); // private from the first byte: it holds the encryption key
    tar(['-czf', part, '-C', path.resolve(stage), `./${MARK}`, `./${DB}`, '-C', path.resolve(dir), ...names.map((n) => `./${n}`)]);
    fs.renameSync(part, file);
    return { file, bytes: fs.statSync(file).size, hasKey };
  } finally {
    fs.rmSync(stage, { recursive: true, force: true });
    fs.rmSync(part, { force: true });
  }
}

/** Fails while any other process has the database open: leaving WAL mode needs it alone. */
function assertStopped(dir: string) {
  const src = path.join(dir, DB);
  if (!fs.existsSync(src)) return;
  const db = new DatabaseSync(src);
  try {
    db.exec('PRAGMA busy_timeout=1000; PRAGMA journal_mode=DELETE;');
  } catch (e: any) {
    if (/locked|busy/i.test(e.message)) throw new Error('NeuroSploit is running. Stop it first, then restore.');
    throw e;
  } finally {
    db.close();
  }
}

/**
 * Puts a backup in place of the current data, which is kept in backups/before-restore-… . Everything is unpacked and
 * checked first, so a broken file changes nothing.
 */
export function restoreBackup(dir: string, file: string): { kept: string | null; hasKey: boolean } {
  const archive = path.resolve(file);
  if (!fs.existsSync(archive)) throw new Error(`${archive} does not exist`);
  fs.mkdirSync(path.join(dir, 'backups'), { recursive: true, mode: 0o700 });
  assertStopped(dir);
  const names = tar(['-tzf', archive]).split('\n').filter(Boolean);
  if (names.some((n) => path.isAbsolute(n) || n.split(/[\\/]/).includes('..'))) throw new Error('This file has paths that leave its folder. Nothing was changed.');
  if (![`./${MARK}`, `./${DB}`].every((n) => names.includes(n))) throw new Error('This is not a NeuroSploit backup. Nothing was changed.');
  const stage = fs.mkdtempSync(path.join(dir, 'backups', '.stage-'));
  const kept = path.join(dir, 'backups', `before-restore-${stamp()}`);
  const moved: [from: string, to: string][] = [];
  const move = (from: string, to: string) => {
    fs.renameSync(from, to);
    moved.push([from, to]);
  };
  try {
    tar(['-xzf', archive, '-C', path.resolve(stage)]);
    const { hasKey } = JSON.parse(fs.readFileSync(path.join(stage, MARK), 'utf8'));
    const db = new DatabaseSync(path.join(stage, DB));
    try {
      if ((db.prepare('PRAGMA integrity_check').get() as any)?.integrity_check !== 'ok') throw new Error('The database in this backup is damaged. Nothing was changed.');
      // Runs in progress when it was made ended long ago: resuming them would send, pay or publish a second time.
      db.prepare("UPDATE runs SET status='failed', error='Interrupted: restored from a backup', finished_at=? WHERE status IN ('running','waiting')").run(Date.now());
    } finally {
      db.close();
    }
    fs.rmSync(path.join(stage, MARK));
    const current = fs.readdirSync(dir).filter((n) => n !== 'backups' && (n.startsWith(DB) || !skipped(n)));
    if (current.length) fs.mkdirSync(kept, { mode: 0o700 });
    for (const n of current) move(path.join(dir, n), path.join(kept, n));
    for (const n of fs.readdirSync(stage)) move(path.join(stage, n), path.join(dir, n));
    return { kept: current.length ? kept : null, hasKey };
  } catch (e) {
    for (const [from, to] of moved.reverse()) fs.renameSync(to, from);
    fs.rmSync(kept, { recursive: true, force: true });
    throw e;
  } finally {
    fs.rmSync(stage, { recursive: true, force: true });
  }
}

/** The database as it was before an update, keeping the last three. */
export function snapshotBeforeUpdate(dir: string): string {
  const folder = path.join(dir, 'backups');
  fs.mkdirSync(folder, { recursive: true, mode: 0o700 });
  const dest = path.join(folder, `before-update-${stamp()}.db`);
  snapshotDb(dir, dest);
  const old = fs.readdirSync(folder).filter((n) => /^before-update-.*\.db$/.test(n)).sort().slice(0, -3);
  for (const n of old) fs.rmSync(path.join(folder, n), { force: true });
  return dest;
}
