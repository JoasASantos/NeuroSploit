/**
 * Installing the browser extension into a folder the person picks, and keeping it up to date.
 * Chrome only reloads an unpacked extension from the folder it was loaded from, and an extension cannot
 * rewrite its own files: so NeuroSploit writes the files there (with the pairing in config.json), remembers the
 * folder, and rewrites it whenever it ships a newer version. The extension notices and reloads itself.
 */
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { all, get, parse, run as sqlRun } from './db.ts';
import { extensionKey } from './extension-key.ts';
import { PORT } from './remote.ts';

export const EXTENSION_DIR = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../../extension');
/** The files an installed extension is made of (nothing else from the folder is shipped). */
export const EXTENSION_FILES = ['manifest.json', 'background.js', 'page.js', 'popup.html', 'popup.js', 'task.html', 'task.js',
  'icons/icon-16.png', 'icons/icon-48.png', 'icons/icon-128.png', 'icons/icon.svg'];

/** Where "Install into a folder" suggests by default. */
export const defaultExtensionFolder = () =>
  process.platform === 'darwin' ? path.join(os.homedir(), 'Library', 'Application Support', 'NeuroSploit', 'browser-extension')
    : process.platform === 'win32' ? path.join(process.env.APPDATA || os.homedir(), 'NeuroSploit', 'browser-extension')
      : path.join(os.homedir(), '.local', 'share', 'neurosploit', 'browser-extension');

export const versionAt = (dir: string): string | null => {
  try {
    return JSON.parse(fs.readFileSync(path.join(dir, 'manifest.json'), 'utf8')).version || null;
  } catch {
    return null;
  }
};

export function configFor(userId: string, serverUrl?: string) {
  return JSON.stringify({ serverUrl: serverUrl || `ws://127.0.0.1:${PORT}/ws/browser`, token: extensionKey(userId) }, null, 2);
}

/** The extension's files, for the zip and for the browser's folder picker (base64). */
export function extensionFiles(userId: string, serverUrl?: string): { path: string; data: Buffer }[] {
  const out = EXTENSION_FILES.map((f) => {
    const full = path.join(EXTENSION_DIR, f);
    if (!fs.existsSync(full)) throw new Error(`Extension file missing: ${f}`);
    return { path: f, data: fs.readFileSync(full) };
  });
  out.push({ path: 'config.json', data: Buffer.from(configFor(userId, serverUrl)) });
  return out;
}

const expand = (p: string) => path.resolve(p.trim().replace(/^~(?=$|\/|\\)/, os.homedir()));

/** Write the extension into `folder` (created if needed) and remember it for updates. */
export function installExtension(userId: string, folder: string) {
  const dir = expand(folder || defaultExtensionFolder());
  if (dir === path.parse(dir).root || dir === os.homedir()) throw new Error('Pick a folder of its own for the extension, not the disk or your home folder.');
  if (fs.existsSync(dir)) {
    if (!fs.statSync(dir).isDirectory()) throw new Error('That path is a file, not a folder.');
    // Never write over someone's unrelated files: the folder must be empty or already hold this extension.
    const entries = fs.readdirSync(dir).filter((e) => !e.startsWith('.'));
    const ours = (() => {
      try {
        return /NeuroSploit Browser Control/.test(JSON.parse(fs.readFileSync(path.join(dir, 'manifest.json'), 'utf8')).name || '');
      } catch {
        return false;
      }
    })();
    if (entries.length && !ours) throw new Error('That folder already has other files. Choose an empty folder (or a new one).');
  }
  writeInto(dir, userId);
  const st = parse<any>(get('SELECT settings_json FROM users WHERE id=?', userId)?.settings_json, {});
  st.extensionFolders = [...new Set([...(st.extensionFolders || []), dir])];
  sqlRun('UPDATE users SET settings_json=? WHERE id=?', JSON.stringify(st), userId);
  return { folder: dir, version: versionAt(dir) };
}

function writeInto(dir: string, userId: string) {
  // config.json keeps the pairing the person may have changed in the popup: only written on first install.
  const keepConfig = fs.existsSync(path.join(dir, 'config.json'));
  for (const f of extensionFiles(userId)) {
    if (f.path === 'config.json' && keepConfig) continue;
    const target = path.join(dir, f.path);
    fs.mkdirSync(path.dirname(target), { recursive: true });
    // Write next to it, then rename: Chrome never sees a half-written file.
    fs.writeFileSync(target + '.tmp', f.data);
    fs.renameSync(target + '.tmp', target);
  }
}

/** Bring every installed folder up to the shipped version (at start and when NeuroSploit updates). */
export function syncExtensionFolders(): string[] {
  const shipped = versionAt(EXTENSION_DIR);
  const updated: string[] = [];
  if (!shipped) return updated;
  for (const u of all("SELECT id, settings_json FROM users WHERE settings_json LIKE '%extensionFolders%'")) {
    for (const dir of parse<any>(u.settings_json, {}).extensionFolders || []) {
      if (dir === EXTENSION_DIR || !fs.existsSync(path.join(dir, 'manifest.json')) || versionAt(dir) === shipped) continue;
      try {
        writeInto(dir, u.id);
        updated.push(dir);
        console.log(`[extension] updated ${dir} to ${shipped}`);
      } catch (e: any) {
        console.error(`[extension] could not update ${dir}:`, e.message);
      }
    }
  }
  return updated;
}

export function installedFolders(userId: string) {
  return (parse<any>(get('SELECT settings_json FROM users WHERE id=?', userId)?.settings_json, {}).extensionFolders || [])
    .map((dir: string) => ({ folder: dir, version: versionAt(dir), present: fs.existsSync(path.join(dir, 'manifest.json')) }));
}
