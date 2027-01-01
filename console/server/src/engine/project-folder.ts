/**
 * Projects linked to a folder on this machine ("continue an existing project in NeuroSploit").
 *
 * The folder's text files become the project's workspace; whatever runs and Code-tab edits change is written back
 * to the folder; edits made in the folder outside NeuroSploit (an IDE, git pull) are picked up before the next run.
 * NeuroSploit only writes the files a change names, never outside the folder, and skips build output and dependencies.
 */
import fs from 'node:fs';
import path from 'node:path';
import { all, get } from '../db.ts';

/** Folders never imported: dependencies, build output, caches, VCS data. */
const SKIP_DIRS = new Set([
  '.git', '.hg', '.svn', 'node_modules', 'bower_components', 'vendor', '.venv', 'venv', 'env', '__pycache__', '.mypy_cache', '.pytest_cache', '.ruff_cache',
  'dist', 'build', 'out', '.next', '.nuxt', '.svelte-kit', '.turbo', '.parcel-cache', '.cache', 'coverage', 'target', '.gradle', '.idea', '.terraform', 'Pods', 'DerivedData',
]);
const SKIP_FILES = /^(\.DS_Store|Thumbs\.db|.*\.(png|jpe?g|gif|webp|ico|bmp|tiff?|psd|mp4|mov|mkv|webm|avi|mp3|wav|flac|ogg|m4a|zip|gz|tgz|bz2|xz|7z|rar|pdf|docx?|xlsx?|pptx?|woff2?|ttf|otf|eot|exe|dll|so|dylib|bin|o|a|class|jar|pyc|wasm|sqlite3?|db|lock)|package-lock\.json|yarn\.lock|pnpm-lock\.yaml|bun\.lockb)$/i;
const SECRET_FILES = /^(\.env(\..+)?|.*\.(pem|key|p12|pfx)|id_rsa.*|id_ed25519.*|\.npmrc|\.pypirc|credentials(\.json)?)$/i;
export const FOLDER_LIMITS = { files: 3000, fileBytes: 400_000, totalBytes: 40_000_000 };

export const projectFolder = (projectId: string): string | null => {
  const f = get('SELECT folder FROM projects WHERE id=?', projectId)?.folder;
  return f ? String(f) : null;
};

/** Simple .gitignore support: names and folder/ entries and "*.ext" globs at any depth. */
function gitignore(dir: string): (rel: string, isDir: boolean) => boolean {
  let lines: string[] = [];
  try {
    lines = fs.readFileSync(path.join(dir, '.gitignore'), 'utf8').split(/\r?\n/).map((l) => l.trim()).filter((l) => l && !l.startsWith('#') && !l.startsWith('!'));
  } catch {}
  const rules = lines.map((l) => {
    const onlyDir = l.endsWith('/');
    const pat = l.replace(/^\//, '').replace(/\/$/, '');
    const re = new RegExp('^' + pat.split('*').map((x) => x.replace(/[.+?^${}()|[\]\\]/g, '\\$&')).join('[^/]*') + '$');
    return { onlyDir, re, anchored: pat.includes('/') };
  });
  return (rel, isDir) => rules.some((r) => (!r.onlyDir || isDir) && (r.anchored ? r.re.test(rel) : r.re.test(path.basename(rel))));
}

export interface FolderScan {
  files: Map<string, string>;
  skipped: { path: string; why: string }[];
  truncated: boolean;
}

/** Read the folder's text files (relative paths with "/"), skipping what a project doesn't need or shouldn't share. */
export function scanFolder(dir: string): FolderScan {
  const files = new Map<string, string>();
  const skipped: FolderScan['skipped'] = [];
  const ignored = gitignore(dir);
  let total = 0;
  let truncated = false;
  const walk = (abs: string, rel: string) => {
    let entries: fs.Dirent[];
    try {
      entries = fs.readdirSync(abs, { withFileTypes: true });
    } catch {
      return;
    }
    entries.sort((a, b) => a.name.localeCompare(b.name));
    for (const e of entries) {
      if (truncated) return;
      const r = rel ? `${rel}/${e.name}` : e.name;
      if (e.isSymbolicLink()) continue;
      if (e.isDirectory()) {
        if (SKIP_DIRS.has(e.name) || ignored(r, true)) continue;
        walk(path.join(abs, e.name), r);
        continue;
      }
      if (!e.isFile() || SKIP_FILES.test(e.name) || ignored(r, false)) continue;
      if (SECRET_FILES.test(e.name)) {
        skipped.push({ path: r, why: 'secrets' });
        continue;
      }
      const full = path.join(abs, e.name);
      const size = fs.statSync(full).size;
      if (size > FOLDER_LIMITS.fileBytes) {
        skipped.push({ path: r, why: 'too large' });
        continue;
      }
      const buf = fs.readFileSync(full);
      if (buf.includes(0)) continue; // binary
      if (files.size >= FOLDER_LIMITS.files || total + size > FOLDER_LIMITS.totalBytes) {
        truncated = true;
        return;
      }
      files.set(r, buf.toString('utf8'));
      total += size;
    }
  };
  walk(dir, '');
  return { files, skipped, truncated };
}

/** Is this an acceptable folder to link: an existing directory, not the filesystem root or the home folder itself. */
export function checkFolder(raw: string): string {
  const dir = path.resolve(raw.trim().replace(/^~(?=$|\/)/, process.env.HOME || '~'));
  let st: fs.Stats;
  try {
    st = fs.statSync(dir);
  } catch {
    throw new Error(`Folder not found: ${dir}`);
  }
  if (!st.isDirectory()) throw new Error(`Not a folder: ${dir}`);
  const real = fs.realpathSync(dir);
  if (real === path.parse(real).root || real === fs.realpathSync(process.env.HOME || '/')) throw new Error('Pick a project folder, not the whole disk or home folder');
  return real;
}

/** The changes that make the workspace match the folder (files edited, added or deleted outside NeuroSploit). */
export function folderDiff(projectId: string, dir: string): { files: { path: string; after: string | null }[]; scan: FolderScan } {
  const scan = scanFolder(dir);
  const files: { path: string; after: string | null }[] = [];
  const current = new Map(all('SELECT path, content FROM project_files WHERE project_id=?', projectId).map((r) => [String(r.path), String(r.content)]));
  for (const [p, content] of scan.files) if (current.get(p) !== content) files.push({ path: p, after: content });
  // Deleted in the folder: only files that would have been imported (not skipped, not past the limits).
  if (!scan.truncated) {
    const skipped = new Set(scan.skipped.map((s) => s.path));
    for (const p of current.keys()) if (!scan.files.has(p) && !skipped.has(p) && !fs.existsSync(path.join(dir, p))) files.push({ path: p, after: null });
  }
  return { files, scan };
}

/** Write workspace changes to the linked folder. Paths that would leave the folder are refused. */
export function writeToFolder(dir: string, changes: { path: string; after: string | null }[]): string[] {
  const errors: string[] = [];
  const root = fs.realpathSync(dir);
  for (const c of changes) {
    const target = path.resolve(root, c.path);
    if (!target.startsWith(root + path.sep)) {
      errors.push(`${c.path}: outside the folder`);
      continue;
    }
    try {
      if (c.after === null) {
        if (fs.existsSync(target) && fs.lstatSync(target).isFile()) fs.unlinkSync(target);
      } else {
        fs.mkdirSync(path.dirname(target), { recursive: true });
        // Never follow a link out of the folder.
        if (fs.existsSync(target) && fs.lstatSync(target).isSymbolicLink()) throw new Error('is a symbolic link');
        fs.writeFileSync(target, c.after);
      }
    } catch (e: any) {
      errors.push(`${c.path}: ${e?.message || e}`);
    }
  }
  return errors;
}
