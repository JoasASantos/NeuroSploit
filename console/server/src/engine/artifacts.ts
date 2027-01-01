/**
 * Binary artifacts (video, audio, images) that agents produce. They are never put in a project's files or
 * its git repository: the database only records where each file is — in the media output folder the user
 * chose, or under data/artifacts for media that tools return inline (e.g. an MCP image result).
 */
import fs from 'node:fs';
import path from 'node:path';
import { all, DATA_DIR, get, id as newId, now, run as sqlRun } from '../db.ts';
import { signUrl } from '../security.ts';

/** Pictures the check of a run's app takes: evidence, not something the run delivers, so the lists of files leave them out. */
export const SHOT_SOURCE = 'app-check';

export const ARTIFACT_DIR = path.join(DATA_DIR, 'artifacts');

export const MEDIA_TYPES: Record<string, string> = {
  mp4: 'video/mp4', m4v: 'video/mp4', mov: 'video/quicktime', webm: 'video/webm', mkv: 'video/x-matroska',
  wav: 'audio/wav', mp3: 'audio/mpeg', m4a: 'audio/mp4', aac: 'audio/aac', ogg: 'audio/ogg', flac: 'audio/flac', opus: 'audio/ogg',
  png: 'image/png', jpg: 'image/jpeg', jpeg: 'image/jpeg', gif: 'image/gif', webp: 'image/webp', svg: 'image/svg+xml',
  srt: 'text/plain', vtt: 'text/vtt',
};
/** Text deliverables (scripts, scene lists, reports, diagrams) listed next to the media in a run's Files. */
export const DOC_TYPES: Record<string, string> = {
  md: 'text/markdown', txt: 'text/plain', json: 'application/json', html: 'text/html', csv: 'text/csv', pdf: 'application/pdf', ass: 'text/plain',
};
const EXT_OF: Record<string, string> = { 'image/png': 'png', 'image/jpeg': 'jpg', 'image/gif': 'gif', 'image/webp': 'webp', 'audio/wav': 'wav', 'audio/x-wav': 'wav', 'audio/mpeg': 'mp3', 'audio/mp4': 'm4a', 'audio/ogg': 'ogg', 'video/mp4': 'mp4', 'video/webm': 'webm' };

export const mimeOf = (file: string) => { const e = path.extname(file).slice(1).toLowerCase(); return MEDIA_TYPES[e] || DOC_TYPES[e]; };
export const isMedia = (file: string) => !!MEDIA_TYPES[path.extname(file).slice(1).toLowerCase()];
export const isOutputFile = (file: string) => !!mimeOf(file);

export interface ArtifactOut {
  id: string;
  runId: string | null;
  name: string;
  mime: string;
  kind: 'video' | 'audio' | 'image' | 'text' | 'doc';
  size: number;
  source: string;
  createdAt: number;
  exists: boolean;
  /** Signed, time-limited URL usable directly in <video>/<audio>/<img>. */
  url: string;
  /** Where the file is on the server (shown so the user can find it). */
  location: string;
  /** HTML only: signed URL that also serves the files next to it, so relative CSS, images and scripts load in a preview. */
  siteUrl?: string;
}

const kindOf = (mime: string): ArtifactOut['kind'] =>
  mime.startsWith('video/') ? 'video' : mime.startsWith('audio/') ? 'audio' : mime.startsWith('image/') ? 'image' : Object.values(DOC_TYPES).includes(mime) ? 'doc' : 'text';

/** Record a file on disk as an artifact of a run (idempotent per run + path). */
export function registerArtifact(o: { userId: string; runId?: string | null; file: string; name?: string; source?: string }): string | null {
  const mime = mimeOf(o.file);
  if (!mime) return null;
  let size = 0;
  try {
    size = fs.statSync(o.file).size;
  } catch {
    return null;
  }
  // The same file reached through a linked folder (/opt/Videos/x → ~/Videos/x) is one file, listed once.
  const real = realOf(o.file);
  const existing = o.runId
    ? get('SELECT id FROM artifacts WHERE run_id=? AND path=?', o.runId, o.file) ||
      all('SELECT id, path FROM artifacts WHERE run_id=?', o.runId).find((r: any) => realOf(r.path) === real)
    : undefined;
  if (existing) {
    sqlRun('UPDATE artifacts SET size=? WHERE id=?', size, existing.id);
    return existing.id;
  }
  const id = newId('art_');
  sqlRun(
    'INSERT INTO artifacts (id,user_id,run_id,name,path,mime,size,source,created_at) VALUES (?,?,?,?,?,?,?,?,?)',
    id, o.userId, o.runId ?? null, (o.name || path.basename(o.file)).slice(0, 200), o.file, mime, size, o.source || 'tool', now(),
  );
  return id;
}

/** Save inline (base64) media returned by a tool and register it. Returns the saved file's path. */
export function saveInlineMedia(o: { userId: string; runId?: string | null; base64: string; mime: string; hint: string; source?: string }): string | null {
  const ext = EXT_OF[o.mime.toLowerCase()];
  if (!ext) return null;
  const dir = path.join(ARTIFACT_DIR, o.runId || 'misc');
  fs.mkdirSync(dir, { recursive: true });
  const base = o.hint.replace(/[^\w.-]+/g, '-').slice(0, 60) || 'media';
  const file = path.join(dir, `${base}-${Date.now().toString(36)}.${ext}`);
  fs.writeFileSync(file, Buffer.from(o.base64, 'base64'));
  registerArtifact({ userId: o.userId, runId: o.runId, file, source: o.source });
  return file;
}

const out = (r: Record<string, any>): ArtifactOut => {
  const s = signUrl(r.id);
  let exists = false;
  try {
    exists = fs.statSync(r.path).isFile();
  } catch {}
  return {
    id: r.id, runId: r.run_id, name: r.name, mime: r.mime, kind: kindOf(r.mime), size: r.size, source: r.source, createdAt: r.created_at,
    exists, url: `/api/artifacts/${r.id}/raw?exp=${s.exp}&sig=${s.sig}`, location: r.path,
    ...(r.mime === 'text/html' ? { siteUrl: `/api/artifacts/${r.id}/site/${s.exp}/${s.sig}/${encodeURIComponent(path.basename(r.path))}` } : {}),
  };
};

function realOf(file: string): string {
  try {
    return fs.realpathSync(file);
  } catch {
    return file;
  }
}

/** A run's files, each once even when it was recorded through two paths of a linked folder. */
function onceEach(rows: any[]) {
  const seen = new Set<string>();
  return rows.filter((r: any) => {
    const k = `${r.run_id}|${realOf(r.path)}`;
    if (seen.has(k)) return false;
    seen.add(k);
    return true;
  });
}

/** The run and the ones it continues: a follow-up reuses their finished steps, so their files are its files too. */
function runChain(userId: string, runId: string): string[] {
  const ids: string[] = [];
  for (let id: string | undefined = runId; id && !ids.includes(id) && ids.length < 50; ) {
    const r = get("SELECT json_extract(options_json,'$.followUpOf') AS prev FROM runs WHERE id=? AND user_id=?", id, userId);
    ids.push(id);
    id = r?.prev || undefined;
  }
  return ids;
}

/** Newest record of each file. */
function newestOfEach(rows: any[]) {
  const seen = new Set<string>();
  return rows.filter((r) => {
    const k = realOf(r.path);
    return !seen.has(k) && !!seen.add(k);
  });
}

export const artifactsOfRun = (userId: string, runId: string) => {
  const ids = runChain(userId, runId);
  const rows = all(`SELECT * FROM artifacts WHERE user_id=? AND source<>? AND run_id IN (${ids.map(() => '?').join(',')}) ORDER BY created_at DESC`, userId, SHOT_SOURCE, ...ids);
  // Files of earlier runs that are gone are not this run's business.
  return newestOfEach(rows).filter((r) => r.run_id === runId || fs.existsSync(r.path)).reverse().map(out);
};

/**
 * The files a chat's runs made that are on disk now, for the planner and the delivery check: documents and videos
 * by name (final ones first), pictures and sounds counted per folder.
 */
export function chatFilesSummary(userId: string, sessionId: string, max = 40): string {
  const rows = newestOfEach(all('SELECT a.* FROM artifacts a JOIN runs r ON r.id=a.run_id WHERE a.user_id=? AND r.session_id=? AND a.source<>? ORDER BY a.created_at DESC LIMIT 3000', userId, sessionId, SHOT_SOURCE));
  const named: { name: string; size: number; at: number; depth: number }[] = [];
  const folders = new Map<string, number>();
  for (const r of rows) {
    const st = fs.statSync(r.path, { throwIfNoEntry: false });
    if (!st?.isFile()) continue;
    if (/^(image|audio)\//.test(r.mime)) {
      const d = path.dirname(r.name);
      folders.set(d, (folders.get(d) || 0) + 1);
    } else named.push({ name: r.name, size: st.size, at: st.mtimeMs, depth: r.name.split('/').length });
  }
  named.sort((a, b) => a.depth - b.depth || b.at - a.at);
  const size = (n: number) => (n > 1e6 ? `${(n / 1e6).toFixed(1)} MB` : `${Math.max(1, Math.round(n / 1e3))} KB`);
  return [
    ...named.slice(0, max).map((f) => `- ${f.name} (${size(f.size)}, ${new Date(f.at).toLocaleString('sv-SE').slice(0, 16)})`),
    ...(named.length > max ? [`- …and ${named.length - max} more documents and videos`] : []),
    ...[...folders].slice(0, 20).map(([d, n]) => `- ${d}/: ${n} picture or sound file(s)`),
  ].join('\n');
}
export const artifactsOfSession = (userId: string, sessionId: string) =>
  onceEach(all('SELECT a.* FROM artifacts a JOIN runs r ON r.id=a.run_id WHERE a.user_id=? AND r.session_id=? AND a.source<>? ORDER BY a.created_at', userId, sessionId, SHOT_SOURCE)).map(out);
export const artifactsOfProject = (userId: string, projectId: string) =>
  onceEach(all('SELECT a.* FROM artifacts a JOIN runs r ON r.id=a.run_id JOIN sessions s ON s.id=r.session_id WHERE a.user_id=? AND s.project_id=? AND a.source<>? ORDER BY a.created_at DESC LIMIT 500', userId, projectId, SHOT_SOURCE)).map(out);
export const shotsOfRun = (userId: string, runId: string) => all('SELECT * FROM artifacts WHERE user_id=? AND run_id=? AND source=? ORDER BY created_at', userId, runId, SHOT_SOURCE).map(out);
export const artifactRow = (id: string) => get('SELECT * FROM artifacts WHERE id=?', id);

/** Forget an artifact; files NeuroSploit stored itself (data/artifacts) are deleted, the user's own folders are left alone. */
export function removeArtifact(userId: string, id: string) {
  const r = get('SELECT * FROM artifacts WHERE id=? AND user_id=?', id, userId);
  if (!r) return;
  sqlRun('DELETE FROM artifacts WHERE id=?', id);
  if (path.resolve(r.path).startsWith(ARTIFACT_DIR + path.sep)) fs.rmSync(r.path, { force: true });
}

/** Media files (recursively, a few levels) with their modification times — to see what a command produced. */
export function snapshotMedia(dir: string, depth = 3, withDocs = false): Map<string, number> {
  const seen = new Map<string, number>();
  // Folders are often symlinks (an output dir that links each channel elsewhere): follow them, once each.
  const visited = new Set<string>();
  const walk = (d: string, level: number) => {
    let entries: fs.Dirent[];
    try {
      const real = fs.realpathSync(d);
      if (visited.has(real)) return;
      visited.add(real);
      entries = fs.readdirSync(d, { withFileTypes: true });
    } catch {
      return;
    }
    for (const e of entries) {
      if (e.name.startsWith('.') || e.name === 'node_modules') continue;
      const p = path.join(d, e.name);
      let isDir = e.isDirectory();
      let isFile = e.isFile();
      if (e.isSymbolicLink()) {
        try {
          const st = fs.statSync(p);
          isDir = st.isDirectory();
          isFile = st.isFile();
        } catch {
          continue;
        }
      }
      if (isDir) {
        if (level < depth) walk(p, level + 1);
      } else if (isFile && (withDocs ? isOutputFile(e.name) : isMedia(e.name))) {
        try {
          const st = fs.statSync(p);
          seen.set(p, st.mtimeMs + st.size / 1e12);
        } catch {}
      }
      if (seen.size > 20_000) return;
    }
  };
  walk(dir, 0);
  return seen;
}
