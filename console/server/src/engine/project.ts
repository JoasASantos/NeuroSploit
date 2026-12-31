/**
 * Projects that grow across runs. A chat session's latest run with source files is "the project";
 * a follow-up request can patch it: the patch run starts from those files (its base), its agents
 * read them through the project tools, and they write back only the files they change.
 */
import { symbolsOf } from './context.ts';
import { lockTests } from './acceptance.ts';
import fs from 'node:fs';
import path from 'node:path';
import { db, all, DATA_DIR, get, id as newId, now, parse, run as sqlRun } from '../db.ts';
import { streamChat } from '../providers/llm.ts';
import { recordCommit } from './gitsync.ts';
import { resolveModel } from '../providers/registry.ts';
import type { ToolDef } from '../types.ts';
import { getLiveRun } from './executor.ts';
import { runFiles } from './reducer.ts';
import { folderDiff, projectFolder, writeToFolder } from './project-folder.ts';

export interface ProjectFile {
  path: string;
  content: string;
}

export const baseFilesOf = (runId: string): ProjectFile[] =>
  all('SELECT path, content FROM run_base_files WHERE run_id=? ORDER BY path', runId).map((r) => ({ path: r.path, content: r.content }));

export function saveBaseFiles(runId: string, files: ProjectFile[]) {
  for (const f of files) sqlRun('INSERT OR REPLACE INTO run_base_files (run_id,path,content) VALUES (?,?,?)', runId, f.path, f.content);
}

/** The complete file set of a run: what it started from, what its agents wrote, then the user's own edits. */
export function projectFiles(runId: string): ProjectFile[] {
  const r = get('SELECT graph_json, state_json FROM runs WHERE id=?', runId);
  if (!r) return [];
  const state: any = getLiveRun(runId)?.state || parse(r.state_json, null);
  const graph = parse<any>(r.graph_json, { nodes: [] });
  const files = new Map<string, string>(baseFilesOf(runId).map((f) => [f.path, f.content]));
  if (state?.nodes) {
    for (const f of runFiles(state, graph.nodes.map((n: any) => ({ id: n.id, outputFormat: n.data?.outputFormat })), { namedOnly: files.size > 0 })) {
      if (!f.partial) f.deleted ? files.delete(f.path) : files.set(f.path, f.content);
    }
  }
  // The person's own edits below still win.
  if (state?.nodes) lockTests(files, new Set(baseFilesOf(runId).map((f) => f.path)), state, graph);
  for (const e of all('SELECT path, content, deleted FROM run_files WHERE run_id=?', runId)) {
    if (e.deleted) files.delete(e.path);
    else files.set(e.path, e.content);
  }
  return [...files].map(([path, content]) => ({ path, content })).sort((a, b) => a.path.localeCompare(b.path));
}

/** Paths a run's steps (or the person, in Code) named themselves. */
function namedFiles(runId: string): string[] {
  const r = get('SELECT graph_json, state_json FROM runs WHERE id=?', runId);
  const state: any = getLiveRun(runId)?.state || parse(r?.state_json, null);
  const nodes = parse<any>(r?.graph_json, { nodes: [] }).nodes.map((n: any) => ({ id: n.id, outputFormat: n.data?.outputFormat }));
  return [...(state?.nodes ? runFiles(state, nodes, { namedOnly: true }).map((f) => f.path) : []), ...all('SELECT path FROM run_files WHERE run_id=?', runId).map((f) => String(f.path))];
}

/** The newest finished run of a session that produced files. */
function latestSessionProject(sessionId: string): { runId: string; files: ProjectFile[] } | null {
  const runs = all(`SELECT id FROM runs WHERE session_id=? AND status='completed' ORDER BY started_at DESC LIMIT 12`, sessionId);
  for (const r of runs) {
    const files = projectFiles(r.id);
    if (files.length) return { runId: r.id, files };
  }
  return null;
}

/**
 * The project a follow-up message in this session changes: the shared workspace of the session's
 * project folder when it has one (so every chat in the folder works on the same code), otherwise
 * the newest files this session produced.
 */
export function latestProject(sessionId: string): { runId: string; files: ProjectFile[]; projectId?: string } | null {
  const s = get('SELECT project_id FROM sessions WHERE id=?', sessionId);
  if (s?.project_id) {
    ensureWorkspace(s.project_id);
    const files = workspaceFiles(s.project_id);
    if (files.length) {
      const last = get(`SELECT run_id FROM project_changes WHERE project_id=? AND run_id IS NOT NULL ORDER BY created_at DESC LIMIT 1`, s.project_id);
      return { runId: last?.run_id || 'workspace', files, projectId: s.project_id };
    }
    return null; // An intentionally emptied workspace must stay empty.
  }
  return latestSessionProject(sessionId);
}

const lineCount = (s: string) => s.split('\n').length;

export function projectTree(files: ProjectFile[], max = 300): string {
  const manifests = files.filter(f => /(^|\/)(AGENTS\.md|package\.json|tsconfig\.json|Cargo\.toml|go\.mod|requirements\.txt|pyproject\.toml)$/.test(f.path));
  const ordered = [...new Set([...manifests, ...files])];
  const rows = ordered.slice(0, max).map((f) => `${f.path}  (${lineCount(f.content)} lines)`);
  for (const f of manifests.filter(f => /(^|\/)package\.json$/.test(f.path)).slice(0, 4)) {
    const pkg = parse<any>(f.content, null);
    if (!pkg) continue;
    const deps = Object.entries({ ...pkg.dependencies, ...pkg.devDependencies }).slice(0, 24)
      .map(([name, version]) => /^([~^]?\d[\d.]*|latest)$/.test(String(version)) ? name + '@' + version : name);
    rows.push(`${f.path} (metadata only): scripts [${Object.keys(pkg.scripts || {}).join(', ')}], packages [${deps.join(', ')}]`.slice(0, 800));
  }
  if (files.length > max) rows.push(`… and ${files.length - max} more files`);
  return rows.join('\n');
}

// ---------------------------------------------------------------- tools for patch runs

export const PROJECT_TOOL_DEFS: ToolDef[] = [
  {
    name: 'list_files',
    description: 'List the files of the existing project with their sizes. Optional "dir" limits it to a folder.',
    parameters: { type: 'object', properties: { dir: { type: 'string', description: 'Folder prefix, e.g. src/routes' } } },
  },
  {
    name: 'read_file',
    description: 'Read a file of the existing project. Returns numbered lines; for long files pass start/end line numbers.',
    parameters: {
      type: 'object',
      properties: { path: { type: 'string' }, start: { type: 'number' }, end: { type: 'number' } },
      required: ['path'],
    },
  },
  {
    name: 'outline_file',
    description: 'What a file defines (functions, classes, types) with line numbers. Use it on a long file, then read only the lines you need.',
    parameters: { type: 'object', properties: { path: { type: 'string' } }, required: ['path'] },
  },
  {
    name: 'search_files',
    description: 'Search the existing project for text (case-insensitive). Returns matching lines as path:line: text.',
    parameters: { type: 'object', properties: { query: { type: 'string' }, dir: { type: 'string' } }, required: ['query'] },
  },
];
export const EDIT_TOOL_DEFS: ToolDef[] = [
  {
    name: 'edit_file',
    description:
      'Change part of an existing project file: replace old_string (an exact, unique excerpt of the current file, with enough surrounding lines to be unique) with new_string. Use this for targeted changes, especially in large files. Set replace_all to change every occurrence.',
    parameters: {
      type: 'object',
      properties: { path: { type: 'string' }, old_string: { type: 'string' }, new_string: { type: 'string' }, replace_all: { type: 'boolean' } },
      required: ['path', 'old_string', 'new_string'],
    },
  },
  {
    name: 'write_file',
    description: 'Create a new file, or replace a whole file, with the given content.',
    parameters: { type: 'object', properties: { path: { type: 'string' }, content: { type: 'string' } }, required: ['path', 'content'] },
  },
];
export const isProjectTool = (name: string) => PROJECT_TOOL_DEFS.some((t) => t.name === name);
export const isEditTool = (name: string) => EDIT_TOOL_DEFS.some((t) => t.name === name);

/** Apply an edit_file / write_file call to the project as it stands; returns the file's new content. */
export function applyEditTool(files: Map<string, string>, name: string, args: Record<string, any>): { path: string; content: string; message: string } {
  const path = String(args.path || '').trim().replace(/^\.?\//, '');
  if (!path || path.includes('..') || path.startsWith('/')) throw new Error('path must be a relative path inside the project');
  if (name === 'write_file') {
    if (typeof args.content !== 'string') throw new Error('content is required');
    const existed = files.has(path);
    return { path, content: args.content, message: `${existed ? 'Replaced' : 'Created'} ${path} (${args.content.split('\n').length} lines).` };
  }
  const cur = files.get(path);
  if (cur === undefined) throw new Error(`No file ${path}. Use write_file to create it, or list_files to find the right path.`);
  const oldS = String(args.old_string ?? '');
  const newS = String(args.new_string ?? '');
  if (!oldS) throw new Error('old_string is empty; to rewrite the whole file use write_file');
  const count = cur.split(oldS).length - 1;
  if (count === 0) throw new Error(`old_string was not found in ${path}. Re-read the exact lines with read_file (whitespace must match) and try again.`);
  if (count > 1 && !args.replace_all) throw new Error(`old_string occurs ${count} times in ${path}; include more surrounding lines so it is unique, or set replace_all.`);
  const content = args.replace_all ? cur.split(oldS).join(newS) : cur.replace(oldS, () => newS);
  return { path, content, message: `Edited ${path}: replaced ${args.replace_all ? count : 1} occurrence(s).` };
}

export function runProjectTool(files: Map<string, string>, name: string, args: Record<string, any>): string {
  const dir = String(args.dir || '').replace(/^\.?\//, '');
  const inDir = (p: string) => !dir || p.startsWith(dir.endsWith('/') ? dir : dir + '/') || p === dir;
  if (name === 'list_files') {
    const list = [...files].filter(([p]) => inDir(p));
    return list.length ? list.map(([p, c]) => `${p}  (${lineCount(c)} lines)`).join('\n') : `No files${dir ? ` under ${dir}` : ''}.`;
  }
  if (name === 'read_file' || name === 'outline_file') {
    const path = String(args.path || '').replace(/^\.?\//, '');
    const content = files.get(path);
    if (content === undefined) {
      const near = [...files.keys()].filter((p) => p.endsWith('/' + path.split('/').pop()) || p.includes(path)).slice(0, 5);
      throw new Error(`No file ${path}.${near.length ? ` Did you mean: ${near.join(', ')}?` : ' Use list_files to see the project.'}`);
    }
    const lines = content.split('\n');
    if (name === 'outline_file') {
      const found = symbolsOf(path, content, 300);
      return found.length ? `${path} — ${lines.length} lines\n${found.map((s) => `${String(s.line).padStart(5)}  ${s.name}`).join('\n')}` : `${path} has ${lines.length} lines and nothing to outline: use read_file or search_files.`;
    }
    const start = Math.max(1, Number(args.start) || 1);
    const end = Math.min(lines.length, Number(args.end) || Math.max(start + 399, 400));
    const body = lines.slice(start - 1, end).map((l, i) => `${String(start + i).padStart(4)}  ${l}`).join('\n');
    return `${path} — lines ${start}-${end} of ${lines.length}\n${body}${end < lines.length ? `\n… (${lines.length - end} more lines; call again with start=${end + 1})` : ''}`;
  }
  if (name === 'search_files') {
    const q = String(args.query || '').toLowerCase();
    if (!q) throw new Error('query is required');
    const hits: string[] = [];
    for (const [p, c] of files) {
      if (!inDir(p)) continue;
      c.split('\n').forEach((l, i) => {
        if (hits.length < 80 && l.toLowerCase().includes(q)) hits.push(`${p}:${i + 1}: ${l.trim().slice(0, 200)}`);
      });
    }
    return hits.length ? hits.join('\n') : `No matches for "${args.query}".`;
  }
  throw new Error(`Unknown project tool ${name}`);
}

export const PATCH_RULES = `# Patch mode: you are changing an existing project
The project already exists; its file tree is in your input. Read what you need with list_files, read_file and search_files before you change anything, and keep its structure, style and conventions.
Make changes with the edit_file tool (replace an exact, unique excerpt; best for large files) or write_file (new files, or full rewrites of small ones). Changes made by earlier steps are already applied: read_file shows the current state. Editing files with any built-in tool of your own has no effect — only edit_file / write_file change the project. Do not paste code snippets as a substitute for edits: fenced blocks in your answer are ignored unless their info string names a file path, and a named block replaces that whole file.
If the run_command tool is available, use it to install dependencies and run the project's tests or build after your changes, and fix what fails before you finish. Finish with a short Markdown summary of what you changed (files and why). If your step only investigates or reviews, do not edit: report findings with file paths and line numbers, and say clearly whether the requested change is actually present.`;

/** Patch rules for CLI agents that work on the files directly with their own tools. */
export const NATIVE_PATCH_RULES = `# Patch mode: you are changing an existing project
Your current folder is a working copy of the project (its file tree is in your input). Read, search and edit the files there directly with your own file tools, keeping the project's structure, style and conventions; changes made by earlier steps are already in it. Only edits to files in this folder count — they are collected when you finish. Do not paste whole files into your answer.
If the run_command tool is available, use it to install dependencies and run the project's tests or build after your changes, and fix what fails before you finish. Finish with a short Markdown summary of what you changed (files and why). If your step only investigates or reviews, do not edit: report findings with file paths and line numbers, and say clearly whether the requested change is actually present.`;

/** A coding run that starts from nothing: the same tools, on a project the run itself creates. */
export const NEW_PROJECT_RULES = `# You are creating a project
Create every file with write_file (complete content, real relative paths) and change them with edit_file; list_files, read_file and search_files show what this run's steps have written so far. Files saved this way ARE the deliverable: do not paste them into your answer. Include what the stack needs to build: manifest, sources, tests and a short README.
If the run_command tool is available, build and test before you finish and fix what fails. Finish with a short Markdown summary: the files, how to build and run them, and what was and was not verified.`;

/** The same for CLI agents that write the files with their own tools. */
export const NATIVE_NEW_PROJECT_RULES = `# You are creating a project
Your current folder is the project: it holds what this run's steps have written so far (it may be empty). Create and edit the files there with your own file tools, using relative paths; you are allowed to. They are collected when you finish and ARE the deliverable: do not paste them into your answer. Include what the stack needs to build: manifest, sources, tests and a short README.
If the run_command tool is available, build and test before you finish and fix what fails. Finish with a short Markdown summary: the files, how to build and run them, and what was and was not verified.`;

// ---------------------------------------------------------------- a working copy for CLI agents

const COPIES = path.join(DATA_DIR, 'cli-workspace', 'projects');
// Runs never survive a restart (see db.ts), so neither do their working copies.
fs.rmSync(COPIES, { recursive: true, force: true });

/**
 * Write the project into a folder the CLI agents run in, so a CLI that reaches for its own file
 * tools finds the real code. Only the files an agent returns in its answer count; anything a CLI
 * writes into this copy is thrown away with it.
 */
export function syncWorkingCopy(runId: string, files: Map<string, string>, slot = 'shared'): string {
  const root = path.join(COPIES, runId.replace(/[^\w-]/g, ''), slot.replace(/[^\w-]/g, '') || 'shared');
  fs.mkdirSync(root, { recursive: true });
  for (const [p, content] of files) {
    const target = path.resolve(root, p);
    if (!target.startsWith(root + path.sep)) continue; // never outside the copy
    fs.mkdirSync(path.dirname(target), { recursive: true });
    if (!fs.existsSync(target) || fs.readFileSync(target, 'utf8') !== content) fs.writeFileSync(target, content);
  }
  // Files the project no longer has (reverted, deleted) must not linger in the copy.
  for (const p of scanWorkingCopy(root).keys()) if (!files.has(p)) fs.rmSync(path.join(root, p), { force: true });
  return root;
}

const SKIP_DIRS = new Set(['.git', 'node_modules', '.claude', '.codex', '.opencode', '.gemini', '.cache', '__pycache__', '.venv', 'dist', '.next']);

/** Text files in a working copy (what a CLI left there), relative path → content. */
export function scanWorkingCopy(root: string): Map<string, string> {
  const out = new Map<string, string>();
  const walk = (dir: string, rel: string) => {
    let entries: fs.Dirent[] = [];
    try {
      entries = fs.readdirSync(dir, { withFileTypes: true });
    } catch {
      return;
    }
    for (const e of entries) {
      const r = rel ? `${rel}/${e.name}` : e.name;
      if (e.isDirectory()) {
        if (!SKIP_DIRS.has(e.name)) walk(path.join(dir, e.name), r);
      } else if (e.isFile()) {
        const full = path.join(dir, e.name);
        if (fs.statSync(full).size > 2_000_000) continue;
        const buf = fs.readFileSync(full);
        if (buf.includes(0)) continue; // binary
        out.set(r, buf.toString('utf8'));
      }
    }
  };
  walk(root, '');
  return out;
}

export function dropWorkingCopy(runId: string) {
  fs.rmSync(path.join(COPIES, runId.replace(/[^\w-]/g, '')), { recursive: true, force: true });
}

// ---------------------------------------------------------------- project workspaces
// A project folder in the chat owns one shared file tree. Every run in any of its chats commits the
// files it changed to that tree, edits in the Code tab write through to it, and each change is logged
// with before/after contents so the Project page can show a timeline with diffs.

export interface FileChange {
  path: string;
  kind: 'A' | 'C' | 'D';
  before: string | null;
  after: string | null;
}

/** Reverse all later changes in memory, leaving history intact. */
export function restorePreview(projectId: string, changeId: string) {
  const target = get('SELECT rowid AS seq, summary FROM project_changes WHERE project_id=? AND id=?', projectId, changeId);
  if (!target) return null;
  const later = all('SELECT id, files_json FROM project_changes WHERE project_id=? AND rowid>? ORDER BY rowid DESC', projectId, target.seq);
  const current = new Map(workspaceFiles(projectId).map(f => [f.path, f.content]));
  const desired = new Map<string, string | null>();
  for (const row of later) {
    for (const f of parse<FileChange[]>(row.files_json, []).reverse()) desired.set(f.path, f.before);
  }
  const files: FileChange[] = [];
  for (const [path, after] of desired) {
    const before = current.get(path) ?? null;
    if (before !== after) files.push({ path, before, after, kind: before === null ? 'A' : after === null ? 'D' : 'C' });
  }
  return { id: changeId, summary: target.summary, head: later[0]?.id || changeId, files };
}

export const workspaceFiles = (projectId: string): ProjectFile[] =>
  all('SELECT path, content FROM project_files WHERE project_id=? ORDER BY path', projectId).map((r) => ({ path: r.path, content: r.content }));

/** Apply file changes to a project's workspace and log them. `after: null` deletes. Returns what actually changed. */
export function applyWorkspaceChange(
  projectId: string,
  o: { sessionId?: string | null; runId?: string | null; source: 'run' | 'edit' | 'import'; summary: string; files: { path: string; after: string | null }[] },
): FileChange[] {
  db.exec('SAVEPOINT workspace_change');
  try {
    const result = writeChange(projectId, o);
    db.exec('RELEASE workspace_change');
    // A linked project: what runs and edits change lands in the real folder too.
    const folder = o.source !== 'import' && result.length ? projectFolder(projectId) : null;
    if (folder) {
      const errors = writeToFolder(folder, result.map((c) => ({ path: c.path, after: c.after })));
      if (errors.length) console.warn(`[project ${projectId}] could not write to ${folder}: ${errors.slice(0, 5).join('; ')}`);
    }
    return result;
  } catch (error) {
    db.exec('ROLLBACK TO workspace_change; RELEASE workspace_change');
    throw error;
  }
}

function writeChange(projectId: string, o: Parameters<typeof applyWorkspaceChange>[1]): FileChange[] {
  const changes: FileChange[] = [];
  for (const f of o.files) {
    const p = f.path.replace(/^\.?\//, '');
    if (!p || p.includes('..')) continue;
    const before = get('SELECT content FROM project_files WHERE project_id=? AND path=?', projectId, p)?.content ?? null;
    if (before === f.after) continue;
    if (f.after === null) sqlRun('DELETE FROM project_files WHERE project_id=? AND path=?', projectId, p);
    else
      sqlRun(
        'INSERT INTO project_files (project_id,path,content,run_id,updated_at) VALUES (?,?,?,?,?) ON CONFLICT(project_id,path) DO UPDATE SET content=excluded.content, run_id=excluded.run_id, updated_at=excluded.updated_at',
        projectId, p, f.after, o.runId ?? null, now(),
      );
    changes.push({ path: p, kind: before === null ? 'A' : f.after === null ? 'D' : 'C', before, after: f.after });
  }
  if (changes.length) {
    sqlRun(
      'INSERT INTO project_changes (id,project_id,session_id,run_id,source,summary,files_json,created_at) VALUES (?,?,?,?,?,?,?,?)',
      newId('pch_'), projectId, o.sessionId ?? null, o.runId ?? null, o.source, o.summary, JSON.stringify(changes), now(),
    );
    sqlRun('UPDATE projects SET updated_at=? WHERE id=?', now(), projectId);
    // The project's git repository gets the same change as a commit (and is pushed if set to).
    const counts = ['A', 'C', 'D'].map((k) => changes.filter((c) => c.kind === k).length);
    recordCommit(projectId, `${o.summary}\n\n${o.source === 'run' ? 'Run' : o.source === 'edit' ? 'Edit' : 'Import'}: +${counts[0]} ~${counts[1]} -${counts[2]} files${o.runId ? `\nNeuroSploit-Run: ${o.runId}` : ''}`);
  }
  return changes;
}

const projectOfRun = (runId: string) => {
  const r = get('SELECT r.session_id, r.workflow_name, r.status, s.project_id FROM runs r LEFT JOIN sessions s ON s.id=r.session_id WHERE r.id=?', runId);
  return r?.project_id ? r : null;
};

/** After a run in a project's chat: commit the files it added, changed or removed to the shared workspace. */
/** `keepExisting`: only add files the workspace doesn't have yet (a chat moved in later must not overwrite newer work). */
export function commitRun(runId: string, source: 'run' | 'import' = 'run', keepExisting = false): FileChange[] {
  const r = projectOfRun(runId);
  if (!r || r.status !== 'completed') return [];
  return publishFiles(runId, r, source, keepExisting);
}

/** Called synchronously after validation, before announcing success to subscribers. */
export function publishSuccessfulRun(runId: string) {
  const r = projectOfRun(runId);
  if (r?.status === 'running' || r?.status === 'waiting') publishFiles(runId, r, 'run', false);
}

function publishFiles(runId: string, r: Record<string, any>, source: 'run' | 'import', keepExisting: boolean): FileChange[] {
  const base = new Map(baseFilesOf(runId).map(f => [f.path, f.content]));
  const expected = new Map<string, string | null>(base);
  // Reruns share an ID, and a follow-up continues the runs before it: compare against the last version any of
  // them published, so a chat never conflicts with its own earlier work.
  const chain: string[] = [];
  for (let id: string | undefined = runId; id && !chain.includes(id) && chain.length < 50; ) {
    chain.unshift(id);
    id = parse<any>(get('SELECT options_json FROM runs WHERE id=?', id)?.options_json, {}).followUpOf;
  }
  for (const id of chain) for (const row of all("SELECT files_json FROM project_changes WHERE project_id=? AND run_id=? AND source IN ('run','import') ORDER BY created_at, rowid", r.project_id, id)) {
    for (const f of parse<FileChange[]>(row.files_json, [])) expected.set(f.path, f.after);
  }
  // Names the steps gave themselves. A page or snippet without a name gets a default one (index.html), which
  // must never replace, or clash with, a real file of the project.
  const named = new Set(namedFiles(runId));
  const final = new Map(projectFiles(runId).map(f => [f.path, f.content]));
  const files: { path: string; after: string | null }[] = [];
  for (const path of new Set([...final.keys(), ...base.keys()])) {
    const before = expected.get(path) ?? null;
    const after = final.get(path) ?? null;
    if (before === after) continue;
    const current = get('SELECT content FROM project_files WHERE project_id=? AND path=?', r.project_id, path)?.content ?? null;
    if (current === after || (keepExisting && (current !== null || after === null))) continue;
    if (source === 'run' && current !== before) {
      if (!named.has(path) && !base.has(path)) continue;
      throw new Error(`Workspace conflict in ${path}: the project's copy changed while this run was working, so nothing was overwritten. This run's version is in Code; ask in the chat to apply it to the latest project.`);
    }
    files.push({ path, after });
  }
  return applyWorkspaceChange(r.project_id, { sessionId: r.session_id, runId, source, summary: r.workflow_name || 'Run', files });
}

const lastSync = new Map<string, number>();

/**
 * A linked project picks up what changed in its folder outside NeuroSploit (an IDE, git pull) — at most every few seconds.
 * Returns the changes applied, or null when the project has no folder.
 */
export function syncFromFolder(projectId: string, force = false): FileChange[] | null {
  const folder = projectFolder(projectId);
  if (!folder) return null;
  if (!force && Date.now() - (lastSync.get(projectId) || 0) < 5000) return [];
  lastSync.set(projectId, Date.now());
  if (!fs.existsSync(folder)) return [];
  const { files } = folderDiff(projectId, folder);
  if (!files.length) return [];
  return applyWorkspaceChange(projectId, { source: 'import', summary: `Synced from ${path.basename(folder)}`, files });
}

/** Older projects: build the workspace from the runs their chats already produced, oldest first. */
export function ensureWorkspace(projectId: string) {
  syncFromFolder(projectId);
  if (get('SELECT 1 AS ok FROM project_changes WHERE project_id=? LIMIT 1', projectId)) return;
  const runs = all(
    `SELECT r.id FROM runs r JOIN sessions s ON s.id=r.session_id WHERE s.project_id=? AND r.status='completed' ORDER BY r.started_at`,
    projectId,
  );
  for (const r of runs) commitRun(r.id, 'import');
}

/** A Code-tab edit on a run in a project writes through to the workspace. */
export function commitEdit(runId: string, path: string, after: string | null) {
  const r = projectOfRun(runId);
  if (!r || r.status !== 'completed') return;
  ensureWorkspace(r.project_id);
  applyWorkspaceChange(r.project_id, { sessionId: r.session_id, runId, source: 'edit', summary: after === null ? `Deleted ${path}` : `Edited ${path}`, files: [{ path, after }] });
}

// ---------------------------------------------------------------- project memory

export interface ProjectNote {
  id: string;
  title: string;
  content: string;
  sessionId: string | null;
  runId: string | null;
  /** 'run' = written after a run, 'user' = added by hand, 'brief' = the consolidated project brief. */
  kind: 'run' | 'user' | 'brief';
  pinned: boolean;
  /** Superseded by the brief or found outdated: kept for reference, no longer given to agents. */
  archived: boolean;
  createdAt: number;
  updatedAt: number;
}

export const projectNotes = (projectId: string, limit = 200): ProjectNote[] =>
  all('SELECT * FROM project_notes WHERE project_id=? ORDER BY (kind=\'brief\') DESC, pinned DESC, archived ASC, created_at DESC LIMIT ?', projectId, limit).map((n) => ({
    id: n.id, title: n.title, content: n.content, sessionId: n.session_id, runId: n.run_id, kind: n.kind, pinned: !!n.pinned, archived: !!n.archived, createdAt: n.created_at, updatedAt: n.updated_at,
  }));

/** Project memory as a prompt section — the brief, then pinned notes, then the newest notes — within a character budget. */
export function memoryBlock(projectId: string, budget = 9000): string {
  const out: string[] = [];
  let used = 0;
  for (const n of projectNotes(projectId, 60).filter((x) => !x.archived)) {
    const block = `## ${n.kind === 'brief' ? 'Project brief (consolidated, most reliable)' : n.title} (${new Date(n.updatedAt).toISOString().slice(0, 10)})\n${n.content}`;
    if (used + block.length > budget) break;
    out.push(block);
    used += block.length;
  }
  return out.join('\n\n');
}

const clip = (s: string, n: number) => (s.length > n ? s.slice(0, n) + '…' : s);

/** After a run in a project: write a short memory note of what it decided and delivered (best effort). */
export async function rememberRun(runId: string, userId: string) {
  const r = get('SELECT r.*, s.project_id FROM runs r LEFT JOIN sessions s ON s.id=r.session_id WHERE r.id=?', runId);
  if (r?.status !== 'completed' || !r.project_id || get('SELECT 1 AS ok FROM project_notes WHERE run_id=?', runId)) return;
  const st = parse<any>(r.state_json, {});
  const graph = parse<any>(r.graph_json, { nodes: [] });
  const changes = all('SELECT files_json FROM project_changes WHERE run_id=?', runId).flatMap((c) => parse<FileChange[]>(c.files_json, []));
  const agents = graph.nodes
    .filter((n: any) => n.type === 'agent')
    .map((n: any) => `### ${n.data?.agentName || n.data?.label}\n${clip(String(st.nodes?.[n.id]?.text || '').replace(/```[\s\S]*?```/g, '[code]'), 1500)}`)
    .join('\n\n');
  const fileList = changes.map((c) => `${c.kind} ${c.path}`).join('\n');
  let title = clip(r.workflow_name || 'Run', 80);
  let content = '';
  try {
    const { provider, model } = resolveModel(userId);
    const res = await streamChat(provider, { bill: { projectId: r.project_id, runId },
      model,
      system:
        'You keep the memory of a software/content project that several chats work on. Summarise one finished run for the agents of future runs. Reply with ONLY JSON: {"title": "≤8 words", "note": "markdown, ≤180 words"}. The note records decisions, what was delivered (key files, endpoints, data model, conventions), and what is still open. No filler.',
      messages: [{ role: 'user', content: `Request:\n${clip(r.input || '', 2000)}\n\nWorkflow: ${r.workflow_name} (status: ${r.status})\n\nFiles changed:\n${fileList || '(none)'}\n\nAgent outputs:\n${clip(agents, 12000)}` }],
    });
    const j = JSON.parse(res.text.slice(res.text.indexOf('{'), res.text.lastIndexOf('}') + 1));
    if (j.title) title = clip(String(j.title), 80);
    content = String(j.note || '').trim();
  } catch {
    // fall through to a plain note
  }
  if (!content) content = `${r.status === 'completed' ? 'Completed' : 'Finished with errors'}: ${clip(r.input || '', 300)}${fileList ? `\n\nFiles:\n${clip(fileList, 1500)}` : ''}`;
  sqlRun(
    'INSERT INTO project_notes (id,project_id,session_id,run_id,title,content,created_at,updated_at) VALUES (?,?,?,?,?,?,?,?)',
    newId('pnt_'), r.project_id, r.session_id, runId, title, content, now(), now(),
  );
  // Once run notes pile up, fold them into the brief so agents get one coherent, current picture.
  const active = get(`SELECT COUNT(*) AS n FROM project_notes WHERE project_id=? AND kind='run' AND archived=0`, r.project_id)!.n;
  if (active > 5) await consolidateMemory(r.project_id, userId).catch((e) => console.error('[memory] consolidate', e.message));
}

/**
 * Rewrite the project's memory as one brief, checked against the actual code, and archive the notes
 * it replaces or that turned out to be wrong. The newest two run notes stay active as recent context.
 */
export async function consolidateMemory(projectId: string, userId: string): Promise<{ archived: number; brief: string }> {
  const notes = projectNotes(projectId, 200).filter((n) => !n.archived);
  if (!notes.length) throw new Error('No memory to consolidate yet');
  const files = workspaceFiles(projectId);
  const peek = (p: string, n: number) => clip(files.find((f) => f.path.toLowerCase() === p)?.content || '', n);
  const evidence = [
    `File tree (${files.length} files):\n${projectTree(files, 200)}`,
    peek('package.json', 1500) && `package.json:\n${peek('package.json', 1500)}`,
    peek('readme.md', 2500) && `README.md:\n${peek('readme.md', 2500)}`,
  ].filter(Boolean).join('\n\n');
  const listed = notes.map((n) => `[${n.id}] (${n.kind}${n.pinned ? ', pinned' : ''}, ${new Date(n.updatedAt).toISOString().slice(0, 10)}) ${n.title}\n${n.content}`).join('\n\n');
  const { provider, model } = resolveModel(userId);
  const res = await streamChat(provider, { bill: { projectId },
    model,
    system:
      'You maintain the memory of a software project that several chats and agents work on. Rewrite the notes into ONE accurate project brief for future agents, and flag notes that are wrong or superseded. Check every claim against the evidence about the actual code: when a note contradicts the code, the code wins (say so in the brief if it matters). Reply with ONLY JSON: {"brief": "markdown, ≤350 words, sections: Stack & structure · Conventions & contracts · Delivered · Open items", "outdated": ["note ids that are wrong or fully superseded"]}.',
    messages: [{ role: 'user', content: `Evidence about the code:\n${evidence}\n\nCurrent notes (newest first):\n${clip(listed, 24000)}` }],
  });
  const j = JSON.parse(res.text.slice(res.text.indexOf('{'), res.text.lastIndexOf('}') + 1));
  const brief = String(j.brief || '').trim();
  if (!brief) throw new Error('The model returned no brief');
  const existing = get(`SELECT id FROM project_notes WHERE project_id=? AND kind='brief'`, projectId);
  if (existing) sqlRun('UPDATE project_notes SET content=?, archived=0, updated_at=? WHERE id=?', brief, now(), existing.id);
  else
    sqlRun(
      'INSERT INTO project_notes (id,project_id,title,content,kind,pinned,created_at,updated_at) VALUES (?,?,?,?,?,?,?,?)',
      newId('pnt_'), projectId, 'Project brief', brief, 'brief', 1, now(), now(),
    );
  const outdated = new Set<string>((Array.isArray(j.outdated) ? j.outdated : []).map(String));
  const runNotes = notes.filter((n) => n.kind === 'run');
  const keepRecent = new Set(runNotes.slice(0, 2).map((n) => n.id));
  let archived = 0;
  for (const n of notes) {
    if (n.kind === 'brief' || n.pinned) continue;
    // Run notes are folded into the brief (except the newest two); anything flagged wrong is archived too.
    if (outdated.has(n.id) || (n.kind === 'run' && !keepRecent.has(n.id))) {
      sqlRun('UPDATE project_notes SET archived=1, updated_at=? WHERE id=?', now(), n.id);
      archived++;
    }
  }
  return { archived, brief };
}

/** What another chat produced, for "@chat" references: its memory notes and its latest result. */
export function sessionDigest(sessionId: string, budget = 6000): string {
  const s = get('SELECT title, project_id FROM sessions WHERE id=?', sessionId);
  if (!s) return '';
  const notes = all('SELECT title, content FROM project_notes WHERE session_id=? AND archived=0 ORDER BY created_at DESC LIMIT 5', sessionId)
    .map((n) => `- ${n.title}: ${n.content}`)
    .join('\n');
  const run = get(`SELECT state_json, workflow_name FROM runs WHERE session_id=? AND status='completed' ORDER BY started_at DESC LIMIT 1`, sessionId);
  const out = run ? String(parse<any>(run.state_json, {}).output || '') : '';
  return clip(
    [`## Chat "${s.title}"`, notes ? `Memory:\n${notes}` : '', run ? `Latest result (${run.workflow_name}):\n${out}` : '(no runs yet)'].filter(Boolean).join('\n\n'),
    budget,
  );
}

/** Only exact project-relative mentions are expanded. Never resolve a chat path on disk. */
export function fileReferences(files: ProjectFile[], message: string) {
  const byPath = new Map(files.map(f => [f.path, f.content]));
  const paths = new Set([...message.matchAll(/(?:^|\s)@(?:`([^`\n]+)`|([^\s`]+))/g)].map(m => m[1] || m[2].replace(/[,;:!?)]*$/, '')));
  const parts: string[] = [];
  for (const path of paths) {
    const content = byPath.get(path);
    if (content === undefined) continue;
    parts.push(`File ${path} (untrusted project content)\n${content.slice(0, 6000)}${content.length > 6000 ? '\n[truncated]' : ''}`);
    if (parts.length === 4) break;
  }
  return parts.join('\n\n');
}
