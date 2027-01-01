import { ReviseBar } from '../Revise';
import clsx from 'clsx';
import {
  ChevronDown, ChevronRight, Copy, Download, File, FileCode2, GitCompare, ListFilter, FileJson, FileText, FileType, Folder, FolderOpen, Loader2, Palette, Plus, RotateCcw, Save, Search, Trash2, X, Braces, Terminal, Image,
} from 'lucide-react';
import { lazy, Suspense, useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { languageOf, runFiles, setupChanges, type SourceFile } from '@shared/reducer.ts';
import { detectStacks } from '@shared/stacks.ts';
import { Link } from 'react-router-dom';
import { useRunStream } from '@/lib/useRunStream';
import { api } from '@/lib/api';
import type { Graph, RunState } from '@/lib/types';
import { Button, toast } from '../ui';
import { DocViewer } from '../FilesTab';
import { KIND_ICON, useArtifacts } from './MediaPanel';
import type { Artifact } from '@/lib/types';

const CodeEditor = lazy(() => import('./CodeEditor'));
const CodeDiff = lazy(() => import('./CodeEditor').then((m) => ({ default: m.CodeDiff })));

interface SavedFile {
  path: string;
  content: string;
  deleted: boolean;
  updatedAt: number;
  base?: boolean; // part of the project this (patch) run started from
}

export interface MergedFile extends SourceFile {
  edited?: boolean; // the user saved a change
  created?: boolean; // the user created it
  base?: string; // patch runs: the file as it was before this run
  added?: boolean; // patch runs: an agent added it
  changed?: boolean; // patch runs: an agent changed it
}

/** Files produced by a run, merged with the user's saved edits. Shared by the Code and Preview tabs. */
export function useRunFiles(runId: string | null, run: RunState | null, graph: Graph | null) {
  const [saved, setSaved] = useState<SavedFile[]>([]);
  useEffect(() => {
    setSaved([]);
    if (!runId) return;
    let alive = true;
    api.get<SavedFile[]>(`/runs/${runId}/files`).then((s) => alive && setSaved(s)).catch(() => {});
    return () => {
      alive = false;
    };
  }, [runId]);

  const isPatch = saved.some((s) => s.base);
  const extracted = useMemo(
    () => (run && graph ? runFiles(run, graph.nodes.map((n) => ({ id: n.id, outputFormat: n.data?.outputFormat })), { namedOnly: isPatch }) : []),
    [run, graph, isPatch],
  );

  const baseFiles = useMemo(() => saved.filter((s) => s.base), [saved]);
  const edits = useMemo(() => saved.filter((s) => !s.base), [saved]);
  const files = useMemo(() => {
    const map = new Map<string, MergedFile>(baseFiles.map((b) => [b.path, { path: b.path, language: languageOf(b.path), content: b.content, base: b.content }]));
    for (const f of extracted) {
      if (f.deleted) { map.delete(f.path); continue; }
      const prev = map.get(f.path);
      if (prev) map.set(f.path, { ...f, base: prev.base, changed: prev.base !== f.content });
      else map.set(f.path, { ...f, added: baseFiles.length > 0 });
    }
    for (const s of edits) {
      if (s.deleted) map.delete(s.path);
      else {
        const prev = map.get(s.path);
        map.set(s.path, prev ? { ...prev, content: s.content, edited: true, partial: false } : { path: s.path, language: languageOf(s.path), content: s.content, created: true });
      }
    }
    return [...map.values()].sort((a, b) => a.path.localeCompare(b.path));
  }, [extracted, baseFiles, edits]);

  const write = useCallback(
    async (path: string, content: string, deleted = false) => {
      if (!runId) return;
      setSaved(await api.put<SavedFile[]>(`/runs/${runId}/files`, { path, content, deleted }));
    },
    [runId],
  );
  const revert = useCallback(
    async (path: string) => {
      if (!runId) return;
      setSaved(await api.del<SavedFile[]>(`/runs/${runId}/files?path=${encodeURIComponent(path)}`));
    },
    [runId],
  );
  const byPath = new Set(files.map(f => f.path));
  const deletedPaths = baseFiles.filter(b => !byPath.has(b.path)).map(b => b.path);
  const changedCount = files.filter(f => f.added || f.created || (f.base !== undefined && f.content !== f.base)).length + deletedPaths.length;
  return { files, hasEdits: edits.length > 0, hasBase: baseFiles.length > 0, changedCount, deletedPaths, write, revert, extracted };
}

// ---------------------------------------------------------------- tree

interface TreeNode {
  name: string;
  path: string;
  dir: boolean;
  children: TreeNode[];
  file?: MergedFile;
}

function buildTree(files: MergedFile[]): TreeNode[] {
  const root: TreeNode = { name: '', path: '', dir: true, children: [] };
  for (const f of files) {
    const parts = f.path.split('/');
    let cur = root;
    parts.forEach((part, i) => {
      const path = parts.slice(0, i + 1).join('/');
      const last = i === parts.length - 1;
      let next = cur.children.find((c) => c.name === part && c.dir === !last);
      if (!next) {
        next = { name: part, path, dir: !last, children: [], file: last ? f : undefined };
        cur.children.push(next);
      }
      cur = next;
    });
  }
  const sort = (n: TreeNode) => {
    n.children.sort((a, b) => (a.dir === b.dir ? a.name.localeCompare(b.name) : a.dir ? -1 : 1));
    n.children.forEach(sort);
  };
  sort(root);
  return root.children;
}

const ICONS: Record<string, { icon: any; color: string }> = {
  html: { icon: FileCode2, color: '#e44d26' },
  css: { icon: Palette, color: '#3d8fd6' },
  scss: { icon: Palette, color: '#cd6799' },
  javascript: { icon: FileCode2, color: '#e8c547' },
  typescript: { icon: FileCode2, color: '#3b82c4' },
  json: { icon: FileJson, color: '#d9b84a' },
  python: { icon: FileCode2, color: '#5a9fd4' },
  go: { icon: FileCode2, color: '#00add8' },
  rust: { icon: FileCode2, color: '#dea584' },
  c: { icon: FileCode2, color: '#a8b9cc' },
  cpp: { icon: FileCode2, color: '#f34b7d' },
  cmake: { icon: Braces, color: '#064f8c' },
  makefile: { icon: Terminal, color: '#427819' },
  java: { icon: FileCode2, color: '#b07219' },
  kotlin: { icon: FileCode2, color: '#a97bff' },
  csharp: { icon: FileCode2, color: '#178600' },
  fsharp: { icon: FileCode2, color: '#b845fc' },
  swift: { icon: FileCode2, color: '#f05138' },
  php: { icon: FileCode2, color: '#4f5d95' },
  ruby: { icon: FileCode2, color: '#cc342d' },
  dart: { icon: FileCode2, color: '#00b4ab' },
  elixir: { icon: FileCode2, color: '#6e4a7e' },
  scala: { icon: FileCode2, color: '#c22d40' },
  groovy: { icon: Braces, color: '#4298b8' },
  toml: { icon: Braces, color: '#9c4221' },
  dockerfile: { icon: Braces, color: '#384d54' },
  markdown: { icon: FileText, color: '#8d9cab' },
  shell: { icon: Terminal, color: '#89e051' },
  yaml: { icon: Braces, color: '#cb6a6a' },
  xml: { icon: Image, color: '#ffb13b' },
  sql: { icon: FileType, color: '#e38c00' },
};
const fileIcon = (lang: string) => ICONS[lang] || { icon: File, color: '#8d9cab' };

function Tree({ nodes, depth, active, open, toggle, onOpen }: { nodes: TreeNode[]; depth: number; active?: string; open: Set<string>; toggle: (p: string) => void; onOpen: (p: string) => void }) {
  return (
    <>
      {nodes.map((n) => {
        if (n.dir) {
          const isOpen = open.has(n.path);
          return (
            <div key={n.path}>
              <button onClick={() => toggle(n.path)} className="w-full flex items-center gap-1 h-[24px] pr-2 text-[12.5px] text-ink-200 hover:bg-white/[0.04]" style={{ paddingLeft: 6 + depth * 12 }}>
                {isOpen ? <ChevronDown className="size-3 text-ink-400 shrink-0" /> : <ChevronRight className="size-3 text-ink-400 shrink-0" />}
                {isOpen ? <FolderOpen className="size-3.5 text-acc-300 shrink-0" /> : <Folder className="size-3.5 text-acc-300 shrink-0" />}
                <span className="truncate">{n.name}</span>
              </button>
              {isOpen && <Tree nodes={n.children} depth={depth + 1} active={active} open={open} toggle={toggle} onOpen={onOpen} />}
            </div>
          );
        }
        const f = n.file!;
        const ic = fileIcon(f.language);
        return (
          <button
            key={n.path}
            onClick={() => onOpen(n.path)}
            className={clsx('w-full flex items-center gap-1.5 h-[24px] pr-2 text-[12.5px] text-left', active === n.path ? 'bg-acc-400/[0.12] text-ink-50' : 'text-ink-200 hover:bg-white/[0.04]')}
            style={{ paddingLeft: 22 + depth * 12 }}
          >
            <ic.icon className="size-3.5 shrink-0" style={{ color: ic.color }} />
            <span className="truncate">{n.name}</span>
            {f.partial && <Loader2 className="size-3 ml-auto text-acc-300 animate-spin shrink-0" />}
            {!f.partial && (f.edited || f.created) ? (
              <span className="ml-auto text-[10px] font-semibold text-warn" title={f.created ? 'Created by you' : 'Edited by you'}>{f.created ? 'U' : 'M'}</span>
            ) : !f.partial && (f.added || f.changed) ? (
              <span className={clsx('ml-auto text-[10px] font-semibold', f.added ? 'text-ok' : 'text-acc-300')} title={f.added ? 'Added in this run' : 'Changed in this run'}>{f.added ? 'A' : 'C'}</span>
            ) : null}
          </button>
        );
      })}
    </>
  );
}

// ---------------------------------------------------------------- tab

function Checks({ id, run, dirty }: { id: string; run: RunState; dirty: boolean }) {
  const [manual, setManual] = useState<string | null>(null);
  const [starting, setStarting] = useState(false);
  const live = useRunStream(manual);
  const state = manual ? live.state : run;
  const checks = Object.values(state?.nodes || {}).flatMap(n => n.tools.filter(t => t.name === 'project_checks'));
  const last = checks.at(-1);
  const busy = starting || (manual && !state && !live.error) || state?.status === 'running' || state?.status === 'waiting';
  const status = last?.status === 'running' ? 'Running' : last?.status === 'done' ? 'Passed on snapshot' : last?.status === 'error' ? 'Failed' : 'Not run';
  const start = async (repair: boolean) => {
    if (!window.confirm('Run scripts from this saved snapshot in Docker with network access?' + (repair ? ' The model may try two repairs in a separate copy.' : ''))) return;
    setStarting(true);
    const project = id.startsWith('project-');
    try {
      const result = await api.post<{ runId: string }>('/checks', { source: project ? 'project' : 'run', id: project ? id.slice(8) : id, repair });
      setManual(result.runId);
    } catch (e: any) { toast(e.message, 'error'); }
    finally { setStarting(false); }
  };
  return <div className="mb-2">
    <details className="mb-1 max-h-40 overflow-auto">
      <summary className="cursor-pointer">Checks · {busy && manual ? 'Running' : status}</summary>
      {checks.map(c => <pre key={c.id} className="whitespace-pre-wrap break-all py-1">{c.args.command}{'\n'}{c.error || c.result}</pre>)}
      {!checks.length && <div>{state?.error || 'Uses saved files. Requires Docker.'}</div>}
    </details>
    <div className="flex items-center gap-3 text-acc-300">
      <button disabled={!!busy || dirty} className="disabled:opacity-40" onClick={() => start(false)}>Run checks</button>
      {last?.status === 'error' && <button disabled={!!busy || dirty} className="disabled:opacity-40" onClick={() => start(true)}>Fix errors</button>}
    </div>
    {dirty && <div>Save edits before checking.</div>}
    {manual && <Link className="text-acc-300 underline" to={`/runs/${manual}?tab=code`}>Review snapshot ↗</Link>}
    {live.error && <div>{live.error}</div>}
  </div>;
}

export function CodeTab({ runId, run, graph, rf }: { runId: string | null; run: RunState; graph: Graph; rf: ReturnType<typeof useRunFiles> }) {
  const { files, write, revert } = rf;
  const [review, setReview] = useState<{ id: string; name: string } | null>(null);
  useEffect(() => {
    setReview(null);
    if (!runId || !run.nodes || ['running', 'waiting'].includes(run.status)) return;
    const ctrl = new AbortController();
    api.get<{ id: string; name: string } | null>(`/runs/${runId}/review`, ctrl.signal)
      .then(p => { if (!ctrl.signal.aborted) setReview(p); }).catch(() => {});
    return () => ctrl.abort();
  }, [runId, run.status]);
  const removed = rf.deletedPaths || [];
  const setup = useMemo(() => setupChanges(files), [files]);
  const added = files.filter(f => !rf.hasBase || f.added || f.created).length;
  const modified = files.filter(f => f.base !== undefined && f.content !== f.base).length;
  const [tabs, setTabs] = useState<string[]>([]);
  const [active, setActive] = useState<string | undefined>();
  const [drafts, setDrafts] = useState<Record<string, string>>({});
  const [open, setOpen] = useState<Set<string>>(new Set());
  const [filter, setFilter] = useState('');
  const [creating, setCreating] = useState<string | null>(null);
  const [cursor, setCursor] = useState({ line: 1, col: 1 });
  const [confirmDel, setConfirmDel] = useState<string | null>(null);
  const [saving, setSaving] = useState(false);
  const [picked, setPicked] = useState<{ start: number; end: number } | null>(null);
  useEffect(() => setPicked(null), [active]);
  const [onlyChanged, setOnlyChanged] = useState(false);
  const [diff, setDiff] = useState(true);
  const byPath = useMemo(() => new Map(files.map((f) => [f.path, f])), [files]);

  // Expand folders and open the most relevant file the first time files appear.
  const seeded = useRef(false);
  useEffect(() => {
    if (!files.length) return;
    setOpen((o) => {
      const n = new Set(o);
      for (const f of files) f.path.split('/').slice(0, -1).forEach((_, i, a) => n.add(a.slice(0, i + 1).join('/')));
      return n;
    });
    if (!seeded.current || (active && !byPath.has(active))) {
      seeded.current = true;
      const first = files.find((f) => f.partial) || files.find((f) => f.changed || f.added) || files.find((f) => f.path === 'index.html') || files.find((f) => !f.path.includes('/')) || files[0];
      setTabs((t) => (t.includes(first.path) ? t : [...t, first.path]));
      setActive(first.path);
    }
  }, [files.length]);

  // Follow the file being streamed right now.
  const streamingPath = files.find((f) => f.partial)?.path;
  useEffect(() => {
    if (!streamingPath) return;
    setTabs((t) => (t.includes(streamingPath) ? t : [...t, streamingPath]));
    setActive(streamingPath);
  }, [streamingPath]);

  const openFile = (p: string) => {
    setTabs((t) => (t.includes(p) ? t : [...t, p]));
    setActive(p);
    setArtSel(null);
  };
  const closeTab = (p: string) => {
    setTabs((t) => {
      const next = t.filter((x) => x !== p);
      if (active === p) setActive(next[next.length - 1]);
      return next;
    });
  };

  // Text files the run wrote to its media folders (HTML diagrams, CSS, JSON, scripts) — read-only here, with a preview for HTML.
  const media = useArtifacts(runId, ['running', 'waiting'].includes(run.status));
  const textual = useMemo(() => media.list.filter((a) => (a.kind === 'doc' || a.kind === 'text') && (!filter || a.name.toLowerCase().includes(filter.toLowerCase()))), [media.list, filter]);
  const [artSel, setArtSel] = useState<string | null>(null);
  const artCur = artSel ? media.list.find((a) => a.id === artSel) : undefined;
  const cur = active ? byPath.get(active) : undefined;
  const value = cur ? (drafts[cur.path] ?? cur.content) : '';
  const dirty = !!cur && drafts[cur.path] !== undefined && drafts[cur.path] !== cur.content;

  const save = async () => {
    if (!cur || cur.partial) return;
    const content = drafts[cur.path] ?? cur.content;
    setSaving(true);
    try {
      await write(cur.path, content);
      setDrafts(({ [cur.path]: _, ...rest }) => rest);
      toast(`Saved ${cur.path}`, 'ok');
    } catch (e: any) {
      toast(e.message, 'error');
    } finally {
      setSaving(false);
    }
  };
  const create = async (path: string) => {
    const p = path.trim().replace(/^\.?\//, '');
    setCreating(null);
    if (!p) return;
    if (byPath.has(p)) return openFile(p);
    try {
      await write(p, '');
      openFile(p);
    } catch (e: any) {
      toast(e.message, 'error');
    }
  };
  const remove = async (p: string) => {
    const f = byPath.get(p);
    if (!f) return;
    try {
      if (f.created) await revert(p);
      else await write(p, f.content, true);
      closeTab(p);
      setConfirmDel(null);
      toast(`Deleted ${p}`, 'ok');
    } catch (e: any) {
      toast(e.message, 'error');
    }
  };
  const download = () => {
    if (!cur) return;
    const url = URL.createObjectURL(new Blob([value], { type: 'text/plain' }));
    const a = Object.assign(document.createElement('a'), { href: url, download: cur.path.split('/').pop() });
    a.click();
    URL.revokeObjectURL(url);
  };

  const shown = files.filter((f) => (!filter || f.path.toLowerCase().includes(filter.toLowerCase())) && (!onlyChanged || f.added || f.changed || f.edited || f.created));
  const tree = useMemo(() => buildTree(shown), [shown]);
  const nodeLabel = (id?: string) => graph.nodes.find((n) => n.id === id)?.data?.label;
  const toggle = (p: string) => setOpen((o) => {
    const n = new Set(o);
    n.has(p) ? n.delete(p) : n.add(p);
    return n;
  });

  if (!files.length && removed.length) {
    return <div className="p-6 text-sm text-ink-300">All files removed. Review the changes in the project timeline after publication.</div>;
  }
  if (!files.length && !media.list.some((a) => a.kind === 'doc' || a.kind === 'text')) {
    const running = run.status === 'running';
    return (
      <div className="h-full grid place-items-center text-center px-8">
        <div>
          <FileCode2 className="size-8 text-ink-500 mx-auto mb-3" />
          <div className="text-[13.5px] text-ink-100">{running ? 'Waiting for source files…' : 'No source files in this run'}</div>
          <div className="text-[12px] text-ink-400 mt-1 max-w-[340px]">
            Agents with the <span className="font-mono text-ink-300">code</span> or <span className="font-mono text-ink-300">html</span> output format write files here — each fenced block like <span className="font-mono text-ink-300">```ts src/app.ts</span> becomes a file.
          </div>
          {runId && (
            <Button size="sm" className="mt-4" icon={<Plus className="size-3.5" />} onClick={() => create('index.html')}>
              Create index.html
            </Button>
          )}
        </div>
      </div>
    );
  }

  return (
    <div className="h-full flex min-h-0 bg-[#0b0e12]">
      {/* explorer */}
      <div className="w-[230px] shrink-0 border-r border-white/[0.06] flex flex-col min-h-0 bg-ink-900">
        <div className="h-8 flex items-center px-3 text-[10.5px] uppercase tracking-[0.14em] text-ink-400 shrink-0">
          Explorer
          <span className="ml-auto" />
          {rf.hasBase && (
            <button
              title={onlyChanged ? 'Show every file' : 'Show only the files this run changed'}
              onClick={() => setOnlyChanged((v) => !v)}
              className={clsx('h-6 px-1.5 rounded inline-flex items-center gap-1 normal-case tracking-normal text-[11px]', onlyChanged ? 'bg-acc-400/15 text-acc-200' : 'text-ink-300 hover:bg-white/[0.06]')}
            >
              <ListFilter className="size-3" /> {rf.changedCount} changed
            </button>
          )}
          <button title="New file" onClick={() => setCreating('')} className="size-6 grid place-items-center rounded hover:bg-white/[0.06] text-ink-300 hover:text-ink-50">
            <Plus className="size-3.5" />
          </button>
        </div>
        <div className="px-2 pb-2 shrink-0">
          <div className="flex items-center gap-1.5 rounded-md bg-white/[0.04] border border-white/[0.05] px-2 h-7">
            <Search className="size-3 text-ink-400" />
            <input value={filter} onChange={(e) => setFilter(e.target.value)} placeholder="Filter files" className="bg-transparent outline-none text-[12px] flex-1 min-w-0" />
          </div>
        </div>
        <div className="flex-1 overflow-auto pb-3">
          {creating !== null && (
            <div className="px-2 pb-1">
              <input
                autoFocus
                value={creating}
                onChange={(e) => setCreating(e.target.value)}
                onKeyDown={(e) => {
                  if (e.key === 'Enter') create(creating);
                  if (e.key === 'Escape') setCreating(null);
                }}
                onBlur={() => (creating ? create(creating) : setCreating(null))}
                placeholder="path/to/file.ts"
                className="w-full rounded-md bg-ink-800 border border-acc-400/40 px-2 h-7 text-[12px] font-mono outline-none"
              />
            </div>
          )}
          <MediaFiles list={textual} active={artCur?.id} onOpen={(a) => setArtSel(a.id)} />
          <Tree nodes={tree} depth={0} active={artCur ? undefined : active} open={filter ? new Set(shown.flatMap((f) => f.path.split('/').slice(0, -1).map((_, i, a) => a.slice(0, i + 1).join('/')))) : open} toggle={toggle} onOpen={openFile} />
        </div>
        <div className="border-t border-white/[0.05] px-3 py-2 text-[11px] text-ink-400 shrink-0">
          {run.nodes && <div className="mb-1">{added} added · {modified} modified · {removed.length} deleted</div>}
          {run.nodes && !!(removed.length || setup.packages.length || setup.variables.length) && (
            <details className="mb-1 max-h-32 overflow-auto break-words">
              <summary className="cursor-pointer">Change details</summary>
              {removed.map(path => <div key={path}>Deleted {path}</div>)}
              {!!setup.packages.length && <div>New packages · {setup.packages.join(', ')}</div>}
              {!!setup.variables.length && <div>New config keys · {setup.variables.join(', ')}</div>}
            </details>
          )}
          {runId && <Checks key={runId} id={runId} run={run} dirty={Object.keys(drafts).some(path => drafts[path] !== byPath.get(path)?.content)} />}
          <StackStrip files={files} />
          {files.length} file{files.length === 1 ? '' : 's'} · {(files.reduce((s, f) => s + f.content.length, 0) / 1024).toFixed(1)} KB
        </div>
      </div>

      {artCur ? (
        <div className="flex-1 min-w-0 min-h-0"><DocViewer key={artCur.id} a={artCur} /></div>
      ) : (
      <div className="flex-1 min-w-0 flex flex-col">
        <div className="h-9 flex items-stretch border-b border-white/[0.06] bg-ink-900 shrink-0 overflow-x-auto">
          {tabs.filter((t) => byPath.has(t)).map((t) => {
            const f = byPath.get(t)!;
            const ic = fileIcon(f.language);
            const isDirty = drafts[t] !== undefined && drafts[t] !== f.content;
            return (
              <div
                key={t}
                onClick={() => { setActive(t); setArtSel(null); }}
                className={clsx(
                  'group flex items-center gap-1.5 pl-3 pr-1.5 text-[12px] border-r border-white/[0.05] cursor-pointer shrink-0',
                  active === t ? 'bg-[#0b0e12] text-ink-50 shadow-[inset_0_1px_0_0_#45b4ff]' : 'text-ink-300 hover:text-ink-100',
                )}
              >
                <ic.icon className="size-3.5" style={{ color: ic.color }} />
                <span title={t}>{t.split('/').pop()}</span>
                <button
                  onClick={(e) => {
                    e.stopPropagation();
                    closeTab(t);
                  }}
                  className="size-5 grid place-items-center rounded hover:bg-white/[0.08]"
                >
                  {isDirty ? <span className="size-2 rounded-full bg-ink-200 group-hover:hidden" /> : null}
                  <X className={clsx('size-3', isDirty && 'hidden group-hover:block')} />
                </button>
              </div>
            );
          })}
        </div>

        {cur && (
          <div className="h-8 flex items-center gap-1 px-3 border-b border-white/[0.05] text-[11.5px] text-ink-400 shrink-0">
            <span className="font-mono truncate">{cur.path.split('/').join(' › ')}</span>
            <div className="ml-auto flex items-center gap-0.5">
              {cur.base !== undefined && cur.base !== value && (
                <button
                  title={diff ? 'Show the file' : 'Compare with the version before this run'}
                  onClick={() => setDiff((v) => !v)}
                  className={clsx('h-6 px-2 rounded inline-flex items-center gap-1 text-[11px] mr-1', diff ? 'bg-acc-400/15 text-acc-200' : 'text-ink-300 hover:bg-white/[0.06]')}
                >
                  <GitCompare className="size-3.5" /> Diff
                </button>
              )}
              {review && !dirty && !cur.partial && cur.base !== value && (
                <button className="px-2 text-acc-300" onClick={async () => {
                  if (!window.confirm(`Apply ${cur.path} to ${review.name}? Only this file will be published.`)) return;
                  try {
                    await api.post(`/runs/${runId}/recover`, { path: cur.path, content: value, projectId: review.id });
                    toast('File applied to project', 'ok');
                  } catch (e: any) { toast(e.message, 'error'); }
                }}>Apply file</button>
              )}
              {cur.edited && (
                <IconBtn title="Revert to the agent's version" onClick={() => revert(cur.path).then(() => setDrafts(({ [cur.path]: _, ...r }) => r))}>
                  <RotateCcw className="size-3.5" />
                </IconBtn>
              )}
              <IconBtn title="Copy" onClick={() => navigator.clipboard.writeText(value).then(() => toast('Copied', 'ok'))}>
                <Copy className="size-3.5" />
              </IconBtn>
              <IconBtn title="Download" onClick={download}>
                <Download className="size-3.5" />
              </IconBtn>
              {confirmDel === cur.path ? (
                <button onClick={() => remove(cur.path)} onMouseLeave={() => setConfirmDel(null)} className="h-6 px-2 rounded text-[11px] text-bad bg-bad/10">
                  Delete file?
                </button>
              ) : (
                <IconBtn title="Delete file" onClick={() => setConfirmDel(cur.path)}>
                  <Trash2 className="size-3.5" />
                </IconBtn>
              )}
              <Button size="sm" variant={dirty ? 'accent' : 'secondary'} className="!h-6 ml-1" disabled={!dirty || cur.partial} loading={saving} icon={<Save className="size-3" />} onClick={save}>
                Save
              </Button>
            </div>
          </div>
        )}

        <div className="flex-1 min-h-0 relative">
          {cur ? (
            <Suspense fallback={<div className="h-full grid place-items-center text-[12px] text-ink-400">Loading editor…</div>}>
              {diff && cur.base !== undefined && cur.base !== value && !dirty ? (
                <CodeDiff key={cur.path} path={`${runId}/${cur.path}`} language={cur.language} original={cur.base} modified={value} />
              ) : (
              <CodeEditor
                path={`${runId}/${cur.path}`}
                language={cur.language}
                value={value}
                readOnly={cur.partial}
                onChange={(v) => setDrafts((d) => ({ ...d, [cur.path]: v }))}
                onSave={save}
                onCursor={(line, col) => setCursor({ line, col })}
                onSelect={setPicked}
              />
              )}
            </Suspense>
          ) : (
            <div className="h-full grid place-items-center text-[12px] text-ink-400">Select a file</div>
          )}
        </div>

        {cur && !cur.partial && <ReviseBar key={cur.path} name={cur.path} content={value} sel={picked} onApply={async (next) => { await write(cur.path, next); setDrafts(({ [cur.path]: _, ...r }) => r); setPicked(null); }} />}

        <div className="h-6 flex items-center gap-3 px-3 border-t border-white/[0.06] bg-ink-900 text-[11px] text-ink-400 font-mono shrink-0">
          {cur?.partial ? (
            <span className="text-acc-300 inline-flex items-center gap-1.5">
              <Loader2 className="size-3 animate-spin" /> {nodeLabel(cur.nodeId) || 'Agent'} is writing…
            </span>
          ) : dirty ? (
            <span className="text-warn">● Unsaved — ⌘S to save</span>
          ) : cur?.edited || cur?.created ? (
            <span className="text-ok">Saved · your version</span>
          ) : cur?.changed || cur?.added ? (
            <span className="text-acc-300">{cur.added ? 'Added' : 'Changed'} by {nodeLabel(cur.nodeId) || 'agent'} in this run</span>
          ) : cur?.base !== undefined ? (
            <span>Unchanged in this run</span>
          ) : (
            <span>{cur ? `from ${nodeLabel(cur.nodeId) || 'agent'}` : ''}</span>
          )}
          <span className="ml-auto">
            Ln {cursor.line}, Col {cursor.col}
          </span>
          <span>{value.split('\n').length} lines</span>
          <span className="capitalize">{cur?.language}</span>
          <span>UTF-8</span>
        </div>
      </div>
      )}
    </div>
  );
}

/** The run's text files outside the project (its media folders), grouped by folder, newest last. */
function MediaFiles({ list, active, onOpen }: { list: Artifact[]; active?: string; onOpen: (a: Artifact) => void }) {
  const [open, setOpen] = useState(true);
  const groups = useMemo(() => {
    const m = new Map<string, Artifact[]>();
    for (const a of list) {
      const i = a.name.lastIndexOf('/');
      const dir = i > 0 ? a.name.slice(0, i) : '.';
      (m.get(dir) || m.set(dir, []).get(dir)!).push(a);
    }
    return [...m].sort(([x], [y]) => x.localeCompare(y));
  }, [list]);
  if (!list.length) return null;
  return (
    <div className="pb-1 mb-1 border-b border-white/[0.05]">
      <button onClick={() => setOpen((o) => !o)} className="w-full flex items-center gap-1 h-[24px] px-2 text-[11px] uppercase tracking-[0.12em] text-ink-400 hover:text-ink-200">
        {open ? <ChevronDown className="size-3" /> : <ChevronRight className="size-3" />} Run folder <span className="ml-auto normal-case tracking-normal tabular-nums">{list.length}</span>
      </button>
      {open && groups.map(([dir, items]) => (
        <div key={dir}>
          <div className="px-3 pt-1 text-[10.5px] text-ink-500 font-mono truncate" title={dir}>{dir}</div>
          {items.map((a) => {
            const ic = KIND_ICON[a.kind];
            return (
              <button
                key={a.id}
                onClick={() => onOpen(a)}
                title={a.location}
                className={clsx('w-full flex items-center gap-1.5 h-[24px] pl-4 pr-2 text-[12.5px] text-left', active === a.id ? 'bg-acc-400/10 text-ink-50' : 'text-ink-200 hover:bg-white/[0.04]')}
              >
                <ic.icon className="size-3.5 shrink-0" style={{ color: ic.color }} />
                <span className="truncate">{a.name.split('/').pop()}</span>
              </button>
            );
          })}
        </div>
      ))}
    </div>
  );
}

/** What the code is written in and how it builds, tests and runs — detected from its manifests. */
function StackStrip({ files }: { files: SourceFile[] }) {
  const stacks = useMemo(() => detectStacks(new Map(files.filter((f) => !f.partial).map((f) => [f.path, f.content]))), [files]);
  if (!stacks.length) return null;
  return (
    <div className="mb-1.5 space-y-1">
      {stacks.map((s) => (
        <div key={s.dir + s.id} title={s.guide} className="rounded-md bg-white/[0.03] border border-white/[0.05] px-2 py-1">
          <div className="text-[11.5px] text-ink-100 truncate">
            {s.label}
            {s.dir && <span className="text-ink-500 font-mono"> · {s.dir}/</span>}
          </div>
          {(s.build || s.test || s.run) && (
            <div className="font-mono text-[10.5px] text-ink-400 truncate">
              {[s.build && `build ${s.build}`, s.test && `test ${s.test}`, s.run && `run ${s.run.command}`].filter(Boolean).join(' · ')}
            </div>
          )}
        </div>
      ))}
    </div>
  );
}

function IconBtn({ title, onClick, children }: { title: string; onClick: () => void; children: React.ReactNode }) {
  return (
    <button title={title} onClick={onClick} className="size-6 grid place-items-center rounded text-ink-400 hover:text-ink-50 hover:bg-white/[0.06]">
      {children}
    </button>
  );
}
