import clsx from 'clsx';
import { motion } from 'motion/react';
import { Brain, ChevronRight, CopyPlus, Download, Folder, GitBranch, GitCommitHorizontal, MessageSquare, Pencil, Plus, Sparkles, Trash2, Undo2, UploadCloud } from 'lucide-react';
import { lazy, Suspense, useCallback, useEffect, useMemo, useState } from 'react';
import { useNavigate, useParams } from 'react-router-dom';
import { languageOf } from '@shared/reducer.ts';
import { api, auth } from '@/lib/api';
import { fmtTokens, timeAgo } from '@/lib/format';
import type { Graph, Project, RunState, SessionSummary } from '@/lib/types';
import { CodeTab, type MergedFile } from '@/components/code/CodeTab';
import { PullRequests } from '@/components/PullRequests';
import { Button, Markdown, Modal, Popover, Toggle, toast } from '@/components/ui';
import { copyToSpace, useCopyTargets } from '@/components/SpaceSwitcher';

const CodeDiff = lazy(() => import('@/components/code/CodeEditor').then((m) => ({ default: m.CodeDiff })));

interface Change {
  id: string;
  source: 'run' | 'edit' | 'import';
  summary: string;
  sessionId: string | null;
  sessionTitle: string | null;
  runId: string | null;
  createdAt: number;
  files: { path: string; kind: 'A' | 'C' | 'D' }[];
}
interface Note {
  id: string;
  title: string;
  content: string;
  sessionId: string | null;
  runId: string | null;
  kind: 'run' | 'user' | 'brief';
  pinned: boolean;
  archived: boolean;
  createdAt: number;
  updatedAt: number;
}
interface Overview {
  project: Project;
  sessions: SessionSummary[];
  changes: Change[];
  notes: Note[];
  stats: { files: number; bytes: number; runs: number; tokensIn: number; tokensOut: number };
  stacks?: { id: string; label: string; dir: string; build?: string; test?: string; run?: string }[];
}

type Tab = 'overview' | 'code' | 'timeline' | 'memory' | 'git';
const KIND = { A: 'text-ok', C: 'text-lav-300', D: 'text-bad' } as const;
const SOURCE = { run: 'Run', edit: 'Edit', import: 'Imported' } as const;

export function ProjectPage() {
  const { projectId } = useParams();
  const nav = useNavigate();
  const [ov, setOv] = useState<Overview | null>(null);
  const [tab, setTab] = useState<Tab>('overview');
  const load = useCallback(() => api.get<Overview>(`/projects/${projectId}/overview`).then(setOv).catch((e) => toast(e.message, 'error')), [projectId]);
  useEffect(() => {
    load();
  }, [load]);

  const newChat = async () => {
    const s = await api.post<SessionSummary>('/sessions', { title: 'New session', projectId });
    nav(`/chat/${s.id}`);
  };
  const download = async () => {
    const r = await fetch(`/api/projects/${projectId}/download`, { headers: auth.token ? { authorization: `Bearer ${auth.token}` } : {} });
    if (!r.ok) return toast('Download failed', 'error');
    const url = URL.createObjectURL(await r.blob());
    Object.assign(document.createElement('a'), { href: url, download: `${ov?.project.name || 'project'}.zip` }).click();
    URL.revokeObjectURL(url);
  };

  const targets = useCopyTargets();
  if (!ov) return <div className="p-10 text-[13px] text-ink-400">Loading…</div>;
  const p = ov.project;
  const tabs: { key: Tab; label: string; count?: number }[] = [
    { key: 'overview', label: 'Overview' },
    { key: 'code', label: 'Code', count: ov.stats.files },
    { key: 'timeline', label: 'Timeline', count: ov.changes.length },
    { key: 'memory', label: 'Memory', count: ov.notes.length },
    { key: 'git', label: 'Git' },
  ];

  return (
    <div className="h-full flex flex-col min-h-0">
      <div className="shrink-0 px-8 pt-7 pb-0 border-b border-white/[0.06]">
        <div className="flex items-start gap-4">
          <span className="size-11 rounded-2xl grid place-items-center shrink-0" style={{ background: p.color + '1f' }}>
            <Folder className="size-5" style={{ color: p.color }} />
          </span>
          <div className="min-w-0 flex-1">
            <div className="text-[11px] uppercase tracking-[0.14em] text-ink-400">Project</div>
            <h1 className="text-[22px] font-semibold text-ink-50 leading-tight">{p.name}</h1>
            {p.folder && (
              <div className="mt-1 flex items-center gap-2 text-[12px] text-ink-300">
                <span className="font-mono truncate" title="Linked folder: run changes are written here, and edits made here are picked up before each run">{p.folder}</span>
                <button
                  className="text-lav-300 hover:underline shrink-0"
                  onClick={() =>
                    api
                      .post<{ changed: number }>(`/projects/${projectId}/sync`)
                      .then((r) => {
                        toast(r.changed ? `Picked up ${r.changed} change${r.changed === 1 ? '' : 's'} from the folder` : 'Already in sync with the folder', 'ok');
                        void load();
                      })
                      .catch((e) => toast(e.message, 'error'))
                  }
                >
                  Sync now
                </button>
              </div>
            )}
            {!!ov.stacks?.length && (
              <div className="mt-1.5 flex flex-wrap gap-1.5">
                {ov.stacks.map((s) => (
                  <span
                    key={s.dir + s.id}
                    title={[s.build && `build: ${s.build}`, s.test && `test: ${s.test}`, s.run && `run: ${s.run}`].filter(Boolean).join('\n')}
                    className="h-6 px-2 rounded-md bg-white/[0.05] border border-white/[0.06] text-[11.5px] text-ink-200 inline-flex items-center gap-1"
                  >
                    {s.label}
                    {s.dir && <span className="text-ink-500 font-mono">{s.dir}/</span>}
                  </span>
                ))}
              </div>
            )}
            <div className="text-[12.5px] text-ink-400 mt-1 max-w-[720px] line-clamp-2">
              {p.instructions || 'Every chat in this project shares one codebase and one memory: what a run builds lands in the shared code, and what it decided is remembered for the next chats.'}
            </div>
          </div>
          <div className="flex gap-2 shrink-0">
            <Button icon={<Download className="size-3.5" />} onClick={download} disabled={!ov.stats.files}>
              Download .zip
            </Button>
            {targets.length > 0 && (
              <Popover align="right" width={220} trigger={() => <Button icon={<CopyPlus className="size-3.5" />}>Copy to…</Button>}>
                {(close) => (
                  <div className="p-1">
                    {targets.map((s) => (
                      <button key={s.id} className="w-full px-2.5 py-1.5 rounded-md text-left text-[12.5px] text-ink-100 hover:bg-white/5 truncate" onClick={() => { close(); copyToSpace('project', p.id, s); }}>
                        {s.name}
                      </button>
                    ))}
                    <div className="px-2.5 pt-1.5 pb-1 text-[11px] text-ink-400 leading-snug">Copies files, guidelines and memory. Chats, runs and the Git connection stay here.</div>
                  </div>
                )}
              </Popover>
            )}
            <Button variant="primary" icon={<Plus className="size-4" />} onClick={newChat}>
              New chat
            </Button>
          </div>
        </div>
        <div className="flex gap-5 mt-5 text-[12px] text-ink-400">
          <span><b className="text-ink-100 font-medium">{ov.sessions.length}</b> chats</span>
          <span><b className="text-ink-100 font-medium">{ov.stats.runs}</b> runs</span>
          <span><b className="text-ink-100 font-medium">{ov.stats.files}</b> files · {(ov.stats.bytes / 1024).toFixed(1)} KB</span>
          <span><b className="text-ink-100 font-medium">{ov.notes.filter((n) => !n.archived).length}</b> memory notes</span>
          <span><b className="text-ink-100 font-medium">{fmtTokens(ov.stats.tokensIn + ov.stats.tokensOut)}</b> tokens</span>
        </div>
        <div className="flex gap-1 mt-4">
          {tabs.map((t) => (
            <button
              key={t.key}
              onClick={() => setTab(t.key)}
              className={clsx('h-9 px-3 text-[12.5px] border-b-2 -mb-px transition', tab === t.key ? 'border-lav-400 text-ink-50' : 'border-transparent text-ink-400 hover:text-ink-100')}
            >
              {t.label}
              {t.count !== undefined && <span className="ml-1.5 text-ink-500">{t.count}</span>}
            </button>
          ))}
        </div>
      </div>

      <div className="flex-1 min-h-0">
        {tab === 'overview' && <OverviewTab ov={ov} onTab={setTab} onNewChat={newChat} />}
        {tab === 'code' && <ProjectCode projectId={p.id} onChanged={load} />}
        {tab === 'timeline' && <Timeline projectId={p.id} changes={ov.changes} onChanged={load} />}
        {tab === 'git' && <GitTab projectId={p.id} onImported={load} />}
        {tab === 'memory' && <MemoryTab projectId={p.id} notes={ov.notes} onChange={(notes) => setOv({ ...ov, notes })} />}
      </div>
    </div>
  );
}

// ---------------------------------------------------------------- overview

function OverviewTab({ ov, onTab, onNewChat }: { ov: Overview; onTab: (t: Tab) => void; onNewChat: () => void }) {
  const nav = useNavigate();
  return (
    <div className="h-full overflow-auto">
      <div className="max-w-[1180px] px-8 py-6 grid grid-cols-[1.1fr_1fr] gap-6">
        <section>
          <Heading icon={MessageSquare} title="Chats" sub="Each chat works on its own part; all of them share the code and the memory." />
          {ov.sessions.length ? (
            <div className="space-y-1.5">
              {ov.sessions.map((s) => (
                <button key={s.id} onClick={() => nav(`/chat/${s.id}`)} className="w-full flex items-center gap-3 rounded-xl border border-white/[0.06] bg-ink-850 hover:bg-ink-800 px-3.5 py-2.5 text-left transition">
                  <MessageSquare className="size-4 text-ink-400 shrink-0" />
                  <span className="text-[13px] text-ink-50 truncate flex-1">{s.title}</span>
                  <span className="text-[11px] text-ink-400 shrink-0">{s.runs} run{s.runs === 1 ? '' : 's'} · {timeAgo(s.updatedAt)}</span>
                  <ChevronRight className="size-3.5 text-ink-500" />
                </button>
              ))}
            </div>
          ) : (
            <Empty text="No chats yet." action={<Button size="sm" onClick={onNewChat} icon={<Plus className="size-3" />}>Start the first chat</Button>} />
          )}
          <div className="mt-4 rounded-xl border border-lav-400/15 bg-lav-400/[0.04] p-3.5 text-[12px] text-ink-300 leading-relaxed">
            <b className="text-ink-100 font-medium">Tip:</b> split a big application across chats — “Architecture”, “Backend”, “Frontend”, “Payments”… Each new chat sees the project's code and memory, and you can type <span className="font-mono text-lav-300">@</span> in the chat box to pull in another chat's decisions and results.
          </div>
        </section>
        <section className="space-y-6">
          <div>
            <Heading icon={Brain} title="Memory" sub="What earlier runs decided and delivered — given to every planner and agent here." action={<LinkBtn onClick={() => onTab('memory')}>All notes</LinkBtn>} />
            {ov.notes.length ? (
              <div className="space-y-1.5">
                {ov.notes.filter((n) => !n.archived).slice(0, 4).map((n) => (
                  <div key={n.id} className="rounded-xl border border-white/[0.06] bg-ink-850 px-3.5 py-2.5">
                    <div className="flex items-center gap-2">
                      <span className="text-[12.5px] text-ink-50 font-medium truncate">{n.title}</span>
                      <span className="ml-auto text-[10.5px] text-ink-500 shrink-0">{timeAgo(n.createdAt)}</span>
                    </div>
                    <div className="text-[11.5px] text-ink-400 mt-1 line-clamp-2">{n.content.replace(/[#*`>-]/g, '')}</div>
                  </div>
                ))}
              </div>
            ) : (
              <Empty text="Notes appear here after the first run in this project." />
            )}
          </div>
          <div>
            <Heading icon={GitCommitHorizontal} title="Recent changes" sub="Every run and edit that changed the shared code." action={<LinkBtn onClick={() => onTab('timeline')}>Timeline</LinkBtn>} />
            {ov.changes.length ? (
              <div className="space-y-1.5">
                {ov.changes.slice(0, 5).map((c) => (
                  <ChangeRow key={c.id} c={c} />
                ))}
              </div>
            ) : (
              <Empty text="No code yet." />
            )}
          </div>
        </section>
      </div>
    </div>
  );
}

function Heading({ icon: I, title, sub, action }: { icon: any; title: string; sub: string; action?: React.ReactNode }) {
  return (
    <div className="flex items-end gap-2 mb-2.5">
      <div>
        <div className="flex items-center gap-1.5 text-[13.5px] font-medium text-ink-50">
          <I className="size-4 text-lav-300" /> {title}
        </div>
        <div className="text-[11.5px] text-ink-400 mt-0.5">{sub}</div>
      </div>
      <div className="ml-auto">{action}</div>
    </div>
  );
}
const LinkBtn = ({ onClick, children }: { onClick: () => void; children: React.ReactNode }) => (
  <button onClick={onClick} className="text-[11.5px] text-lav-300 hover:text-lav-200">
    {children} →
  </button>
);
const Empty = ({ text, action }: { text: string; action?: React.ReactNode }) => (
  <div className="rounded-xl border border-dashed border-white/[0.08] px-4 py-6 text-center text-[12px] text-ink-400">
    {text}
    {action && <div className="mt-3">{action}</div>}
  </div>
);

function ChangeRow({ c, open, onClick }: { c: Change; open?: boolean; onClick?: () => void }) {
  const counts = { A: 0, C: 0, D: 0 };
  for (const f of c.files) counts[f.kind]++;
  return (
    <div onClick={onClick} className={clsx('rounded-xl border px-3.5 py-2.5', open ? 'border-lav-400/30 bg-ink-800' : 'border-white/[0.06] bg-ink-850', onClick && 'cursor-pointer hover:bg-ink-800')}>
      <div className="flex items-center gap-2">
        <span className={clsx('text-[10px] font-medium rounded px-1.5 py-px shrink-0', c.source === 'run' ? 'bg-lav-400/15 text-lav-200' : c.source === 'edit' ? 'bg-warn/15 text-warn' : 'bg-white/[0.06] text-ink-300')}>{SOURCE[c.source]}</span>
        <span className="text-[12.5px] text-ink-50 truncate">{c.summary}</span>
        <span className="ml-auto text-[10.5px] text-ink-500 shrink-0">{timeAgo(c.createdAt)}</span>
      </div>
      <div className="flex items-center gap-2 mt-1 text-[11px] text-ink-400">
        {c.sessionTitle && <span className="truncate">in “{c.sessionTitle}”</span>}
        <span className="ml-auto shrink-0 font-mono">
          {counts.A > 0 && <span className="text-ok">+{counts.A} </span>}
          {counts.C > 0 && <span className="text-lav-300">~{counts.C} </span>}
          {counts.D > 0 && <span className="text-bad">−{counts.D}</span>}
        </span>
      </div>
    </div>
  );
}

// ---------------------------------------------------------------- code

function ProjectCode({ projectId, onChanged }: { projectId: string; onChanged: () => void }) {
  const [files, setFiles] = useState<{ path: string; content: string }[] | null>(null);
  useEffect(() => {
    api.get<{ path: string; content: string }[]>(`/projects/${projectId}/files`).then(setFiles);
  }, [projectId]);
  const merged: MergedFile[] = useMemo(() => (files || []).map((f) => ({ path: f.path, content: f.content, language: languageOf(f.path) })), [files]);
  const write = async (path: string, content: string, deleted = false) => {
    setFiles(await api.put<{ path: string; content: string }[]>(`/projects/${projectId}/files`, { path, content, deleted }));
    onChanged();
  };
  if (!files) return <div className="p-8 text-[13px] text-ink-400">Loading…</div>;
  const rf = { files: merged, write, revert: async () => {}, hasEdits: false, hasBase: false, changedCount: 0, deletedPaths: [], extracted: [] };
  return (
    <div className="h-full">
      <CodeTab runId={`project-${projectId}`} run={{ status: 'completed' } as RunState} graph={{ nodes: [], edges: [] } as Graph} rf={rf} />
    </div>
  );
}

// ---------------------------------------------------------------- timeline

function Timeline({ projectId, changes, onChanged }: { projectId: string; changes: Change[]; onChanged: () => void }) {
  const [preview, setPreview] = useState(false);
  const [confirm, setConfirm] = useState(false);
  const revert = async (id: string, path?: string) => {
    try {
      const r = await api.post<{ reverted: number }>(`/projects/${projectId}/changes/${id}/${preview ? 'restore' : 'revert'}`, preview ? { head: detail?.head } : { path });
      setPreview(false);
      toast(r.reverted ? `Reverted ${r.reverted} file${r.reverted === 1 ? '' : 's'}` : 'Nothing to revert — the files already match', 'ok');
      setConfirm(false);
      onChanged();
    } catch (e: any) {
      toast(e.message, 'error');
    }
  };
  const [open, setOpen] = useState<string | null>(changes[0]?.id ?? null);
  const [detail, setDetail] = useState<{ id: string; head?: string; files: { path: string; kind: string; before: string | null; after: string | null }[] } | null>(null);
  const [file, setFile] = useState<string | null>(null);
  useEffect(() => {
    if (!open) return;
    setConfirm(false);
    setDetail(null);
    const ctrl = new AbortController();
    api.get<any>(`/projects/${projectId}/changes/${open}${preview ? '?restore=1' : ''}`, ctrl.signal).then((d) => {
      if (ctrl.signal.aborted) return;
      setDetail(d);
      setFile(d.files[0]?.path ?? null);
    }).catch(e => { if (!ctrl.signal.aborted) toast(e.message, 'error'); });
    return () => ctrl.abort();
  }, [open, projectId, preview]);
  const cur = detail?.files.find((f) => f.path === file);
  if (!changes.length) return <div className="p-8"><Empty text="Nothing has changed the project's code yet." /></div>;
  return (
    <div className="h-full grid grid-cols-[380px_1fr] min-h-0">
      <div className="overflow-auto border-r border-white/[0.06] p-3 space-y-1.5">
        {changes.map((c) => (
          <ChangeRow key={c.id} c={c} open={open === c.id} onClick={() => { setPreview(false); setOpen(c.id); }} />
        ))}
      </div>
      <div className="flex flex-col min-h-0">
        {detail ? (
          <>
            <div className="shrink-0 flex flex-wrap items-center gap-1 p-2 border-b border-white/[0.06] bg-ink-900">
              <div className="w-full flex items-center gap-2 px-1 pb-1">
                <span className="text-[12px] text-ink-300 truncate">{changes.find((c) => c.id === detail.id)?.summary}</span>
                {detail.id !== changes[0]?.id && (
                  <button className="ml-auto shrink-0 text-xs text-lav-300" onClick={() => setPreview(!preview)}>
                    {preview ? 'Back to change' : 'Compare with current'}
                  </button>
                )}
                {!preview && cur && detail.files.length > 1 && (
                  <button className="ml-auto shrink-0 text-xs text-ink-300 hover:text-white" onClick={() => {
                    if (window.confirm(`Restore ${cur.path} to the version before this change?`)) revert(detail.id, cur.path);
                  }}>Revert file</button>
                )}
                {!detail.files.length ? <span className="text-xs text-ink-300">Already current</span> : confirm ? (
                  <button onClick={() => revert(detail.id)} onMouseLeave={() => setConfirm(false)} className="ml-auto h-7 px-2.5 rounded-md text-[11.5px] text-bad bg-bad/10 shrink-0">
                    {preview ? 'Restore this version?' : 'Revert this change?'} ({detail.files.length} files)
                  </button>
                ) : (
                  <button onClick={() => setConfirm(true)} className="ml-auto h-7 px-2.5 rounded-md text-[11.5px] text-ink-300 hover:text-ink-50 hover:bg-white/[0.06] inline-flex items-center gap-1.5 shrink-0">
                    <Undo2 className="size-3.5" /> {preview ? 'Restore version' : 'Revert this change'}
                  </button>
                )}
              </div>
              {preview && <div className="w-full text-xs text-ink-300">Current → selected version. Restoring records a new change.</div>}
              {detail.files.map((f) => (
                <button key={f.path} onClick={() => setFile(f.path)} className={clsx('inline-flex items-center gap-1.5 rounded-md px-2 h-7 text-[11.5px] font-mono', file === f.path ? 'bg-white/[0.08] text-ink-50' : 'text-ink-300 hover:bg-white/[0.04]')}>
                  <span className={clsx('font-semibold', KIND[f.kind as 'A'])}>{f.kind}</span> {f.path}
                </button>
              ))}
            </div>
            <div className="flex-1 min-h-0">
              {cur && (
                <Suspense fallback={<div className="p-6 text-[12px] text-ink-400">Loading diff…</div>}>
                  <CodeDiff key={`${detail.id}/${cur.path}`} path={`timeline/${detail.id}/${cur.path}`} language={languageOf(cur.path)} original={cur.before ?? ''} modified={cur.after ?? ''} />
                </Suspense>
              )}
            </div>
          </>
        ) : (
          <div className="p-6 text-[12px] text-ink-400">Loading…</div>
        )}
      </div>
    </div>
  );
}

// ---------------------------------------------------------------- memory

function MemoryTab({ projectId, notes, onChange }: { projectId: string; notes: Note[]; onChange: (n: Note[]) => void }) {
  const [editing, setEditing] = useState<Note | 'new' | null>(null);
  const [showArchived, setShowArchived] = useState(false);
  const [busy, setBusy] = useState(false);
  const remove = async (n: Note) => onChange(await api.del<Note[]>(`/projects/${projectId}/notes/${n.id}`));
  const patch = async (n: Note, body: Partial<Note>) => onChange(await api.patch<Note[]>(`/projects/${projectId}/notes/${n.id}`, body));
  const consolidate = async () => {
    setBusy(true);
    try {
      const r = await api.post<{ archived: number; notes: Note[] }>(`/projects/${projectId}/memory/consolidate`);
      onChange(r.notes);
      toast(`Brief updated · ${r.archived} note${r.archived === 1 ? '' : 's'} folded in or archived`, 'ok');
    } catch (e: any) {
      toast(e.message, 'error');
    } finally {
      setBusy(false);
    }
  };
  const archivedCount = notes.filter((n) => n.archived).length;
  const shown = notes.filter((n) => showArchived || !n.archived);
  return (
    <div className="h-full overflow-auto">
      <div className="max-w-[880px] px-8 py-6">
        <div className="flex items-start gap-3 mb-4">
          <div className="text-[12.5px] text-ink-400 max-w-[560px]">
            After every run a short note records what was decided and delivered. When they pile up they are folded into one <b className="text-ink-200 font-medium">project brief</b>, checked against the actual code. Agents in every chat read the brief, pinned notes and the newest notes; archived notes are kept for reference only.
          </div>
          <div className="ml-auto flex gap-2 shrink-0">
            <Button loading={busy} onClick={consolidate} icon={<Sparkles className="size-3.5" />}>
              Consolidate now
            </Button>
            <Button icon={<Plus className="size-3.5" />} onClick={() => setEditing('new')}>
              Add note
            </Button>
          </div>
        </div>
        {shown.length ? (
          <div className="space-y-2.5">
            {shown.map((n, i) => (
              <motion.div
                key={n.id}
                initial={{ opacity: 0, y: 6 }}
                animate={{ opacity: 1, y: 0 }}
                transition={{ delay: i * 0.02 }}
                className={clsx('group rounded-2xl border p-4', n.kind === 'brief' ? 'border-lav-400/30 bg-lav-400/[0.05]' : 'border-white/[0.06] bg-ink-850', n.archived && 'opacity-55')}
              >
                <div className="flex items-center gap-2">
                  <Brain className="size-3.5 text-lav-300" />
                  <span className="text-[13.5px] font-medium text-ink-50">{n.title}</span>
                  {n.kind === 'brief' && <span className="text-[10px] rounded bg-lav-400/15 text-lav-200 px-1.5 py-px">Brief</span>}
                  {n.pinned && n.kind !== 'brief' && <span className="text-[10px] rounded bg-white/[0.07] text-ink-200 px-1.5 py-px">Pinned</span>}
                  {n.archived && <span className="text-[10px] rounded bg-white/[0.05] text-ink-400 px-1.5 py-px">Archived</span>}
                  <span className="text-[10.5px] text-ink-500">
                    {n.kind === 'brief' ? 'consolidated' : n.runId ? 'from a run' : 'added by you'} · {timeAgo(n.updatedAt)}
                  </span>
                  <div className="ml-auto flex gap-0.5 opacity-0 group-hover:opacity-100 transition">
                    {n.kind !== 'brief' && (
                      <button title={n.pinned ? 'Unpin' : 'Pin: always give this note to agents'} onClick={() => patch(n, { pinned: !n.pinned })} className="h-7 px-2 rounded-md text-[11px] text-ink-400 hover:text-ink-50 hover:bg-white/[0.06]">
                        {n.pinned ? 'Unpin' : 'Pin'}
                      </button>
                    )}
                    {n.kind !== 'brief' && (
                      <button title={n.archived ? 'Give it to agents again' : 'Stop giving it to agents'} onClick={() => patch(n, { archived: !n.archived })} className="h-7 px-2 rounded-md text-[11px] text-ink-400 hover:text-ink-50 hover:bg-white/[0.06]">
                        {n.archived ? 'Restore' : 'Archive'}
                      </button>
                    )}
                    <button onClick={() => setEditing(n)} className="size-7 grid place-items-center rounded-md text-ink-400 hover:text-ink-50 hover:bg-white/[0.06]">
                      <Pencil className="size-3.5" />
                    </button>
                    <button onClick={() => remove(n)} className="size-7 grid place-items-center rounded-md text-ink-400 hover:text-bad hover:bg-bad/10">
                      <Trash2 className="size-3.5" />
                    </button>
                  </div>
                </div>
                <Markdown className="!text-[12.5px] mt-2 text-ink-200">{n.content}</Markdown>
              </motion.div>
            ))}
          </div>
        ) : (
          <Empty text="No memory yet. It fills in as runs finish, or add a note yourself." />
        )}
        {archivedCount > 0 && (
          <button onClick={() => setShowArchived((v) => !v)} className="mt-4 text-[12px] text-ink-400 hover:text-ink-100">
            {showArchived ? 'Hide' : 'Show'} {archivedCount} archived note{archivedCount === 1 ? '' : 's'}
          </button>
        )}
      </div>
      <NoteModal projectId={projectId} note={editing} onClose={() => setEditing(null)} onSaved={(n) => (onChange(n), setEditing(null))} />
    </div>
  );
}

function NoteModal({ projectId, note, onClose, onSaved }: { projectId: string; note: Note | 'new' | null; onClose: () => void; onSaved: (n: Note[]) => void }) {
  const [title, setTitle] = useState('');
  const [content, setContent] = useState('');
  useEffect(() => {
    setTitle(note && note !== 'new' ? note.title : '');
    setContent(note && note !== 'new' ? note.content : '');
  }, [note]);
  const save = async () => {
    try {
      onSaved(note === 'new' ? await api.post<Note[]>(`/projects/${projectId}/notes`, { title, content }) : await api.patch<Note[]>(`/projects/${projectId}/notes/${(note as Note).id}`, { title, content }));
    } catch (e: any) {
      toast(e.message, 'error');
    }
  };
  return (
    <Modal
      open={!!note}
      onClose={onClose}
      title={note === 'new' ? 'Add a memory note' : 'Edit memory note'}
      width={560}
      footer={
        <>
          <Button variant="ghost" onClick={onClose}>Cancel</Button>
          <Button variant="accent" disabled={!title.trim() || !content.trim()} onClick={save}>Save</Button>
        </>
      }
    >
      <div className="space-y-3">
        <input className="field" placeholder="Title, e.g. “API conventions”" value={title} onChange={(e) => setTitle(e.target.value)} />
        <textarea className="field font-mono !text-[12px]" rows={10} placeholder="Decisions, contracts, conventions… (Markdown)" value={content} onChange={(e) => setContent(e.target.value)} />
      </div>
    </Modal>
  );
}


// ---------------------------------------------------------------- git

interface GitInfo {
  remoteUrl: string;
  branch: string;
  autoPush: boolean;
  hasToken: boolean;
  lastPush: { at: number; ok: boolean; sha?: string; error?: string } | null;
  commits: { sha: string; at: number; message: string; stat: string }[];
}

function GitTab({ projectId, onImported }: { projectId: string; onImported: () => void }) {
  const [g, setG] = useState<GitInfo | null>(null);
  const [url, setUrl] = useState('');
  const [branch, setBranch] = useState('main');
  const [token, setToken] = useState('');
  const [pushing, setPushing] = useState(false);
  const [imp, setImp] = useState({ url: '', branch: '', token: '' });
  const [importing, setImporting] = useState(false);
  const load = useCallback(
    () =>
      api.get<GitInfo>(`/projects/${projectId}/git`).then((x) => {
        setG(x);
        setUrl(x.remoteUrl);
        setBranch(x.branch);
      }),
    [projectId],
  );
  useEffect(() => {
    load();
  }, [load]);
  const save = async (extra: Record<string, unknown> = {}) => {
    try {
      await api.put(`/projects/${projectId}/git`, { remoteUrl: url, branch, ...(token ? { token } : {}), ...extra });
      setToken('');
      await load();
      toast('Git settings saved', 'ok');
    } catch (e: any) {
      toast(e.message, 'error');
    }
  };
  const push = async () => {
    setPushing(true);
    try {
      const r = await api.post<{ sha: string }>(`/projects/${projectId}/git/push`);
      toast(`Pushed ${r.sha} to ${branch}`, 'ok');
    } catch (e: any) {
      toast(e.message, 'error');
    } finally {
      setPushing(false);
      load();
    }
  };
  const doImport = async () => {
    setImporting(true);
    try {
      const r = await api.post<{ imported: number; changed: number; skipped: number }>(`/projects/${projectId}/git/import`, imp);
      toast(`Imported ${r.imported} files (${r.changed} new or changed${r.skipped ? `, ${r.skipped} binary/large skipped` : ''})`, 'ok');
      setImp({ url: '', branch: '', token: '' });
      onImported();
      load();
    } catch (e: any) {
      toast(e.message, 'error');
    } finally {
      setImporting(false);
    }
  };
  if (!g) return <div className="p-8 text-[13px] text-ink-400">Loading…</div>;
  return (
    <div className="h-full overflow-auto">
      <div className="max-w-[1180px] px-8 py-6 grid grid-cols-[1fr_400px] gap-6">
        <section className="min-w-0">
          <PullRequests key={g.remoteUrl} projectId={projectId} remoteUrl={g.remoteUrl} branch={g.branch} hasToken={g.hasToken} />
          <Heading icon={GitCommitHorizontal} title="History" sub="Every change to the project's code is a commit in its own git repository." />
          {g.commits.length ? (
            <div className="rounded-xl border border-white/[0.06] divide-y divide-white/[0.05] bg-ink-850">
              {g.commits.map((c) => (
                <div key={c.sha} className="flex items-center gap-3 px-3.5 py-2.5">
                  <span className="font-mono text-[11px] text-lav-300 shrink-0">{c.sha}</span>
                  <span className="text-[12.5px] text-ink-100 truncate flex-1">{c.message}</span>
                  <span className="text-[10.5px] text-ink-500 font-mono shrink-0">{c.stat.replace(/ files? changed/, 'f').replace(/ insertions?\(\+\)/, '+').replace(/ deletions?\(-\)/, '−')}</span>
                  <span className="text-[10.5px] text-ink-500 shrink-0 w-16 text-right">{timeAgo(c.at)}</span>
                </div>
              ))}
            </div>
          ) : (
            <Empty text="No commits yet — the first run that writes code creates one." />
          )}
        </section>
        <section className="space-y-6">
          <div>
            <Heading icon={UploadCloud} title="Push to a remote" sub="GitHub, GitLab or any Git server over HTTPS." />
            <div className="space-y-2.5 rounded-xl border border-white/[0.06] bg-ink-850 p-3.5">
              <input className="field" placeholder="https://github.com/you/repo.git" value={url} onChange={(e) => setUrl(e.target.value)} />
              <div className="grid grid-cols-[110px_1fr] gap-2">
                <input className="field font-mono !text-[12px]" placeholder="main" value={branch} onChange={(e) => setBranch(e.target.value)} />
                <input className="field" type="password" autoComplete="off" placeholder={g.hasToken ? 'Token saved — type to replace' : 'Access token (repo write)'} value={token} onChange={(e) => setToken(e.target.value)} />
              </div>
              <div className="text-[11px] text-ink-500 leading-snug">For GitHub, a fine-grained token with <span className="font-mono">Contents</span> and <span className="font-mono">Pull requests</span> set to read and write, on this one repository. It is stored encrypted and sent only to the remote.</div>
              <label className="flex items-center justify-between text-[12.5px] text-ink-200">
                Push automatically after every change
                <Toggle checked={g.autoPush} onChange={(v) => save({ autoPush: v })} />
              </label>
              <div className="flex gap-2">
                <Button onClick={() => save()}>Save</Button>
                {g.hasToken && (
                  <Button variant="ghost" onClick={() => save({ token: null })}>
                    Remove token
                  </Button>
                )}
                <Button variant="accent" className="ml-auto" loading={pushing} disabled={!g.remoteUrl} icon={<UploadCloud className="size-3.5" />} onClick={push}>
                  Push now
                </Button>
              </div>
              {g.lastPush && (
                <div className={clsx('text-[11.5px] rounded-md px-2.5 py-1.5', g.lastPush.ok ? 'bg-ok/10 text-ok' : 'bg-bad/10 text-bad')}>
                  {g.lastPush.ok ? `Pushed ${g.lastPush.sha} · ${timeAgo(g.lastPush.at)}` : `Last push failed ${timeAgo(g.lastPush.at)}: ${g.lastPush.error}`}
                </div>
              )}
            </div>
          </div>
          <div>
            <Heading icon={GitBranch} title="Import a repository" sub="Bring an existing codebase in, then improve it from any chat in this project." />
            <div className="space-y-2.5 rounded-xl border border-white/[0.06] bg-ink-850 p-3.5">
              <input className="field" placeholder="https://github.com/owner/repo.git" value={imp.url} onChange={(e) => setImp({ ...imp, url: e.target.value })} />
              <div className="grid grid-cols-[110px_1fr] gap-2">
                <input className="field font-mono !text-[12px]" placeholder="branch" value={imp.branch} onChange={(e) => setImp({ ...imp, branch: e.target.value })} />
                <input className="field" type="password" autoComplete="off" placeholder="Token (private repos only)" value={imp.token} onChange={(e) => setImp({ ...imp, token: e.target.value })} />
              </div>
              <div className="text-[11px] text-ink-500">Text files only (binaries, files over 1 MB, node_modules, build output are skipped). Files with the same path are replaced; it shows up in the timeline and can be reverted.</div>
              <Button loading={importing} disabled={!imp.url.trim()} onClick={doImport} icon={<GitBranch className="size-3.5" />}>
                Import
              </Button>
            </div>
          </div>
        </section>
      </div>
    </div>
  );
}
