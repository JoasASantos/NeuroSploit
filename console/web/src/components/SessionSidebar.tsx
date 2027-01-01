import clsx from 'clsx';
import { useNavigate } from 'react-router-dom';
import { AnimatePresence, motion } from 'motion/react';
import { ChevronRight, Folder, FolderOpen, FolderPlus, MessageSquare, MoreHorizontal, Pencil, Plus, Trash2, FolderInput, FolderMinus, LayoutDashboard, Loader2 } from 'lucide-react';
import { useState, type DragEvent } from 'react';
import { api } from '@/lib/api';
import { fmtTokens, timeAgo } from '@/lib/format';
import type { Project, SessionSummary } from '@/lib/types';
import { Button, Modal, Popover, toast } from './ui';

const COLORS = ['#45b4ff', '#7cc7ff', '#5fd4a0', '#ffc66d', '#ff8a7a', '#f472b6', '#a1a1aa'];

/** Chat sidebar: project folders (each holding its sessions) and loose sessions. Sessions can be dragged into folders. */
export function SessionSidebar({
  sessions,
  projects,
  activeId,
  activeProjectId,
  onOpen,
  onNew,
  onDelete,
  reload,
}: {
  sessions: SessionSummary[];
  projects: Project[];
  activeId?: string;
  /** Project the next new session will be created in. */
  activeProjectId: string | null;
  onOpen: (id: string) => void;
  onNew: (projectId: string | null) => void;
  onDelete: (id: string) => void;
  reload: () => void;
}) {
  const nav = useNavigate();
  const [open, setOpen] = useState<Set<string>>(() => new Set(JSON.parse(localStorage.getItem('neurosploit.openProjects') || '[]')));
  const [editing, setEditing] = useState<Project | 'new' | null>(null);
  const [dropTarget, setDropTarget] = useState<string | null>(null);
  const toggle = (id: string, force?: boolean) =>
    setOpen((o) => {
      const n = new Set(o);
      (force ?? !n.has(id)) ? n.add(id) : n.delete(id);
      localStorage.setItem('neurosploit.openProjects', JSON.stringify([...n]));
      return n;
    });

  const move = async (sessionId: string, projectId: string | null) => {
    await api.patch(`/sessions/${sessionId}`, { projectId });
    if (projectId) toggle(projectId, true);
    reload();
  };
  const dropProps = (target: string | null) => ({
    onDragOver: (e: DragEvent) => {
      if (!e.dataTransfer.types.includes('neurosploit/session')) return;
      e.preventDefault();
      setDropTarget(target ?? '__none');
    },
    onDragLeave: () => setDropTarget(null),
    onDrop: (e: DragEvent) => {
      const sid = e.dataTransfer.getData('neurosploit/session');
      setDropTarget(null);
      if (sid) move(sid, target);
    },
  });

  const loose = sessions.filter((s) => !s.projectId || !projects.some((p) => p.id === s.projectId));

  const row = (s: SessionSummary, nested = false) => (
    <div
      key={s.id}
      draggable
      onDragStart={(e) => {
        e.dataTransfer.setData('neurosploit/session', s.id);
        e.dataTransfer.effectAllowed = 'move';
      }}
      onClick={() => onOpen(s.id)}
      className={clsx('group rounded-lg px-2.5 py-2 cursor-pointer transition', nested && 'ml-3', s.id === activeId ? 'bg-white/[0.07]' : 'hover:bg-white/[0.03]')}
    >
      <div className="flex items-center gap-2">
        <StatusIcon status={s.status} />
        <span className="text-[12.5px] text-ink-100 truncate flex-1">{s.title}</span>
        <SessionMenu s={s} projects={projects} onMove={move} onDelete={onDelete} />
      </div>
      <div className="flex items-center gap-2 pl-5.5 mt-0.5 text-[10.5px] text-ink-400">
        {s.status && STATUS[s.status] && (
          <>
            <span className={clsx('font-medium', STATUS[s.status].text)}>{STATUS[s.status].label}</span>
            <span>·</span>
          </>
        )}
        <span>{timeAgo(s.updatedAt)}</span>
        <span>·</span>
        <span>
          {s.runs} run{s.runs === 1 ? '' : 's'}
        </span>
        <span className="ml-auto font-mono">{fmtTokens(s.tokensIn + s.tokensOut)} tok</span>
      </div>
    </div>
  );

  return (
    <div className="w-[260px] shrink-0 border-r border-white/[0.05] flex flex-col bg-ink-900/50 min-h-0">
      <div className="p-3">
        <Button variant="secondary" className="w-full justify-start" icon={<Plus className="size-4" />} onClick={() => onNew(null)}>
          New session
        </Button>
      </div>
      <div className="flex-1 overflow-auto px-2 pb-3">
        {/* projects */}
        <div className="flex items-center px-1 pb-1 pt-1">
          <span className="label">Projects</span>
          <button title="New project" onClick={() => setEditing('new')} className="ml-auto size-6 grid place-items-center rounded-md text-ink-400 hover:text-ink-50 hover:bg-white/[0.06]">
            <FolderPlus className="size-3.5" />
          </button>
        </div>
        {!projects.length && (
          <button onClick={() => setEditing('new')} className="w-full rounded-lg border border-dashed border-white/[0.08] px-3 py-2.5 mb-2 text-[11.5px] text-ink-400 hover:text-ink-200 hover:border-white/[0.16] text-left">
            Group related sessions into a project folder — with shared guidelines for every workflow inside.
          </button>
        )}
        <div className="space-y-0.5 mb-3">
          {projects.map((p) => {
            const items = sessions.filter((s) => s.projectId === p.id);
            const isOpen = open.has(p.id);
            const active = activeProjectId === p.id || items.some((s) => s.id === activeId);
            return (
              <div key={p.id} {...dropProps(p.id)} className={clsx('rounded-lg transition', dropTarget === p.id && 'bg-acc-400/10 ring-1 ring-acc-400/40')}>
                <div onClick={() => toggle(p.id)} className={clsx('group flex items-center gap-1.5 rounded-lg px-2 h-8 cursor-pointer', active && !isOpen ? 'bg-white/[0.05]' : 'hover:bg-white/[0.03]')}>
                  <ChevronRight className={clsx('size-3 text-ink-400 transition-transform shrink-0', isOpen && 'rotate-90')} />
                  {isOpen ? <FolderOpen className="size-3.5 shrink-0" style={{ color: p.color }} /> : <Folder className="size-3.5 shrink-0" style={{ color: p.color }} />}
                  <span className="text-[12.5px] text-ink-100 truncate flex-1">{p.name}</span>
                  <span className="text-[10.5px] text-ink-400 tabular-nums group-hover:hidden">{items.length}</span>
                  <div className="hidden group-hover:flex items-center" onClick={(e) => e.stopPropagation()}>
                    <button title="New session in this project" onClick={() => onNew(p.id)} className="size-5 grid place-items-center rounded text-ink-400 hover:text-ink-50">
                      <Plus className="size-3.5" />
                    </button>
                    <button title="Open project: shared code, memory, timeline" onClick={() => nav(`/projects/${p.id}`)} className="size-5 grid place-items-center rounded text-ink-400 hover:text-ink-50">
                      <LayoutDashboard className="size-3" />
                    </button>
                    <button title="Project settings" onClick={() => setEditing(p)} className="size-5 grid place-items-center rounded text-ink-400 hover:text-ink-50">
                      <Pencil className="size-3" />
                    </button>
                  </div>
                </div>
                <AnimatePresence initial={false}>
                  {isOpen && (
                    <motion.div initial={{ height: 0, opacity: 0 }} animate={{ height: 'auto', opacity: 1 }} exit={{ height: 0, opacity: 0 }} transition={{ duration: 0.16 }} className="overflow-hidden">
                      <div className="relative space-y-0.5 pb-1 before:absolute before:left-[13px] before:top-0 before:bottom-1 before:w-px before:bg-white/[0.06]">
                        {items.map((s) => row(s, true))}
                        {!items.length && (
                          <button onClick={() => onNew(p.id)} className="ml-6 my-1 text-[11.5px] text-ink-400 hover:text-acc-300 inline-flex items-center gap-1">
                            <Plus className="size-3" /> Start a session
                          </button>
                        )}
                      </div>
                    </motion.div>
                  )}
                </AnimatePresence>
              </div>
            );
          })}
        </div>

        {/* loose sessions */}
        <div {...dropProps(null)} className={clsx('rounded-lg transition min-h-16', dropTarget === '__none' && 'bg-acc-400/10 ring-1 ring-acc-400/40')}>
          <div className="px-1 pb-1 label">Sessions</div>
          <div className="space-y-0.5">{loose.map((s) => row(s))}</div>
          {!sessions.length && <div className="text-[12px] text-ink-400 px-3 py-6 text-center">Your sessions appear here.</div>}
        </div>
      </div>
      <ProjectModal
        value={editing}
        onClose={() => setEditing(null)}
        onSaved={(p, created) => {
          reload();
          if (created) {
            toggle(p.id, true);
            onNew(p.id);
          }
        }}
      />
    </div>
  );
}

function SessionMenu({ s, projects, onMove, onDelete }: { s: SessionSummary; projects: { id: string; name: string; color: string }[]; onMove: (sid: string, pid: string | null) => void; onDelete: (id: string) => void }) {
  return (
    <div onClick={(e) => e.stopPropagation()} className="opacity-0 group-hover:opacity-100 has-[[data-open=true]]:opacity-100">
      <Popover
        width={210}
        align="right"
        trigger={() => (
          <button className="size-5 grid place-items-center rounded text-ink-400 hover:text-ink-50">
            <MoreHorizontal className="size-3.5" />
          </button>
        )}
      >
        {(close) => (
          <div className="p-1 text-[12.5px]">
            {projects.length > 0 && <div className="px-2.5 pt-1.5 pb-1 text-[10.5px] uppercase tracking-wider text-ink-400">Move to project</div>}
            {projects
              .filter((p) => p.id !== s.projectId)
              .map((p) => (
                <button key={p.id} onClick={() => (onMove(s.id, p.id), close())} className="w-full flex items-center gap-2 px-2.5 py-1.5 rounded-md hover:bg-white/[0.06] text-ink-100">
                  <FolderInput className="size-3.5" style={{ color: p.color }} /> <span className="truncate">{p.name}</span>
                </button>
              ))}
            {s.projectId && (
              <button onClick={() => (onMove(s.id, null), close())} className="w-full flex items-center gap-2 px-2.5 py-1.5 rounded-md hover:bg-white/[0.06] text-ink-100">
                <FolderMinus className="size-3.5 text-ink-400" /> Remove from project
              </button>
            )}
            <div className="h-px bg-white/[0.06] my-1" />
            <button onClick={() => (onDelete(s.id), close())} className="w-full flex items-center gap-2 px-2.5 py-1.5 rounded-md hover:bg-bad/10 text-bad">
              <Trash2 className="size-3.5" /> Delete session
            </button>
          </div>
        )}
      </Popover>
    </div>
  );
}

type ImportResult = { imported: number; skipped: { path: string; why: string }[]; truncated: boolean };

function ProjectModal({ value, onClose, onSaved }: { value: Project | 'new' | null; onClose: () => void; onSaved: (p: Project, created: boolean) => void }) {
  const isNew = value === 'new';
  const p = value && value !== 'new' ? value : null;
  const [name, setName] = useState('');
  const [color, setColor] = useState(COLORS[0]);
  const [instructions, setInstructions] = useState('');
  const [folder, setFolder] = useState('');
  const [picking, setPicking] = useState(false);
  const [busy, setBusy] = useState(false);
  const [confirmDel, setConfirmDel] = useState(false);
  const [lastKey, setLastKey] = useState<string | null>(null);
  const key = value === 'new' ? 'new' : value?.id ?? null;
  if (key !== lastKey) {
    setLastKey(key);
    setName(p?.name || '');
    setColor(p?.color || COLORS[Math.floor(Math.random() * COLORS.length)]);
    setInstructions(p?.instructions || '');
    setFolder(p?.folder || '');
    setConfirmDel(false);
  }

  const save = async () => {
    if (!name.trim()) return;
    setBusy(true);
    try {
      const body = { name, color, instructions, folder: folder.trim() || (p?.folder ? null : undefined) };
      const r = isNew ? await api.post<Project & { imported?: ImportResult | null }>('/projects', body) : await api.patch<Project & { imported?: ImportResult | null }>(`/projects/${p!.id}`, body);
      if (r.imported)
        toast(`Imported ${r.imported.imported} file${r.imported.imported === 1 ? '' : 's'} from ${r.folder}${r.imported.truncated ? ' (stopped at the size limit)' : ''}${r.imported.skipped.length ? ` — skipped ${r.imported.skipped.length} (secrets, large files)` : ''}`, 'ok');
      onSaved(r, isNew);
      onClose();
    } catch (e: any) {
      toast(e.message, 'error');
    } finally {
      setBusy(false);
    }
  };
  const remove = async () => {
    if (!p) return;
    await api.del(`/projects/${p.id}`);
    toast(`Deleted “${p.name}” — its sessions moved to Sessions`, 'ok');
    onSaved(p, false);
    onClose();
  };

  return (
    <Modal
      open={!!value}
      onClose={onClose}
      title={isNew ? 'New project' : 'Project settings'}
      width={500}
      footer={
        <>
          {!isNew &&
            (confirmDel ? (
              <Button variant="danger" className="mr-auto" onClick={remove}>
                Delete project (keeps sessions)
              </Button>
            ) : (
              <Button variant="ghost" className="mr-auto !text-ink-400 hover:!text-bad" icon={<Trash2 className="size-3.5" />} onClick={() => setConfirmDel(true)}>
                Delete
              </Button>
            ))}
          <Button variant="ghost" onClick={onClose}>
            Cancel
          </Button>
          <Button variant="primary" onClick={save} loading={busy} disabled={!name.trim()}>
            {isNew ? 'Create project' : 'Save'}
          </Button>
        </>
      }
    >
      <div className="space-y-4">
        <div>
          <label className="label">Name</label>
          <div className="mt-1.5 flex gap-2">
            <input autoFocus className="field flex-1" value={name} onChange={(e) => setName(e.target.value)} placeholder="e.g. Client website, Pentest Q1" onKeyDown={(e) => e.key === 'Enter' && save()} />
          </div>
        </div>
        <div>
          <label className="label">Color</label>
          <div className="mt-2 flex gap-2">
            {COLORS.map((c) => (
              <button key={c} onClick={() => setColor(c)} className={clsx('size-6 rounded-full ring-offset-2 ring-offset-ink-850 transition', color === c && 'ring-2 ring-white/70')} style={{ background: c }} />
            ))}
          </div>
        </div>
        <div>
          <label className="label">
            Folder <span className="normal-case tracking-normal text-ink-400">(optional — continue an existing project: its files are imported and run changes are written back)</span>
          </label>
          <div className="mt-1.5 flex gap-2">
            <input className="field flex-1 font-mono !text-[12px]" value={folder} onChange={(e) => setFolder(e.target.value)} placeholder="/Users/me/code/my-app" spellCheck={false} />
            <Button
              variant="secondary"
              loading={picking}
              icon={<FolderOpen className="size-3.5" />}
              onClick={async () => {
                setPicking(true);
                try {
                  const r = await api.post<{ folder: string | null }>('/choose-folder');
                  if (r.folder) {
                    setFolder(r.folder);
                    if (!name.trim()) setName(r.folder.split(/[\\/]/).filter(Boolean).pop() || '');
                  }
                } catch (e: any) {
                  toast(e.message, 'error');
                } finally {
                  setPicking(false);
                }
              }}
            >
              Choose…
            </Button>
          </div>
          {p?.folder && !folder.trim() && <div className="mt-1 text-[11px] text-ink-400">Saving unlinks the folder. Its files stay in the project and on disk.</div>}
        </div>
        <div>
          <label className="label">
            Project guidelines <span className="normal-case tracking-normal text-ink-400">(optional — given to the planner for every session in this project)</span>
          </label>
          <textarea
            className="field mt-1.5 !text-[12.5px] leading-relaxed"
            rows={5}
            value={instructions}
            onChange={(e) => setInstructions(e.target.value)}
            placeholder={'Brand: warm, minimal, serif headings.\nAlways write in English. Target: example.com only.'}
          />
        </div>
      </div>
    </Modal>
  );
}

const STATUS: Record<string, { label: string; dot: string; text: string }> = {
  planning: { label: 'Planning', dot: 'bg-acc-300', text: 'text-acc-300' },
  running: { label: 'Running', dot: 'bg-sky-400', text: 'text-sky-300' },
  waiting: { label: 'Needs you', dot: 'bg-amber-400', text: 'text-amber-300' },
  completed: { label: 'Completed', dot: 'bg-ok', text: 'text-ok' },
  failed: { label: 'Failed', dot: 'bg-bad', text: 'text-bad' },
  paused: { label: 'Paused', dot: 'bg-warn', text: 'text-warn' },
  stopped: { label: 'Stopped', dot: 'bg-ink-400', text: 'text-ink-300' },
};

/** The chat icon, with what it is doing: a spinner while it plans or runs, else a dot for how the last run ended. */
function StatusIcon({ status }: { status?: SessionSummary['status'] }) {
  if (status === 'planning' || status === 'running')
    return <Loader2 className={clsx('size-3.5 shrink-0 animate-spin', STATUS[status].text)} aria-label={STATUS[status].label} />;
  return (
    <span className="relative shrink-0" title={status ? STATUS[status]?.label : undefined}>
      <MessageSquare className="size-3.5 text-ink-400" />
      {status && STATUS[status] && <span className={clsx('absolute -right-0.5 -bottom-0.5 size-[7px] rounded-full ring-2 ring-ink-900', STATUS[status].dot, status === 'waiting' && 'animate-pulse')} />}
    </span>
  );
}
