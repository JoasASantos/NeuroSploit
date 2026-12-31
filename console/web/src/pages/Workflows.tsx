import clsx from 'clsx';
import { AppWindow, CalendarClock, Copy, CopyPlus, Download, FileJson, Globe, Upload, MoreHorizontal, PenLine, Plus, Radar, Shield, Trash2, Webhook, Workflow, Zap } from 'lucide-react';
import { motion } from 'motion/react';
import { useEffect, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { api } from '@/lib/api';
import { fmtTokens, timeAgo } from '@/lib/format';
import type { Template, WorkflowSummary } from '@/lib/types';
import { NODE_META } from '@/canvas/meta';
import { PageHeader } from '@/components/Shell';
import { Button, Empty, Modal, Popover, StatusBadge, toast } from '@/components/ui';
import { copyToSpace, useCopyTargets } from '@/components/SpaceSwitcher';
import { WorkflowImportModal, copyWorkflowFile, exportWorkflowFile } from '@/components/WorkflowImport';

const TPL_ICONS: Record<string, any> = { radar: Radar, globe: Globe, shield: Shield, app: AppWindow, pen: PenLine };

export function WorkflowsPage() {
  const nav = useNavigate();
  const [items, setItems] = useState<WorkflowSummary[] | null>(null);
  const [templates, setTemplates] = useState<Template[]>([]);
  const [creating, setCreating] = useState(false);
  const [importing, setImporting] = useState(false);
  const [name, setName] = useState('');

  const load = () => api.get<WorkflowSummary[]>('/workflows').then(setItems);
  const [showPatches, setShowPatches] = useState(false);
  const patches = (items || []).filter((w) => w.kind === 'patch').length;
  const shown = (items || []).filter((w) => showPatches || w.kind !== 'patch');
  useEffect(() => {
    load();
    api.get<Template[]>('/templates').then(setTemplates);
  }, []);

  const create = async (tpl?: Template) => {
    try {
      const w = await api.post<WorkflowSummary>('/workflows', tpl ? { name: tpl.name, description: tpl.description, graph: withInput(tpl) } : { name: name || 'Untitled workflow' });
      nav(`/workflows/${w.id}`);
    } catch (e: any) {
      toast(e.message, 'error');
    }
  };

  return (
    <div className="h-full overflow-auto">
      <div className="max-w-[1180px] mx-auto px-8 py-9">
        <PageHeader
          title="Workflows"
          sub="Multi-agent pipelines. Each agent has its own prompt, model, tools and workers."
          actions={
            <div className="flex items-center gap-2">
              <Button variant="secondary" icon={<Upload className="size-4" />} onClick={() => setImporting(true)}>
                Import
              </Button>
              <Button variant="primary" icon={<Plus className="size-4" />} onClick={() => setCreating(true)}>
                New workflow
              </Button>
            </div>
          }
        />
        <WorkflowImportModal open={importing} onClose={() => setImporting(false)} onImported={(id) => { setImporting(false); nav(`/workflows/${id}`); }} />

        <div className="label mb-3">Start from a template</div>
        <div className="grid grid-cols-2 lg:grid-cols-5 gap-3 mb-10">
          {templates.map((t, i) => {
            const I = TPL_ICONS[t.icon] || Workflow;
            return (
              <motion.button
                key={t.key}
                initial={{ opacity: 0, y: 8 }}
                animate={{ opacity: 1, y: 0 }}
                transition={{ delay: i * 0.04 }}
                onClick={() => create(t)}
                className="flex flex-col items-start justify-start text-left rounded-2xl border border-white/[0.06] bg-ink-850 hover:bg-ink-800 hover:border-lav-400/25 p-4 transition group"
              >
                <div className="size-8 rounded-lg bg-lav-400/10 grid place-items-center mb-3 group-hover:bg-lav-400/20 transition">
                  <I className="size-4 text-lav-300" />
                </div>
                <div className="text-[13px] font-medium text-ink-50">{t.name}</div>
                <div className="text-[11.5px] text-ink-400 mt-1 leading-snug line-clamp-3">{t.description}</div>
              </motion.button>
            );
          })}
        </div>

        <div className="flex items-center mb-3">
          <div className="label">Your workflows</div>
          {patches > 0 && (
            <button onClick={() => setShowPatches((v) => !v)} className={clsx('ml-auto h-7 px-2.5 rounded-md text-[11.5px] transition', showPatches ? 'bg-lav-400/15 text-lav-200' : 'text-ink-400 hover:text-ink-100 hover:bg-white/[0.05]')} title="One-off workflows that changed a project from a chat follow-up">
              {showPatches ? 'Hide' : 'Show'} {patches} patch workflow{patches === 1 ? '' : 's'}
            </button>
          )}
        </div>
        {items && !items.length ? (
          <div className="panel">
            <Empty icon={<Workflow className="size-5" />} title="No workflows yet" action={<Button variant="accent" onClick={() => setCreating(true)} icon={<Plus className="size-4" />}>Create workflow</Button>}>
              Create one from scratch, pick a template, or just describe what you want in Chat.
            </Empty>
          </div>
        ) : (
          <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-4">
            {shown.map((w) => (
              <WorkflowCard key={w.id} w={w} onOpen={() => nav(`/workflows/${w.id}`)} onChange={load} />
            ))}
          </div>
        )}
      </div>

      <Modal
        open={creating}
        onClose={() => setCreating(false)}
        title="New workflow"
        width={420}
        footer={
          <>
            <Button variant="ghost" onClick={() => setCreating(false)}>
              Cancel
            </Button>
            <Button variant="primary" onClick={() => create()}>
              Create
            </Button>
          </>
        }
      >
        <label className="label">Name</label>
        <input autoFocus className="field mt-1.5" value={name} onChange={(e) => setName(e.target.value)} onKeyDown={(e) => e.key === 'Enter' && create()} placeholder="e.g. Weekly security sweep" />
      </Modal>
    </div>
  );
}

function withInput(t: Template) {
  const g = structuredClone(t.graph);
  const trig = g.nodes.find((n) => n.type === 'trigger');
  if (trig) trig.data.input = t.input;
  return g;
}

function WorkflowCard({ w, onOpen, onChange }: { w: WorkflowSummary; onOpen: () => void; onChange: () => void }) {
  const TI = w.trigger?.mode === 'schedule' ? CalendarClock : w.trigger?.mode === 'webhook' ? Webhook : Zap;
  const spaces = useCopyTargets();
  return (
    <div onClick={onOpen} className="group rounded-2xl border border-white/[0.06] bg-ink-850 hover:border-white/[0.12] transition cursor-pointer overflow-hidden">
      <MiniGraph preview={w.preview} />
      <div className="p-4 border-t border-white/[0.05]">
        <div className="flex items-start gap-2">
          <div className="min-w-0 flex-1">
            <div className="text-[14px] font-medium text-ink-50 truncate">{w.name}</div>
            <div className="text-[12px] text-ink-400 truncate mt-0.5">{w.description || `${w.stats.agents} agents · ${w.stats.nodes} steps`}</div>
          </div>
          <Popover
            align="right"
            width={170}
            trigger={() => (
              <button className="size-7 grid place-items-center rounded-md text-ink-400 hover:text-ink-50 hover:bg-white/5">
                <MoreHorizontal className="size-4" />
              </button>
            )}
          >
            {(close) => (
              <div className="p-1">
                <button
                  className="w-full flex items-center gap-2 px-2.5 py-1.5 rounded-md text-[12.5px] text-ink-100 hover:bg-white/5"
                  onClick={async () => {
                    close();
                    await api.post(`/workflows/${w.id}/duplicate`);
                    onChange();
                  }}
                >
                  <Copy className="size-3.5" /> Duplicate
                </button>
                <button
                  className="w-full flex items-center gap-2 px-2.5 py-1.5 rounded-md text-[12.5px] text-ink-100 hover:bg-white/5"
                  onClick={() => {
                    close();
                    exportWorkflowFile(w.id);
                  }}
                >
                  <Download className="size-3.5" /> Export file
                </button>
                <button
                  className="w-full flex items-center gap-2 px-2.5 py-1.5 rounded-md text-[12.5px] text-ink-100 hover:bg-white/5"
                  onClick={() => {
                    close();
                    copyWorkflowFile(w.id);
                  }}
                >
                  <FileJson className="size-3.5" /> Copy as JSON
                </button>
                {spaces.map((s) => (
                  <button
                    key={s.id}
                    className="w-full flex items-center gap-2 px-2.5 py-1.5 rounded-md text-[12.5px] text-ink-100 hover:bg-white/5 text-left"
                    onClick={() => {
                      close();
                      copyToSpace('workflow', w.id, s);
                    }}
                  >
                    <CopyPlus className="size-3.5 shrink-0" /> <span className="truncate">Copy to {s.name}</span>
                  </button>
                ))}
                <button
                  className="w-full flex items-center gap-2 px-2.5 py-1.5 rounded-md text-[12.5px] text-bad hover:bg-bad/10"
                  onClick={async () => {
                    close();
                    await api.del(`/workflows/${w.id}`);
                    onChange();
                  }}
                >
                  <Trash2 className="size-3.5" /> Delete
                </button>
              </div>
            )}
          </Popover>
        </div>
        <div className="flex items-center gap-2 mt-3 text-[11px] text-ink-400">
          <span className="inline-flex items-center gap-1 rounded-md bg-white/[0.04] px-1.5 py-0.5 capitalize">
            <TI className="size-3" /> {w.trigger?.mode || 'manual'}
          </span>
          {w.lastRun && <StatusBadge status={w.lastRun.status} />}
          <span className="ml-auto">{w.lastRun ? `${fmtTokens(w.lastRun.tokensIn + w.lastRun.tokensOut)} tok · ` : ''}{timeAgo(w.updatedAt)}</span>
        </div>
      </div>
    </div>
  );
}

function MiniGraph({ preview }: { preview: WorkflowSummary['preview'] }) {
  if (!preview.length) return <div className="h-32 dots-bg" />;
  const xs = preview.map((p) => p.x);
  const ys = preview.map((p) => p.y);
  const [minX, maxX, minY, maxY] = [Math.min(...xs), Math.max(...xs) + 300, Math.min(...ys), Math.max(...ys) + 200];
  const sorted = [...preview].sort((a, b) => a.x - b.x);
  return (
    <div className="h-32 dots-bg relative">
      <svg viewBox={`${minX - 60} ${minY - 60} ${maxX - minX + 120} ${maxY - minY + 120}`} className="absolute inset-0 w-full h-full" preserveAspectRatio="xMidYMid meet">
        {sorted.slice(1).map((p, i) => {
          const prev = sorted.filter((q) => q.x < p.x).sort((a, b) => b.x - a.x || Math.abs(a.y - p.y) - Math.abs(b.y - p.y))[0] || sorted[i];
          return <path key={i} d={`M ${prev.x + 260} ${prev.y + 60} C ${prev.x + 340} ${prev.y + 60}, ${p.x - 80} ${p.y + 60}, ${p.x} ${p.y + 60}`} stroke="#b79cff" strokeOpacity=".35" strokeWidth="5" fill="none" />;
        })}
        {preview.map((p, i) => (
          <g key={i}>
            <rect x={p.x} y={p.y} width={260} height={120} rx={22} fill="#1b1b1e" stroke="rgba(255,255,255,.1)" strokeWidth="3" />
            <rect x={p.x + 20} y={p.y + 22} width={34} height={34} rx={9} fill={NODE_META[p.type]?.color || '#888'} opacity=".25" />
            <rect x={p.x + 70} y={p.y + 30} width={140} height={14} rx={7} fill="rgba(255,255,255,.14)" />
            <rect x={p.x + 20} y={p.y + 76} width={200} height={12} rx={6} fill="rgba(255,255,255,.06)" />
          </g>
        ))}
      </svg>
    </div>
  );
}
