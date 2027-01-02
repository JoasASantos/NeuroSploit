import { ToolCalls } from '@/components/ToolCalls';
import clsx from 'clsx';
import { AnimatePresence, motion } from 'motion/react';
import { AlertTriangle, Check, ChevronDown, ChevronRight, Copy, Globe, Users, Wrench, X, BookOpen } from 'lucide-react';
import { useState } from 'react';
import type { GraphNode, NodeRunState, RunState } from '@/lib/types';
import { stepError, fmtDuration, fmtTokens } from '@/lib/format';
import { Markdown, ModelPicker, StatusBadge, toast } from '@/components/ui';
import { api } from '@/lib/api';
import { announceRunRestarted } from '@/lib/useRunStream';
import { categoryOf, isCategoryRef } from '@/components/LibraryPicker';
import { NODE_META } from './meta';
import { ResultFiles } from './ResultFiles';
import { DeepWork } from './DeepWork';

/** Side panel with everything a node did in a run: its instructions, full answer, workers, tool calls and tokens. */
export function NodeDetails({ node, run, runId, onClose, onPreview, focusWorkerId }: { node: GraphNode | null; run: RunState | null; runId?: string | null; onClose: () => void; onPreview?: () => void; focusWorkerId?: string }) {
  return (
    <AnimatePresence>
      {node && (
        <motion.aside
          key={node.id}
          initial={{ x: 24, opacity: 0 }}
          animate={{ x: 0, opacity: 1 }}
          exit={{ x: 24, opacity: 0 }}
          transition={{ type: 'spring', stiffness: 420, damping: 36 }}
          className="absolute top-3 right-3 bottom-3 z-20 w-[min(460px,calc(100%-24px))] rounded-xl border border-edge/[0.08] bg-ink-850/95 backdrop-blur-xl shadow-[0_24px_80px_-20px_rgba(0,0,0,.9)] flex flex-col min-h-0"
          onClick={(e) => e.stopPropagation()}
        >
          {node.type === 'agent' && runId && run && ['running', 'waiting', 'failed', 'cancelled'].includes(run.status) && !['running', 'done'].includes(run.nodes[node.id]?.status || '') && (
            <ChangeModel key={node.id} node={node} runId={runId} />
          )}
          {node.type !== 'trigger' && runId && run && ['completed', 'failed', 'cancelled'].includes(run.status) && ['done', 'error', 'skipped'].includes(run.nodes[node.id]?.status || '') && (
            <RedoStep key={`redo-${node.id}`} node={node} runId={runId} />
          )}
          <Body node={node} st={run?.nodes[node.id]} run={run} runId={runId} onClose={onClose} onPreview={onPreview} focusWorkerId={focusWorkerId} />
        </motion.aside>
      )}
    </AnimatePresence>
  );
}

function Body({ node, st, run, runId, onClose, onPreview, focusWorkerId }: { node: GraphNode; st?: NodeRunState; run?: RunState | null; runId?: string | null; onClose: () => void; onPreview?: () => void; focusWorkerId?: string }) {
  const meta = NODE_META[node.type as keyof typeof NODE_META];
  const d = node.data || {};
  const Icon = meta.icon;
  const workers = (d.workers || []) as { id: string; name: string; instruction: string }[];
  const text = (st?.deep && st.output) || st?.text || st?.output || '';
  const dur = st?.startedAt ? (st.finishedAt || Date.now()) - st.startedAt : 0;
  const copy = (t: string) => navigator.clipboard.writeText(t).then(() => toast('Copied', 'ok'));
  // The output step shows the run's deliverable: files named by any step, else the run's largest video.
  const filesText = node.type === 'output' && run ? [text, ...Object.values(run.nodes).map((n) => n.output || '')].join('\n') : text;

  return (
    <>
      <div className="flex items-start gap-3 px-4 pt-4 pb-3 border-b border-edge/[0.06] shrink-0">
        <span className="size-9 rounded-xl grid place-items-center border border-edge/[0.06]" style={{ background: meta.color + '18' }}>
          <Icon className="size-4" style={{ color: meta.color }} />
        </span>
        <div className="min-w-0 flex-1">
          <div className="text-[11px] uppercase tracking-[0.12em] text-ink-400">{meta.label}</div>
          <div className="text-[15px] font-medium text-ink-50 truncate">{d.label || d.agentName || meta.label}</div>
          <div className="mt-1.5 flex items-center gap-2 flex-wrap">
            {st ? <StatusBadge status={st.status as any} /> : <span className="text-[11px] text-ink-400">Not run yet</span>}
            {dur > 0 && <span className="font-mono text-[11px] text-ink-300">{fmtDuration(dur)}</span>}
            {st?.model && <span className="font-mono text-[11px] text-ink-300 truncate max-w-[160px]">{st.model}</span>}
            {st && (st.usage.input > 0 || st.usage.output > 0) && (
              <span className="font-mono text-[11px] text-ink-300">
                ↑{fmtTokens(st.usage.input)} ↓{fmtTokens(st.usage.output)}
              </span>
            )}
          </div>
        </div>
        <button onClick={onClose} className="size-7 grid place-items-center rounded-lg text-ink-400 hover:text-ink-50 hover:bg-edge/[0.06]">
          <X className="size-4" />
        </button>
      </div>

      <div className="flex-1 min-h-0 overflow-auto px-4 py-3 space-y-4">
        {st?.resumed && !st.kept && (
          <div className="rounded-lg bg-cyan-400/10 p-3 text-xs text-cyan-200">
            Resumed after {st.resumed.completed} completed calls. Reused {st.resumed.reused} saved results.
            {st.tools.some(t => t.uncertain) && <p className="mt-1 text-warn">Some calls were interrupted. Verify their output before using Redo.</p>}
          </div>
        )}
        {st?.error && (
          <div className="rounded-xl border border-bad/25 bg-bad/[0.06] px-3 py-2.5 text-[12.5px] text-bad flex gap-2">
            <AlertTriangle className="size-4 shrink-0 mt-px" /> <span className="break-words min-w-0">{stepError(st)}</span>
          </div>
        )}

        {(d.instruction || d.question || d.value || d.tool) && (
          <Section title="Task">
            <Markdown className="!text-[12.5px] !text-ink-200 [&_p]:whitespace-pre-line">{String(d.instruction || d.question || d.value || d.tool)}</Markdown>
            <div className="mt-2 flex flex-wrap gap-1.5">
              {d.outputFormat && <Chip>format: {d.outputFormat}</Chip>}
              {(d.tools || []).map((t: string) => (
                <Chip key={t}>
                  <Wrench className="size-3" /> {t}
                </Chip>
              ))}
              {(d.skills || []).map((s: string) => (
                <Chip key={s}>{isCategoryRef(s) ? `skills: ${categoryOf(s)}` : `/${s}`}</Chip>
              ))}
              {(d.agents || []).map((a: string) => (
                <Chip key={a}>
                  <BookOpen className="size-3" /> {a}
                </Chip>
              ))}
            </div>
          </Section>
        )}

        {runId && st && ['done', 'error'].includes(st.status) && (node.type === 'output' || node.type === 'agent' || node.type === 'tool') && (
          <ResultFiles key={`${runId}-${node.id}`} runId={runId} text={filesText} live={run?.status === 'running'} fallbackToRun={node.type === 'output'} />
        )}

        {st?.deep && <DeepWork deep={st.deep} live={st.status === 'running' && run?.status === 'running'} runId={runId} nodeId={node.id} />}

        <Section
          title={node.type === 'agent' ? 'Response' : 'Output'}
          right={
            text ? (
              <div className="flex items-center gap-1">
                {st?.html && onPreview && (
                  <button onClick={onPreview} className="h-6 px-2 rounded-md text-[11px] text-acc-300 hover:bg-acc-400/10 inline-flex items-center gap-1">
                    <Globe className="size-3" /> Preview
                  </button>
                )}
                <button onClick={() => copy(text)} className="h-6 px-2 rounded-md text-[11px] text-ink-300 hover:text-ink-50 hover:bg-edge/[0.06] inline-flex items-center gap-1">
                  <Copy className="size-3" /> Copy
                </button>
              </div>
            ) : null
          }
        >
          {text ? (
            <div className="rounded-xl bg-ink-900/70 border border-edge/[0.05] px-3.5 py-3 max-h-none">
              <Markdown className={clsx('!text-[12.5px]', st?.status === 'running' && 'caret')}>{text}</Markdown>
            </div>
          ) : (
            <div className="text-[12px] text-ink-400">{st?.status === 'running' ? 'Working…' : 'No output yet.'}</div>
          )}
        </Section>

        {workers.length > 0 && (
          <Section title={`Workers · ${workers.length}`} icon={<Users className="size-3" />}>
            <div className="space-y-1.5">
              {workers.map((w) => (
                <Collapsible
                  key={w.id}
                  title={w.name}
                  status={st?.workers[w.id]?.status}
                  defaultOpen={w.id === focusWorkerId || st?.workers[w.id]?.status === 'error'}
                  meta={st?.workers[w.id] ? `${st.workers[w.id].model || ''} ↑${fmtTokens(st.workers[w.id].usage.input)} ↓${fmtTokens(st.workers[w.id].usage.output)}` : 'not run'}
                >
                  <div className="text-[11.5px] text-ink-400 mb-2 whitespace-pre-wrap">{w.instruction}</div>
                  {st?.workers[w.id]?.error && (
                    <div className="rounded-lg border border-bad/25 bg-bad/[0.06] px-2.5 py-2 text-[12px] text-bad mb-2 flex gap-2">
                      <AlertTriangle className="size-3.5 shrink-0 mt-px" /> <span className="break-words min-w-0">{st.workers[w.id].error}</span>
                    </div>
                  )}
                  {st?.workers[w.id]?.text ? <Markdown className="!text-[12px]">{st.workers[w.id].text}</Markdown> : !st?.workers[w.id]?.error ? <div className="text-[12px] text-ink-400">No output.</div> : null}
                </Collapsible>
              ))}
            </div>
          </Section>
        )}

        {st && st.tools.length > 0 && (
          <Section title={`Tool calls · ${st.tools.length}`} icon={<Wrench className="size-3" />}>
            <ToolCalls tools={st.tools} nameOf={(w) => st.workers[w]?.name} />
          </Section>
        )}
      </div>
    </>
  );
}

function Section({ title, right, icon, children }: { title: string; right?: React.ReactNode; icon?: React.ReactNode; children: React.ReactNode }) {
  return (
    <section>
      <div className="flex items-center gap-1.5 mb-1.5 text-[10.5px] uppercase tracking-[0.12em] text-ink-400">
        {icon}
        {title}
        <div className="ms-auto normal-case tracking-normal">{right}</div>
      </div>
      {children}
    </section>
  );
}

function Chip({ children }: { children: React.ReactNode }) {
  return <span className="inline-flex items-center gap-1 rounded-md bg-edge/[0.05] border border-edge/[0.05] px-1.5 py-0.5 text-[10.5px] font-mono text-ink-300">{children}</span>;
}

function Collapsible({ title, icon, status, meta, defaultOpen, children }: { title: string; icon?: React.ReactNode; status?: string; meta?: string; defaultOpen?: boolean; children: React.ReactNode }) {
  const [open, setOpen] = useState(defaultOpen ?? false);
  return (
    <div className="rounded-xl border border-edge/[0.06] bg-ink-800/50 overflow-hidden">
      <button onClick={() => setOpen(!open)} className="w-full flex items-center gap-2 px-3 py-2 text-start hover:bg-edge/[0.02]">
        {open ? <ChevronDown className="size-3 text-ink-400" /> : <ChevronRight className="size-3 text-ink-400" />}
        {icon}
        <span className="text-[12.5px] text-ink-100 truncate">{title}</span>
        {status === 'done' && <Check className="size-3 text-ok shrink-0" />}
        {status === 'error' && <X className="size-3 text-bad shrink-0" />}
        <span className="ms-auto font-mono text-[10.5px] text-ink-400 truncate max-w-[200px]">{meta}</span>
      </button>
      {open && <div className="px-3 pb-3 pt-1 border-t border-edge/[0.04]">{children}</div>}
    </div>
  );
}

/** For a step that hasn't started (or failed): pick another model for this run, and optionally keep it in the workflow. */
function ChangeModel({ node, runId }: { node: GraphNode; runId: string }) {
  const [ref, setRef] = useState({ providerId: node.data.providerId as string | undefined, model: node.data.model as string | undefined });
  const [save, setSave] = useState(false);
  const [busy, setBusy] = useState(false);
  const apply = async (providerId?: string, model?: string) => {
    setBusy(true);
    try {
      const r = await api.patch<{ savedTo: string | null }>(`/runs/${runId}/nodes/${node.id}`, { providerId, model, saveToWorkflow: save });
      node.data.providerId = providerId;
      node.data.model = model;
      setRef({ providerId, model });
      toast(`${node.data.label || 'Step'} will use ${model || 'the default model'}${r.savedTo ? ` — also saved in “${r.savedTo}”` : ''}`, 'ok');
    } catch (e: any) {
      toast(e.message, 'error');
    } finally {
      setBusy(false);
    }
  };
  return (
    <div className="mx-4 mt-3 rounded-xl border border-acc-400/20 bg-acc-400/[0.05] p-3 space-y-2 shrink-0">
      <div className="text-[11.5px] text-acc-200">Model for this step (it hasn’t started yet)</div>
      <div className={busy ? 'opacity-60 pointer-events-none' : ''}>
        <ModelPicker providerId={ref.providerId} model={ref.model} onChange={(p, m) => apply(p || undefined, m || undefined)} />
      </div>
      <label className="flex items-center gap-2 text-[11.5px] text-ink-300 cursor-pointer">
        <input type="checkbox" className="accent-[#45b4ff]" checked={save} onChange={(e) => setSave(e.target.checked)} />
        Also save it in the workflow (next runs and reuse in other projects)
      </label>
    </div>
  );
}

/** Redo this step and every step after it (the others are kept): for a step that finished but went wrong. */
function RedoStep({ node, runId }: { node: GraphNode; runId: string }) {
  const [guidance, setGuidance] = useState('');
  const [confirm, setConfirm] = useState(false);
  const [busy, setBusy] = useState(false);
  const go = async () => {
    setBusy(true);
    try {
      const r = await api.post<{ nodes: string[] }>(`/runs/${runId}/rerun`, { nodeIds: [node.id], guidance });
      toast(`Redoing ${r.nodes.length} step(s) — the others are kept`, 'ok');
      announceRunRestarted(runId);
    } catch (e: any) {
      toast(e.message, 'error');
    } finally {
      setBusy(false);
      setConfirm(false);
    }
  };
  return (
    <div className="mx-4 mt-3 flex items-center gap-2 shrink-0">
      {confirm ? (
        <>
          <div className="min-w-0 flex-1 text-[11.5px] text-ink-300">Redo this step and its dependents?
            {node.type === 'agent' && <input className="mt-1 w-full rounded bg-ink-800 px-2 py-1" maxLength={2000} value={guidance} onChange={e => setGuidance(e.target.value)} placeholder="Optional instructions" />}
          </div>
          <button disabled={busy} onClick={go} className="h-7 px-2.5 rounded-md text-[12px] bg-acc-400/20 text-acc-100 hover:bg-acc-400/30">Redo</button>
          <button onClick={() => setConfirm(false)} className="h-7 px-2.5 rounded-md text-[12px] text-ink-300 hover:bg-edge/[0.06]">Cancel</button>
        </>
      ) : (
        <button onClick={() => setConfirm(true)} className="h-7 px-2.5 rounded-md text-[12px] border border-edge/[0.08] text-ink-200 hover:bg-edge/[0.06]">Redo from this step</button>
      )}
    </div>
  );
}
