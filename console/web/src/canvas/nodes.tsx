import { describeEvent } from '@shared/event-trigger.ts';
import clsx from 'clsx';
import { Check, ChevronDown, Loader2, Play, X, CircleSlash, AlertTriangle, Hourglass, Users, Wrench, Sparkles, BookOpen } from 'lucide-react';
import { memo, useEffect, useRef, type ReactNode } from 'react';
import { Handle, Position, type NodeProps } from '@xyflow/react';
import { ModelPicker, ProviderGlyph } from '@/components/ui';
import { modelLabel, useApp } from '@/lib/store';
import type { NodeRunState } from '@/lib/types';
import { categoryOf, isCategoryRef } from '@/components/LibraryPicker';
import { useCanvas, useNodeRun } from './context';
import { NODE_META, OUTPUT_ICONS, TOOL_ICONS, TRIGGER_ICONS, toolChipLabel, toolIcon } from './meta';
import { fmtDuration, fmtNum } from '@/lib/format';
import { describeSchedule, nextRunPreview } from './schedule';

// ---------------------------------------------------------------- shell

function Shell({
  id,
  type,
  title,
  selected,
  width = 300,
  children,
  handles = 'both',
  sourceHandles,
}: {
  id: string;
  type: keyof typeof NODE_META;
  title?: string;
  selected?: boolean;
  width?: number;
  children: ReactNode;
  handles?: 'both' | 'source' | 'target';
  sourceHandles?: { id: string; label: string; color: string; top: string }[];
}) {
  const st = useNodeRun(id);
  const meta = NODE_META[type];
  const Icon = meta.icon;
  const status = st?.status;
  return (
    <div style={{ width }} className={clsx('group relative', status === 'skipped' && 'opacity-45')}>
      <div className="flex items-center gap-1.5 mb-1.5 ps-1 text-[12px] text-ink-300 select-none">
        <Icon className="size-3.5" style={{ color: meta.color }} />
        <span className="font-medium">{meta.label}</span>
        {title && title !== meta.label && <span className="text-ink-400 truncate">· {title}</span>}
        {st?.startedAt && st.finishedAt && <span className="ms-auto pe-1 font-mono text-[10px] text-ink-400">{fmtDuration(st.finishedAt - st.startedAt)}</span>}
      </div>
      <div
        className={clsx(
          'relative rounded-xl bg-ink-800/95 backdrop-blur border p-2 shadow-[0_8px_30px_-12px_rgba(0,0,0,.8)] transition-colors',
          selected ? 'border-acc-400/60' : 'border-edge/[0.07] hover:border-edge/[0.12]',
          (status === 'running' || status === 'waiting') && 'node-running',
          status === 'error' && 'border-bad/40',
        )}
      >
        {children}
      </div>
      {handles !== 'source' && <Handle type="target" position={Position.Left} className="ns-handle left" style={{ top: 58 }} />}
      {handles !== 'target' && !sourceHandles && <Handle type="source" position={Position.Right} className="ns-handle right" style={{ top: 58 }} />}
      {sourceHandles?.map((h) => (
        <Handle key={h.id} id={h.id} type="source" position={Position.Right} className="ns-handle right" style={{ top: h.top, borderColor: h.color + '88', color: h.color }}>
          <span className="pointer-events-none text-[9px] font-bold">{h.label}</span>
        </Handle>
      ))}
    </div>
  );
}

function Inner({ children, className }: { children: ReactNode; className?: string }) {
  return <div className={clsx('rounded-xl bg-ink-700/70 border border-edge/[0.04] px-3 py-2.5', className)}>{children}</div>;
}

function StatusBar({ st, idle, done = 'Done', onIdleClick }: { st?: NodeRunState; idle?: ReactNode; done?: string; onIdleClick?: () => void }) {
  const s = st?.status;
  if (!s || s === 'idle') {
    if (!idle) return null;
    return (
      <button
        onClick={onIdleClick}
        disabled={!onIdleClick}
        className="nodrag mt-2 w-full h-8 rounded-xl bg-ink-600/60 hover:bg-ink-600 text-[12.5px] font-medium text-ink-200 flex items-center justify-center gap-1.5 transition disabled:opacity-60 disabled:hover:bg-ink-600/60"
      >
        {idle}
      </button>
    );
  }
  const map: Record<string, { cls: string; icon: ReactNode; text: string }> = {
    queued: { cls: 'bg-edge/[0.03] text-ink-400', icon: <Hourglass className="size-3.5" />, text: 'Queued' },
    running: { cls: 'bg-acc-400/10 text-acc-300', icon: <Loader2 className="size-3.5 animate-spin" />, text: 'Running…' },
    waiting: { cls: 'bg-warn/10 text-warn', icon: <Hourglass className="size-3.5" />, text: 'Waiting for approval' },
    done: { cls: 'bg-ok/10 text-ok', icon: <Check className="size-3.5" />, text: st?.kept ? 'Kept from previous run' : done },
    error: { cls: 'bg-bad/10 text-bad', icon: <AlertTriangle className="size-3.5" />, text: 'Failed' },
    skipped: { cls: 'bg-edge/[0.03] text-ink-400', icon: <CircleSlash className="size-3.5" />, text: 'Skipped' },
  };
  /*
   * Work on a step that is not the step itself: the delivery check, a repair pass, the wait before a
   * retry. It wins over the status because the status is the stale half of the truth here — "Done"
   * while the run is still in a model call about this step is what makes a busy run look stopped.
   */
  const BUSY: Record<string, string> = {
    checking: 'Checking what it delivered…',
    repairing: 'Repairing…',
    merging: 'Merging its files…',
    retrying: 'Failed — waiting to try again…',
  };
  const busy = st?.busy ? BUSY[st.busy] : '';
  if (busy)
    return (
      <div className="mt-2 h-8 rounded-xl text-[12.5px] font-medium flex items-center justify-center gap-1.5 bg-acc-400/10 text-acc-300">
        <Loader2 className="size-3.5 animate-spin" />
        {busy}
      </div>
    );
  const m = map[s] || map.queued;
  return <div className={clsx('mt-2 h-8 rounded-xl text-[12.5px] font-medium flex items-center justify-center gap-1.5', m.cls)}>{m.icon}{m.text}</div>;
}

/** Auto-scrolling tail of streaming text. */
function LiveText({ text, streaming, lines = 5, placeholder }: { text: string; streaming: boolean; lines?: number; placeholder?: string }) {
  const ref = useRef<HTMLDivElement>(null);
  useEffect(() => {
    if (ref.current) ref.current.scrollTop = ref.current.scrollHeight;
  }, [text]);
  const clean = text.replace(/```[a-z]*\n?/g, '').slice(-1600);
  return (
    <div
      ref={ref}
      className={clsx('nowheel text-[11.5px] leading-[1.55] text-ink-200 whitespace-pre-wrap break-words overflow-hidden', streaming && 'caret')}
      style={{ maxHeight: `${lines * 1.55}em` }}
    >
      {clean || <span className="text-ink-400">{placeholder}</span>}
    </div>
  );
}

function ResultBox({ st, placeholder = 'Waiting for upstream…' }: { st?: NodeRunState; placeholder?: string }) {
  if (!st || st.status === 'idle' || st.status === 'skipped') return null;
  const text = st.error ? st.error : (st.deep && st.output) || st.text || st.output || '';
  return (
    <Inner className="mt-2">
      <div className="text-[11px] font-medium text-ink-300 mb-1 flex items-center gap-2">
        Result
        {st.html && <span className="text-[10px] text-acc-300 bg-acc-400/10 rounded px-1.5">HTML preview</span>}
        {(st.usage.input > 0 || st.usage.output > 0) && (
          <span className="ms-auto font-mono text-[10px] text-ink-400">
            ↑{fmtNum(st.usage.input)} ↓{fmtNum(st.usage.output)}
          </span>
        )}
      </div>
      <div className={clsx(st.error && 'text-bad')}>
        <LiveText text={text} streaming={st.status === 'running'} placeholder={st.status === 'queued' ? placeholder : 'Thinking…'} />
      </div>
    </Inner>
  );
}

// ---------------------------------------------------------------- Trigger

const DAYS = ['Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat', 'Sun'];

export const TriggerNode = memo(function TriggerNode({ id, data, selected }: NodeProps) {
  const d = data as any;
  const st = useNodeRun(id);
  const { editable, onRun, onUpdate } = useCanvas();
  const mode = d.mode || 'manual';
  const Icon = TRIGGER_ICONS[mode] || TRIGGER_ICONS.manual;
  const sch = d.schedule || {};
  const chip = 'px-2 py-0.5 rounded-md bg-ink-600/70 border border-edge/[0.05] text-ink-100';
  return (
    <Shell id={id} type="trigger" selected={selected} width={260} handles="source">
      <Inner>
        <div className="flex items-center gap-2 text-[13px] font-medium text-ink-50">
          <span className="size-6 rounded-md bg-warn/15 grid place-items-center">
            <Icon className="size-3.5 text-warn" />
          </span>
          {editable ? (
            <div className="relative nodrag">
              <select value={mode} onChange={(e) => onUpdate?.(id, { mode: e.target.value })} className="appearance-none bg-transparent pe-5 outline-none cursor-pointer">
                <option value="manual" className="bg-ink-800">Manual</option>
                <option value="schedule" className="bg-ink-800">Schedule</option>
                <option value="event" className="bg-ink-800">Event</option>
                <option value="webhook" className="bg-ink-800">Webhook</option>
              </select>
              <ChevronDown className="size-3 absolute right-0 top-1/2 -translate-y-1/2 text-ink-400 pointer-events-none" />
            </div>
          ) : (
            <span className="capitalize">{mode}</span>
          )}
        </div>
        <div className="h-px bg-edge/[0.05] my-2.5" />
        {mode === 'schedule' ? (
          <div className="space-y-2 text-[12px]">
            <div className="flex items-center gap-1.5 flex-wrap text-ink-300">
              <span className={chip}>{describeSchedule(sch)}</span>
              {d.enabled === false && <span className={chip + ' !text-warn'}>paused</span>}
            </div>
            <div className="flex justify-between text-ink-400">
              <span>Next run</span>
              <span className="text-ink-200">{nextRunPreview(sch)}</span>
            </div>
          </div>
        ) : mode === 'event' ? (
          <div className="text-[12px] text-ink-300">
            {describeEvent(d.event)}
            {d.enabled === false && <span className="text-warn"> · paused</span>}
          </div>
        ) : mode === 'webhook' ? (
          <div className="text-[12px] text-ink-300">POST to the workflow's webhook URL to start a run. The body becomes the input.</div>
        ) : (
          <div className="text-[12px] text-ink-300 line-clamp-3">{d.input ? d.input : 'Runs when you press Run. Set a default input in the inspector.'}</div>
        )}
      </Inner>
      <StatusBar st={st} done="Started" idle={editable ? <><Play className="size-3.5" /> Run</> : 'Ready'} onIdleClick={editable ? onRun : undefined} />
    </Shell>
  );
});

// ---------------------------------------------------------------- Agent

export const AgentNode = memo(function AgentNode({ id, data, selected }: NodeProps) {
  const d = data as any;
  const st = useNodeRun(id);
  const { editable, onUpdate } = useCanvas();
  const providers = useApp((s) => s.providers);
  const skills = useApp((s) => s.skills);
  const workers: any[] = d.workers || [];
  const ml = modelLabel(providers, d.providerId, d.model);
  const runningModel = st?.model;
  return (
    <Shell id={id} type="agent" title={d.label} selected={selected} width={310}>
      <Inner>
        <div className="text-[12.5px] leading-[1.5] text-ink-50 line-clamp-4 min-h-[38px] whitespace-pre-wrap">
          {d.instruction ? String(d.instruction).replace(/\*\*|^#+ /gm, '') : <span className="text-ink-400">Describe what this agent should do…</span>}
        </div>
        <div className="flex items-center justify-between gap-2 mt-3 text-[12px]">
          <span className="inline-flex items-center gap-1.5 text-ink-100 min-w-0">
            <span className="size-3.5 rotate-45 rounded-[3px] shrink-0" style={{ background: 'linear-gradient(135deg,#ff8a7a,#e5484d)' }} />
            <span className="truncate font-medium">{d.agentName || 'Agent'}</span>
          </span>
          {editable ? (
            <span className="nodrag min-w-0">
              <ModelPicker compact providerId={d.providerId} model={d.model} onChange={(providerId, model) => onUpdate?.(id, { providerId, model, modelLocked: model ? true : undefined })} />
            </span>
          ) : (
            <span className="inline-flex items-center gap-1.5 text-ink-200 min-w-0">
              <ProviderGlyph color={ml.color} logo={ml.logo} />
              <span className="truncate max-w-[130px]">{runningModel || ml.text}</span>
            </span>
          )}
        </div>
      </Inner>

      {(workers.length > 0 || d.tools?.length > 0 || d.skills?.length > 0 || d.agents?.length > 0) && (
        <div className="mt-2 px-1 space-y-1">
          {workers.length > 0 && (
            <div className="flex items-center gap-1.5 text-[10.5px] uppercase tracking-wider text-ink-400 px-1 pt-1">
              <Users className="size-3" /> {workers.length} worker{workers.length > 1 ? 's' : ''}
              {d.workerStrategy === 'sequential' ? ' · sequential' : ' · parallel'}
            </div>
          )}
          {workers.map((w) => {
            const ws = st?.workers[w.id] ?? (st?.workers ? Object.values(st.workers).find((x) => x.name === w.name) : undefined);
            const wml = modelLabel(providers, w.providerId || d.providerId, w.model || d.model);
            return (
              <div key={w.id} data-worker-id={w.id} className={clsx('flex items-center gap-2 rounded-lg bg-ink-750 border px-2.5 py-1.5 text-[11.5px] cursor-pointer hover:bg-ink-700', ws?.status === 'error' ? 'border-bad/30' : 'border-edge/[0.04]')}>
                <WorkerDot status={ws?.status} />
                <span className="text-ink-100 truncate">{w.name}</span>
                {ws?.status === 'error' && ws.error && <span className="text-bad text-[10px] truncate max-w-[120px]">{ws.error.split(':')[0]}</span>}
                <span className="ms-auto text-ink-400 truncate max-w-[110px] font-mono text-[10px]">{ws?.model || (w.providerId ? wml.text : 'inherits')}</span>
              </div>
            );
          })}
          {(d.tools?.length > 0 || !!st?.tools.some((x) => x.name === 'run_script')) && (
            <div className="flex flex-wrap gap-1 pt-1">
              {[...(d.tools || []), ...(st?.tools.some((x) => x.name === 'run_script') ? ['run_script'] : [])].map((t: string) => {
                const TI = toolIcon(t);
                const wild = t.endsWith('__*') ? t.slice(0, -1) : null;
                const used = st?.tools.filter((x) => (wild ? x.name.startsWith(wild) : x.name === t));
                return (
                  <span key={t} className={clsx('inline-flex items-center gap-1 rounded-md px-1.5 py-0.5 text-[10.5px] border', used?.length ? 'border-cyan-400/30 text-cyan-200 bg-cyan-400/10' : 'border-edge/[0.06] text-ink-300 bg-edge/[0.02]')}>
                    <TI className="size-3" />
                    {toolChipLabel(t)}
                    {used?.length ? <span className="text-ink-400">×{used.length}</span> : null}
                  </span>
                );
              })}
            </div>
          )}
          {d.skills?.length > 0 && (
            <div className="flex flex-wrap gap-1 pt-1">
              {d.skills.map((k: string) => {
                // A whole category, as a reference: what it resolves to is whatever the library holds
                // when the step runs, so the chip says the category and counts today's skills in it.
                if (isCategoryRef(k)) {
                  const cat = categoryOf(k);
                  const n = skills.filter((x) => (x.category || '').trim().toLowerCase() === cat.toLowerCase()).length;
                  return (
                    <span key={k} title={`Every skill filed under ${cat} — ${n} today, and any added later`} className="inline-flex items-center gap-1 rounded-md border border-acc-400/35 bg-acc-400/10 px-1.5 py-0.5 text-[10.5px] text-acc-200">
                      <Sparkles className="size-2.5" /> {cat} · {n}
                    </span>
                  );
                }
                const sk = skills.find((x) => x.name === k);
                const c = sk?.color || '#45b4ff';
                return (
                  <span key={k} title={sk?.description} className="inline-flex items-center gap-1 rounded-md px-1.5 py-0.5 text-[10.5px] font-mono border" style={{ borderColor: c + '44', color: c, background: c + '12' }}>
                    <Sparkles className="size-2.5" /> /{k}
                  </span>
                );
              })}
            </div>
          )}
          {/*
            * The reviewed playbooks this step follows.
            *
            * They were always being attached — the planner picks four or six per step — and the node drew
            * none of them, so the library looked unused when it was only invisible. Six names of this
            * length would swamp a 310px node, so the node shows five and counts the rest; the inspector
            * and the details panel list them all.
            */}
          {d.agents?.length > 0 && (
            <div className="flex flex-wrap gap-1 pt-1">
              {d.agents.slice(0, 5).map((a: string) => (
                <span key={a} title="Reviewed playbook — its methodology and its rules of proof reach this step in full" className="inline-flex items-center gap-1 rounded-md border border-violet-400/30 bg-violet-400/10 px-1.5 py-0.5 font-mono text-[10.5px] text-violet-200">
                  <BookOpen className="size-2.5" /> {a}
                </span>
              ))}
              {d.agents.length > 5 && (
                <span title={d.agents.slice(5).join(', ')} className="inline-flex items-center rounded-md border border-violet-400/20 px-1.5 py-0.5 font-mono text-[10.5px] text-violet-300/80">
                  +{d.agents.length - 5}
                </span>
              )}
            </div>
          )}
        </div>
      )}
      {(st?.deep || d.deep) && (
        <div className="mt-2 rounded-lg bg-cyan-400/10 px-2.5 py-1.5 text-[11px] text-cyan-200">
          {st?.deep ? `Deep work · round ${st.deep.round} of ${st.deep.rounds} · ${st.deep.findings.filter((f) => f.status === 'confirmed').length} confirmed` : 'Deep work'}
        </div>
      )}
      {st?.resumed && !st.kept && (
        <div className="mt-2 rounded-lg bg-cyan-400/10 px-2.5 py-1.5 text-[11px] text-cyan-200">
          Resumed · {st.resumed.completed} prior calls done · {st.resumed.reused} repeats skipped
        </div>
      )}
      <ResultBox st={st} placeholder="Waiting for upstream…" />
      <StatusBar st={st} />
    </Shell>
  );
});

function WorkerDot({ status }: { status?: string }) {
  if (status === 'running') return <Loader2 className="size-3 text-acc-300 animate-spin shrink-0" />;
  if (status === 'done') return <Check className="size-3 text-ok shrink-0" />;
  if (status === 'error') return <X className="size-3 text-bad shrink-0" />;
  return <span className="size-1.5 rounded-full bg-ink-500 shrink-0 mx-[3px]" />;
}

// ---------------------------------------------------------------- Tool

export const ToolNode = memo(function ToolNode({ id, data, selected }: NodeProps) {
  const d = data as any;
  const st = useNodeRun(id);
  const tools = useApp((s) => s.tools);
  const info = tools.find((t) => t.name === d.tool);
  const TI = TOOL_ICONS[d.tool] || Wrench;
  // The latest call is the step's result; earlier ones are attempts an auto-fix or repair replaced.
  const calls = (st?.tools || []).filter((t: any) => !t.workerId && !t.parentId);
  const trace = calls[calls.length - 1];
  const fixed = st?.status === 'done' && calls.slice(0, -1).some((t) => t.error);
  return (
    <Shell id={id} type="tool" title={d.label} selected={selected} width={260}>
      <Inner>
        <div className="flex items-center gap-2 text-[13px] font-medium text-ink-50">
          <span className="size-6 rounded-md bg-cyan-400/10 grid place-items-center">
            <TI className="size-3.5 text-cyan-300" />
          </span>
          {info?.label || d.tool}
        </div>
        <div className="mt-2 space-y-1">
          {Object.entries(d.params || {})
            .slice(0, 4)
            .map(([k, v]) => (
              <div key={k} className="flex gap-2 text-[11.5px]">
                <span className="text-ink-400 shrink-0">{k}</span>
                <span className="font-mono text-ink-200 truncate">{typeof v === 'string' ? v : JSON.stringify(v)}</span>
              </div>
            ))}
        </div>
      </Inner>
      {trace && (trace.result || trace.error) && (
        <Inner className="mt-2">
          <div className="flex items-center justify-between text-[11px] font-medium text-ink-300 mb-1">
            Result
            {fixed && <span className="text-[10px] font-normal text-ok" title="An earlier attempt failed; NeuroSploit fixed it and ran the step again. Details are in the run log.">fixed automatically</span>}
          </div>
          <pre className={clsx('nowheel text-[10.5px] font-mono leading-snug whitespace-pre-wrap break-all max-h-[84px] overflow-hidden', trace.error ? 'text-bad' : 'text-ink-200')}>
            {(trace.error || trace.result || '').slice(0, 600)}
          </pre>
        </Inner>
      )}
      <StatusBar st={st} />
    </Shell>
  );
});

// ---------------------------------------------------------------- Condition

export const ConditionNode = memo(function ConditionNode({ id, data, selected }: NodeProps) {
  const d = data as any;
  const st = useNodeRun(id);
  return (
    <Shell
      id={id}
      type="condition"
      title={d.label}
      selected={selected}
      width={260}
      sourceHandles={[
        { id: 'true', label: '✓', color: '#5ee08f', top: '44%' },
        { id: 'false', label: '✕', color: '#ff6b6b', top: '74%' },
      ]}
    >
      <Inner>
        <div className="text-[10.5px] uppercase tracking-wider text-pink-300/80 mb-1">{d.mode === 'llm' ? 'LLM judge' : d.mode}</div>
        <div className="text-[12.5px] text-ink-50 line-clamp-3">{d.value}</div>
      </Inner>
      {st?.branch && (
        <div className={clsx('mt-2 text-center text-[11.5px] font-medium', st.branch === 'true' ? 'text-ok' : 'text-bad')}>→ {st.branch === 'true' ? 'True branch' : 'False branch'}</div>
      )}
      <StatusBar st={st} />
    </Shell>
  );
});

// ---------------------------------------------------------------- Approval

export const ApprovalNode = memo(function ApprovalNode({ id, data, selected }: NodeProps) {
  const d = data as any;
  const st = useNodeRun(id);
  const { onApprove } = useCanvas();
  return (
    <Shell
      id={id}
      type="approval"
      title={d.label !== 'Approval' ? d.label : undefined}
      selected={selected}
      width={250}
      sourceHandles={[
        { id: 'approved', label: '✓', color: '#5ee08f', top: '50%' },
        { id: 'rejected', label: '✕', color: '#ff6b6b', top: '80%' },
      ]}
    >
      <Inner>
        <div className="text-[12.5px] text-ink-50">{st?.question || d.question}</div>
      </Inner>
      {st?.status === 'waiting' && onApprove && !!st.choices?.length && (
        <div className="mt-2 flex flex-col gap-1 nodrag">
          {st.choices.map((c) => (
            <button key={c} onClick={() => onApprove(id, true, c)} className="min-h-7 rounded-lg border border-edge/[0.08] bg-edge/[0.04] px-2 py-1 text-start text-[11.5px] text-ink-100 hover:bg-acc-400/15">
              {c}
            </button>
          ))}
        </div>
      )}
      {st?.reply && <div className="mt-1.5 text-[11px] text-ink-300 line-clamp-2" title={st.reply}>↳ {st.reply}</div>}
      {st?.status === 'waiting' && onApprove ? (
        <div className="mt-2 grid grid-cols-2 gap-1.5 nodrag">
          <button onClick={() => onApprove(id, false)} className="h-8 rounded-xl bg-bad/10 text-bad text-[12.5px] font-medium hover:bg-bad/20 inline-flex items-center justify-center gap-1">
            <X className="size-3.5" /> Reject
          </button>
          <button onClick={() => onApprove(id, true)} className="h-8 rounded-xl bg-ok/15 text-ok text-[12.5px] font-medium hover:bg-ok/25 inline-flex items-center justify-center gap-1">
            <Check className="size-3.5" /> Approve
          </button>
        </div>
      ) : (
        <StatusBar st={st} done={st?.branch === 'rejected' ? 'Rejected' : 'Approved'} />
      )}
    </Shell>
  );
});

// ---------------------------------------------------------------- Output

export const OutputNode = memo(function OutputNode({ id, data, selected }: NodeProps) {
  const d = data as any;
  const st = useNodeRun(id);
  const { onOpenNode, onRun, editable } = useCanvas();
  const OI = OUTPUT_ICONS[d.kind] || OUTPUT_ICONS.notification;
  return (
    <Shell id={id} type="output" title={d.label !== 'Output' ? d.label : undefined} selected={selected} width={260} handles="target">
      <Inner>
        <div className="flex items-center gap-2 text-[13px] font-medium text-ink-50">
          <span className="size-6 rounded-md bg-ok/10 grid place-items-center">
            <OI className="size-3.5 text-ok" />
          </span>
          <span className="capitalize">{d.kind || 'notification'}</span>
        </div>
        <div className="h-px bg-edge/[0.05] my-2.5" />
        <div className="flex justify-between gap-3 text-[12px]">
          <span className="text-ink-400">Title</span>
          <span className="text-ink-100 truncate">{d.title}</span>
        </div>
      </Inner>
      {st?.status === 'done' ? (
        <button onClick={() => onOpenNode?.(id)} className="nodrag mt-2 w-full h-8 rounded-xl bg-ok/10 text-ok text-[12.5px] font-medium hover:bg-ok/20 inline-flex items-center justify-center gap-1.5">
          <Check className="size-3.5" /> {d.kind === 'preview' ? 'Open preview' : 'View result'}
        </button>
      ) : (
        <StatusBar st={st} idle={<>Run <Play className="size-3" /></>} onIdleClick={editable ? onRun : undefined} />
      )}
    </Shell>
  );
});

export const nodeTypes = {
  trigger: TriggerNode,
  agent: AgentNode,
  tool: ToolNode,
  condition: ConditionNode,
  approval: ApprovalNode,
  output: OutputNode,
};
