import type { EventTrigger } from '@shared/event-trigger.ts';
import { EventEditor } from '@/components/EventEditor';
import clsx from 'clsx';
import { ArrowLeft, CalendarClock, ChevronRight, ExternalLink, FolderLock, MessageSquare, MonitorCog, Pencil, Play, Zap } from 'lucide-react';
import { useEffect, useMemo, useState } from 'react';
import { useNavigate, useParams } from 'react-router-dom';
import type { Schedule } from '@shared/schedule.ts';
import { api } from '@/lib/api';
import { fmtClock, fmtDay, fmtDuration, fmtTokens } from '@/lib/format';
import type { Graph, RunState } from '@/lib/types';
import { fmtIn, fmtWhen, ScheduleEditor } from '@/components/ScheduleEditor';
import { Button, Markdown, Modal, Select, StatusBadge, Toggle, toast } from '@/components/ui';
import { ResultFiles } from '@/canvas/ResultFiles';
import { PermissionsDialog, type Access } from '@/components/PermissionsDialog';

interface RunRow { id: string; status: string; trigger: string; startedAt: number; finishedAt?: number; tokensIn: number; tokensOut: number; error?: string | null }
interface Detail {
  workflowId: string;
  name: string;
  description: string;
  schedule: Schedule;
  kind: 'schedule' | 'event';
  event: EventTrigger | null;
  error: string | null;
  pending: number;
  enabled: boolean;
  input: string;
  notify: 'always' | 'failures' | 'changes' | 'never';
  describe: string;
  nextRun: number | null;
  session: { id: string; title: string } | null;
  agents: number;
  access: Access;
  mode: 'auto' | 'manual';
  canFull: boolean;
  runs: RunRow[];
}

const dayFmt = { format: (t: number | Date) => fmtDay(typeof t === 'number' ? t : t.getTime()) };
const timeFmt = { format: (t: number | Date) => fmtClock(typeof t === 'number' ? t : t.getTime()) };
function when(ts: number) {
  const d = new Date(ts);
  const today = new Date();
  const yest = new Date(Date.now() - 86_400_000);
  const same = (a: Date, b: Date) => a.toDateString() === b.toDateString();
  const day = same(d, today) ? 'Today' : same(d, yest) ? 'Yesterday' : dayFmt.format(d);
  return `${day} at ${timeFmt.format(d)}`;
}

/** What a run ended with: its output steps, else the last step that answered. */
function finalOutput(graph: Graph, state: RunState): string {
  const outs = graph.nodes.filter((n) => n.type === 'output').map((n) => state.nodes[n.id]?.output).filter(Boolean) as string[];
  if (outs.length) return outs.join('\n\n---\n\n');
  const done = graph.nodes.map((n) => state.nodes[n.id]).filter((s) => s?.output && s.status === 'done');
  return (done.at(-1)?.output as string) || '';
}

function RunEntry({ row, open, onToggle }: { row: RunRow; open: boolean; onToggle: () => void }) {
  const nav = useNavigate();
  const [full, setFull] = useState<{ graph: Graph; state: RunState } | null>(null);
  useEffect(() => {
    if (open && !full) api.get<{ graph: Graph; state: RunState }>(`/runs/${row.id}`).then(setFull).catch((e) => toast(e.message, 'error'));
  }, [open]);
  const text = useMemo(() => (full ? finalOutput(full.graph, full.state) : ''), [full]);
  const live = ['running', 'waiting'].includes(row.status);
  return (
    <div className="border-b border-edge/[0.05]">
      <button onClick={onToggle} className="w-full flex items-center gap-3 py-3.5 text-start hover:bg-edge/[0.015] px-1 -mx-1 rounded-lg">
        <ChevronRight className={clsx('size-3.5 text-ink-500 transition-transform', open && 'rotate-90')} />
        <span className="text-[13.5px] text-ink-100">{when(row.startedAt)}</span>
        {!['schedule', 'event'].includes(row.trigger) && <span className="text-[12px] text-ink-500">· {row.trigger === 'manual' ? 'Run now' : row.trigger}</span>}
        <span className="flex-1" />
        {row.finishedAt && <span className="text-[11.5px] font-mono text-ink-500">{fmtDuration(row.finishedAt - row.startedAt)}</span>}
        {row.status === 'waiting' ? <span className="text-[12px] text-warn">Needs approval</span> : row.status !== 'completed' && <StatusBadge status={row.status} />}
        {row.status === 'completed' && <span className="size-1.5 rounded-full bg-ok" title="Completed" />}
      </button>
      {open && (
        <div className="pb-5 ps-7 space-y-3">
          {row.error && row.status !== 'completed' && <div className="text-[12.5px] text-bad bg-bad/[0.06] border border-bad/15 rounded-lg px-3 py-2">{row.error}</div>}
          {!full ? (
            <div className="text-[12.5px] text-ink-400">Loading…</div>
          ) : (
            <>
              <ResultFiles runId={row.id} text={text} live={live} fallbackToRun />
              {text ? (
                <div className="max-h-[520px] overflow-auto rounded-xl border border-edge/[0.06] bg-edge/[0.02] p-4">
                  <Markdown>{text}</Markdown>
                </div>
              ) : (
                <div className="text-[12.5px] text-ink-400">{live ? 'Still running…' : 'This run left no output.'}</div>
              )}
            </>
          )}
          <div className="flex items-center gap-3 text-[11.5px] text-ink-500">
            <span>↑ {fmtTokens(row.tokensIn)} ↓ {fmtTokens(row.tokensOut)}</span>
            <button onClick={() => nav(`/runs/${row.id}`)} className="inline-flex items-center gap-1 text-ink-300 hover:text-ink-50">
              Open the full run (steps, logs, files) <ExternalLink className="size-3" />
            </button>
          </div>
        </div>
      )}
    </div>
  );
}

export function ScheduleDetailPage() {
  const { id } = useParams();
  const nav = useNavigate();
  const [d, setD] = useState<Detail | null>(null);
  const [open, setOpen] = useState<string | null>(null);
  const [editing, setEditing] = useState(false);
  const [perm, setPerm] = useState(false);
  const load = () => api.get<Detail>(`/schedules/${id}`).then((x) => {
    setD(x);
    setOpen((o) => o ?? x.runs[0]?.id ?? null);
  }).catch(() => nav('/schedules'));
  useEffect(() => {
    load();
    const t = setInterval(load, 15_000);
    return () => clearInterval(t);
  }, [id]);
  if (!d) return <div className="p-10 text-[13px] text-ink-400">Loading…</div>;

  const patch = async (body: any) => {
    try {
      await api.patch(`/schedules/${d.workflowId}`, body);
      await load();
      return true;
    } catch (e: any) {
      toast(e.message, 'error');
      return false;
    }
  };
  const runNow = async () => {
    try {
      const r = await api.post<{ runId: string }>(`/schedules/${d.workflowId}/run`);
      toast('Started', 'ok');
      await load();
      setOpen(r.runId);
    } catch (e: any) {
      toast(e.message, 'error');
    }
  };
  const setMode = async (auto: boolean) => {
    await api.put(`/workflows/${d.workflowId}/mode`, { mode: auto ? 'auto' : 'manual' }).catch((e) => toast(e.message, 'error'));
    load();
  };
  const ok = d.runs.filter((r) => r.status === 'completed').length;

  return (
    <div className="h-full overflow-auto">
      <div className="max-w-[1180px] mx-auto px-8 py-8">
        <button onClick={() => nav('/schedules')} className="inline-flex items-center gap-1.5 text-[12.5px] text-ink-400 hover:text-ink-100 mb-5">
          <ArrowLeft className="size-3.5" /> Schedules
        </button>
        <div className="flex items-start gap-4 pb-6 border-b border-edge/[0.06]">
          <span className={clsx('size-12 rounded-xl grid place-items-center shrink-0', d.enabled && d.nextRun ? 'bg-acc-400/12 text-acc-300' : 'bg-edge/[0.04] text-ink-400')}>
            <CalendarClock className="size-5" />
          </span>
          <div className="min-w-0 flex-1">
            <h1 className="text-[22px] font-semibold text-ink-50 leading-tight">{d.name}</h1>
            <div className="text-[13px] text-ink-400 mt-1">
              {!d.enabled ? 'Paused' : d.nextRun ? <>{d.kind === 'event' ? 'Next check' : 'Next run'}: {fmtWhen(d.nextRun)} · {fmtIn(d.nextRun)}</> : 'No future run'}
            </div>
          </div>
          <Button variant="primary" icon={<Play className="size-3.5" />} onClick={runNow}>Run now</Button>
          <label className="flex items-center gap-2 text-[12.5px] text-ink-300 self-center">
            {d.enabled ? 'Active' : 'Paused'}
            <Toggle checked={d.enabled} onChange={(v) => patch({ enabled: v })} />
          </label>
        </div>

        <div className="grid grid-cols-[1fr_340px] gap-10 pt-6">
          <div>
            <div className="flex items-baseline gap-3 mb-1">
              <div className="text-[15px] font-medium text-ink-50">History</div>
              <div className="text-[12px] text-ink-500">{d.runs.length} run{d.runs.length === 1 ? '' : 's'} · {ok} completed</div>
            </div>
            {!d.runs.length ? (
              <div className="text-[13px] text-ink-400 py-6">{d.kind === 'event' ? 'No runs yet. One starts when something new appears, or click Run now.' : <>No runs yet. The first one is {d.nextRun ? fmtWhen(d.nextRun) : 'not scheduled'} — or click Run now.</>}</div>
            ) : (
              d.runs.map((r) => <RunEntry key={r.id} row={r} open={open === r.id} onToggle={() => setOpen(open === r.id ? null : r.id)} />)
            )}
          </div>

          <aside className="space-y-6 text-[13px]">
            <Side title="Instructions" action={<IconLink onClick={() => setEditing(true)} icon={<Pencil className="size-3" />}>Edit</IconLink>}>
              <div className="text-ink-300 whitespace-pre-wrap line-clamp-[8]">{d.input || d.description || 'Starts with no input.'}</div>
            </Side>
            <Side title="Recurrence" action={<IconLink onClick={() => setEditing(true)} icon={<Pencil className="size-3" />}>Edit</IconLink>}>
              <div className="text-ink-100">{d.describe}</div>
              {d.error && <div className="text-[12px] text-warn mt-1">{d.error}</div>}
              {d.pending > 0 && <div className="text-[12px] text-ink-400 mt-1">{d.pending} new item(s) waiting for the next run</div>}
            </Side>
            <Side title="Approvals">
              <label className="flex items-start gap-2.5 cursor-pointer">
                <Zap className={clsx('size-4 mt-0.5', d.mode === 'auto' ? 'text-amber-300' : 'text-ink-500')} />
                <span className="flex-1">
                  <span className="block text-ink-100">{d.mode === 'auto' ? 'Automatic' : 'Ask me'}</span>
                  <span className="block text-[12px] text-ink-400">{d.mode === 'auto' ? 'Approval steps approve themselves.' : 'Runs wait at approval steps until you decide.'}</span>
                </span>
                <Toggle checked={d.mode === 'auto'} onChange={setMode} />
              </label>
            </Side>
            <Side title="Permissions" action={<IconLink onClick={() => setPerm(true)}>Change</IconLink>}>
              <div className="flex items-start gap-2.5">
                {d.access === 'full' ? <MonitorCog className="size-4 mt-0.5 text-red-300" /> : <FolderLock className="size-4 mt-0.5 text-acc-300" />}
                <span>
                  <span className="block text-ink-100">{d.access === 'full' ? 'Whole machine' : 'Project'}</span>
                  <span className="block text-[12px] text-ink-400">{d.access === 'full' ? 'Agents run commands anywhere on this machine.' : 'Agents stay sandboxed in the project.'}</span>
                </span>
              </div>
            </Side>
            <Side title="Notifications">
              <Select value={d.notify} onChange={(v) => patch({ notify: v })} options={[
                { value: 'changes', label: 'When the result changes' },
                { value: 'always', label: 'After every run' },
                { value: 'failures', label: 'Only when it fails' },
                { value: 'never', label: 'Never' },
              ]} />
              <div className="text-[11.5px] text-ink-500 mt-1.5">Sent to the channels in Settings → Notifications.</div>
            </Side>
            <div className="flex flex-col gap-1.5 pt-2 border-t border-edge/[0.06]">
              {d.session && <IconLink onClick={() => nav(`/chat/${d.session!.id}`)} icon={<MessageSquare className="size-3.5" />}>Open the chat that made it</IconLink>}
              <IconLink onClick={() => nav(`/workflows/${d.workflowId}`)} icon={<ExternalLink className="size-3.5" />}>Open in editor ({d.agents} agent{d.agents === 1 ? '' : 's'})</IconLink>
            </div>
          </aside>
        </div>
      </div>

      <EditModal open={editing} d={d} onClose={() => setEditing(false)} onSave={async (b) => (await patch(b)) && setEditing(false)} />
      <PermissionsDialog
        open={perm}
        current={d.access}
        canFull={d.canFull}
        onClose={() => setPerm(false)}
        onSave={async (a) => {
          await api.put(`/workflows/${d.workflowId}/access`, { access: a });
          await load();
        }}
      />
    </div>
  );
}

function Side({ title, action, children }: { title: string; action?: React.ReactNode; children: React.ReactNode }) {
  return (
    <div>
      <div className="flex items-center justify-between mb-2">
        <div className="text-[11px] uppercase tracking-[0.12em] text-ink-500">{title}</div>
        {action}
      </div>
      {children}
    </div>
  );
}

function IconLink({ onClick, icon, children }: { onClick: () => void; icon?: React.ReactNode; children: React.ReactNode }) {
  return (
    <button onClick={onClick} className="inline-flex items-center gap-1.5 text-[12px] text-ink-400 hover:text-ink-50">
      {icon} {children}
    </button>
  );
}

function EditModal({ open, d, onClose, onSave }: { open: boolean; d: Detail; onClose: () => void; onSave: (b: { schedule?: Schedule; event?: EventTrigger; input: string }) => void }) {
  const [event, setEvent] = useState<EventTrigger>(d.event || { source: 'web' });
  const [schedule, setSchedule] = useState<Schedule>(d.schedule);
  const [input, setInput] = useState(d.input);
  useEffect(() => {
    if (open) {
      setSchedule(d.schedule);
      setEvent(d.event || { source: 'web' });
      setInput(d.input);
    }
  }, [open]);
  return (
    <Modal
      open={open}
      onClose={onClose}
      title={d.kind === 'event' ? 'Edit what it watches' : 'Edit schedule'}
      width={600}
      footer={<div className="flex justify-end gap-2"><Button variant="ghost" onClick={onClose}>Cancel</Button><Button variant="primary" onClick={() => onSave({ ...(d.kind === 'event' ? { event } : { schedule }), input })}>Save</Button></div>}
    >
      <div className="space-y-4">
        {d.kind === 'event' ? <EventEditor value={event} onChange={setEvent} /> : <ScheduleEditor value={schedule} onChange={setSchedule} />}
        <div>
          <label className="label">Instructions (the input each run starts with)</label>
          <textarea className="field mt-1.5 !text-[12.5px]" rows={7} value={input} onChange={(e) => setInput(e.target.value)} />
        </div>
      </div>
    </Modal>
  );
}
