import type { EventTrigger } from '@shared/event-trigger.ts';
import { EventEditor } from '@/components/EventEditor';
import clsx from 'clsx';
import { motion } from 'motion/react';
import { CalendarClock, ExternalLink, Radar, History, MessageSquare, Pencil, Play, Plus, Trash2 } from 'lucide-react';
import { useEffect, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import type { Schedule } from '@shared/schedule.ts';
import { api } from '@/lib/api';
import { timeAgo } from '@/lib/format';
import { PageHeader } from '@/components/Shell';
import { fmtIn, fmtWhen, ScheduleEditor } from '@/components/ScheduleEditor';
import { Button, Modal, Segmented, Select, StatusBadge, Toggle, toast } from '@/components/ui';

interface ScheduleItem {
  workflowId: string;
  name: string;
  description: string;
  schedule: Schedule;
  kind: 'schedule' | 'event';
  event: EventTrigger | null;
  /** Why the last look failed, or what is holding runs back. */
  error: string | null;
  pending: number;
  enabled: boolean;
  input: string;
  notify: 'always' | 'failures' | 'changes' | 'never';
  describe: string;
  nextRun: number | null;
  lastRun: { id: string; status: string; startedAt: number; finishedAt?: number; trigger: string } | null;
  scheduledRuns: number;
  agents: number;
  session: { id: string; title: string } | null;
}

const EXAMPLES = [
  'Every weekday at 8:00, check example.com\'s TLS certificate and security headers and tell me what changed',
  'Every Monday at 9:00, research what Tines, n8n and Zapier shipped last week and write a 5-point brief',
  'When a new issue is opened in github.com/owner/repo, find the likely cause in the code and draft a reply',
  'Each time a PDF lands in ~/Invoices, add its supplier, date and total to invoices.csv',
];

export function SchedulesPage() {
  const nav = useNavigate();
  const [items, setItems] = useState<ScheduleItem[] | null>(null);
  const [editing, setEditing] = useState<string | null>(null);
  const [creating, setCreating] = useState(false);
  const [, tick] = useState(0);

  const load = () => api.get<ScheduleItem[]>('/schedules').then(setItems).catch((e) => toast(e.message, 'error'));
  useEffect(() => {
    load();
    const t = setInterval(() => {
      tick((n) => n + 1);
      load();
    }, 30_000);
    return () => clearInterval(t);
  }, []);

  const patch = async (id: string, body: Partial<Pick<ScheduleItem, 'enabled' | 'schedule' | 'event' | 'input' | 'notify'>>) => {
    try {
      const next = await api.patch<ScheduleItem>(`/schedules/${id}`, body);
      setItems((xs) => xs?.map((x) => (x.workflowId === id ? next : x)) ?? null);
      return next;
    } catch (e: any) {
      toast(e.message, 'error');
    }
  };
  const runNow = async (it: ScheduleItem) => {
    try {
      await api.post(`/schedules/${it.workflowId}/run`);
      toast(`Started ${it.name}`, 'ok');
      setTimeout(load, 800);
    } catch (e: any) {
      toast(e.message, 'error');
    }
  };
  const remove = async (it: ScheduleItem) => {
    try {
      await api.del(`/schedules/${it.workflowId}`);
      setItems((xs) => xs?.filter((x) => x.workflowId !== it.workflowId) ?? null);
      toast(`${it.name} is no longer scheduled`, 'ok');
    } catch (e: any) {
      toast(e.message, 'error');
    }
  };

  const active = items?.filter((i) => i.enabled && i.nextRun) || [];
  const upcoming = active[0];

  return (
    <div className="h-full overflow-auto">
      <div className="max-w-[1080px] mx-auto px-8 py-9">
        <PageHeader
          title="Schedules"
          sub="Workflows that run on their own — at a set time, on a repeating schedule, or when something they watch changes. Ask for one in the chat (“every Monday at 9…”, “when a new issue is opened…”) or set up any workflow here."
          actions={
            <Button variant="primary" icon={<Plus className="size-4" />} onClick={() => setCreating(true)}>
              Schedule a workflow
            </Button>
          }
        />

        {items && items.length > 0 && (
          <div className="grid grid-cols-3 gap-3 mb-6">
            <Stat label="Active" value={String(active.length)} sub={`${items.length - active.length} paused or finished`} />
            <Stat label="Next up" value={upcoming ? fmtIn(upcoming.nextRun) : '—'} sub={upcoming ? `${upcoming.name} · ${fmtWhen(upcoming.nextRun)}` : 'Nothing scheduled'} />
            <Stat label="Scheduled runs so far" value={String(items.reduce((s, i) => s + i.scheduledRuns, 0))} sub={`Times are ${Intl.DateTimeFormat().resolvedOptions().timeZone} on this machine`} />
          </div>
        )}

        {items === null ? (
          <div className="text-[13px] text-ink-400">Loading…</div>
        ) : !items.length ? (
          <div className="panel p-10 text-center">
            <div className="size-12 rounded-2xl bg-lav-400/10 grid place-items-center mx-auto mb-4">
              <CalendarClock className="size-5 text-lav-300" />
            </div>
            <div className="text-[15px] text-ink-50 font-medium">Nothing scheduled yet</div>
            <div className="text-[13px] text-ink-300 mt-1.5 max-w-[500px] mx-auto">
              Describe the task and when it should happen in the chat, and NeuroSploit builds the workflow and arms the schedule. For example:
            </div>
            <div className="mt-4 space-y-1.5 max-w-[560px] mx-auto">
              {EXAMPLES.map((e) => (
                <button key={e} onClick={() => nav('/chat', { state: { prompt: e } })} className="w-full text-left rounded-lg border border-white/[0.06] bg-white/[0.02] hover:bg-white/[0.05] px-3 py-2 text-[12.5px] text-ink-200 transition">
                  {e}
                </button>
              ))}
            </div>
            <div className="mt-5">
              <Button onClick={() => setCreating(true)} icon={<Plus className="size-3.5" />}>
                Schedule an existing workflow
              </Button>
            </div>
          </div>
        ) : (
          <div className="space-y-2.5">
            {items.map((it, i) => (
              <motion.div
                key={it.workflowId}
                initial={{ opacity: 0, y: 6 }}
                animate={{ opacity: 1, y: 0 }}
                transition={{ delay: i * 0.03 }}
                className={clsx('rounded-2xl border bg-ink-850 transition', it.enabled ? 'border-white/[0.07]' : 'border-white/[0.04] opacity-75')}
              >
                <div className="flex items-center gap-4 p-4">
                  <span className={clsx('size-10 rounded-xl grid place-items-center shrink-0', it.enabled && it.nextRun ? 'bg-lav-400/12 text-lav-300' : 'bg-white/[0.04] text-ink-400')}>
                    {it.kind === 'event' ? <Radar className="size-[18px]" /> : <CalendarClock className="size-[18px]" />}
                  </span>
                  <div className="min-w-0 flex-1">
                    <div className="flex items-center gap-2">
                      <button onClick={() => nav(`/schedules/${it.workflowId}`)} className="text-[14px] font-medium text-ink-50 truncate hover:underline underline-offset-2">{it.name}</button>
                      <span className="text-[11px] text-ink-400 shrink-0">{it.agents} agent{it.agents === 1 ? '' : 's'}</span>
                    </div>
                    <div className="text-[12.5px] text-ink-300 mt-0.5">{it.describe}</div>
                    {it.error && <div className="text-[12px] text-warn mt-0.5">{it.error}</div>}
                  </div>
                  <div className="w-[190px] shrink-0 text-right">
                    <div className="text-[10.5px] uppercase tracking-wider text-ink-500">{it.kind === 'event' ? 'Next check' : 'Next run'}</div>
                    {!it.enabled ? (
                      <div className="text-[12.5px] text-warn">Paused</div>
                    ) : it.nextRun ? (
                      <div className="text-[12.5px] text-ink-100">
                        {fmtWhen(it.nextRun)} <span className="text-ink-400">· {fmtIn(it.nextRun)}</span>
                      </div>
                    ) : (
                      <div className="text-[12.5px] text-ink-400">Finished</div>
                    )}
                  </div>
                  <div className="w-[150px] shrink-0 text-right">
                    <div className="text-[10.5px] uppercase tracking-wider text-ink-500">Last run</div>
                    {it.lastRun ? (
                      <button onClick={() => nav(`/schedules/${it.workflowId}`)} className="inline-flex items-center gap-1.5 text-[12px] text-ink-300 hover:text-ink-100">
                        <StatusBadge status={it.lastRun.status as any} /> {timeAgo(it.lastRun.startedAt)}
                      </button>
                    ) : (
                      <div className="text-[12.5px] text-ink-500">Not yet</div>
                    )}
                  </div>
                  <Toggle checked={it.enabled} onChange={(v) => patch(it.workflowId, { enabled: v }).then((n) => n && toast(v ? `Resumed · ${n.nextRun ? fmtIn(n.nextRun) : 'no future run'}` : 'Paused', 'ok'))} />
                </div>

                <div className="flex items-center gap-1 px-4 pb-3 -mt-1">
                  <Button size="sm" variant="secondary" icon={<Play className="size-3" />} onClick={() => runNow(it)}>
                    Run now
                  </Button>
                  <Button size="sm" variant="ghost" icon={<History className="size-3" />} onClick={() => nav(`/schedules/${it.workflowId}`)}>
                    History & outputs{it.scheduledRuns ? ` (${it.scheduledRuns})` : ''}
                  </Button>
                  <Button size="sm" variant="ghost" icon={<Pencil className="size-3" />} onClick={() => setEditing(editing === it.workflowId ? null : it.workflowId)}>
                    {it.kind === 'event' ? 'Edit what it watches' : 'Edit schedule'}
                  </Button>
                  {it.session && (
                    <Button size="sm" variant="ghost" icon={<MessageSquare className="size-3" />} onClick={() => nav(`/chat/${it.session!.id}`)}>
                      Open chat
                    </Button>
                  )}
                  <Button size="sm" variant="ghost" icon={<ExternalLink className="size-3" />} onClick={() => nav(`/workflows/${it.workflowId}`)}>
                    Open in editor
                  </Button>
                  <RemoveButton onConfirm={() => remove(it)} />
                </div>

                {editing === it.workflowId && <EditPanel item={it} onSave={async (b) => (await patch(it.workflowId, b)) && setEditing(null)} onCancel={() => setEditing(null)} />}
              </motion.div>
            ))}
          </div>
        )}
      </div>
      <CreateModal open={creating} onClose={() => setCreating(false)} onCreated={() => (setCreating(false), load())} />
    </div>
  );
}

function Stat({ label, value, sub }: { label: string; value: string; sub: string }) {
  return (
    <div className="rounded-2xl border border-white/[0.06] bg-ink-850 p-4">
      <div className="text-[10.5px] uppercase tracking-wider text-ink-500">{label}</div>
      <div className="text-[20px] font-semibold text-ink-50 mt-1">{value}</div>
      <div className="text-[11.5px] text-ink-400 mt-0.5 truncate">{sub}</div>
    </div>
  );
}

function RemoveButton({ onConfirm }: { onConfirm: () => void }) {
  const [sure, setSure] = useState(false);
  return sure ? (
    <button onClick={onConfirm} onMouseLeave={() => setSure(false)} className="ml-auto h-7 px-2.5 rounded-md text-[11.5px] text-bad bg-bad/10">
      Stop scheduling it?
    </button>
  ) : (
    <button onClick={() => setSure(true)} title="Remove the schedule (the workflow stays)" className="ml-auto size-7 grid place-items-center rounded-md text-ink-400 hover:text-bad hover:bg-bad/10">
      <Trash2 className="size-3.5" />
    </button>
  );
}

const NOTIFY = [
  { value: 'changes', label: 'When the result changes or fails' },
  { value: 'failures', label: 'Only when it fails' },
  { value: 'always', label: 'After every run' },
  { value: 'never', label: 'Never' },
];

function EditPanel({ item, onSave, onCancel }: { item: ScheduleItem; onSave: (b: { schedule?: Schedule; event?: EventTrigger; input: string; notify: ScheduleItem['notify'] }) => void; onCancel: () => void }) {
  const [schedule, setSchedule] = useState<Schedule>(item.schedule);
  const [event, setEvent] = useState<EventTrigger>(item.event || { source: 'web' });
  const [input, setInput] = useState(item.input);
  const [notify, setNotify] = useState<ScheduleItem['notify']>(item.notify || 'changes');
  return (
    <div className="border-t border-white/[0.06] p-4 grid grid-cols-2 gap-5">
      <div>
        <div className="label mb-1.5">{item.kind === 'event' ? 'Watch' : 'When'}</div>
        {item.kind === 'event' ? <EventEditor value={event} onChange={setEvent} /> : <ScheduleEditor value={schedule} onChange={setSchedule} />}
        <div className="label mt-4 mb-1.5">Notify me</div>
        <Select value={notify} onChange={(v) => setNotify(v as ScheduleItem['notify'])} options={NOTIFY} />
        <div className="text-[11px] text-ink-500 mt-1">Channels are set up in Settings → Notifications.</div>
      </div>
      <div className="flex flex-col">
        <div className="label mb-1.5">Input for each run</div>
        <textarea rows={4} className="field flex-1" value={input} onChange={(e) => setInput(e.target.value)} placeholder="What each run should work on (available to every step as {{input}})" />
        <div className="flex justify-end gap-1.5 mt-3">
          <Button size="sm" variant="ghost" onClick={onCancel}>
            Cancel
          </Button>
          <Button size="sm" variant="accent" onClick={() => onSave({ ...(item.kind === 'event' ? { event } : { schedule }), input, notify })}>
            Save
          </Button>
        </div>
      </div>
    </div>
  );
}

function CreateModal({ open, onClose, onCreated }: { open: boolean; onClose: () => void; onCreated: () => void }) {
  const [workflows, setWorkflows] = useState<{ id: string; name: string; trigger?: { mode: string } | null }[]>([]);
  const [wid, setWid] = useState('');
  const [mode, setMode] = useState<'schedule' | 'event'>('schedule');
  const [event, setEvent] = useState<EventTrigger>({ source: 'web' });
  const [schedule, setSchedule] = useState<Schedule>({ every: 'weekdays', time: '09:00' });
  const [input, setInput] = useState('');
  useEffect(() => {
    if (!open) return;
    api.get<any[]>('/workflows').then((ws) => {
      const list = ws.filter((w) => !['schedule', 'event'].includes(w.trigger?.mode));
      setWorkflows(list);
      setWid((cur) => cur || list[0]?.id || '');
    });
  }, [open]);
  const save = async () => {
    if (!wid) return;
    try {
      await api.patch(`/schedules/${wid}`, { enabled: true, ...(mode === 'event' ? { event } : { schedule }), input });
      toast(mode === 'event' ? 'Watching' : 'Scheduled', 'ok');
      onCreated();
    } catch (e: any) {
      toast(e.message, 'error');
    }
  };
  return (
    <Modal
      open={open}
      onClose={onClose}
      title="Schedule a workflow"
      width={520}
      footer={
        <>
          <Button variant="ghost" onClick={onClose}>
            Cancel
          </Button>
          <Button variant="accent" disabled={!wid} onClick={save} icon={<CalendarClock className="size-3.5" />}>
            Schedule
          </Button>
        </>
      }
    >
      {workflows.length ? (
        <div className="space-y-4">
          <div>
            <div className="label mb-1.5">Workflow</div>
            <Select value={wid} onChange={setWid} options={workflows.map((w) => ({ value: w.id, label: w.name }))} />
          </div>
          <div>
            <div className="label mb-1.5">Start it</div>
            <Segmented className="mb-3" value={mode} onChange={setMode} options={[{ value: 'schedule', label: 'On a schedule' }, { value: 'event', label: 'When something is new' }]} />
            {mode === 'event' ? <EventEditor value={event} onChange={setEvent} /> : <ScheduleEditor value={schedule} onChange={setSchedule} />}
          </div>
          <div>
            <div className="label mb-1.5">Input for each run</div>
            <textarea rows={3} className="field" value={input} onChange={(e) => setInput(e.target.value)} placeholder="Optional — what each run should work on" />
          </div>
        </div>
      ) : (
        <div className="text-[13px] text-ink-300">Every workflow is already scheduled. Create one in the chat or the editor first.</div>
      )}
    </Modal>
  );
}
