import clsx from 'clsx';
import { ArrowLeft, CalendarClock, ExternalLink, History, MessageSquare, Trash2, Webhook, Zap } from 'lucide-react';
import { useCallback, useEffect, useState } from 'react';
import { useNavigate, useParams } from 'react-router-dom';
import { api } from '@/lib/api';
import { fmtDate, fmtDuration } from '@/lib/format';
import type { RunSummary } from '@/lib/types';
import { useRunStream } from '@/lib/useRunStream';
import { GraphView } from '@/canvas/GraphView';
import { RunHeader, RunPanel, type RunTab } from '@/components/RunPanel';
import { PageHeader } from '@/components/Shell';
import { Button, Empty, Segmented, StatusBadge, runStatus, toast } from '@/components/ui';

const TRIG: Record<string, any> = { manual: Zap, schedule: CalendarClock, webhook: Webhook, chat: MessageSquare };

export function RunsPage() {
  const nav = useNavigate();
  const [runs, setRuns] = useState<RunSummary[] | null>(null);
  const [filter, setFilter] = useState<'all' | 'running' | 'completed' | 'failed'>('all');
  const load = () => api.get<RunSummary[]>('/runs').then(setRuns);
  useEffect(() => {
    load();
    const t = setInterval(load, 5000);
    return () => clearInterval(t);
  }, []);
  const shown = (runs || []).filter((r) => filter === 'all' || (filter === 'running' ? ['running', 'waiting'].includes(r.status) : r.status === filter));
  return (
    <div className="h-full overflow-auto">
      <div className="max-w-[1180px] mx-auto px-8 py-9">
        <PageHeader
          title="Runs"
          sub="Every execution with its status, duration and token usage."
          actions={
            <Segmented
              value={filter}
              onChange={setFilter}
              options={[
                { value: 'all', label: 'All' },
                { value: 'running', label: 'Active' },
                { value: 'completed', label: 'Completed' },
                { value: 'failed', label: 'Failed' },
              ]}
            />
          }
        />
        <div className="panel overflow-hidden">
          {runs && !shown.length ? (
            <Empty icon={<History className="size-5" />} title="No runs here">
              Run a workflow from the editor, the chat, a schedule or a webhook.
            </Empty>
          ) : (
            <table className="w-full text-[12.5px]">
              <thead>
                <tr className="text-left text-ink-400 border-b border-white/[0.05]">
                  <th className="font-medium px-4 py-2.5">Status</th>
                  <th className="font-medium px-4 py-2.5">Workflow</th>
                  <th className="font-medium px-4 py-2.5">Trigger</th>
                  <th className="font-medium px-4 py-2.5 text-right">Input tok</th>
                  <th className="font-medium px-4 py-2.5 text-right">Output tok</th>
                  <th className="font-medium px-4 py-2.5 text-right">Duration</th>
                  <th className="font-medium px-4 py-2.5">Started</th>
                  <th />
                </tr>
              </thead>
              <tbody>
                {shown.map((r) => {
                  const TI = TRIG[r.trigger] || Zap;
                  return (
                    <tr key={r.id} onClick={() => nav(`/runs/${r.id}`)} className="group border-b border-white/[0.03] last:border-0 hover:bg-white/[0.02] cursor-pointer">
                      <td className="px-4 py-3">
                        <StatusBadge status={runStatus(r.status, r.error)} />
                      </td>
                      <td className="px-4 py-3">
                        <div className="text-ink-50 font-medium">{r.workflowName}</div>
                        <div className="text-[11px] text-ink-400 truncate max-w-[320px]">{r.input}</div>
                      </td>
                      <td className="px-4 py-3 text-ink-300">
                        <span className="inline-flex items-center gap-1.5 capitalize">
                          <TI className="size-3.5" />
                          {r.trigger}
                        </span>
                      </td>
                      <td className="px-4 py-3 text-right font-mono text-ink-200">{r.tokensIn.toLocaleString()}</td>
                      <td className="px-4 py-3 text-right font-mono text-ink-200">{r.tokensOut.toLocaleString()}</td>
                      <td className="px-4 py-3 text-right font-mono text-ink-300">{r.finishedAt ? fmtDuration(r.finishedAt - r.startedAt) : '…'}</td>
                      <td className="px-4 py-3 text-ink-300">{fmtDate(r.startedAt)}{r.startedBy && <span className="block text-[11px] text-ink-400">{r.startedBy}</span>}</td>
                      <td className="px-2">
                        {!['running', 'waiting'].includes(r.status) && (
                          <button
                            onClick={async (e) => {
                              e.stopPropagation();
                              await api.del(`/runs/${r.id}`);
                              load();
                            }}
                            className="opacity-0 group-hover:opacity-100 text-ink-400 hover:text-bad p-1"
                          >
                            <Trash2 className="size-3.5" />
                          </button>
                        )}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          )}
        </div>
      </div>
    </div>
  );
}

export function RunDetailPage() {
  const { id } = useParams();
  const nav = useNavigate();
  const live = useRunStream(id);
  const [tab, setTab] = useState<RunTab>(() => new URLSearchParams(window.location.search).get('tab') === 'code' ? 'code' : 'output');
  const [meta, setMeta] = useState<RunSummary | null>(null);
  useEffect(() => {
    api.get<RunSummary>(`/runs/${id}`).then(setMeta).catch(() => nav('/runs'));
  }, [id]);
  const approve = useCallback((nodeId: string, approved: boolean, reply?: string) => api.post(`/runs/${id}/approve`, { nodeId, approved, reply }).catch((e) => toast(e.message, 'error')), [id]);
  return (
    <div className="h-full flex flex-col">
      <div className="h-12 shrink-0 flex items-center gap-3 px-3 border-b border-white/[0.05]">
        <Button size="sm" variant="ghost" icon={<ArrowLeft className="size-3.5" />} onClick={() => nav('/runs')} />
        <div className="text-[14px] font-medium text-ink-50 truncate">{meta?.workflowName}</div>
        <div className="flex-1 min-w-0">{live.state && id && <RunHeader run={live.state} runId={id} />}</div>
        {meta?.workflowId && (
          <Button size="sm" variant="ghost" icon={<ExternalLink className="size-3.5" />} onClick={() => nav(`/workflows/${meta.workflowId}`)}>
            Workflow
          </Button>
        )}
      </div>
      <div className="flex-1 min-h-0 flex">
        <div className="flex-1 min-w-0 relative dots-bg">
          <GraphView graph={live.graph} run={live.state} runId={id} onApprove={approve} onOpenNode={() => setTab('preview')} onPreview={() => setTab('preview')} focusRunning={!!live.live} />
        </div>
        <div className={clsx('w-[46%] max-w-[760px] border-l border-white/[0.06] bg-ink-900')}>
          <RunPanel run={live.state} graph={live.graph} runId={id || null} tab={tab} onTab={setTab} onApprove={approve} />
        </div>
      </div>
    </div>
  );
}
