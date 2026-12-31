import clsx from 'clsx';
import { useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import { api } from '@/lib/api';
import { fmtWhen } from '@/components/ScheduleEditor';
import { Button, Segmented, toast } from '@/components/ui';

interface ActionRecord {
  id: string; runId: string; sessionId: string | null; workflow: string; step: string; tool: string; server: string | null;
  kind: 'change' | 'send' | 'pay' | 'delete'; args: Record<string, unknown>; decision: 'allowed' | 'approved' | 'auto' | 'declined' | 'blocked';
  outcome: 'running' | 'done' | 'failed' | 'unknown' | 'not_run'; detail: string; createdAt: number;
}
const KIND = { change: 'Changed', send: 'Sent', pay: 'Paid', delete: 'Deleted' };
const KIND_COLOR = { change: 'text-ink-200', send: 'text-lav-200', pay: 'text-warn', delete: 'text-bad' };
const DECISION = { allowed: 'allowed by your rules', approved: 'approved by you', auto: 'approved by auto mode', declined: 'you declined it', blocked: 'blocked by your rules' };
const OUTCOME = { running: 'Running', done: 'Done', failed: 'Failed', unknown: 'Unknown result', not_run: 'Did not run' };

/** Everything agents did outside NeuroSploit, newest first. */
export function ActivityPage() {
  const [kind, setKind] = useState<'all' | ActionRecord['kind']>('all');
  const [list, setList] = useState<ActionRecord[] | null>(null);
  const [more, setMore] = useState(false);
  const load = (before?: number) =>
    api.get<ActionRecord[]>(`/actions?${kind === 'all' ? '' : `kind=${kind}&`}${before ? `before=${before}` : ''}`)
      .then((r) => {
        setMore(r.length === 100);
        setList((l) => (before && l ? [...l, ...r] : r));
      })
      .catch((e) => toast(e.message, 'error'));
  useEffect(() => {
    setList(null);
    void load();
  }, [kind]);
  return (
    <div className="h-full overflow-auto">
      <div className="max-w-[920px] mx-auto px-8 py-8">
        <h1 className="text-[22px] font-semibold text-ink-50">Activity</h1>
        <p className="text-[13px] text-ink-400 mt-1 mb-5">What your agents did outside NeuroSploit, and what was stopped before it happened. Rules are in <Link to="/settings" className="text-lav-300 hover:underline">Settings → Actions</Link>.</p>
        <Segmented value={kind} onChange={(v) => setKind(v as any)} options={[{ value: 'all', label: 'All' }, { value: 'send', label: 'Sent' }, { value: 'change', label: 'Changed' }, { value: 'pay', label: 'Paid' }, { value: 'delete', label: 'Deleted' }]} />
        <div className="mt-5">
          {!list ? <div className="text-[13px] text-ink-400 py-10">Loading…</div> : !list.length ? (
            <div className="text-[13px] text-ink-400 py-10">Nothing here yet. Messages sent, records changed and requests made by agents will be listed as they happen.</div>
          ) : (
            <ul className="divide-y divide-white/[0.06] border-y border-white/[0.06]">
              {list.map((a) => (
                <li key={a.id}>
                  <details className="group">
                    <summary className="cursor-pointer list-none py-3 flex items-baseline gap-3 text-[13px]">
                      <span className={clsx('w-16 shrink-0', a.outcome === 'not_run' ? 'text-ink-500' : KIND_COLOR[a.kind])}>{a.outcome === 'not_run' ? 'Stopped' : KIND[a.kind]}</span>
                      <span className="min-w-0 flex-1">
                        <span className="text-ink-50">{a.server ? `${a.server} · ` : ''}<span className="font-mono text-[12px]">{a.tool}</span></span>
                        <span className="block text-[11.5px] text-ink-400 truncate">{a.step} in {a.workflow || 'a run'} · {DECISION[a.decision]}</span>
                      </span>
                      <span className={clsx('text-[11.5px] shrink-0', a.outcome === 'failed' ? 'text-bad' : a.outcome === 'unknown' ? 'text-warn' : 'text-ink-400')}>{OUTCOME[a.outcome]}</span>
                      <span className="text-[11.5px] text-ink-500 tabular-nums shrink-0 w-32 text-right">{fmtWhen(a.createdAt)}</span>
                    </summary>
                    <div className="pb-4 pl-[76px] space-y-2">
                      <pre className="text-[11.5px] font-mono text-ink-200 bg-ink-900 rounded-lg p-3 overflow-auto max-h-72 whitespace-pre-wrap break-words">{JSON.stringify(a.args, null, 2)}</pre>
                      {a.detail && <pre className="text-[11.5px] font-mono text-ink-400 whitespace-pre-wrap break-words max-h-48 overflow-auto">{a.detail}</pre>}
                      <Link to={`/runs/${a.runId}`} className="text-[12px] text-lav-300 hover:underline">Open the run</Link>
                    </div>
                  </details>
                </li>
              ))}
            </ul>
          )}
          {more && list && <Button className="mt-4" variant="secondary" onClick={() => load(list.at(-1)!.createdAt)}>Show older</Button>}
        </div>
      </div>
    </div>
  );
}
