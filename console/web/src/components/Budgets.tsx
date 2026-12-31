import { useEffect, useState } from 'react';
import clsx from 'clsx';
import { Link, useLocation } from 'react-router-dom';
import { Pencil, Trash2, X } from 'lucide-react';
import { api } from '@/lib/api';
import { fmtTokens } from '@/lib/format';
import { Button, IconButton, Modal, Select, Toggle, toast } from '@/components/ui';

interface Budget {
  id: string;
  projectId: string | null;
  project?: string;
  period: 'day' | 'month';
  usd: number | null;
  tokens: number | null;
  subscriptions: boolean;
  spentUsd: number;
  spentTokens: number;
  used: number;
  since: number;
  resetsAt: number;
}
interface Reply {
  budgets: Budget[];
  projects: { id: string | null; name: string | null; cost: number | null; billed: number | null; tokens: number; calls: number }[];
}
type Draft = { id?: string; projectId: string; period: 'day' | 'month'; usd: string; tokens: string; subscriptions: boolean };

const money = (n: number) => `$${n.toFixed(2)}`;
const nameOf = (b: Budget) => `${b.project || 'Everything'}, per ${b.period}`;
const CHANGED = 'neurosploit:budgets';

export function Budgets() {
  const [data, setData] = useState<Reply | null>(null);
  const [projects, setProjects] = useState<{ id: string; name: string }[]>([]);
  const [draft, setDraft] = useState<Draft | null>(null);
  const [busy, setBusy] = useState(false);
  useEffect(() => {
    api.get<Reply>('/budgets').then(setData).catch((e) => toast(e.message, 'error'));
    api.get<{ id: string; name: string }[]>('/projects').then(setProjects).catch(() => {});
  }, []);
  const done = (r: Reply) => {
    setData(r);
    window.dispatchEvent(new Event(CHANGED));
  };
  const save = async () => {
    if (!draft) return;
    setBusy(true);
    const body = { projectId: draft.projectId || null, period: draft.period, usd: Number(draft.usd) || null, tokens: Math.round(Number(draft.tokens)) || null, subscriptions: draft.subscriptions };
    try {
      done(draft.id ? await api.put<Reply>(`/budgets/${draft.id}`, body) : await api.post<Reply>('/budgets', body));
      setDraft(null);
    } catch (e: any) {
      toast(e.message, 'error');
    } finally {
      setBusy(false);
    }
  };
  const spenders = (data?.projects || []).filter((p) => p.tokens);
  return (
    <div className="panel p-5 mb-6">
      <div className="flex items-start justify-between gap-4 mb-3">
        <div>
          <div className="text-[13.5px] font-medium text-ink-50">Budgets</div>
          <div className="text-[12px] text-ink-400 mt-0.5">You are warned at 80%. At 100% runs and chats stop, with everything done so far kept.</div>
        </div>
        <Button size="sm" onClick={() => setDraft({ projectId: '', period: 'month', usd: '', tokens: '', subscriptions: false })}>Add budget</Button>
      </div>
      {data && !data.budgets.length && <div className="text-[12.5px] text-ink-400 py-2">No budget set: spending is not limited.</div>}
      <div className="space-y-3">
        {data?.budgets.map((b) => (
          <div key={b.id}>
            <div className="flex items-center gap-3 text-[12.5px]">
              <span className="text-ink-100">{nameOf(b)}</span>
              {b.subscriptions && <span className="text-[11px] text-ink-400">subscriptions included</span>}
              <span className="ml-auto text-ink-300 tabular-nums">
                {[b.usd && `${money(b.spentUsd)} of ${money(b.usd)}`, b.tokens && `${fmtTokens(b.spentTokens)} of ${fmtTokens(b.tokens)} tokens`].filter(Boolean).join(' · ')}
              </span>
              <span className="flex">
                <IconButton title="Change" onClick={() => setDraft({ id: b.id, projectId: b.projectId || '', period: b.period, usd: b.usd ? String(b.usd) : '', tokens: b.tokens ? String(b.tokens) : '', subscriptions: b.subscriptions })}><Pencil className="size-3.5" /></IconButton>
                <IconButton title="Remove" className="hover:!text-bad" onClick={() => api.del<Reply>(`/budgets/${b.id}`).then(done).catch((e) => toast(e.message, 'error'))}><Trash2 className="size-3.5" /></IconButton>
              </span>
            </div>
            <div className="h-1.5 rounded-full bg-white/[0.05] overflow-hidden mt-1">
              <div className={clsx('h-full rounded-full', b.used >= 1 ? 'bg-bad' : b.used >= 0.8 ? 'bg-warn' : 'bg-lav-400')} style={{ width: `${Math.min(100, b.used * 100)}%` }} />
            </div>
          </div>
        ))}
      </div>
      {spenders.length > 0 && (
        <table className="w-full text-[12.5px] mt-5">
          <thead>
            <tr className="text-left text-ink-400 border-b border-white/[0.05]">
              <th className="font-medium py-1.5">This month, by project</th>
              <th className="font-medium py-1.5 text-right">Tokens</th>
              <th className="font-medium py-1.5 text-right">Billed by API</th>
              <th className="font-medium py-1.5 text-right" title="Including subscriptions, at what the same work costs through the API">At API prices</th>
            </tr>
          </thead>
          <tbody>
            {spenders.map((p) => (
              <tr key={p.id || 'none'} className="border-b border-white/[0.03] last:border-0">
                <td className="py-1.5 text-ink-100">{p.name || (p.id ? 'Deleted project' : 'No project')}</td>
                <td className="text-right font-mono text-ink-300">{fmtTokens(p.tokens)}</td>
                <td className="text-right font-mono text-ink-200">{money(p.billed || 0)}</td>
                <td className="text-right font-mono text-ink-400">{money(p.cost || 0)}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
      <Modal open={!!draft} onClose={() => setDraft(null)} title={draft?.id ? 'Change budget' : 'Add budget'} footer={<><Button onClick={() => setDraft(null)}>Cancel</Button><Button variant="primary" loading={busy} disabled={!Number(draft?.usd) && !Number(draft?.tokens)} onClick={save}>Save</Button></>}>
        {draft && (
          <div className="space-y-4">
            <div className="grid grid-cols-2 gap-3">
              <div><label className="label">For</label><Select className="mt-1.5" value={draft.projectId} onChange={(v) => setDraft({ ...draft, projectId: v })} options={[{ value: '', label: 'Everything' }, ...projects.map((p) => ({ value: p.id, label: p.name }))]} /></div>
              <div><label className="label">Every</label><Select className="mt-1.5" value={draft.period} onChange={(v) => setDraft({ ...draft, period: v as 'day' | 'month' })} options={[{ value: 'month', label: 'Calendar month' }, { value: 'day', label: 'Day' }]} /></div>
              <div><label className="label">Dollars</label><input className="field mt-1.5" type="number" min={0} step={1} placeholder="No limit" value={draft.usd} onChange={(e) => setDraft({ ...draft, usd: e.target.value })} /></div>
              <div><label className="label">Tokens</label><input className="field mt-1.5" type="number" min={0} step={100000} placeholder="No limit" value={draft.tokens} onChange={(e) => setDraft({ ...draft, tokens: e.target.value })} /></div>
            </div>
            <label className="flex items-start justify-between gap-4 cursor-pointer">
              <span>
                <span className="block text-[13px] text-ink-100">Count subscriptions too</span>
                <span className="block text-[11.5px] text-ink-400 mt-0.5">Claude Code, Codex and other plans, at what the same work costs through the API. Off: they are not counted, and go on when this budget is used up.</span>
              </span>
              <Toggle checked={draft.subscriptions} onChange={(v) => setDraft({ ...draft, subscriptions: v })} />
            </label>
            <div className="text-[11.5px] text-ink-500">Dollars are estimates from list prices. Models without a price count in tokens only. The call that crosses the limit is finished, so the total can end a little above it.</div>
          </div>
        )}
      </Modal>
    </div>
  );
}

/** A line at the top of the app when a budget is nearly or fully used. */
export function BudgetNotice() {
  const [b, setB] = useState<Budget | null>(null);
  const [hidden, setHidden] = useState('');
  const { pathname } = useLocation();
  useEffect(() => {
    const load = () => api.get<Reply>('/budgets').then((r) => setB([...r.budgets].filter((x) => x.used >= 0.8).sort((x, y) => y.used - x.used)[0] || null)).catch(() => {});
    load();
    const t = window.setInterval(load, 60_000);
    window.addEventListener(CHANGED, load);
    return () => {
      clearInterval(t);
      window.removeEventListener(CHANGED, load);
    };
  }, [pathname]);
  if (!b) return null;
  const over = b.used >= 1;
  const key = `${b.id}:${b.since}:${over}`;
  if (hidden === key) return null;
  return (
    <div className={clsx('shrink-0 w-full flex items-center border-b text-[12px]', over ? 'bg-bad/10 border-bad/20 text-bad' : 'bg-warn/10 border-warn/20 text-warn')}>
      <Link to="/usage" className="flex-1 min-w-0 px-4 py-1.5 truncate">
        Budget ({nameOf(b)}): {over ? 'used up, so its runs are stopped.' : `${Math.round(b.used * 100)}% used.`} <span className="underline underline-offset-2">See Usage</span>
      </Link>
      <button onClick={() => setHidden(key)} aria-label="Hide" title="Hide" className="px-3 py-1.5 opacity-70 hover:opacity-100"><X className="size-3.5" /></button>
    </div>
  );
}
