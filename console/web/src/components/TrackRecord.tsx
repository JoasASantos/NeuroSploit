import { useEffect, useState } from 'react';
import { api } from '@/lib/api';

interface ModelRecord { kind: string; provider: string; providerId: string; model: string; n: number; rate: number; cost: number | null; ms: number }
interface Estimate { usd: [number, number] | null; minutes: [number, number]; basis: 'runs' | 'steps'; samples: number; covered: [number, number] }

const KIND: Record<string, string> = { code: 'Code', research: 'Research', page: 'Web pages', data: 'Data', media: 'Media', review: 'Reviews', writing: 'Writing' };
const usd = (n: number) => (n >= 1 ? `$${n.toFixed(2)}` : n >= 0.01 ? `$${n.toFixed(2)}` : `$${n.toFixed(3)}`);
const mins = (n: number) => (n < 1 ? `${Math.max(5, Math.round((n * 60) / 5) * 5)} s` : n < 90 ? `${Math.round(n)} min` : `${(n / 60).toFixed(1)} h`);

/** How each model did in the person's own work. */
export function TrackRecord() {
  const [list, setList] = useState<ModelRecord[] | null>(null);
  useEffect(() => void api.get<ModelRecord[]>('/track-record').then(setList).catch(() => setList([])), []);
  if (!list) return null;
  if (!list.length) return <div className="text-[12px] text-ink-400">Fills in as your runs finish.</div>;
  return (
    <div className="overflow-x-auto">
      <table className="w-full text-[12.5px]">
        <thead><tr className="text-left text-[11px] text-ink-400"><th className="font-normal py-1.5">Work</th><th className="font-normal">Model</th><th className="font-normal text-right">Right first time</th><th className="font-normal text-right">Typical cost</th><th className="font-normal text-right">Typical time</th></tr></thead>
        <tbody className="divide-y divide-white/[0.05] border-y border-white/[0.06]">
          {list.map((r) => (
            <tr key={r.kind + r.providerId + r.model}>
              <td className="py-1.5 text-ink-200">{KIND[r.kind] || r.kind}</td>
              <td className="text-ink-50">{r.model} <span className="text-ink-500">{r.provider}</span></td>
              <td className="text-right tabular-nums text-ink-100">{Math.round(r.rate * r.n)} of {r.n}</td>
              <td className="text-right tabular-nums text-ink-200">{r.cost === null ? '–' : usd(r.cost)}</td>
              <td className="text-right tabular-nums text-ink-200">{mins(r.ms / 60_000)}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

/** "About $0.40–0.90 and 6–11 min", from earlier work. Nothing when there is nothing to go on. */
export function EstimateLine({ workflowId, className }: { workflowId: string; className?: string }) {
  const [e, setE] = useState<Estimate | null>(null);
  useEffect(() => void api.get<Estimate | null>(`/workflows/${workflowId}/estimate`).then(setE).catch(() => {}), [workflowId]);
  if (!e) return null;
  const range = (a: string, b: string) => (a === b ? a : `${a} to ${b}`);
  return (
    <span className={className} title={`${e.basis === 'runs' ? `From ${e.samples} earlier run(s) of this workflow` : 'From similar steps in your earlier runs'}. Costs are estimated at API prices.${e.covered[0] < e.covered[1] ? ` ${e.covered[1] - e.covered[0]} of ${e.covered[1]} agents have no history and are assumed average.` : ''}`}>
      Usually {e.usd ? `${range(usd(e.usd[0]), usd(e.usd[1]))}, ` : ''}{range(mins(e.minutes[0]), mins(e.minutes[1]))}
    </span>
  );
}
