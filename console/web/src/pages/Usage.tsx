import { useEffect, useMemo, useState } from 'react';
import { api } from '@/lib/api';
import { fmtTokens } from '@/lib/format';
import { PageHeader } from '@/components/Shell';
import { Stat } from '@/components/RunPanel';
import { Budgets } from '@/components/Budgets';

interface Stats {
  runs: number;
  completed: number;
  failed: number;
  tokensIn: number;
  tokensOut: number;
  workflows: number;
  sessions: number;
  daily: { day: string; runs: number; tin: number; tout: number }[];
  byModel: { model: string; provider?: string; input: number; output: number; calls: number; cached?: number }[];
  tokensCached?: number;
}

export function UsagePage() {
  const [s, setS] = useState<Stats | null>(null);
  useEffect(() => {
    api.get<Stats>('/stats').then(setS);
  }, []);

  // Fill the last 14 days so empty days show as gaps.
  const days = useMemo(() => {
    const out: { day: string; label: string; tin: number; tout: number; runs: number }[] = [];
    for (let i = 13; i >= 0; i--) {
      const d = new Date(Date.now() - i * 86400000);
      const key = `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, '0')}-${String(d.getDate()).padStart(2, '0')}`;
      const row = s?.daily.find((x) => x.day === key);
      out.push({ day: key, label: d.toLocaleDateString(undefined, { month: 'short', day: 'numeric' }), tin: row?.tin || 0, tout: row?.tout || 0, runs: row?.runs || 0 });
    }
    return out;
  }, [s]);
  const max = Math.max(1, ...days.map((d) => d.tin + d.tout));
  const [hover, setHover] = useState<number | null>(null);
  const modelMax = Math.max(1, ...(s?.byModel || []).map((m) => m.input + m.output));

  return (
    <div className="h-full overflow-auto">
      <div className="max-w-[1100px] mx-auto px-8 py-9">
        <PageHeader title="Usage" sub="Tokens across runs and the chat planner, by day and by model." />
        <div className="grid grid-cols-2 lg:grid-cols-5 gap-3 mb-6">
          <Stat
            label="Input tokens"
            value={fmtTokens(s?.tokensIn)}
            sub={s ? (s.tokensCached ? `${Math.round((s.tokensCached / Math.max(1, s.tokensIn)) * 100)}% from prompt cache (cheaper)` : s.tokensIn.toLocaleString()) : ''}
          />
          <Stat label="Output tokens" value={fmtTokens(s?.tokensOut)} sub={s ? s.tokensOut.toLocaleString() : ''} />
          <Stat label="Runs" value={s?.runs ?? '—'} sub={s ? `${s.completed} ok · ${s.failed} failed` : ''} />
          <Stat label="Workflows" value={s?.workflows ?? '—'} />
          <Stat label="Chat sessions" value={s?.sessions ?? '—'} />
        </div>

        <Budgets />

        <div className="panel p-5 mb-6">
          <div className="flex items-center justify-between mb-4">
            <div className="text-[13.5px] font-medium text-ink-50">Tokens per day</div>
            <div className="flex gap-4 text-[11px] text-ink-400">
              <span className="flex items-center gap-1.5"><span className="size-2 rounded-sm bg-lav-600" /> input</span>
              <span className="flex items-center gap-1.5"><span className="size-2 rounded-sm bg-lav-300" /> output</span>
            </div>
          </div>
          <div className="relative h-52 flex items-end gap-[6px]" onMouseLeave={() => setHover(null)}>
            {days.map((d, i) => (
              <div key={d.day} className="flex-1 h-full flex flex-col justify-end relative" onMouseEnter={() => setHover(i)}>
                {hover === i && (d.tin || d.tout) ? (
                  <div className="absolute bottom-full mb-2 left-1/2 -translate-x-1/2 z-10 panel !rounded-lg px-2.5 py-1.5 text-[11px] whitespace-nowrap shadow-xl">
                    <div className="text-ink-50 font-medium">{d.label}</div>
                    <div className="text-ink-300 font-mono">in {d.tin.toLocaleString()} · out {d.tout.toLocaleString()}</div>
                    <div className="text-ink-400">{d.runs} runs</div>
                  </div>
                ) : null}
                <div className="w-full rounded-t-[3px] bg-lav-300 transition-all" style={{ height: `${(d.tout / max) * 100}%`, opacity: hover === null || hover === i ? 1 : 0.5 }} />
                <div className="w-full bg-lav-600 transition-all" style={{ height: `${(d.tin / max) * 100}%`, opacity: hover === null || hover === i ? 1 : 0.5, marginTop: d.tout ? 2 : 0 }} />
                {!d.tin && !d.tout && <div className="w-full h-[2px] rounded bg-white/[0.06]" />}
              </div>
            ))}
          </div>
          <div className="flex gap-[6px] mt-2">
            {days.map((d, i) => (
              <div key={d.day} className="flex-1 text-center text-[10px] text-ink-500">{i % 2 === 0 ? d.label : ''}</div>
            ))}
          </div>
        </div>

        <div className="panel overflow-hidden">
          <div className="px-5 pt-4 pb-3 text-[13.5px] font-medium text-ink-50">By model</div>
          <table className="w-full text-[12.5px]">
            <thead>
              <tr className="text-left text-ink-400 border-y border-white/[0.05]">
                <th className="font-medium px-5 py-2">Model</th>
                <th className="font-medium px-5 py-2 w-[34%]" />
                <th className="font-medium px-5 py-2 text-right">Calls</th>
                <th className="font-medium px-5 py-2 text-right">Input</th>
                <th className="font-medium px-5 py-2 text-right" title="Share of input served from the provider's prompt cache">Cached</th>
                <th className="font-medium px-5 py-2 text-right">Output</th>
              </tr>
            </thead>
            <tbody>
              {s?.byModel.map((m) => (
                <tr key={m.model} className="border-b border-white/[0.03] last:border-0">
                  <td className="px-5 py-2.5">
                    <div className="text-ink-50 font-mono text-[12px]">{m.model}</div>
                    <div className="text-[11px] text-ink-400">{m.provider}</div>
                  </td>
                  <td className="px-5">
                    <div className="h-1.5 rounded-full bg-white/[0.04] overflow-hidden flex">
                      <div className="bg-lav-600" style={{ width: `${(m.input / modelMax) * 100}%` }} />
                      <div className="bg-lav-300" style={{ width: `${(m.output / modelMax) * 100}%` }} />
                    </div>
                  </td>
                  <td className="px-5 text-right font-mono text-ink-300">{m.calls}</td>
                  <td className="px-5 text-right font-mono text-ink-200">{m.input.toLocaleString()}</td>
                  <td className="px-5 text-right font-mono text-ink-400">{m.cached ? `${Math.round((m.cached / Math.max(1, m.input)) * 100)}%` : '—'}</td>
                  <td className="px-5 text-right font-mono text-ink-200">{m.output.toLocaleString()}</td>
                </tr>
              ))}
              {s && !s.byModel.length && (
                <tr>
                  <td colSpan={6} className="px-5 py-8 text-center text-ink-400">No usage yet</td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
