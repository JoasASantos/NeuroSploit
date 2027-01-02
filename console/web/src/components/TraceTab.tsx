import { useEffect, useMemo, useState } from 'react';
import clsx from 'clsx';
import { ChevronDown, ChevronRight } from 'lucide-react';
import { api } from '@/lib/api';
import { fmtClock, fmtDuration, fmtTokens } from '@/lib/format';
import type { Span, SpanKind } from '@shared/trace.ts';

const KIND: Record<SpanKind, { label: string; bar: string }> = {
  run: { label: 'Run', bar: 'bg-ink-400' },
  step: { label: 'Step', bar: 'bg-acc-400' },
  worker: { label: 'Worker', bar: 'bg-acc-300' },
  model: { label: 'Model', bar: 'bg-sky-400' },
  tool: { label: 'Tool', bar: 'bg-emerald-400' },
};
const FILTERS = [
  { id: 'all', label: 'Everything' },
  { id: 'model', label: 'Model calls' },
  { id: 'tool', label: 'Tools' },
  { id: 'problems', label: 'Problems' },
  { id: 'decisions', label: 'Decisions' },
] as const;
const ATTR: Record<string, string> = {
  model: 'Model', provider: 'Provider', purpose: 'Purpose', effort: 'Effort', key: 'API key', firstTokenMs: 'First token', input: 'Input', output: 'Output', cached: 'From cache', costUsd: 'Cost',
  toolCalls: 'Tools asked for', outputChars: 'Output length', trigger: 'Started by', result: 'Result', attempt: 'Attempt',
};
const show = (s: Span, k: string, v: unknown) =>
  k === 'costUsd' ? `$${Number(v).toFixed(4)}` : k === 'firstTokenMs' ? fmtDuration(Number(v)) : s.kind === 'model' && ['input', 'output', 'cached'].includes(k) ? `${Number(v).toLocaleString('en')} tokens` : String(v);

/** When each step, model call and tool call ran, what it cost, and what was decided on the way. */
export function TraceTab({ runId, live }: { runId: string; live: boolean }) {
  const [spans, setSpans] = useState<Span[] | null>(null);
  const [error, setError] = useState('');
  const [closed, setClosed] = useState<Set<string>>(new Set());
  const [picked, setPicked] = useState('');
  const [filter, setFilter] = useState<(typeof FILTERS)[number]['id']>('all');
  const [now, setNow] = useState(Date.now());
  useEffect(() => {
    let gone = false;
    const load = () =>
      api.get<{ spans: Span[] }>(`/runs/${runId}/trace`).then((r) => !gone && (setSpans(r.spans), setNow(Date.now()), setError('')), (e) => !gone && setError(e.message));
    load();
    const t = live ? window.setInterval(load, 2500) : 0;
    return () => {
      gone = true;
      clearInterval(t);
    };
  }, [runId, live]);

  const { rows, from, to } = useMemo(() => {
    const all = spans || [];
    const ids = new Set(all.map((s) => s.id));
    const kids = new Map<string, Span[]>();
    for (const s of all) {
      const k = s.parent && ids.has(s.parent) ? s.parent : '';
      kids.set(k, [...(kids.get(k) || []), s]);
    }
    const keep = (s: Span) => (filter === 'problems' ? s.status === 'error' || s.events.some((e) => e.level !== 'info') : filter === 'decisions' ? s.events.length > 0 : s.kind === filter);
    const rows: { s: Span; depth: number; kids: number }[] = [];
    if (filter === 'all') {
      const walk = (id: string, depth: number) => {
        for (const s of kids.get(id) || []) {
          rows.push({ s, depth, kids: kids.get(s.id)?.length || 0 });
          if (!closed.has(s.id)) walk(s.id, depth + 1);
        }
      };
      walk('', 0);
    } else for (const s of all) if (keep(s)) rows.push({ s, depth: 0, kids: 0 });
    return { rows, from: Math.min(...all.map((s) => s.started)), to: Math.max(...all.map((s) => s.ended ?? now)) };
  }, [spans, closed, filter, now]);

  if (error) return <div className="p-5 text-[12.5px] text-bad">{error}</div>;
  if (!spans) return <div className="p-5 text-[12.5px] text-ink-400">Loading…</div>;
  if (!spans.length) return <div className="p-5 text-[12.5px] text-ink-400">No trace for this run. Traces are kept for 30 days, and runs from before v0.4.0 have none.</div>;
  const total = Math.max(1, to - from);
  const stepName = (s: Span) => spans.find((x) => x.kind === 'step' && x.nodeId === s.nodeId)?.name;
  return (
    <div className="p-4">
      <div className="flex items-center gap-1 mb-3">
        {FILTERS.map((f) => (
          <button key={f.id} onClick={() => setFilter(f.id)} className={clsx('h-7 px-2.5 rounded-md text-[12px]', filter === f.id ? 'bg-edge/[0.08] text-ink-50' : 'text-ink-300 hover:text-ink-50')}>{f.label}</button>
        ))}
        <span className="ms-auto text-[11.5px] text-ink-400 tabular-nums">{fmtDuration(total)}</span>
      </div>
      <div className="border-y border-edge/[0.05] divide-y divide-edge/[0.03]">
        {rows.map(({ s, depth, kids }) => {
          const width = ((s.ended ?? now) - s.started) / total;
          const open = picked === s.id;
          return (
            <div key={s.id}>
              <div className={clsx('grid grid-cols-[minmax(0,1fr)_minmax(64px,22%)_56px] items-center gap-3 h-8 px-1 cursor-pointer hover:bg-edge/[0.02]', open && 'bg-edge/[0.03]')} onClick={() => setPicked(open ? '' : s.id)}>
                <div className="flex items-center gap-1.5 min-w-0" style={{ paddingLeft: Math.min(depth, 6) * 14 }}>
                  {kids > 0 ? (
                    <button aria-label={closed.has(s.id) ? 'Show what is inside' : 'Hide what is inside'} className="text-ink-400 hover:text-ink-50 shrink-0" onClick={(e) => { e.stopPropagation(); setClosed((c) => { const n = new Set(c); if (!n.delete(s.id)) n.add(s.id); return n; }); }}>
                      {closed.has(s.id) ? <ChevronRight className="size-3.5" /> : <ChevronDown className="size-3.5" />}
                    </button>
                  ) : <span className="w-3.5 shrink-0" />}
                  <span className="text-[11px] text-ink-500 w-11 shrink-0">{KIND[s.kind].label}</span>
                  <span className={clsx('text-[12.5px] truncate', s.status === 'error' ? 'text-bad' : 'text-ink-100')}>{s.name}</span>
                  {s.kind === 'model' && <span className="text-[11px] text-ink-400 truncate shrink-[2]">{s.attrs.purpose || (s.attrs.input !== undefined && `${fmtTokens(Number(s.attrs.input) + Number(s.attrs.output))} tokens`)}</span>}
                  {filter !== 'all' && s.kind !== 'step' && s.kind !== 'run' && stepName(s) && <span className="text-[11px] text-ink-500 truncate shrink-[3]">{stepName(s)}</span>}
                </div>
                <div className="relative h-2 rounded-full bg-edge/[0.03]">
                  <div className={clsx('absolute h-full rounded-full', s.status === 'error' ? 'bg-bad' : KIND[s.kind].bar, !s.ended && 'animate-pulse')} style={{ left: `${((s.started - from) / total) * 100}%`, width: `max(3px, ${width * 100}%)`, maxWidth: `${100 - ((s.started - from) / total) * 100}%` }} />
                </div>
                <span className="text-[11.5px] text-ink-400 text-end tabular-nums">{fmtDuration((s.ended ?? now) - s.started)}</span>
              </div>
              {open && <Details s={s} from={from} />}
            </div>
          );
        })}
        {!rows.length && <div className="py-6 text-center text-[12.5px] text-ink-400">Nothing here for this run</div>}
      </div>
      {spans.length >= 3000 && <div className="text-[11.5px] text-ink-500 mt-2">Only the first 3,000 entries are shown.</div>}
    </div>
  );
}

function Details({ s, from }: { s: Span; from: number }) {
  const attrs = Object.entries(s.attrs).filter(([k]) => ATTR[k] && !(s.kind === 'tool' && ['input', 'output'].includes(k)));
  return (
    <div className="px-4 py-3 bg-ink-850/60 text-[12px] space-y-3">
      {s.error && <div className="text-bad whitespace-pre-wrap break-words">{s.error}</div>}
      <dl className="flex flex-wrap gap-x-6 gap-y-1.5">
        <div className="flex gap-1.5"><dt className="text-ink-500">Started</dt><dd className="text-ink-200">{fmtClock(s.started, { hour: '2-digit', minute: '2-digit', second: '2-digit' })} (+{fmtDuration(s.started - from)})</dd></div>
        {attrs.map(([k, v]) => <div key={k} className="flex gap-1.5"><dt className="text-ink-500">{ATTR[k]}</dt><dd className="text-ink-200 break-all">{show(s, k, v)}</dd></div>)}
      </dl>
      {s.kind === 'tool' && (['input', 'output'] as const).map((k) => s.attrs[k] !== undefined && (
        <div key={k}><div className="text-ink-500 mb-1">{k === 'input' ? 'Input' : 'Output'}</div><pre className="font-mono text-[11.5px] text-ink-200 whitespace-pre-wrap break-words max-h-48 overflow-auto">{String(s.attrs[k])}</pre></div>
      ))}
      {s.events.length > 0 && (
        <ul className="space-y-1">
          {s.events.map((e, i) => (
            <li key={i} className="flex gap-2"><span className="text-ink-500 tabular-nums shrink-0">+{fmtDuration(e.ts - from)}</span><span className={clsx('break-words min-w-0', e.level === 'error' ? 'text-bad' : e.level === 'warn' ? 'text-warn' : 'text-ink-200')}>{e.text}</span></li>
          ))}
        </ul>
      )}
    </div>
  );
}
