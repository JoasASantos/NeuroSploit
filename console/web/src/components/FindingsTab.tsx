/**
 * What the run found, with the proof next to it.
 *
 * The one rule this page follows: a candidate never looks like a finding. They are grouped apart, labelled
 * apart and counted apart, because the distance between "we think" and "we showed" is the distance between a
 * report that survives a client's review and one that does not. Dropped findings stay visible for the same
 * reason — "we looked at this and it was not real" is part of the work.
 */
import { useEffect, useState } from 'react';
import clsx from 'clsx';
import { AlertTriangle, Check, ChevronRight, ShieldQuestion, X } from 'lucide-react';
import { api } from '@/lib/api';

type Severity = 'info' | 'low' | 'medium' | 'high' | 'critical';

export interface Finding {
  id: string;
  engagementId: string;
  runId: string;
  title: string;
  severity: Severity;
  status: 'candidate' | 'confirmed' | 'dropped';
  target: string;
  technique: string;
  summary: string;
  evidence: string;
  impact: string;
  remediation: string;
  cwe: string;
  votes: number;
  validated: boolean;
  droppedWhy: string;
  createdAt: number;
}

interface Tally {
  total: number;
  confirmed: number;
  candidates: number;
  dropped: number;
  bySeverity: Record<Severity, number>;
}

const SEV: Severity[] = ['critical', 'high', 'medium', 'low', 'info'];

const sevClass: Record<Severity, string> = {
  critical: 'text-bad border-bad/40 bg-bad/10',
  high: 'text-bad/90 border-bad/30 bg-bad/[0.07]',
  medium: 'text-warn border-warn/35 bg-warn/[0.08]',
  low: 'text-acc-300 border-acc-400/30 bg-acc-400/[0.07]',
  info: 'text-ink-300 border-white/10 bg-white/[0.04]',
};

export function SeverityChip({ severity }: { severity: Severity }) {
  return <span className={clsx('rounded-sm border px-1.5 py-px font-mono text-[10px] uppercase tracking-[0.08em]', sevClass[severity])}>{severity}</span>;
}

function Row({ f }: { f: Finding }) {
  const [open, setOpen] = useState(false);
  return (
    <div className="border border-white/[0.07] rounded-lg bg-ink-850/60 overflow-hidden">
      <button onClick={() => setOpen(!open)} className="w-full flex items-start gap-2.5 px-3 py-2.5 text-left hover:bg-white/[0.02] transition">
        <ChevronRight className={clsx('size-3.5 text-ink-400 mt-0.5 shrink-0 transition', open && 'rotate-90')} />
        <SeverityChip severity={f.severity} />
        <span className="min-w-0 flex-1">
          <span className="block text-[13px] text-ink-50 leading-snug">{f.title}</span>
          <span className="block text-[11px] text-ink-400 mt-0.5 font-mono truncate">
            {[f.target, f.technique, f.cwe].filter(Boolean).join('  ·  ') || 'no target recorded'}
          </span>
        </span>
        <span className="shrink-0 flex items-center gap-1.5 text-[10px] text-ink-400 font-mono">
          {f.votes > 1 && <span title={`${f.votes} agents reported it`}>{f.votes}×</span>}
          {f.validated && <span className="text-ok" title="Re-proved independently">✓✓</span>}
        </span>
      </button>
      {open && (
        <div className="px-3 pb-3 pt-0 pl-[34px] space-y-2.5 text-[12px] text-ink-200">
          {f.summary && <p className="leading-relaxed">{f.summary}</p>}
          {f.evidence ? (
            <div>
              <div className="label mb-1">Evidence</div>
              <pre className="bg-ink-900 border border-white/[0.07] rounded-md p-2.5 overflow-auto max-h-[280px] text-[11px] leading-relaxed font-mono whitespace-pre-wrap">{f.evidence}</pre>
            </div>
          ) : (
            <div className="flex items-center gap-1.5 text-[11.5px] text-warn">
              <AlertTriangle className="size-3.5" /> Nothing was kept that demonstrates this.
            </div>
          )}
          {f.impact && (<div><div className="label mb-1">Impact</div><p className="leading-relaxed">{f.impact}</p></div>)}
          {f.remediation && (<div><div className="label mb-1">Remediation</div><p className="leading-relaxed">{f.remediation}</p></div>)}
          {f.droppedWhy && (<div><div className="label mb-1">Why it was dropped</div><p className="leading-relaxed text-ink-300">{f.droppedWhy}</p></div>)}
        </div>
      )}
    </div>
  );
}

function Group({ title, hint, icon: Icon, tone, list }: { title: string; hint: string; icon: any; tone: string; list: Finding[] }) {
  if (!list.length) return null;
  const order = (f: Finding) => SEV.indexOf(f.severity);
  return (
    <section className="space-y-2">
      <div className="flex items-baseline gap-2">
        <Icon className={clsx('size-3.5 translate-y-0.5', tone)} />
        <h3 className="text-[13px] font-semibold text-ink-50">{title}</h3>
        <span className="text-[11px] text-ink-400 font-mono tabular-nums">{list.length}</span>
      </div>
      <p className="text-[11.5px] text-ink-400 leading-snug max-w-2xl">{hint}</p>
      <div className="space-y-1.5 pt-0.5">
        {[...list].sort((a, b) => order(a) - order(b)).map((f) => <Row key={f.id} f={f} />)}
      </div>
    </section>
  );
}

export function FindingsTab({ runId, live }: { runId: string | null; live: boolean }) {
  const [data, setData] = useState<{ findings: Finding[]; tally: Tally } | null>(null);
  const [error, setError] = useState('');

  useEffect(() => {
    if (!runId) return;
    let stop = false;
    const load = () =>
      api.get<{ findings: Finding[]; tally: Tally }>(`/offensive/runs/${runId}/findings`)
        .then((d) => !stop && setData(d))
        .catch((e) => !stop && setError(String(e.message || e)));
    load();
    if (!live) return () => { stop = true; };
    const t = setInterval(load, 4000);
    return () => { stop = true; clearInterval(t); };
  }, [runId, live]);

  if (!runId) return <div className="h-full grid place-items-center text-[13px] text-ink-400">No run selected</div>;
  if (error) return <div className="p-4 text-[13px] text-bad">{error}</div>;
  if (!data) return <div className="p-4 text-[13px] text-ink-400">Loading…</div>;

  const { findings, tally } = data;
  if (!findings.length)
    return (
      <div className="h-full grid place-items-center px-8">
        <div className="text-center max-w-sm">
          <div className="text-[13px] text-ink-300">Nothing has been reported yet.</div>
          <div className="text-[11.5px] text-ink-500 mt-1.5 leading-snug">
            A finding appears here when a step reports one. Until something is demonstrated it stays a candidate.
          </div>
        </div>
      </div>
    );

  return (
    <div className="p-4 space-y-6 max-w-3xl">
      <div className="flex flex-wrap items-center gap-1.5">
        {SEV.filter((s) => tally.bySeverity[s]).map((s) => (
          <span key={s} className={clsx('rounded-sm border px-2 py-0.5 font-mono text-[11px] tabular-nums', sevClass[s])}>
            {tally.bySeverity[s]} {s}
          </span>
        ))}
        {!tally.confirmed && <span className="text-[11.5px] text-ink-400">Nothing confirmed yet.</span>}
        {tally.candidates > 0 && <span className="text-[11px] text-ink-400 font-mono">· {tally.candidates} awaiting proof</span>}
      </div>

      <Group
        title="Confirmed"
        hint="Demonstrated, with the exchange that shows it. These are what the report is made of."
        icon={Check}
        tone="text-ok"
        list={findings.filter((f) => f.status === 'confirmed')}
      />
      <Group
        title="Candidates"
        hint="Found, not yet proved. A candidate is not a finding and does not belong in a client's report as one."
        icon={ShieldQuestion}
        tone="text-warn"
        list={findings.filter((f) => f.status === 'candidate')}
      />
      <Group
        title="Dropped"
        hint="Looked at and not believed. Kept so the next run does not spend its budget finding them again."
        icon={X}
        tone="text-ink-400"
        list={findings.filter((f) => f.status === 'dropped')}
      />
    </div>
  );
}
