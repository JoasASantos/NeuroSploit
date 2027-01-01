/**
 * The attack path of this run's engagement: the routes that were walked, and the ones that are only a guess.
 *
 * Routes come first and the step list second, because a report is about chains. One step ("this endpoint
 * leaks another tenant's order") is worth a paragraph; the chain through it ("from anonymous we reached the
 * admin, then the database") is the finding a client acts on.
 *
 * Proven and unproven routes are drawn apart and never merged into one list. A chain with one unproven link
 * is a hypothesis, and a page that lets the two sit together is how "we think we could" becomes "we did"
 * somewhere between the graph and the client.
 */
import { useEffect, useState } from 'react';
import clsx from 'clsx';
import { ArrowRight, GitBranch, Lightbulb } from 'lucide-react';
import { api } from '@/lib/api';
import { SeverityChip } from './FindingsTab';

type Severity = 'info' | 'low' | 'medium' | 'high' | 'critical';

interface Step {
  id: string;
  src: string;
  dst: string;
  technique: string;
  title: string;
  severity: Severity;
  proven: boolean;
  evidence: string;
}
interface Node {
  id: string;
  kind: string;
  key: string;
  label: string;
}
interface Path {
  steps: Step[];
  severity: Severity;
  proven: boolean;
}
interface Data {
  nodes: Node[];
  steps: Step[];
  paths: Path[];
  proven: Path[];
  summary: string;
}

const KIND_TONE: Record<string, string> = {
  host: 'text-acc-300 border-acc-400/30',
  service: 'text-acc-200 border-acc-400/25',
  endpoint: 'text-ink-100 border-white/15',
  identity: 'text-warn border-warn/30',
  credential: 'text-bad border-bad/30',
  technology: 'text-ink-300 border-white/10',
  note: 'text-ink-400 border-white/10',
};

function Route({ p, names, kinds }: { p: Path; names: (id: string) => string; kinds: (id: string) => string }) {
  const ids = [p.steps[0].src, ...p.steps.map((s) => s.dst)];
  return (
    <div className={clsx('rounded-lg border px-3 py-2.5 space-y-2', p.proven ? 'border-white/[0.09] bg-ink-850/70' : 'border-dashed border-white/[0.09] bg-ink-850/30')}>
      <div className="flex items-center gap-2">
        <SeverityChip severity={p.severity} />
        {!p.proven && <span className="text-[10px] font-mono uppercase tracking-[0.08em] text-warn">hypothesis</span>}
      </div>
      <div className="flex flex-wrap items-center gap-x-1 gap-y-1.5">
        {ids.map((id, i) => (
          <span key={id + i} className="inline-flex items-center gap-1">
            <span className={clsx('rounded-sm border px-1.5 py-0.5 font-mono text-[11px] bg-white/[0.03]', KIND_TONE[kinds(id)] ?? 'text-ink-200 border-white/10')}>
              {names(id)}
            </span>
            {i < p.steps.length && (
              <span className="inline-flex items-center gap-1 px-0.5 text-ink-400" title={p.steps[i].technique}>
                <ArrowRight className={clsx('size-3', p.steps[i].proven ? 'text-ink-300' : 'text-warn/70')} />
                <span className="text-[10.5px] font-mono max-w-[190px] truncate">{p.steps[i].technique}</span>
              </span>
            )}
          </span>
        ))}
      </div>
    </div>
  );
}

export function AttackPathTab({ engagementId, live }: { engagementId: string | null; live: boolean }) {
  const [d, setD] = useState<Data | null>(null);
  const [error, setError] = useState('');

  useEffect(() => {
    if (!engagementId) return;
    let stop = false;
    const load = () =>
      api.get<Data>(`/offensive/engagements/${engagementId}/attack-graph`)
        .then((x) => !stop && setD(x))
        .catch((e) => !stop && setError(String(e.message || e)));
    load();
    if (!live) return () => { stop = true; };
    const t = setInterval(load, 5000);
    return () => { stop = true; clearInterval(t); };
  }, [engagementId, live]);

  if (!engagementId)
    return (
      <div className="h-full grid place-items-center px-8">
        <div className="text-center max-w-sm">
          <div className="text-[13px] text-ink-300">This run has no engagement.</div>
          <div className="text-[11.5px] text-ink-500 mt-1.5 leading-snug">
            An attack path belongs to one: proven access is only meaningful under the authorization it was obtained with.
          </div>
        </div>
      </div>
    );
  if (error) return <div className="p-4 text-[13px] text-bad">{error}</div>;
  if (!d) return <div className="p-4 text-[13px] text-ink-400">Loading…</div>;

  const by = new Map(d.nodes.map((n) => [n.id, n]));
  const names = (id: string) => by.get(id)?.key ?? id.slice(0, 10);
  const kinds = (id: string) => by.get(id)?.kind ?? '';
  // A route that is only a hypothesis is everything minus what was proven, matched on its step ids.
  const provenKeys = new Set(d.proven.map((p) => p.steps.map((s) => s.id).join('>')));
  const guesses = d.paths.filter((p) => !provenKeys.has(p.steps.map((s) => s.id).join('>')));

  if (!d.steps.length)
    return (
      <div className="h-full grid place-items-center px-8">
        <div className="text-center max-w-sm">
          <div className="text-[13px] text-ink-300">No step has been recorded yet.</div>
          <div className="text-[11.5px] text-ink-500 mt-1.5 leading-snug">
            A step appears when something is reached from something else. Until then this engagement has recon, not a path.
          </div>
        </div>
      </div>
    );

  return (
    <div className="p-4 space-y-6 max-w-3xl">
      <div className="flex flex-wrap items-center gap-3 text-[11.5px] text-ink-400 font-mono tabular-nums">
        <span>{d.steps.length} steps</span>
        <span>{d.steps.filter((s) => s.proven).length} proven</span>
        <span>{d.nodes.length} things</span>
      </div>

      <section className="space-y-2">
        <div className="flex items-baseline gap-2">
          <GitBranch className="size-3.5 text-ok translate-y-0.5" />
          <h3 className="text-[13px] font-semibold text-ink-50">Proven access</h3>
          <span className="text-[11px] text-ink-400 font-mono tabular-nums">{d.proven.length}</span>
        </div>
        <p className="text-[11.5px] text-ink-400 leading-snug max-w-2xl">Every step on these was demonstrated. This is what the engagement actually obtained.</p>
        {d.proven.length ? (
          <div className="space-y-1.5 pt-0.5">{d.proven.map((p, i) => <Route key={i} p={p} names={names} kinds={kinds} />)}</div>
        ) : (
          <div className="text-[12px] text-ink-500 py-1">Nothing has been proved end to end yet.</div>
        )}
      </section>

      {guesses.length > 0 && (
        <section className="space-y-2">
          <div className="flex items-baseline gap-2">
            <Lightbulb className="size-3.5 text-warn translate-y-0.5" />
            <h3 className="text-[13px] font-semibold text-ink-50">Hypotheses</h3>
            <span className="text-[11px] text-ink-400 font-mono tabular-nums">{guesses.length}</span>
          </div>
          <p className="text-[11.5px] text-ink-400 leading-snug max-w-2xl">
            At least one link on each of these was never demonstrated. They are worth trying; they are not access.
          </p>
          <div className="space-y-1.5 pt-0.5">{guesses.map((p, i) => <Route key={i} p={p} names={names} kinds={kinds} />)}</div>
        </section>
      )}

      <section className="space-y-2">
        <h3 className="text-[13px] font-semibold text-ink-50">Steps</h3>
        <div className="space-y-1.5">
          {d.steps.map((s) => (
            <div key={s.id} className="flex items-start gap-2.5 rounded-lg border border-white/[0.07] bg-ink-850/60 px-3 py-2">
              <SeverityChip severity={s.severity} />
              <div className="min-w-0 flex-1">
                <div className="text-[12.5px] text-ink-100 leading-snug">{s.title || s.technique}</div>
                <div className="text-[11px] text-ink-400 font-mono mt-0.5 truncate">
                  {names(s.src)} → {names(s.dst)}
                </div>
                {s.evidence && <div className="text-[11px] text-ink-300 mt-1 line-clamp-2 leading-snug">{s.evidence}</div>}
              </div>
              <span className={clsx('shrink-0 text-[10px] font-mono uppercase tracking-[0.08em]', s.proven ? 'text-ok' : 'text-warn')}>
                {s.proven ? 'proven' : 'candidate'}
              </span>
            </div>
          ))}
        </div>
      </section>
    </div>
  );
}
