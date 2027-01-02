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
import { useEffect, useMemo, useState } from 'react';
import clsx from 'clsx';
import { ArrowRight, GitBranch, Lightbulb, Network } from 'lucide-react';
import { api } from '@/lib/api';
import { keepIfSame } from '@/lib/poll';
import { AttackGraph, graphHeight } from './AttackGraph';
import { SeverityChip } from './FindingsTab';
import { Modal } from './ui';

type Severity = 'info' | 'low' | 'medium' | 'high' | 'critical';

interface Step {
  id: string;
  /** The finding this step proved, when it proved one. */
  findingId?: string | null;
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
interface FindingRef {
  id: string;
  title: string;
  severity: Severity;
  status: 'candidate' | 'confirmed' | 'dropped';
  target: string;
  technique: string;
}
interface Data {
  nodes: Node[];
  steps: Step[];
  paths: Path[];
  proven: Path[];
  summary: string;
  findings: FindingRef[];
}

const KIND_TONE: Record<string, string> = {
  host: 'text-acc-300 border-acc-400/30',
  service: 'text-acc-200 border-acc-400/25',
  endpoint: 'text-ink-100 border-edge/15',
  identity: 'text-warn border-warn/30',
  credential: 'text-bad border-bad/30',
  technology: 'text-ink-300 border-edge/10',
  note: 'text-ink-400 border-edge/10',
};

function Route({ p, names, kinds }: { p: Path; names: (id: string) => string; kinds: (id: string) => string }) {
  const ids = [p.steps[0].src, ...p.steps.map((s) => s.dst)];
  return (
    <div className={clsx('rounded-lg border px-3 py-2.5 space-y-2', p.proven ? 'border-edge/[0.09] bg-ink-850/70' : 'border-dashed border-edge/[0.09] bg-ink-850/30')}>
      <div className="flex items-center gap-2">
        <SeverityChip severity={p.severity} />
        {!p.proven && <span className="text-[10px] font-mono uppercase tracking-[0.08em] text-warn">hypothesis</span>}
      </div>
      {/*
        * A line per hop, and only chains get here.
        *
        * Laid out inline, every part competed for the same row: the technique was clipped mid-word
        * and the endpoint was cut to "GET /rest/", which is three different endpoints in this
        * engagement alone. A line per hop costs vertical space and gives back the words — and since
        * a one-hop route no longer reaches this component, the space is spent on something that
        * earns it.
        */}
      <div className="space-y-1">
        <div dir="ltr">
          <span className={clsx('inline-block rounded-sm border px-1.5 py-0.5 font-mono text-[11px] bg-edge/[0.03]', KIND_TONE[kinds(ids[0])] ?? 'text-ink-200 border-edge/10')}>
            {names(ids[0])}
          </span>
        </div>
        {p.steps.map((st, i) => (
          <div key={st.id} className="flex items-start gap-1.5 ps-2">
            <ArrowRight className={clsx('size-3 shrink-0 translate-y-1', st.proven ? 'text-ink-300' : 'text-warn/70')} />
            <div className="min-w-0 flex-1">
              <div className="font-mono text-[10.5px] leading-snug text-ink-400 break-words">{st.technique}</div>
              <div dir="ltr" className="mt-0.5">
                <span className={clsx('inline-block rounded-sm border px-1.5 py-0.5 font-mono text-[11px] bg-edge/[0.03] break-all', KIND_TONE[kinds(ids[i + 1])] ?? 'text-ink-200 border-edge/10')}>
                  {names(ids[i + 1])}
                </span>
              </div>
            </div>
          </div>
        ))}
      </div>
    </div>
  );
}

interface Pivot {
  id: string;
  host: string;
  via: string | null;
  kind: string;
  socksPort: number | null;
  status: string;
  reaches: string[];
  proven: boolean;
  note: string;
}

/**
 * The tunnels this engagement has open.
 *
 * It sits above the path because it is how the path was walked: a step that reached 10.0.6.12 did it
 * through something, and the chain is the part a report has to be able to state. A range a pivot merely
 * claims is marked as claimed — what the compromised host says about its own interfaces is a claim from
 * a machine under test, and a route nobody has pushed a packet through is a plan, not a path.
 */
function Pivots({ engagementId, live }: { engagementId: string; live: boolean }) {
  const [list, setList] = useState<Pivot[] | null>(null);

  useEffect(() => {
    let stop = false;
    const load = () =>
      api
        .get<{ pivots: Pivot[] }>(`/offensive/engagements/${engagementId}/pivots`)
        .then((x) => !stop && setList(x.pivots))
        .catch(() => !stop && setList((cur) => cur ?? []));
    load();
    if (!live) return () => void (stop = true);
    const t = setInterval(load, 5000);
    return () => {
      stop = true;
      clearInterval(t);
    };
  }, [engagementId, live]);

  const open = (list ?? []).filter((p) => p.status !== 'closed');
  if (!open.length) return null;

  const by = new Map(open.map((p) => [p.id, p]));
  const chain = (p: Pivot): string[] => {
    const out: string[] = [];
    let cur: Pivot | undefined = p;
    while (cur) {
      out.unshift(cur.host);
      cur = cur.via ? by.get(cur.via) : undefined;
    }
    return out;
  };

  return (
    <section className="space-y-2">
      <div className="flex items-baseline gap-2">
        <Network className="size-3.5 translate-y-0.5 text-acc-400" />
        <h3 className="text-[13px] font-semibold text-ink-50">Pivots</h3>
        <span className="font-mono text-[11px] tabular-nums text-ink-400">{open.length}</span>
      </div>
      <p className="max-w-2xl text-[11.5px] leading-snug text-ink-400">
        Networks reachable only through a host already compromised here. Reaching a host through a tunnel is still touching it: it has to be in scope on its own.
      </p>
      <div className="divide-y divide-edge/[0.05] overflow-hidden rounded-lg border border-edge/[0.06] bg-ink-850">
        {open.map((p) => (
          <div key={p.id} className="flex flex-wrap items-center gap-x-3 gap-y-1 px-3 py-2">
            <span className="font-mono text-[12px] text-ink-100">{chain(p).join(' → ')}</span>
            {p.socksPort && <span className="font-mono text-[11px] text-acc-300">socks5://127.0.0.1:{p.socksPort}</span>}
            <span
              className={clsx(
                'rounded px-1.5 py-0.5 text-[10.5px] uppercase tracking-[0.1em]',
                p.status === 'up' ? 'bg-ok/10 text-ok' : p.status === 'failed' ? 'bg-bad/10 text-bad' : 'bg-edge/[0.06] text-ink-400',
              )}
            >
              {p.status}
            </span>
            {!p.proven && p.status === 'up' && <span className="text-[11px] text-warn">claimed, not yet proved</span>}
            <span className="ms-auto truncate font-mono text-[11px] text-ink-500">{p.reaches.join(', ') || 'nothing reported'}</span>
          </div>
        ))}
      </div>
    </section>
  );
}

/** Severities, weakest first, so sorting by index puts the worst at the top. */
const SEV: Severity[] = ['info', 'low', 'medium', 'high', 'critical'];

/** One move, drawn the same way in both views so the eye does not have to re-learn it. */
function StepRow({ s, names }: { s: Step; names: (id: string) => string }) {
  return (
    <div className="flex items-start gap-2.5 rounded-lg border border-edge/[0.07] bg-ink-850/60 px-3 py-2">
      <SeverityChip severity={s.severity} />
      <div className="min-w-0 flex-1">
        <div className="text-[12.5px] leading-snug text-ink-100">{s.title || s.technique}</div>
        <div className="mt-0.5 truncate font-mono text-[11px] text-ink-400">
          {names(s.src)} → {names(s.dst)}
        </div>
        {s.evidence && <div className="mt-1 line-clamp-2 text-[11px] leading-snug text-ink-300">{s.evidence}</div>}
      </div>
      <span className={clsx('shrink-0 font-mono text-[10px] uppercase tracking-[0.08em]', s.proven ? 'text-ok' : 'text-warn')}>{s.proven ? 'proven' : 'candidate'}</span>
    </div>
  );
}

export function AttackPathTab({ engagementId, live }: { engagementId: string; live: boolean }) {
  const [d, setD] = useState<Data | null>(null);
  const [error, setError] = useState('');
  const [view, setView] = useState<'whole' | 'finding'>('whole');
  const [openFinding, setOpenFinding] = useState<string | null>(null);

  /*
   * Only the things a step actually touched, and the same array each render.
   *
   * attack-graph returns everything the engagement ever noted, and most of it is recon: drawing
   * forty unconnected boxes around the six that form the path is how a picture stops being read.
   *
   * Memoised because a new array every render is a new graph to React Flow — it rebuilds and
   * re-fits, and the picture blinks out and back while you are looking at it. It sits up here with
   * the other hooks rather than beside its use: below the early returns it would be called on some
   * renders and not others, which is not a thing a hook may be.
   */
  const onPath = useMemo(() => {
    if (!d) return [];
    const reached = new Set(d.steps.flatMap((x) => [x.src, x.dst]));
    return d.nodes.filter((n) => reached.has(n.id));
  }, [d]);

  useEffect(() => {
    let stop = false;
    const load = () =>
      api.get<Data>(`/offensive/engagements/${engagementId}/attack-graph`)
        .then((x) => {
          if (stop) return;
          // A read that worked clears the last failure. Without this, one bad poll during a live run
          // — the server restarting, a dropped request — pinned "No attack path yet" to the tab for
          // the rest of the run, while every poll after it was coming back with the path.
          setError('');
          setD((cur) => keepIfSame(cur, x));
        })
        .catch((e) => !stop && setError(String(e.message || e)));
    load();
    if (!live) return () => { stop = true; };
    const t = setInterval(load, 5000);
    return () => { stop = true; clearInterval(t); };
  }, [engagementId, live]);

  /*
   * A 404 here means nothing was recorded, not that something is broken.
   *
   * A run opens its own engagement on the first thing it records. Until then there is no such
   * engagement, and the old code called that "This run has no engagement" — which read as a refusal
   * and sent people looking for a workflow step that was not the problem.
   */
  if (error && !/not found|404/i.test(error)) return <div className="p-4 text-[13px] text-bad">{error}</div>;
  if (error)
    return (
      <div className="h-full grid place-items-center px-8">
        <div className="text-center max-w-sm">
          <div className="text-[13px] text-ink-300">No attack path yet.</div>
          <div className="text-[11.5px] text-ink-500 mt-1.5 leading-snug">
            A step records one with <span className="font-mono">record_attack_step</span> as it proves each hop. Until a hop is proved there is nothing to draw.
          </div>
        </div>
      </div>
    );
  if (!d) return <div className="p-4 text-[13px] text-ink-400">Loading…</div>;

  const by = new Map(d.nodes.map((n) => [n.id, n]));
  const names = (id: string) => by.get(id)?.key ?? id.slice(0, 10);
  const kinds = (id: string) => by.get(id)?.kind ?? '';
  // A route that is only a hypothesis is everything minus what was proven, matched on its step ids.
  const provenKeys = new Set(d.proven.map((p) => p.steps.map((s) => s.id).join('>')));
  const guesses = d.paths.filter((p) => !provenKeys.has(p.steps.map((s) => s.id).join('>')));

  /*
   * A route earns its own section when it is a chain.
   *
   * A one-hop "route" is a step. It was being drawn three times over — once in the graph, once here
   * as a route, once below in the list — and five facts printed three ways is not thoroughness, it
   * is a page nobody finishes. What a route adds over a step is the chaining: `anonymous → host →
   * credential → database` is worth more than any link in it, and that is the thing worth its own
   * heading. Below two hops there is nothing to say that the step list does not already say.
   */
  const chains = d.proven.filter((p) => p.steps.length > 1);
  const guessChains = guesses.filter((p) => p.steps.length > 1);

  if (!d.steps.length)
    return (
      <div className="p-4 space-y-6 max-w-3xl">
        <Pivots engagementId={engagementId} live={live} />
        <div className="text-center max-w-sm mx-auto py-10">
          <div className="text-[13px] text-ink-300">No step has been recorded yet.</div>
          <div className="text-[11.5px] text-ink-500 mt-1.5 leading-snug">
            A step appears when something is reached from something else. Until then this engagement has recon, not a path.
          </div>
        </div>
      </div>
    );

  /*
   * The same graph, read two ways.
   *
   * "Whole path" is what a client acts on: the chain from anonymous to whatever it ended at, which is
   * worth more than any one link in it. "By finding" is what an engineer acts on: this bug, and the piece
   * of the path it bought. A report needs both, and they are genuinely different questions — so they are
   * two views rather than one list that tries to be both and reads as neither.
   */
  const byFinding = d.findings
    .map((f) => ({ finding: f, steps: d.steps.filter((x) => x.findingId === f.id) }))
    .filter((g) => g.steps.length)
    .sort((a, b) => SEV.indexOf(b.finding.severity) - SEV.indexOf(a.finding.severity));
  const orphans = d.steps.filter((x) => !x.findingId || !d.findings.some((f) => f.id === x.findingId));

  return (
    <div className="p-4 space-y-6">
      <Pivots engagementId={engagementId} live={live} />
      <div className="flex flex-wrap items-center gap-3 text-[11.5px] text-ink-400 font-mono tabular-nums">
        <span>{d.steps.length} steps</span>
        <span>{d.steps.filter((s) => s.proven).length} proven</span>
        <span>{d.nodes.length} things</span>
        <div className="ms-auto flex items-center gap-1 rounded-lg border border-edge/[0.06] bg-edge/[0.02] p-0.5">
          {([
            ['whole', 'Whole path'],
            ['finding', 'By finding'],
          ] as const).map(([k, lbl]) => (
            <button
              key={k}
              onClick={() => setView(k)}
              className={clsx('h-6 rounded-md px-2.5 text-[11.5px] font-medium normal-case transition', view === k ? 'bg-edge/[0.08] text-ink-50' : 'text-ink-400 hover:text-ink-100')}
            >
              {lbl}
            </button>
          ))}
        </div>
      </div>

      {view === 'whole' && (
        <section className="space-y-2">
          <h3 className="text-[13px] font-semibold text-ink-50">Everything, together</h3>
          {/* What the lines mean is in the legend under the canvas; saying it twice crowded the graph. */}
          <p className="text-[11.5px] text-ink-400 leading-snug max-w-2xl">
            Every thing a step reached, and every step between them. Drag a node; hold ctrl and scroll, or use the buttons, to zoom.
          </p>
          <AttackGraph things={onPath} steps={d.steps} findings={d.findings} height={graphHeight(onPath, d.steps)} />
        </section>
      )}

      {view === 'finding' && (
        <>
          {/*
            * A list, and one graph at a time.
            *
            * The first version drew a canvas per finding. Twelve cramped ones down a page, each with
            * its own zoom buttons, is not twelve pictures — it is none: every single one is too small
            * to read and together they bury the list you came for. A row you can scan, and a full
            * picture when you ask for it, is the same information at a size where it means something.
            */}
          <section className="space-y-2">
            <h3 className="text-[13px] font-semibold text-ink-50">One bug at a time</h3>
            <p className="max-w-2xl text-[11.5px] leading-snug text-ink-400">
              What each finding bought, and the hops it took. Click one to see its path.
            </p>
            <div className="space-y-1.5">
              {byFinding.map(({ finding, steps }) => {
                const proved = steps.filter((x) => x.proven).length;
                return (
                  <button
                    key={finding.id}
                    onClick={() => setOpenFinding(finding.id)}
                    className="w-full rounded-lg border border-edge/[0.07] bg-ink-850/60 px-3 py-2.5 text-start transition hover:bg-edge/[0.03]"
                  >
                    {/*
                      * Title on its own line, chips under it.
                      *
                      * Beside the title they won the width fight in this panel and left the title
                      * wrapping one word per line. The title is what the row is for.
                      */}
                    <div className="text-[13px] leading-snug text-ink-50">{finding.title}</div>
                    <div className="mt-1.5 flex flex-wrap items-center gap-x-2 gap-y-1 font-mono text-[10px] uppercase tracking-[0.08em]">
                      <SeverityChip severity={finding.severity} />
                      <span className={clsx(
                        'rounded px-1.5 py-0.5',
                        finding.status === 'confirmed' ? 'bg-ok/10 text-ok' : finding.status === 'dropped' ? 'bg-edge/[0.06] text-ink-500' : 'bg-warn/10 text-warn',
                      )}>
                        {finding.status}
                      </span>
                      <span className={clsx('tabular-nums', proved === steps.length ? 'text-ink-400' : 'text-warn')}>
                        {proved}/{steps.length} hops
                      </span>
                      <span dir="ltr" className="min-w-0 flex-1 truncate normal-case tracking-normal text-[10.5px] text-ink-500">{finding.target}</span>
                    </div>
                  </button>
                );
              })}
            </div>
          </section>
          {openFinding && (() => {
            const g = byFinding.find((x) => x.finding.id === openFinding);
            if (!g) return null;
            const ids = new Set(g.steps.flatMap((x) => [x.src, x.dst]));
            return (
              <Modal open onClose={() => setOpenFinding(null)} title={g.finding.title} width={860}>
                <div className="space-y-4">
                  <div className="flex flex-wrap items-center gap-2">
                    <SeverityChip severity={g.finding.severity} />
                    <span className={clsx(
                      'rounded px-1.5 py-0.5 font-mono text-[10px] uppercase tracking-[0.08em]',
                      g.finding.status === 'confirmed' ? 'bg-ok/10 text-ok' : g.finding.status === 'dropped' ? 'bg-edge/[0.06] text-ink-500' : 'bg-warn/10 text-warn',
                    )}>
                      {g.finding.status}
                    </span>
                    <span dir="ltr" className="truncate font-mono text-[11px] text-ink-400">{g.finding.target}</span>
                  </div>
                  <AttackGraph things={d.nodes.filter((n) => ids.has(n.id))} steps={g.steps} findings={[g.finding]} height={graphHeight(d.nodes.filter((n) => ids.has(n.id)), g.steps)} />
                  <div className="space-y-1.5">
                    {g.steps.map((x) => (
                      <StepRow key={x.id} s={x} names={names} />
                    ))}
                  </div>
                </div>
              </Modal>
            );
          })()}

          {!!orphans.length && (
            <section className="space-y-2">
              <h3 className="text-[13px] font-semibold text-ink-50">Not tied to a finding</h3>
              <p className="max-w-2xl text-[11.5px] leading-snug text-ink-400">
                Movement that nothing was reported for: access obtained on the way, or a step whose finding was dropped. Worth a look before the report goes out —
                a path through here is a path nobody has written up.
              </p>
              <div className="space-y-1.5">
                {orphans.map((x) => (
                  <StepRow key={x.id} s={x} names={names} />
                ))}
              </div>
            </section>
          )}
          {!byFinding.length && !orphans.length && <div className="py-2 text-[12px] text-ink-500">No step belongs to a finding yet.</div>}
        </>
      )}

      {view === 'whole' && (
        <>

      {chains.length > 0 && (
        <section className="space-y-2">
          <div className="flex items-baseline gap-2">
            <GitBranch className="size-3.5 text-ok translate-y-0.5" />
            <h3 className="text-[13px] font-semibold text-ink-50">Chains that were proved</h3>
            <span className="text-[11px] text-ink-400 font-mono tabular-nums">{chains.length}</span>
          </div>
          <p className="text-[11.5px] text-ink-400 leading-snug max-w-2xl">
            Every hop on these was demonstrated, and each one leads into the next. This is worth more than any finding in it.
          </p>
          <div className="space-y-1.5 pt-0.5">{chains.map((p, i) => <Route key={i} p={p} names={names} kinds={kinds} />)}</div>
        </section>
      )}

      {guessChains.length > 0 && (
        <section className="space-y-2">
          <div className="flex items-baseline gap-2">
            <Lightbulb className="size-3.5 text-warn translate-y-0.5" />
            <h3 className="text-[13px] font-semibold text-ink-50">Chains that are not proved</h3>
            <span className="text-[11px] text-ink-400 font-mono tabular-nums">{guessChains.length}</span>
          </div>
          <p className="text-[11.5px] text-ink-400 leading-snug max-w-2xl">
            At least one hop on each of these was never demonstrated. They are worth trying; they are not access.
          </p>
          <div className="space-y-1.5 pt-0.5">{guessChains.map((p, i) => <Route key={i} p={p} names={names} kinds={kinds} />)}</div>
        </section>
      )}

      {!chains.length && !guessChains.length && (
        <p className="max-w-2xl text-[11.5px] leading-snug text-ink-500">
          Nothing chains yet. Every proved step starts and stops in one hop, so each is its own piece of access rather
          than a route through several — the graph above and the steps below are the whole picture. A chain appears here
          the moment something reached from one of these leads somewhere else.
        </p>
      )}

      <section className="space-y-2">
        <div className="flex items-baseline gap-2">
          <h3 className="text-[13px] font-semibold text-ink-50">Every step</h3>
          <span className="font-mono text-[11px] text-ink-400 tabular-nums">{d.steps.length}</span>
        </div>
        <p className="max-w-2xl text-[11.5px] leading-snug text-ink-400">
          One line per hop that was recorded, proved or not, with what it was and what it showed.
        </p>
        <div className="space-y-1.5">
          {d.steps.map((x) => (
            <StepRow key={x.id} s={x} names={names} />
          ))}
        </div>
      </section>
        </>
      )}
    </div>
  );
}
