/**
 * What the run found, with the proof next to it.
 *
 * The one rule this page follows: a candidate never looks like a finding. They are grouped apart, labelled
 * apart and counted apart, because the distance between "we think" and "we showed" is the distance between a
 * report that survives a client's review and one that does not. Dropped findings stay visible for the same
 * reason — "we looked at this and it was not real" is part of the work.
 */
import { useCallback, useEffect, useState, type ReactNode } from 'react';
import clsx from 'clsx';
import { Link } from 'react-router-dom';
import { AlertTriangle, ArrowRight, Check, ChevronRight, ShieldOff, ShieldQuestion, X } from 'lucide-react';
import { api } from '@/lib/api';
import { keepIfSame } from '@/lib/poll';
import { Button, toast } from '@/components/ui';
import { ReportMenu } from './ReportMenu';
import { fmtDate } from '@/lib/format';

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
  reproduction: string;
  poc: string;
  impact: string;
  remediation: string;
  cwe: string;
  votes: number;
  validated: boolean;
  droppedWhy: string;
  createdAt: number;
}

export interface Tally {
  total: number;
  confirmed: number;
  candidates: number;
  dropped: number;
  bySeverity: Record<Severity, number>;
}

export const SEV: Severity[] = ['critical', 'high', 'medium', 'low', 'info'];

export const sevClass: Record<Severity, string> = {
  critical: 'text-bad border-bad/40 bg-bad/10',
  high: 'text-bad/90 border-bad/30 bg-bad/[0.07]',
  medium: 'text-warn border-warn/35 bg-warn/[0.08]',
  low: 'text-acc-300 border-acc-400/30 bg-acc-400/[0.07]',
  info: 'text-ink-300 border-edge/10 bg-edge/[0.04]',
};

export function SeverityChip({ severity }: { severity: Severity }) {
  return <span className={clsx('rounded-sm border px-1.5 py-px font-mono text-[10px] uppercase tracking-[0.08em]', sevClass[severity])}>{severity}</span>;
}

function Pre({ children }: { children: string }) {
  return (
    <pre dir="ltr" className="bg-ink-900 border border-edge/[0.07] rounded-md p-2.5 overflow-auto max-h-[280px] text-[11px] leading-relaxed font-mono whitespace-pre-wrap">{children}</pre>
  );
}

/** One labelled section of a finding. `copy` adds a button, for the parts meant to be pasted. */
function Part({ label, hint, copy, children }: { label: string; hint?: string; copy?: string; children: ReactNode }) {
  const [done, setDone] = useState(false);
  return (
    <div>
      <div className="flex items-baseline gap-2 mb-1">
        <span className="label">{label}</span>
        {hint && <span className="text-[10.5px] text-ink-500">{hint}</span>}
        {copy && (
          <button
            className="ms-auto text-[10.5px] text-ink-400 hover:text-ink-100 transition"
            onClick={() => {
              navigator.clipboard.writeText(copy).then(() => {
                setDone(true);
                setTimeout(() => setDone(false), 1500);
              }).catch(() => toast('Could not reach the clipboard', 'error'));
            }}
          >
            {done ? 'copied' : 'copy'}
          </button>
        )}
      </div>
      {children}
    </div>
  );
}

export function FindingCard({ f, onChange }: { f: Finding; onChange: () => void }) {
  const [open, setOpen] = useState(false);
  const [busy, setBusy] = useState('');
  /*
   * The reason is written here, under the finding, rather than in a `window.prompt`.
   *
   * A prompt covers the page while you answer it, and the page is the evidence you are judging —
   * you were being asked why this is not real with the exchange hidden behind the dialog. It is
   * also the browser's own box: unstyled, untranslatable, and in an embedded view (the desktop
   * app's preview pane, a kiosk) it does not open at all, so Discard silently did nothing.
   */
  const [why, setWhy] = useState<string | null>(null);

  const act = (what: 'confirm' | 'drop', reason = '') => {
    // Dropping keeps the row and the reason: "we looked at this and it was not real" is part of the
    // work, and the next run should not spend its budget finding it again.
    if (what === 'drop' && !reason.trim()) return;
    setBusy(what);
    api.post(`/offensive/findings/${f.id}/${what}`, what === 'drop' ? { why: reason.trim() } : {})
      .then(() => {
        setWhy(null);
        onChange();
      })
      .catch((e) => toast(String(e.message || e), 'error'))
      .finally(() => setBusy(''));
  };
  return (
    <div className="border border-edge/[0.07] rounded-lg bg-ink-850/60 overflow-hidden">
      <button onClick={() => setOpen(!open)} className="w-full flex items-start gap-2.5 px-3 py-2.5 text-start hover:bg-edge/[0.02] transition">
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
        <div className="px-3 pb-3 pt-0 ps-[34px] space-y-3 text-[12px] text-ink-200">
          {/*
            * Always this order: what it is, that it is real, how you see it yourself, what it is
            * worth, what to change. Somebody who knows where each part lives can skim twenty
            * findings; somebody who has to hunt reads three and gives up.
            *
            * A section that is empty is left out rather than drawn blank — except evidence, where
            * absent is the thing worth saying.
            */}
          {f.summary && <Part label="Description"><p className="leading-relaxed">{f.summary}</p></Part>}

          {f.evidence ? (
            <Part label="Evidence" hint="The exchange, as it happened.">
              <Pre>{f.evidence}</Pre>
            </Part>
          ) : (
            <div className="flex items-center gap-1.5 text-[11.5px] text-warn">
              <AlertTriangle className="size-3.5 shrink-0" /> Nothing was kept that demonstrates this.
            </div>
          )}

          {f.reproduction && (
            <Part label="Reproduction" hint="Paste this and see it yourself." copy={f.reproduction}>
              <Pre>{f.reproduction}</Pre>
            </Part>
          )}

          {f.poc && (
            <Part label="Proof of concept" hint="What was done with it." copy={f.poc}>
              <Pre>{f.poc}</Pre>
            </Part>
          )}

          {f.impact && <Part label="Impact"><p className="leading-relaxed">{f.impact}</p></Part>}
          {f.remediation && <Part label="Remediation"><p className="leading-relaxed">{f.remediation}</p></Part>}
          {f.droppedWhy && <Part label="Why it was dropped"><p className="leading-relaxed text-ink-300">{f.droppedWhy}</p></Part>}

          <div className="flex flex-wrap items-center gap-x-3 gap-y-1 pt-0.5 text-[10.5px] text-ink-500 font-mono">
            <span title={new Date(f.createdAt).toString()}>found {fmtDate(f.createdAt)}</span>
            {f.cwe && <span>{f.cwe}</span>}
            {f.votes > 1 && <span>{f.votes} agents reported it</span>}
          </div>

          {/*
            * Yours to decide.
            *
            * An agent reports; you are the one who says it is real. Validate is disabled with no
            * evidence rather than refused on the click, because a button that only fails when pressed
            * is a worse way to learn the rule than one that says so up front.
            *
            * A confirmed finding has no Discard: losing access later is a retest, not a retraction.
            */}
          {f.status !== 'confirmed' && (
            <div className="flex items-center gap-2 pt-1">
              <Button
                size="sm"
                icon={<Check className="size-3" />}
                disabled={!!busy || !f.evidence.trim()}
                title={f.evidence.trim() ? 'Mark it proved' : 'Nothing was kept that demonstrates this, so there is nothing to sign off'}
                onClick={() => act('confirm')}
              >
                {busy === 'confirm' ? 'Validating…' : 'Validate'}
              </Button>
              {f.status === 'candidate' && why === null && (
                <Button size="sm" variant="ghost" icon={<X className="size-3" />} disabled={!!busy} onClick={() => setWhy('')}>
                  Discard
                </Button>
              )}
            </div>
          )}
          {why !== null && (
            <div className="space-y-2 rounded-lg border border-edge/[0.08] bg-ink-900/50 p-2.5">
              <label className="block text-[11.5px] text-ink-300" htmlFor={`why-${f.id}`}>
                Why is this not a finding? It stays on the record with the reason.
              </label>
              <textarea
                id={`why-${f.id}`}
                autoFocus
                rows={2}
                className="field w-full text-[12px]"
                placeholder="e.g. the parameter is reflected but never rendered as HTML"
                value={why}
                onChange={(e) => setWhy(e.target.value)}
                onKeyDown={(e) => {
                  if (e.key === 'Escape') setWhy(null);
                  // Enter submits; a reason is a sentence, not a document, and Shift+Enter still breaks a line.
                  if (e.key === 'Enter' && !e.shiftKey) {
                    e.preventDefault();
                    act('drop', why);
                  }
                }}
              />
              <div className="flex items-center gap-2">
                <Button size="sm" icon={<X className="size-3" />} disabled={!!busy || !why.trim()} onClick={() => act('drop', why)}>
                  {busy === 'drop' ? 'Discarding…' : 'Discard it'}
                </Button>
                <Button size="sm" variant="ghost" disabled={!!busy} onClick={() => setWhy(null)}>
                  Cancel
                </Button>
              </div>
            </div>
          )}
        </div>
      )}
    </div>
  );
}

function Group({ title, hint, icon: Icon, tone, list, onChange }: { title: string; hint: string; icon: any; tone: string; list: Finding[]; onChange: () => void }) {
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
        {[...list].sort((a, b) => order(a) - order(b)).map((f) => <FindingCard key={f.id} f={f} onChange={onChange} />)}
      </div>
    </section>
  );
}

export interface RunFindings {
  findings: Finding[];
  tally: Tally;
  /** Whether this space still asks for proof; with the rules off nothing ever reaches `confirmed`. */
  proof: boolean;
}

/**
 * This run's findings, read once for both the badge on the tab and the list inside it.
 *
 * The tab strip needs the count whether or not anyone has opened Findings — on a run that takes an
 * hour, that is the difference between watching the work and waiting for it. The tab needs the same
 * numbers. They were two polls of the same endpoint living in two components, and after you pressed
 * Validate only the open list was read again: the badge went on saying two candidates while the list
 * below it showed one. One read, one `reload`, and they cannot disagree.
 */
export function useRunFindings(runId: string | null, live: boolean) {
  const [data, setData] = useState<RunFindings | null>(null);
  const [error, setError] = useState('');

  /** Read the list again. Used by the poll, and after you validate or discard something. */
  const reload = useCallback(() => {
    if (!runId) return;
    api.get<RunFindings>(`/offensive/runs/${runId}/findings`)
      .then((x) => {
        // A read that worked clears the last failure. Without this one bad poll — a restart, a
        // hiccup — left the error on screen for good, while every poll after it quietly succeeded.
        setError('');
        setData((cur) => keepIfSame(cur, x));
      })
      .catch((e) => setError(String(e.message || e)));
  }, [runId]);

  useEffect(() => {
    if (!runId) return;
    reload();
    if (!live) return;
    const t = setInterval(reload, 4000);
    return () => clearInterval(t);
  }, [runId, live, reload]);

  return { data, error, reload };
}

/**
 * How many, and how bad, in the space of a badge.
 *
 * Coloured by the worst one present: a run that turned up a critical should not read the same as one
 * that turned up three informationals. Confirmed and waiting are shown apart, because they are not
 * the same claim.
 */
export function FindingsBadge({ tally }: { tally: Tally }) {
  if (!tally.total) return null;
  const worst = SEV.find((s) => tally.bySeverity[s]);
  return (
    <span className="flex items-center gap-1">
      <span className={clsx('rounded-sm border px-1 font-mono text-[10px] tabular-nums', worst ? sevClass[worst] : 'text-ink-400 border-edge/10')}>
        {tally.total}
      </span>
      {tally.candidates > 0 && (
        <span className="text-[10px] text-warn tabular-nums" title={`${tally.candidates} waiting on you`}>
          {tally.candidates}?
        </span>
      )}
    </span>
  );
}

export function FindingsTab({
  runId,
  engagementId,
  data,
  error,
  reload,
}: {
  runId: string | null;
  engagementId?: string;
  data: RunFindings | null;
  error: string;
  reload: () => void;
}) {
  if (!runId) return <div className="h-full grid place-items-center text-[13px] text-ink-400">No run selected</div>;
  if (error) return <div className="p-4 text-[13px] text-bad">{error}</div>;
  if (!data) return <div className="p-4 text-[13px] text-ink-400">Loading…</div>;

  const { findings, tally } = data;
  // With the rules off nothing ever reaches `confirmed`, so the words around the list change with them.
  const proof = data.proof !== false;
  if (!findings.length)
    return (
      <div className="h-full grid place-items-center px-8">
        <div className="text-center max-w-sm">
          <div className="text-[13px] text-ink-300">Nothing has been reported yet.</div>
          <div className="text-[11.5px] text-ink-500 mt-1.5 leading-snug">
            A finding appears here as soon as a step reports one. You decide which are real: each carries a Validate and a Discard.
          </div>
        </div>
      </div>
    );

  return (
    <div className="p-4 space-y-6 max-w-3xl">
      {/*
        * Said here too, not only on the Findings page.
        *
        * This tab is where a run's work is read while it is still fresh, and with the rules off it is
        * the one place that can mislead: the Confirmed group stays empty whatever the agents found, and
        * that reads as "nothing serious" rather than "nothing was re-proved".
        */}
      {!proof && (
        <div className="flex items-start gap-2.5 rounded-xl border border-warn/25 bg-warn/[0.06] px-3.5 py-3">
          <ShieldOff className="size-4 text-warn shrink-0 mt-px" />
          <p className="text-[12px] leading-relaxed text-ink-300">
            <span className="text-warn">The proof rules are off.</span>{' '}
            Nothing re-proves a finding in this run: no second agent, no independent re-prove, no skeptic. Everything
            below stays waiting on you until you validate or discard it yourself, and a report generated now prints
            these as reported rather than as proved.{' '}
            <Link to="/settings" className="text-acc-300 hover:underline">Settings → Proof</Link> turns them back on.
          </p>
        </div>
      )}
      <div className="flex flex-wrap items-center gap-1.5">
        {SEV.filter((s) => tally.bySeverity[s]).map((s) => (
          <span key={s} className={clsx('rounded-sm border px-2 py-0.5 font-mono text-[11px] tabular-nums', sevClass[s])}>
            {tally.bySeverity[s]} {s}
          </span>
        ))}
        {/* With the rules off this is not news, it is the setting — the banner above already said it. */}
        {proof && !tally.confirmed && <span className="text-[11.5px] text-ink-400">Nothing confirmed yet.</span>}
        {tally.candidates > 0 && (
          <span className="font-mono text-[11px] text-ink-400">· {tally.candidates} {proof ? 'waiting on you' : 'unproved'}</span>
        )}
        {/*
          * This tab is one run. The page is the target: the same missing header found three times in
          * three weeks is one fact, and you only see that across runs.
          */}
        <span className="ms-auto flex items-center gap-2.5">
          <Link to="/findings" className="flex items-center gap-1 text-[11.5px] text-ink-400 hover:text-ink-100 transition">
            All findings <ArrowRight className="size-3" />
          </Link>
          {engagementId && <ReportMenu engagementId={engagementId} />}
        </span>
      </div>

      <Group
        title="Confirmed"
        hint="Demonstrated, with the exchange that shows it. These are what the report is made of."
        icon={Check}
        tone="text-ok"
        list={findings.filter((f) => f.status === 'confirmed')}
        onChange={reload}
      />
      <Group
        title={proof ? 'Candidates' : 'Unproved'}
        hint={
          proof
            ? "Reported, waiting on you. Open one, read the exchange, and validate it or discard it with the reason. Until you do it is not a finding and does not belong in a client's report as one."
            : "Everything the run reported. Nothing here was re-proved, so each is an agent's word: open one, read the exchange, and validate it or discard it with the reason."
        }
        icon={ShieldQuestion}
        tone="text-warn"
        list={findings.filter((f) => f.status === 'candidate')}
        onChange={reload}
      />
      <Group
        title="Dropped"
        hint="Looked at and not believed. Kept so the next run does not spend its budget finding them again."
        icon={X}
        tone="text-ink-400"
        list={findings.filter((f) => f.status === 'dropped')}
        onChange={reload}
      />
    </div>
  );
}
