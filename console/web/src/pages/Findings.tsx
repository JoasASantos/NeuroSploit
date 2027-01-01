/**
 * Every finding, across every run.
 *
 * The tab inside a run answers "what did this piece of work turn up". This answers the other
 * question — "what do we know about this target" — and that one cuts across runs: the same missing
 * header found three times in three weeks is one fact, not three, and you only see it here.
 *
 * Grouping is the whole feature, so it is a choice rather than a fixed shape. By technique is how you
 * write a report; by target is how you hand work to whoever owns that host; by day is how you answer
 * "what changed since Tuesday". None of the three is the right default for everybody, so the choice
 * is remembered.
 *
 * What is validated and what is still waiting are never mixed. A group header counts them apart and
 * the filter can show one or the other, because the distance between "we showed" and "we think" is
 * the distance between a report that survives a client's review and one that does not.
 */
import { useEffect, useMemo, useState } from 'react';
import clsx from 'clsx';
import { Check, ChevronDown, ShieldQuestion, X } from 'lucide-react';
import { api } from '@/lib/api';
import { PageHeader } from '@/components/Shell';
import { Select } from '@/components/ui';
import { FindingCard, type Finding, type Tally } from '@/components/FindingsTab';

type GroupBy = 'technique' | 'target' | 'day' | 'run';
type Show = 'all' | 'confirmed' | 'candidate' | 'dropped';

interface Data {
  findings: Finding[];
  tally: Tally;
  runs: Record<string, string>;
  engagements: Record<string, string>;
}

const GROUPS: { value: GroupBy; label: string; hint: string }[] = [
  { value: 'technique', label: 'By test', hint: 'The class of problem. How a report is written.' },
  { value: 'target', label: 'By URL', hint: 'The endpoint or host. How work is handed to whoever owns it.' },
  { value: 'day', label: 'By day', hint: 'When it was found. How you answer "what changed since Tuesday".' },
  { value: 'run', label: 'By run', hint: 'The piece of work that turned it up.' },
];

const SHOW: { value: Show; label: string }[] = [
  { value: 'all', label: 'Everything' },
  { value: 'candidate', label: 'Waiting on you' },
  { value: 'confirmed', label: 'Validated' },
  { value: 'dropped', label: 'Discarded' },
];

const KEY = 'ns.findings.groupBy';

const day = (ms: number) => new Date(ms).toLocaleDateString(undefined, { year: 'numeric', month: 'short', day: 'numeric' });

/** The time of day, which is what you actually compare within a group. */
const clock = (ms: number) => new Date(ms).toLocaleTimeString(undefined, { hour: '2-digit', minute: '2-digit' });

export function FindingsPage() {
  const [d, setD] = useState<Data | null>(null);
  const [error, setError] = useState('');
  const [groupBy, setGroupBy] = useState<GroupBy>(() => (localStorage.getItem(KEY) as GroupBy) || 'technique');
  const [show, setShow] = useState<Show>('all');
  const [q, setQ] = useState('');
  const [shut, setShut] = useState<Set<string>>(new Set());

  const load = () =>
    api.get<Data>('/offensive/findings')
      .then(setD)
      .catch((e) => setError(String(e.message || e)));

  useEffect(() => { load(); }, []);

  const groups = useMemo(() => {
    if (!d) return [];
    const needle = q.trim().toLowerCase();
    const list = d.findings
      .filter((f) => show === 'all' || f.status === show)
      .filter((f) => !needle || `${f.title} ${f.target} ${f.technique} ${f.summary}`.toLowerCase().includes(needle));

    const keyOf = (f: Finding) =>
      groupBy === 'technique' ? f.technique || 'unclassified'
        : groupBy === 'target' ? f.target || 'no target recorded'
          : groupBy === 'day' ? day(f.createdAt)
            : d.runs[f.runId] || f.runId || 'no run';

    const by = new Map<string, Finding[]>();
    for (const f of list) (by.get(keyOf(f)) ?? by.set(keyOf(f), []).get(keyOf(f))!).push(f);

    return [...by.entries()]
      .map(([name, items]) => ({
        name,
        items: [...items].sort((a, b) => b.createdAt - a.createdAt),
        confirmed: items.filter((f) => f.status === 'confirmed').length,
        waiting: items.filter((f) => f.status === 'candidate').length,
        // Newest first by day, biggest first otherwise: a date list reads backwards in time, and a
        // technique list reads worst-problem-first.
        at: Math.max(...items.map((f) => f.createdAt)),
      }))
      .sort((a, b) => (groupBy === 'day' ? b.at - a.at : b.items.length - a.items.length));
  }, [d, groupBy, show, q]);

  const pick = (g: GroupBy) => {
    setGroupBy(g);
    localStorage.setItem(KEY, g);
  };

  if (error) return <div className="p-6 text-[13px] text-bad">{error}</div>;

  return (
    <>
      <PageHeader
        title="Findings"
        sub="Everything found, across every run. Grouped the way you need to read it — and what has been validated is never mixed with what is still waiting on you."
      />
      <div className="flex-1 overflow-y-auto">
        <div className="px-6 pb-10 space-y-5">
          <div className="flex flex-wrap items-center gap-2">
            <input
              className="field w-64"
              placeholder="Search title, URL or class"
              value={q}
              onChange={(e) => setQ(e.target.value)}
            />
            <Select className="w-40" value={groupBy} onChange={(v) => pick(v as GroupBy)} options={GROUPS.map((g) => ({ value: g.value, label: g.label }))} />
            <Select className="w-44" value={show} onChange={(v) => setShow(v as Show)} options={SHOW} />
            {d && (
              <span className="ms-auto flex items-center gap-2.5 font-mono text-[11.5px] text-ink-400 tabular-nums">
                <span className="text-ok">{d.tally.confirmed} validated</span>
                <span className="text-warn">{d.tally.candidates} waiting</span>
                <span>{d.tally.dropped} discarded</span>
              </span>
            )}
          </div>
          <p className="text-[11.5px] text-ink-500 leading-snug max-w-2xl">{GROUPS.find((g) => g.value === groupBy)?.hint}</p>

          {!d && <div className="py-16 text-center text-[13px] text-ink-400">Loading…</div>}
          {d && !groups.length && (
            <div className="py-16 text-center">
              <div className="text-[13px] text-ink-300">{d.findings.length ? 'Nothing matches.' : 'Nothing has been found yet.'}</div>
              <div className="text-[11.5px] text-ink-500 mt-1.5">
                {d.findings.length ? 'Change the filter, or clear the search.' : 'A finding appears here the moment a step reports one.'}
              </div>
            </div>
          )}

          <div className="space-y-3">
            {groups.map((g) => {
              const open = !shut.has(g.name);
              return (
                <section key={g.name} className="rounded-lg border border-edge/[0.07] bg-ink-850/40 overflow-hidden">
                  <button
                    className="w-full flex items-center gap-2.5 px-3 py-2.5 text-start hover:bg-edge/[0.02] transition"
                    onClick={() => setShut((s) => {
                      const next = new Set(s);
                      next.has(g.name) ? next.delete(g.name) : next.add(g.name);
                      return next;
                    })}
                  >
                    <ChevronDown className={clsx('size-3.5 shrink-0 text-ink-400 transition', !open && '-rotate-90')} />
                    <span dir="ltr" className="min-w-0 flex-1 truncate font-mono text-[12.5px] text-ink-50">{g.name}</span>
                    <span className="shrink-0 flex items-center gap-2 font-mono text-[11px] tabular-nums">
                      {g.confirmed > 0 && (
                        <span className="flex items-center gap-1 text-ok" title="Validated">
                          <Check className="size-3" />{g.confirmed}
                        </span>
                      )}
                      {g.waiting > 0 && (
                        <span className="flex items-center gap-1 text-warn" title="Waiting on you">
                          <ShieldQuestion className="size-3" />{g.waiting}
                        </span>
                      )}
                      {g.items.length !== g.confirmed + g.waiting && (
                        <span className="flex items-center gap-1 text-ink-500" title="Discarded">
                          <X className="size-3" />{g.items.length - g.confirmed - g.waiting}
                        </span>
                      )}
                    </span>
                  </button>
                  {open && (
                    <div className="px-2.5 pb-2.5 space-y-1.5">
                      {g.items.map((f) => (
                        <div key={f.id}>
                          {/* The time sits outside the card: within a group it is the one thing you scan. */}
                          <div className="flex items-center gap-2 px-1 pb-1 pt-1 font-mono text-[10.5px] text-ink-500 whitespace-nowrap overflow-hidden">
                            <span className="shrink-0" title={new Date(f.createdAt).toString()}>{clock(f.createdAt)}</span>
                            {groupBy !== 'day' && <span className="shrink-0">{day(f.createdAt)}</span>}
                            {groupBy !== 'run' && d?.runs[f.runId] && <span className="truncate max-w-[14rem]">{d.runs[f.runId]}</span>}
                            {groupBy !== 'target' && <span dir="ltr" className="truncate">{f.target}</span>}
                          </div>
                          <FindingCard f={f} onChange={load} />
                        </div>
                      ))}
                    </div>
                  )}
                </section>
              );
            })}
          </div>
        </div>
      </div>
    </>
  );
}
