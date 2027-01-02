/**
 * Every finding, across every run.
 *
 * The tab inside a run answers "what did this piece of work turn up". This answers the other
 * question — "what do we know about this target" — and that one cuts across runs: the same missing
 * header found three times in three weeks is one fact, not three, and you only see it here.
 *
 * Grouping is the whole feature, so it is a choice rather than a fixed shape. By site is how you open
 * a host and read everything under it, and it is the default because the first question about a test
 * is what is wrong with that target; by technique is how you write a report; by day is how you answer
 * "what changed since Tuesday". The choice is remembered once it is made.
 *
 * What is validated and what is still waiting are never mixed. A group header counts them apart and
 * the filter can show one or the other, because the distance between "we showed" and "we think" is
 * the distance between a report that survives a client's review and one that does not.
 */
import { useEffect, useMemo, useState } from 'react';
import clsx from 'clsx';
import { Check, ChevronDown, ChevronRight, ShieldOff, ShieldQuestion, X } from 'lucide-react';
import { Link } from 'react-router-dom';
import { api } from '@/lib/api';
import { PageHeader } from '@/components/Shell';
import { Modal, Select } from '@/components/ui';
import { FindingCard, SEV, sevClass, type Finding, type Tally } from '@/components/FindingsTab';

type GroupBy = 'technique' | 'site' | 'day' | 'run';
type Show = 'all' | 'confirmed' | 'candidate' | 'dropped';

interface Data {
  findings: Finding[];
  tally: Tally;
  /** Whether the proof rules are on for this space. Off, this page is the only thing that validates. */
  proof: boolean;
  runs: Record<string, string>;
  engagements: Record<string, string>;
}

const GROUPS: { value: GroupBy; label: string; hint: string }[] = [
  { value: 'technique', label: 'By test', hint: 'The class of problem. How a report is written.' },
  { value: 'site', label: 'By site', hint: 'The host it lives on. One row per site; open it for the endpoints underneath.' },
  { value: 'day', label: 'By day', hint: 'When it was found. How you answer "what changed since Tuesday".' },
  { value: 'run', label: 'By run', hint: 'The piece of work that turned it up.' },
];

/**
 * With the proof rules on, a candidate is waiting its turn in a pipeline that is still running.
 * With them off there is no pipeline: it is simply a finding nobody has proved, and calling that
 * "waiting on you" describes a queue that does not exist.
 */
const SHOW = (proof: boolean): { value: Show; label: string }[] => [
  { value: 'all', label: 'Everything' },
  { value: 'candidate', label: proof ? 'Waiting on you' : 'Unproved' },
  { value: 'confirmed', label: 'Validated' },
  { value: 'dropped', label: 'Discarded' },
];

const KEY = 'ns.findings.groupBy.v2';

/**
 * The host a target belongs to.
 *
 * Grouping by the whole URL gave one row per endpoint — ten rows that differ in their last segment
 * and read as one wall. The host is the thing somebody owns and the thing work is handed over by;
 * the endpoints belong underneath it.
 */
function siteOf(target: string): string {
  const t = (target || '').trim();
  if (!t) return 'no target recorded';
  try {
    return new URL(t).host;
  } catch {
    // Not a URL: a bare host, an IP, a host:port, or free text. Take what looks like the authority.
    return t.replace(/^[a-z0-9+.-]+:\/\//i, '').split(/[/?#]/)[0] || t;
  }
}

/** What to call a site in a heading, when the findings tell us anything about it. */
function siteTitle(host: string, items: { technique: string; summary: string; title: string }[]): string {
  const text = items.map((f) => `${f.title} ${f.summary}`).join(' ');
  const m = text.match(/\b(OWASP Juice Shop|WordPress|Jenkins|GitLab|Grafana|Keycloak|Confluence|Jira|SharePoint|Tomcat|Drupal|Joomla)\b/i);
  return m ? m[1] : host;
}

/** The path part, for the endpoint rows inside a site. */
function pathOf(target: string): string {
  const t = (target || '').trim();
  try {
    const u = new URL(t);
    return (u.pathname || '/') + (u.search || '');
  } catch {
    const rest = t.replace(/^[a-z0-9+.-]+:\/\//i, '');
    const i = rest.indexOf('/');
    return i < 0 ? '/' : rest.slice(i);
  }
}

const day = (ms: number) => new Date(ms).toLocaleDateString(undefined, { year: 'numeric', month: 'short', day: 'numeric' });

/** The time of day, which is what you actually compare within a group. */
const clock = (ms: number) => new Date(ms).toLocaleTimeString(undefined, { hour: '2-digit', minute: '2-digit' });

export function FindingsPage() {
  const [d, setD] = useState<Data | null>(null);
  const [error, setError] = useState('');
  const [groupBy, setGroupBy] = useState<GroupBy>(() => (localStorage.getItem(KEY) as GroupBy) || 'site');
  const [show, setShow] = useState<Show>('all');
  const [q, setQ] = useState('');
  const [shut, setShut] = useState<Set<string>>(new Set());
  const [openSite, setOpenSite] = useState<string | null>(null);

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
        : groupBy === 'site' ? siteOf(f.target)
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
    <div className="h-full overflow-auto">
      <div className="mx-auto max-w-[1100px] px-8 py-9">
        <PageHeader
          title="Findings"
          sub="Everything found, across every run. Grouped the way you need to read it — and what has been validated is never mixed with what is still waiting on you."
        />
        <div className="space-y-5">
          {/*
            * Proof off, nothing here moves on its own.
            *
            * The queue looks identical either way: candidates waiting, a validated count that does not
            * rise. With the rules on that means the work is in flight. With them off it means there is
            * no second agent coming, no skeptic, no quorum to close — this page is the only thing that
            * will ever validate anything, and somebody who does not know that waits for a run that is
            * already finished. So it is said once, at the top, with the way out of it.
            */}
          {d && !d.proof && (
            <div className="flex items-start gap-2.5 rounded-xl border border-warn/25 bg-warn/[0.06] px-3.5 py-3">
              <ShieldOff className="size-4 text-warn shrink-0 mt-px" />
              <p className="text-[12px] text-ink-300 leading-relaxed">
                <span className="text-warn">The proof rules are off.</span>{' '}
                Nothing re-proves a finding here: no second agent, no independent re-prove, no skeptic. Everything an
                agent reports stays waiting on you until you validate or discard it yourself, and a report generated
                now prints these as reported rather than as proved.{' '}
                <Link to="/settings" className="text-acc-300 hover:underline">Settings → Proof</Link> turns them back on.
              </p>
            </div>
          )}
          <div className="flex flex-wrap items-center gap-2">
            <input
              className="field w-64"
              placeholder="Search title, URL or class"
              value={q}
              onChange={(e) => setQ(e.target.value)}
            />
            <Select className="w-40" value={groupBy} onChange={(v) => pick(v as GroupBy)} options={GROUPS.map((g) => ({ value: g.value, label: g.label }))} />
            <Select className="w-44" value={show} onChange={(v) => setShow(v as Show)} options={SHOW(d?.proof !== false)} />
            {d && (
              <span className="ms-auto flex items-center gap-2.5 font-mono text-[11.5px] text-ink-400 tabular-nums">
                <span className="text-ok">{d.tally.confirmed} validated</span>
                <span className="text-warn">{d.tally.candidates} {d.proof ? 'waiting' : 'unproved'}</span>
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
                    onClick={() => {
                      // A site holds many endpoints; opening it inline would rebuild the wall this
                      // grouping exists to remove. The others are short and expand where they are.
                      if (groupBy === 'site') return setOpenSite(g.name);
                      setShut((s) => {
                        const next = new Set(s);
                        next.has(g.name) ? next.delete(g.name) : next.add(g.name);
                        return next;
                      });
                    }}
                  >
                    {groupBy === 'site'
                      ? <ChevronRight className="size-3.5 shrink-0 text-ink-400" />
                      : <ChevronDown className={clsx('size-3.5 shrink-0 text-ink-400 transition', !open && '-rotate-90')} />}
                    <span className="min-w-0 flex-1">
                      {groupBy === 'site' ? (
                        <>
                          <span className="block truncate text-[13px] text-ink-50">{siteTitle(g.name, g.items)}</span>
                          <span dir="ltr" className="mt-0.5 block truncate font-mono text-[10.5px] text-ink-400">
                            {g.name} · {new Set(g.items.map((f) => f.target)).size} endpoints
                          </span>
                        </>
                      ) : (
                        <span dir="ltr" className="block truncate font-mono text-[12.5px] text-ink-50">{g.name}</span>
                      )}
                    </span>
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
                  {open && groupBy !== 'site' && (
                    <div className="px-2.5 pb-2.5 space-y-1.5">
                      {g.items.map((f) => (
                        <div key={f.id}>
                          {/* The time sits outside the card: within a group it is the one thing you scan. */}
                          <div className="flex items-center gap-2 px-1 pb-1 pt-1 font-mono text-[10.5px] text-ink-500 whitespace-nowrap overflow-hidden">
                            <span className="shrink-0" title={new Date(f.createdAt).toString()}>{clock(f.createdAt)}</span>
                            {groupBy !== 'day' && <span className="shrink-0">{day(f.createdAt)}</span>}
                            {groupBy !== 'run' && d?.runs[f.runId] && <span className="truncate max-w-[14rem]">{d.runs[f.runId]}</span>}
                            <span dir="ltr" className="truncate">{f.target}</span>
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

          {openSite && (() => {
            const g = groups.find((x) => x.name === openSite);
            if (!g) return null;
            // Endpoint by endpoint inside the site, worst first, so the modal is read the way the
            // page is: the thing that matters is at the top.
            const byEndpoint = new Map<string, Finding[]>();
            for (const f of g.items) {
              const k = f.target || 'no target recorded';
              (byEndpoint.get(k) ?? byEndpoint.set(k, []).get(k)!).push(f);
            }
            /*
             * Worst endpoint first, and worst finding within it.
             *
             * The outer list is newest-first, which is right for a page you scan for what changed.
             * Inside one site it is wrong: it opened on /robots.txt because that was reported last,
             * and the two mediums were below the fold. Somebody opening a site wants to know how bad
             * it is, and the answer should be the first thing on screen.
             */
            const worst = (items: Finding[]) => Math.min(...items.map((f) => SEV.indexOf(f.severity)));
            const endpoints = [...byEndpoint.entries()]
              .map(([endpoint, items]) => [endpoint, [...items].sort((a, b) => SEV.indexOf(a.severity) - SEV.indexOf(b.severity))] as const)
              .sort((a, b) => worst(a[1]) - worst(b[1]));
            const counts = SEV.map((sv) => [sv, g.items.filter((f) => f.severity === sv).length] as const).filter(([, n]) => n > 0);
            return (
              <Modal open onClose={() => setOpenSite(null)} title={siteTitle(g.name, g.items)} width={900}>
                <div className="space-y-4">
                  <div className="flex flex-wrap items-center gap-x-3 gap-y-1.5 font-mono text-[11px]">
                    <span dir="ltr" className="text-ink-300">{g.name}</span>
                    <span className="text-ink-500">{byEndpoint.size} endpoints</span>
                    {g.confirmed > 0 && <span className="text-ok">{g.confirmed} validated</span>}
                    {g.waiting > 0 && <span className="text-warn">{g.waiting} waiting on you</span>}
                    {/* How bad this site is, before you read a word of it. */}
                    <span className="flex flex-wrap items-center gap-1">
                      {counts.map(([sv, n]) => (
                        <span key={sv} className={clsx('rounded-sm border px-1.5 py-px text-[10px] uppercase tracking-[0.07em] tabular-nums', sevClass[sv])}>
                          {n} {sv}
                        </span>
                      ))}
                    </span>
                  </div>
                  <div className="max-h-[68vh] space-y-4 overflow-y-auto pe-1">
                    {endpoints.map(([endpoint, items]) => (
                      <section key={endpoint} className="space-y-1.5">
                        <div dir="ltr" className="flex items-baseline gap-2 border-b border-edge/[0.06] pb-1">
                          <span className="min-w-0 flex-1 truncate font-mono text-[12px] text-ink-100">{pathOf(endpoint)}</span>
                          <span className="shrink-0 font-mono text-[10.5px] text-ink-500 tabular-nums">{items.length}</span>
                        </div>
                        {items.map((f) => (
                          <div key={f.id}>
                            <div className="px-1 pb-1 pt-0.5 font-mono text-[10px] text-ink-500">
                              {clock(f.createdAt)} · {day(f.createdAt)}
                              {d?.runs[f.runId] ? ` · ${d.runs[f.runId]}` : ''}
                            </div>
                            <FindingCard f={f} onChange={load} />
                          </div>
                        ))}
                      </section>
                    ))}
                  </div>
                </div>
              </Modal>
            );
          })()}
        </div>
      </div>
    </div>
  );
}
