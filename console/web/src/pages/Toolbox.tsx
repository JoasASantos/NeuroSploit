/**
 * Toolbox: the 240 tools the engine knows, and which of them this machine has.
 *
 * Written against issue #169, which was about the v4 version of this page. Four things it did wrong and
 * this one does not:
 *
 *   - It could hang for ever. Every request has a deadline on the server, and a failure here is an
 *     error with a Retry beside it rather than a page that says "Loading…" until you give up.
 *   - It showed 240 cards reading "Not checked" and a status filter that matched nothing. This one
 *     checks what is on screen as soon as it opens, and remembers the answers.
 *   - It showed "Missing" when the check itself had failed. A tool whose check errored says so, in its
 *     own colour: "Docker is not installed" is not "ffuf is not installed".
 *   - It threw the engine's `[auto] …` banner at you as the error message. The server strips it.
 */
import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import clsx from 'clsx';
import { AlertTriangle, Check, RefreshCw, Search, ShieldAlert, Terminal, X } from 'lucide-react';
import { api } from '@/lib/api';
import { PageHeader } from '@/components/Shell';
import { Button, toast } from '@/components/ui';
import { useT } from '@/lib/i18n';

interface Tool {
  id: string;
  name: string;
  binary: string;
  category: string;
  intrusive?: boolean;
  requiresRoot?: boolean;
  installHint?: string;
}

interface ToolCheck {
  tool: string;
  installed: boolean;
  version?: string;
  error?: string;
}

type Filter = 'all' | 'installed' | 'missing' | 'unchecked';

/** Remembered between page loads, so opening the page does not re-ask about 240 tools every time. */
const CACHE = 'neurosploit.toolbox.checks';
const readCache = (): Record<string, ToolCheck> => {
  try {
    return JSON.parse(localStorage.getItem(CACHE) || '{}');
  } catch {
    return {};
  }
};

export function ToolboxPage() {
  // `t` is the tool in the list below, so the translator is `tr` here.
  const tr = useT();
  const [tools, setTools] = useState<Tool[] | null>(null);
  const [engine, setEngine] = useState<string | null>(null);
  const [error, setError] = useState('');
  const [checks, setChecks] = useState<Record<string, ToolCheck>>(readCache);
  const [busy, setBusy] = useState(false);
  const [q, setQ] = useState('');
  const [cat, setCat] = useState<string | null>(null);
  const [filter, setFilter] = useState<Filter>('all');
  const cancel = useRef<AbortController | null>(null);

  const load = useCallback(() => {
    setError('');
    setTools(null);
    api
      .get<{ engine: string | null; tools: Tool[] }>('/offensive/toolbox')
      .then((d) => {
        setTools(d.tools);
        setEngine(d.engine);
      })
      .catch((e) => setError(String(e.message || e)));
  }, []);

  useEffect(load, [load]);

  const remember = (rows: ToolCheck[]) =>
    setChecks((c) => {
      const next = { ...c };
      for (const r of rows) next[r.tool] = r;
      localStorage.setItem(CACHE, JSON.stringify(next));
      return next;
    });

  /** Ask about a batch. The server has the deadline; this has the cancel. */
  const run = async (ids: string[]) => {
    if (!ids.length || busy) return;
    cancel.current?.abort();
    const mine = new AbortController();
    cancel.current = mine;
    setBusy(true);
    try {
      // In batches, so a long list shows progress instead of one long wait.
      for (let i = 0; i < ids.length; i += 40) {
        if (mine.signal.aborted) break;
        const { checks: rows } = await api.post<{ checks: ToolCheck[] }>('/offensive/toolbox/check', { tools: ids.slice(i, i + 40) });
        remember(rows);
      }
    } catch (e: any) {
      if (!mine.signal.aborted) toast(String(e.message || e), 'error');
    } finally {
      if (cancel.current === mine) {
        cancel.current = null;
        setBusy(false);
      }
    }
  };

  const categories = useMemo(() => {
    const by = new Map<string, number>();
    for (const t of tools ?? []) by.set(t.category, (by.get(t.category) ?? 0) + 1);
    return [...by].sort((a, b) => b[1] - a[1]);
  }, [tools]);

  const shown = useMemo(() => {
    const needle = q.trim().toLowerCase();
    return (tools ?? []).filter((t) => {
      if (cat && t.category !== cat) return false;
      if (needle && !`${t.id} ${t.name} ${t.binary} ${t.category}`.toLowerCase().includes(needle)) return false;
      const c = checks[t.id];
      if (filter === 'installed') return c?.installed;
      if (filter === 'missing') return c && !c.installed && !c.error;
      if (filter === 'unchecked') return !c;
      return true;
    });
  }, [tools, q, cat, filter, checks]);

  // What is on screen gets checked when the page opens, which is what makes the status filters mean
  // anything. Only the unchecked ones, and only the first screenful: 240 checks nobody asked for is the
  // other way to make a page unusable.
  const shownIds = shown.map((t) => t.id);
  const firstRun = useRef(false);
  useEffect(() => {
    if (firstRun.current || !tools?.length) return;
    firstRun.current = true;
    const pending = shownIds.filter((id) => !checks[id]).slice(0, 60);
    if (pending.length) void run(pending);
  }, [tools]);

  const counts = useMemo(() => {
    let installed = 0;
    let missing = 0;
    let failed = 0;
    for (const t of tools ?? []) {
      const c = checks[t.id];
      if (!c) continue;
      if (c.error) failed++;
      else if (c.installed) installed++;
      else missing++;
    }
    return { installed, missing, failed, checked: installed + missing + failed };
  }, [tools, checks]);

  if (error)
    return (
      <div className="grid h-full place-items-center px-8">
        <div className="max-w-md text-center">
          <div className="mx-auto mb-4 grid size-12 place-items-center rounded-xl bg-bad/10">
            <AlertTriangle className="size-5 text-bad" />
          </div>
          <div className="text-[14px] text-ink-100">{error}</div>
          <div className="mt-1.5 text-[12px] leading-snug text-ink-400">
            The toolbox asks the NeuroSploit engine what this machine has. Install it, or point{' '}
            <span className="font-mono text-ink-300">NEUROSPLOIT_BIN</span> at it.
          </div>
          <Button className="mt-5" icon={<RefreshCw className="size-3.5" />} onClick={load}>
            {tr('Retry')}
          </Button>
        </div>
      </div>
    );

  return (
    <div className="h-full overflow-auto">
      <div className="mx-auto max-w-[1080px] px-8 py-9">
        <PageHeader
          title={tr('Toolbox')}
          sub={tr('What the engine can run, and what this machine actually has. Checking asks the engine; nothing here installs anything on its own.')}
          actions={
            <>
              {busy ? (
                <Button icon={<X className="size-4" />} onClick={() => cancel.current?.abort()}>
                  {tr('Stop checking')}
                </Button>
              ) : (
                <Button icon={<Check className="size-4" />} onClick={() => run(shownIds)}>
                  {shownIds.length > 0 ? tr('Check these ({n})', { n: shownIds.length }) : tr('Check these')}
                </Button>
              )}
              <Button
                icon={<RefreshCw className="size-4" />}
                onClick={() =>
                  api
                    .post<{ tools: Tool[] }>('/offensive/toolbox/refresh')
                    .then((d) => (setTools(d.tools), toast('Catalogue re-read from the engine.', 'ok')))
                    .catch((e) => toast(String(e.message || e), 'error'))
                }
              >
                {tr('Re-read')}
              </Button>
            </>
          }
        />

        {!tools ? (
          <div className="py-16 text-center text-[13px] text-ink-400">{tr('Asking the engine…')}</div>
        ) : (
          <>
            <div className="mb-4 flex flex-wrap items-center gap-3">
              <div className="field !py-0 flex max-w-[320px] flex-1 items-center gap-2">
                <Search className="size-3.5 text-ink-400" />
                <input className="flex-1 bg-transparent py-2 outline-none" placeholder={tr('Search name, binary or category')} value={q} onChange={(e) => setQ(e.target.value)} />
              </div>
              <div className="flex items-center gap-1 rounded-lg border border-edge/[0.06] bg-edge/[0.02] p-0.5">
                {(
                  [
                    ['all', tr('All {n}', { n: tools.length })],
                    ['installed', tr('Here {n}', { n: counts.installed })],
                    ['missing', tr('Missing {n}', { n: counts.missing })],
                    ['unchecked', tr('Unchecked {n}', { n: tools.length - counts.checked })],
                  ] as const
                ).map(([k, label]) => (
                  <button
                    key={k}
                    onClick={() => setFilter(k)}
                    className={clsx('h-7 rounded-md px-2.5 text-[12px] font-medium transition', filter === k ? 'bg-edge/[0.08] text-ink-50' : 'text-ink-400 hover:text-ink-100')}
                  >
                    {label}
                  </button>
                ))}
              </div>
              {busy && <span className="text-[11.5px] text-ink-400">{tr('checking…')}</span>}
            </div>

            <div className="mb-5 flex flex-wrap items-center gap-1.5">
              <button
                onClick={() => setCat(null)}
                className={clsx('h-7 rounded-lg px-3 text-[12px] font-medium transition', cat === null ? 'bg-acc-500 text-white' : 'bg-edge/[0.04] text-ink-300 hover:bg-edge/[0.08] hover:text-ink-100')}
              >
                {tr('Every category')}
              </button>
              {categories.map(([name, n]) => (
                <button
                  key={name}
                  onClick={() => setCat(name === cat ? null : name)}
                  className={clsx('h-7 rounded-lg px-3 text-[12px] font-medium transition', cat === name ? 'bg-acc-500 text-white' : 'bg-edge/[0.04] text-ink-300 hover:bg-edge/[0.08] hover:text-ink-100')}
                >
                  {name} <span className="text-[10px] opacity-60">({n})</span>
                </button>
              ))}
            </div>

            {engine && <div dir="ltr" className="mb-4 truncate font-mono text-[11px] text-ink-500">engine: {engine}</div>}

            {counts.failed > 0 && (
              <div className="mb-4 flex gap-2.5 rounded-lg border border-warn/20 bg-warn/[0.06] px-3 py-2.5 text-[12.5px] leading-relaxed text-ink-200">
                <AlertTriangle className="mt-0.5 size-4 shrink-0 text-warn" />
                <span>
                  {counts.failed === 1
                    ? tr('One check could not be made. That is not the same as the tool being missing — the reason is on the card.')
                    : tr('{n} checks could not be made. That is not the same as the tool being missing — the reason is on the card.', { n: counts.failed })}
                </span>
              </div>
            )}

            <div className="grid grid-cols-1 gap-2 md:grid-cols-2 lg:grid-cols-3">
              {shown.map((t) => {
                const c = checks[t.id];
                return (
                  <div
                    key={t.id}
                    className={clsx(
                      'rounded-lg border p-3 transition',
                      c?.error ? 'border-warn/25 bg-warn/[0.04]' : c?.installed ? 'border-ok/20 bg-ok/[0.03]' : c ? 'border-edge/[0.06] bg-ink-850' : 'border-edge/[0.05] bg-ink-850/60',
                    )}
                  >
                    <div className="flex items-start gap-2">
                      <Terminal className={clsx('mt-0.5 size-3.5 shrink-0', c?.installed ? 'text-ok' : c?.error ? 'text-warn' : 'text-ink-500')} />
                      <div className="min-w-0 flex-1">
                        <div className="truncate text-[13px] text-ink-50">{t.name}</div>
                        <div dir="ltr" className="truncate font-mono text-[11px] text-ink-400">{t.binary || t.id}</div>
                      </div>
                      {t.intrusive && (
                        <span title="Intrusive: gated by the engagement scope" className="shrink-0">
                          <ShieldAlert className="size-3.5 text-warn" />
                        </span>
                      )}
                    </div>
                    <div className="mt-2 min-w-0 truncate text-[11.5px] leading-snug">
                      {!c ? (
                        <span className="text-ink-500">{tr('not checked')}</span>
                      ) : c.error ? (
                        <span className="block truncate text-warn" title={c.error}>{c.error}</span>
                      ) : c.installed ? (
                        <span className="block truncate text-ok" title={c.version}><span dir="ltr">{c.version || tr('here')}</span></span>
                      ) : (
                        <span className="block truncate text-ink-400" title={t.installHint}>{t.installHint || tr('not on this machine')}</span>
                      )}
                    </div>
                  </div>
                );
              })}
              {!shown.length && (
                <div className="col-span-full py-10 text-center text-[13px] text-ink-400">
                  {filter === 'installed' && !counts.checked ? tr('Nothing has been checked yet — press “Check these”.') : tr('No tool matches.')}
                </div>
              )}
            </div>
          </>
        )}
      </div>
    </div>
  );
}
