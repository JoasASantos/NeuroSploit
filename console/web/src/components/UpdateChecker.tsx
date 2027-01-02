import { useCallback, useEffect, useState } from 'react';
import { Download, X, Clock, Sparkles, ExternalLink, Loader2, Check, AlertTriangle } from 'lucide-react';
import { api } from '@/lib/api';
import { fmtDay } from '@/lib/format';

interface ReleaseInfo {
  version: string;
  tag: string;
  url: string;
  body: string;
  publishedAt: string;
}

interface UpdateState {
  current: string;
  latest: ReleaseInfo | null;
  /** From the server: a newer version, or the same version with commits this copy lacks (a release re-tagged). */
  available?: boolean;
  behindBy?: number | null;
  error?: string;
}

/** Whether there is something to install; older servers don't send `available`. */
const hasNew = (u: UpdateState | null) => !!u?.latest && (u.available ?? semverGt(u.latest.version, u.current));
/** Snooze/skip are remembered per release *and* per commit, so a re-tagged release asks again. */
const releaseKey = (u: UpdateState) => `${u.latest?.version}:${u.behindBy ?? 0}`;

const STORAGE_KEY = 'neurosploit.update';
const CHECK_INTERVAL = 6 * 60 * 60 * 1000; // 6 hours (the server caches GitHub's answer for an hour)
const SNOOZE_INTERVAL = 3 * 24 * 60 * 60 * 1000; // 3 days

function semverGt(a: string, b: string): boolean {
  const pa = a.split('.').map(Number);
  const pb = b.split('.').map(Number);
  for (let i = 0; i < 3; i++) {
    if ((pa[i] || 0) > (pb[i] || 0)) return true;
    if ((pa[i] || 0) < (pb[i] || 0)) return false;
  }
  return false;
}

function formatDate(iso: string): string {
  try {
    return fmtDay(new Date(iso).getTime(), { month: 'short', day: 'numeric', year: 'numeric' });
  } catch {
    return iso;
  }
}

const plain = (t: string) => t.replace(/\*\*|__|`/g, '').replace(/\[([^\]]+)\]\([^)]+\)/g, '$1').trim();
const clip = (t: string, n = 150) => (t.length > n ? t.slice(0, n - 1).replace(/\s+\S*$/, '') + '…' : t);

/**
 * The release notes as a few readable lines: one per section ("### Title — what it does"), or the top-level
 * bullets when the notes have no sections. Nested bullets and fragments are left out.
 */
function parseChangelog(body: string): string[] {
  const sections = body.split(/^#{2,4}\s+/m).slice(1).map((sec) => {
    const [title, ...rest] = sec.split('\n');
    const first = rest.map((l) => l.trim()).find((l) => l && !l.startsWith('#') && !/^full changelog/i.test(l)) || '';
    const lead = plain(first.replace(/^[-*]\s+/, '')).split(/(?<=[.!?])\s/)[0];
    return { title: plain(title), lead };
  }).filter((x) => x.title && !/^(neurosploit v|full changelog)/i.test(x.title));
  if (sections.length >= 2) return sections.slice(0, 8).map((x) => clip(x.lead ? `${x.title} — ${x.lead}` : x.title));
  return body
    .split('\n')
    .filter((l) => /^[-*]\s/.test(l))
    .map((l) => clip(plain(l.replace(/^[-*]\s+/, ''))))
    .filter((l) => l.length > 20)
    .slice(0, 8);
}


type ApplyResult = { ok: boolean; status?: string; message?: string; error?: string };

/** Starts the update and follows it to the end: steps, failure, or the restart and a page reload. */
async function runUpdate(onProgress: (r: ApplyResult) => void) {
  const start = await api.post<ApplyResult>('/update/apply', {});
  onProgress(start);
  if (!start.ok) return;
  let restarting = false;
  for (let i = 0; i < 900; i++) {
    await new Promise((r) => setTimeout(r, 1500));
    let st: any;
    try { st = await api.get<any>('/update/status'); } catch {
      // The server is restarting: wait for it to answer again, then reload.
      if (!restarting) onProgress({ ok: true, status: 'running', message: 'Restarting NeuroSploit…' });
      restarting = true;
      continue;
    }
    if (st.failed) return onProgress({ ok: false, error: st.error || 'Update failed' });
    if (st.done) {
      if (st.upToDate) return onProgress({ ok: true, status: 'up-to-date', message: st.message });
      onProgress({ ok: true, status: 'updated', message: 'Updated. Reloading…' });
      setTimeout(() => window.location.reload(), 2500);
      return;
    }
    onProgress({ ok: true, status: 'running', message: `${st.step}…` });
  }
  onProgress({ ok: false, error: 'The update is taking too long. Check data/update-status.json.' });
}

export function UpdateChecker() {
  const [update, setUpdate] = useState<UpdateState | null>(null);
  const [showPopup, setShowPopup] = useState(false);
  const [dismissed, setDismissed] = useState(false);
  const [applying, setApplying] = useState(false);
  const [applyResult, setApplyResult] = useState<{ ok: boolean; status?: string; message?: string; error?: string } | null>(null);

  const checkForUpdate = useCallback(async (force = false) => {
    try {
      const data = await api.get<UpdateState>(`/update/check${force ? '?force=1' : ''}`);
      setUpdate(data);
      if (hasNew(data)) {
        const stored = localStorage.getItem(STORAGE_KEY);
        if (stored) {
          try {
            const s = JSON.parse(stored);
            if (s.snoozedUntil && Date.now() < s.snoozedUntil && s.version === releaseKey(data)) return;
            if (s.dismissed === releaseKey(data)) return;
          } catch {}
        }
        setShowPopup(true);
      }
    } catch {}
  }, []);

  useEffect(() => {
    const stored = localStorage.getItem(STORAGE_KEY);
    let lastCheck = 0;
    if (stored) {
      try { lastCheck = JSON.parse(stored).lastCheck || 0; } catch {}
    }
    if (Date.now() - lastCheck > CHECK_INTERVAL) {
      setTimeout(() => checkForUpdate(), 5000);
    }
    const interval = setInterval(() => checkForUpdate(), CHECK_INTERVAL);
    return () => clearInterval(interval);
  }, [checkForUpdate]);

  useEffect(() => {
    if (update?.latest) {
      const stored = localStorage.getItem(STORAGE_KEY);
      const prev = stored ? JSON.parse(stored) : {};
      localStorage.setItem(STORAGE_KEY, JSON.stringify({ ...prev, lastCheck: Date.now() }));
    }
  }, [update]);

  const handleUpdate = async () => {
    setApplying(true);
    setApplyResult(null);
    try {
      await runUpdate(setApplyResult);
    } catch (e: any) {
      setApplyResult({ ok: false, error: e.message || 'Update failed' });
    } finally {
      setApplying(false);
    }
  };

  const handleSnooze = () => {
    if (update?.latest) {
      localStorage.setItem(STORAGE_KEY, JSON.stringify({
        lastCheck: Date.now(),
        snoozedUntil: Date.now() + SNOOZE_INTERVAL,
        version: releaseKey(update),
      }));
    }
    setShowPopup(false);
  };

  const handleDismiss = () => {
    if (update?.latest) {
      localStorage.setItem(STORAGE_KEY, JSON.stringify({
        lastCheck: Date.now(),
        dismissed: releaseKey(update),
      }));
    }
    setShowPopup(false);
    setDismissed(true);
  };

  if (!showPopup || !update?.latest || dismissed) return null;

  const changes = parseChangelog(update.latest.body);

  return (
    <div className="fixed inset-0 z-[200] flex items-center justify-center">
      {/* backdrop */}
      <div className="absolute inset-0 bg-black/60 backdrop-blur-sm" onClick={handleSnooze} />

      {/* modal */}
      <div className="relative w-[460px] rounded-xl border border-edge/[0.08] bg-[#13131a] shadow-2xl shadow-black/50 overflow-hidden animate-in fade-in zoom-in-95 duration-300">
        {/* glow header */}
        <div className="relative overflow-hidden px-7 pt-7 pb-5">
          <div className="absolute -top-20 -right-20 size-40 rounded-full bg-acc-500/20 blur-3xl" />
          <div className="absolute -top-10 -left-10 size-28 rounded-full bg-acc-400/10 blur-2xl" />

          <button
            onClick={handleSnooze}
            className="absolute top-4 right-4 size-8 grid place-items-center rounded-lg text-ink-400 hover:text-ink-100 hover:bg-edge/[0.06] transition"
          >
            <X className="size-4" />
          </button>

          <div className="relative flex items-center gap-3 mb-4">
            <div className="size-11 rounded-xl bg-gradient-to-br from-acc-400 to-acc-600 grid place-items-center shadow-lg shadow-acc-500/25">
              <Sparkles className="size-5 text-white" />
            </div>
            <div>
              <h2 className="text-[17px] font-semibold text-ink-50">Update Available</h2>
              <p className="text-[12px] text-ink-400">A new version of NeuroSploit is ready</p>
            </div>
          </div>

          {/* version badge */}
          <div className="relative flex items-center gap-3">
            <div className="flex items-center gap-2 rounded-lg bg-edge/[0.04] border border-edge/[0.06] px-3 py-1.5">
              <span className="text-[12px] text-ink-400">Current</span>
              <span className="text-[13px] font-mono font-medium text-ink-200">v{update.current}</span>
              {update.current === update.latest.version && !!update.behindBy && <span className="text-[11px] text-ink-500">{update.behindBy} commit{update.behindBy > 1 ? 's' : ''} behind</span>}
            </div>
            <svg className="size-4 text-ink-500" viewBox="0 0 16 16" fill="none"><path d="M3 8h10m0 0L9 4m4 4L9 12" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" strokeLinejoin="round" /></svg>
            <div className="flex items-center gap-2 rounded-lg bg-acc-500/10 border border-acc-400/20 px-3 py-1.5">
              <span className="text-[12px] text-acc-300">Latest</span>
              <span className="text-[13px] font-mono font-semibold text-acc-200">v{update.latest.version}</span>
            </div>
          </div>
        </div>

        {/* changelog */}
        {changes.length > 0 && (
          <div className="px-7 pb-4">
            <h3 className="text-[11px] uppercase tracking-[0.12em] text-ink-500 font-medium mb-2.5">What's new</h3>
            <ul className="space-y-1.5">
              {changes.map((c, i) => (
                <li key={i} className="flex items-start gap-2 text-[12.5px] text-ink-200 leading-snug">
                  <span className="size-1.5 rounded-full bg-acc-400/60 mt-1.5 shrink-0" />
                  {c}
                </li>
              ))}
            </ul>
            {update.latest.publishedAt && (
              <div className="text-[11px] text-ink-500 mt-3">
                Released {formatDate(update.latest.publishedAt)}
              </div>
            )}
          </div>
        )}

        {/* apply result */}
        {applyResult && (
          <div className={`mx-7 mb-3 rounded-lg px-3 py-2 text-[12.5px] flex items-center gap-2 ${applyResult.ok ? 'bg-ok/10 text-ok border border-ok/20' : 'bg-bad/10 text-bad border border-bad/20'}`}>
            {applyResult.ok ? <Check className="size-3.5 shrink-0" /> : <AlertTriangle className="size-3.5 shrink-0" />}
            <span>{applyResult.message || applyResult.error}</span>
          </div>
        )}

        {/* actions */}
        <div className="border-t border-edge/[0.06] px-7 py-4 flex items-center gap-3">
          <button
            onClick={handleUpdate}
            disabled={applying || (applyResult?.ok && applyResult.status === 'updated')}
            className="flex-1 flex items-center justify-center gap-2 h-10 rounded-xl bg-acc-500 hover:bg-acc-400 text-white text-[13.5px] font-semibold shadow-lg shadow-acc-500/25 transition disabled:opacity-60 disabled:cursor-not-allowed"
          >
            {applying ? (
              <><Loader2 className="size-4 animate-spin" /> Updating…</>
            ) : applyResult?.ok && applyResult.status === 'updated' ? (
              <><Check className="size-4" /> Restarting…</>
            ) : (
              <><Download className="size-4" /> Update Now</>
            )}
          </button>
          {!applying && !applyResult?.ok && (
            <>
              <button
                onClick={handleSnooze}
                className="flex items-center justify-center gap-2 h-10 px-5 rounded-xl bg-edge/[0.05] hover:bg-edge/[0.08] text-ink-200 text-[13px] font-medium transition"
              >
                <Clock className="size-3.5" />
                Later
              </button>
              <button
                onClick={handleDismiss}
                className="h-10 px-4 rounded-xl text-ink-400 hover:text-ink-200 text-[12.5px] transition"
              >
                Skip
              </button>
            </>
          )}
        </div>
      </div>
    </div>
  );
}

/** Manual check button for the Settings page. */
export function UpdateCheckButton() {
  const [checking, setChecking] = useState(false);
  const [result, setResult] = useState<UpdateState | null>(null);
  const [applying, setApplying] = useState(false);
  const [applyResult, setApplyResult] = useState<{ ok: boolean; status?: string; message?: string; error?: string } | null>(null);

  const check = async () => {
    setChecking(true);
    try {
      const data = await api.get<UpdateState>('/update/check?force=1');
      setResult(data);
      localStorage.setItem(STORAGE_KEY, JSON.stringify({ lastCheck: Date.now() }));
    } catch (e: any) {
      setResult({ current: '?', latest: null, error: e.message });
    } finally {
      setChecking(false);
    }
  };

  const applyUpdate = async () => {
    setApplying(true);
    setApplyResult(null);
    try {
      await runUpdate(setApplyResult);
    } catch (e: any) {
      setApplyResult({ ok: false, error: e.message || 'Update failed' });
    } finally {
      setApplying(false);
    }
  };

  const hasUpdate = hasNew(result);

  return (
    <div className="space-y-3">
      <div className="flex items-center gap-3">
        <button
          onClick={check}
          disabled={checking}
          className="flex items-center gap-2 h-9 px-4 rounded-lg bg-edge/[0.06] hover:bg-edge/[0.1] text-ink-100 text-[13px] font-medium transition disabled:opacity-50"
        >
          {checking ? (
            <span className="size-3.5 border-2 border-ink-400 border-t-transparent rounded-full animate-spin" />
          ) : (
            <Download className="size-3.5" />
          )}
          {checking ? 'Checking…' : 'Check for Updates'}
        </button>
        {result && !hasUpdate && !result.error && (
          <span className="text-[12.5px] text-ok">You're on the latest version (v{result.current})</span>
        )}
        {result?.error && (
          <span className="text-[12.5px] text-warn">{result.error}</span>
        )}
      </div>

      {applyResult && (
        <div className={`rounded-lg px-3 py-2 text-[12.5px] flex items-center gap-2 ${applyResult.ok ? 'bg-ok/10 text-ok border border-ok/20' : 'bg-bad/10 text-bad border border-bad/20'}`}>
          {applyResult.ok ? <Check className="size-3.5 shrink-0" /> : <AlertTriangle className="size-3.5 shrink-0" />}
          <span>{applyResult.message || applyResult.error}</span>
        </div>
      )}

      {hasUpdate && result?.latest && (
        <div className="rounded-xl border border-acc-400/20 bg-acc-500/[0.06] p-4 space-y-3">
          <div className="flex items-center justify-between">
            <div>
              <div className="text-[13.5px] font-medium text-acc-200">
                v{result.latest.version} available
              </div>
              {result.latest.publishedAt && (
                <div className="text-[11.5px] text-ink-400 mt-0.5">
                  Released {formatDate(result.latest.publishedAt)}
                </div>
              )}
            </div>
            <div className="flex items-center gap-2">
              <button
                onClick={applyUpdate}
                disabled={applying || (applyResult?.ok && applyResult.status === 'updated')}
                className="flex items-center gap-1.5 h-8 px-3 rounded-lg bg-acc-500 hover:bg-acc-400 text-white text-[12.5px] font-semibold transition disabled:opacity-60"
              >
                {applying ? (
                  <><Loader2 className="size-3.5 animate-spin" /> Updating…</>
                ) : applyResult?.ok && applyResult.status === 'updated' ? (
                  <><Check className="size-3.5" /> Restarting…</>
                ) : (
                  <><Download className="size-3.5" /> Update Now</>
                )}
              </button>
              <a
                href={result.latest.url}
                target="_blank"
                rel="noopener noreferrer"
                className="flex items-center gap-1.5 h-8 px-3 rounded-lg bg-edge/[0.06] hover:bg-edge/[0.1] text-ink-200 text-[12.5px] font-medium transition"
              >
                <ExternalLink className="size-3.5" />
                Release Notes
              </a>
            </div>
          </div>
          {parseChangelog(result.latest.body).length > 0 && (
            <ul className="space-y-1">
              {parseChangelog(result.latest.body).map((c, i) => (
                <li key={i} className="flex items-start gap-2 text-[12px] text-ink-200">
                  <span className="size-1.5 rounded-full bg-acc-400/60 mt-1.5 shrink-0" />
                  {c}
                </li>
              ))}
            </ul>
          )}
        </div>
      )}
    </div>
  );
}
