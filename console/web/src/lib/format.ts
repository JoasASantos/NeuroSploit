import { language } from './i18n';

/*
 * Dates and numbers follow the language the person chose, not the one the machine is set to.
 *
 * `toLocaleDateString(undefined, …)` and a bare `toLocaleString()` both mean "ask the operating
 * system", and the operating system has never heard of the picker in Settings → Appearance. On a
 * Brazilian machine showing the English interface that put "19 de dez." under an English chart, and
 * it did something worse to the numbers: `233.006` is two hundred thousand to the person who set the
 * language and two hundred and thirty-three point nought-nought-six to the person reading it. A token
 * count that can be read two ways is not a token count.
 *
 * Formatters are cached because building one is the expensive part and a table rebuilds them per row.
 */
const cache = new Map<string, Intl.DateTimeFormat | Intl.NumberFormat>();
const dateFmt = (o: Intl.DateTimeFormatOptions) => {
  const k = `d:${language()}:${JSON.stringify(o)}`;
  let f = cache.get(k) as Intl.DateTimeFormat | undefined;
  if (!f) cache.set(k, (f = new Intl.DateTimeFormat(language(), o)));
  return f;
};
const numFmt = () => {
  const k = `n:${language()}`;
  let f = cache.get(k) as Intl.NumberFormat | undefined;
  if (!f) cache.set(k, (f = new Intl.NumberFormat(language())));
  return f;
};

/** A whole number, grouped as the chosen language groups. */
export const fmtNum = (n: number | undefined | null) => numFmt().format(n || 0);
/** A date, in the chosen language. Defaults to the short form used across the console. */
export const fmtDay = (ts: number, o: Intl.DateTimeFormatOptions = { month: 'short', day: 'numeric' }) => dateFmt(o).format(ts);
/** A clock time, in the chosen language. */
export const fmtClock = (ts: number, o: Intl.DateTimeFormatOptions = { hour: '2-digit', minute: '2-digit' }) => dateFmt(o).format(ts);

export const fmtTokens = (n: number | undefined) => {
  const v = n || 0;
  if (v >= 1_000_000) return `${(v / 1_000_000).toFixed(v >= 10_000_000 ? 0 : 1)}M`;
  if (v >= 1_000) return `${(v / 1_000).toFixed(v >= 10_000 ? 0 : 1)}k`;
  return String(v);
};

export const fmtDuration = (ms: number | undefined) => {
  if (ms === undefined || ms < 0) return '—';
  if (ms < 1000) return `${ms}ms`;
  const s = ms / 1000;
  if (s < 60) return `${s.toFixed(1)}s`;
  const m = Math.floor(s / 60);
  return `${m}m ${Math.round(s % 60)}s`;
};

export function timeAgo(ts: number | undefined) {
  if (!ts) return '';
  const d = (Date.now() - ts) / 1000;
  if (d < 45) return 'just now';
  if (d < 3600) return `${Math.round(d / 60)}m ago`;
  if (d < 86400) return `${Math.round(d / 3600)}h ago`;
  if (d < 86400 * 7) return `${Math.round(d / 86400)}d ago`;
  return fmtDay(ts);
}

export const fmtDate = (ts: number | undefined | null) =>
  ts ? dateFmt({ weekday: 'short', month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit' }).format(ts) : '—';

export const uid = (p = '') => p + Math.random().toString(36).slice(2, 10);

/** OAuth consent cannot be completed from a headless workflow. */
export function stepError(step: { error?: string; model?: string; provider?: string }) {
  const message = step.error || '';
  if (/gemini/i.test(`${step.provider} ${step.model}`) && /authentication cancelled by user/i.test(message)) {
    return 'Gemini CLI sign-in was cancelled. Run `gemini` in a terminal on the NeuroSploit server and complete Google sign-in, or select another model for this step. Then resume the run.';
  }
  return message;
}
