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
  return new Date(ts).toLocaleDateString(undefined, { month: 'short', day: 'numeric' });
}

export const fmtDate = (ts: number | undefined | null) =>
  ts ? new Date(ts).toLocaleString(undefined, { weekday: 'short', month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit' }) : '—';

export const uid = (p = '') => p + Math.random().toString(36).slice(2, 10);

/** OAuth consent cannot be completed from a headless workflow. */
export function stepError(step: { error?: string; model?: string; provider?: string }) {
  const message = step.error || '';
  if (/gemini/i.test(`${step.provider} ${step.model}`) && /authentication cancelled by user/i.test(message)) {
    return 'Gemini CLI sign-in was cancelled. Run `gemini` in a terminal on the NeuroSploit server and complete Google sign-in, or select another model for this step. Then resume the run.';
  }
  return message;
}
