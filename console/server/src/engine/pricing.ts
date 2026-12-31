/**
 * What a run costs, in US dollars, estimated from tokens at API list prices.
 *
 * Built-in prices are the published API prices of Anthropic (platform.claude.com/docs/en/about-claude/pricing)
 * and OpenAI (developers.openai.com/api/docs/pricing, standard tier), read in December 2026.
 * Other models have no built-in price: add yours under Settings → Run limits → Prices. Runs through a
 * subscription CLI (Claude Code on a Max plan, Codex on ChatGPT) are estimated at the same API prices — the
 * figure is what the work would cost through the API, not what the subscription bills.
 */

/** USD per million tokens. `cached` is the price of input read from the prompt cache. */
export interface Price {
  input: number;
  output: number;
  cached?: number;
}

export interface PriceRule extends Price {
  /** Model id, or a pattern with * (e.g. "gpt-6*"); matched case-insensitively against the model id. */
  match: string;
}

const P = (input: number, output: number, cached: number): Price => ({ input, output, cached });

/** List prices, newest families first. Ids are normalized: lower case, dots → dashes, provider prefix dropped. */
const BUILTIN: [RegExp, Price][] = [
  [/^claude-(fable|mythos)-5-2/, P(8, 40, 0.2)],
  [/^claude-(fable|mythos)-5-1/, P(10, 50, 0.25)],
  [/^claude-(fable|mythos)-5(?!-\d)/, P(10, 50, 1)],
  [/^claude-opus-5-[56]/, P(4, 20, 0.2)],
  [/^claude-opus-5(?!-\d)/, P(5, 25, 0.5)],
  [/^claude-opus-4-[5-8]/, P(5, 25, 0.5)],
  [/^claude-opus-4(-1)?(?!-\d)/, P(15, 75, 1.5)],
  [/^claude-sonnet-5-[56]/, P(2, 10, 0.1)],
  [/^claude-sonnet-5(?!-\d)/, P(2, 10, 0.2)],
  [/^claude-sonnet-4/, P(3, 15, 0.3)],
  [/^claude-haiku-5-5/, P(0.1, 0.5, 0.01)],
  [/^claude-haiku-4-5/, P(1, 5, 0.1)],
  [/^gpt-6-[23]-astra$/, P(8, 40, 0.4)],
  [/^gpt-6-[12]-sol$/, P(2, 10, 0.1)],
  [/^gpt-6-1-terra$/, P(1, 5, 0.05)],
  [/^gpt-6-astra$/, P(10, 50, 1)],
  [/^gpt-6-sol$/, P(2, 10, 0.2)],
  [/^gpt-6-luna$/, P(0.1, 0.5, 0.01)],
  [/^gpt-5-6-sol$/, P(5, 30, 0.5)],
  [/^gpt-5-6-terra$/, P(2, 12, 0.2)],
  [/^gpt-5-6-luna$/, P(0.2, 1.2, 0.02)],
];
/** OpenAI requests over 272K input tokens: twice the input price, one and a half times the output price. */
const OPENAI_LONG = 272_000;
/** Claude Code's "latest" aliases. */
const ALIASES: Record<string, string> = { opus: 'claude-opus-5-6', sonnet: 'claude-sonnet-5-6', haiku: 'claude-haiku-5-5', fable: 'claude-fable-5-2' };
/** Haiku 5.5 prompts over 100K tokens are billed at a higher tier. */
const HAIKU_LONG = P(0.5, 2.5, 0.05);

/** Claude's ids on Amazon Bedrock: "us.anthropic.claude-…-v1:0". */
const BEDROCK_CLAUDE = /^(?:([a-z-]+)\.)?anthropic\.claude/;
/** Bedrock's regional profiles (us., eu., …) cost 10% more than global. on Claude 4.5 and later. */
const REGIONAL = 1.1;

export const normalizeModel = (id: string) => {
  const m = String(id || '').toLowerCase().trim().replace(/^.*\//, '').replace(BEDROCK_CLAUDE, 'claude').replace(/(^claude.*)-v\d+(:\d+)?$/, '$1').replace(/\./g, '-').replace(/\[.*\]$/, '').replace(/-\d{8}$/, '').replace(/-latest$/, '');
  return ALIASES[m] || m;
};

const globToRe = (g: string) => new RegExp('^' + g.toLowerCase().trim().split('*').map((x) => x.replace(/[.+?^${}()|[\]\\]/g, '\\$&')).join('.*') + '$');

/**
 * The price of a model: the user's own rules first, then the built-in table. Null when unknown.
 * `promptTokens` is the size of one request (long prompts cost more); leave it out for a total over several requests.
 */
export function priceFor(model: string, rules: PriceRule[] = [], promptTokens = 0): Price | null {
  const raw = String(model || '').toLowerCase().trim();
  const id = normalizeModel(model);
  for (const r of rules) {
    if (!r?.match || !(Number(r.input) >= 0) || !(Number(r.output) >= 0)) continue;
    const re = globToRe(r.match);
    if (re.test(raw) || re.test(id)) return { input: Number(r.input), output: Number(r.output), cached: r.cached != null ? Number(r.cached) : undefined };
  }
  const area = raw.replace(/^.*\//, '').match(BEDROCK_CLAUDE)?.[1];
  const here = (p: Price) => (area && area !== 'global' && !/^claude-(opus|sonnet)-4(-1)?$/.test(id) ? P(p.input * REGIONAL, p.output * REGIONAL, p.cached! * REGIONAL) : p);
  if (/^claude-haiku-5-5/.test(id) && promptTokens > 100_000) return here(HAIKU_LONG);
  for (const [re, p] of BUILTIN)
    if (re.test(id)) return id.startsWith('gpt-') && promptTokens > OPENAI_LONG ? P(p.input * 2, p.output * 1.5, p.cached! * 2) : here(p);
  return null;
}

/** Dollars for one model call. `input` counts all prompt tokens, `cached` the part read from the cache. */
export function costOf(u: { input: number; output: number; cached?: number; written?: number }, p: Price): number {
  const cached = Math.min(u.cached || 0, u.input);
  const fresh = Math.max(0, u.input - cached);
  // Only Claude reports what it wrote to its cache, at 1.25 times the input price (kept for 5 minutes).
  const writing = Math.min(u.written || 0, fresh) * 0.25;
  return ((fresh + writing) * p.input + cached * (p.cached ?? p.input) + u.output * p.output) / 1_000_000;
}

type Usage = { input: number; output: number; cached?: number };
interface PricedState {
  startedAt?: number;
  costUsd?: number;
  unpriced?: string[];
  nodes?: Record<string, { usage?: Usage; model?: string; costUsd?: number; finishedAt?: number }>;
}

/**
 * Price the steps that have tokens but no cost yet: runs from before costs were tracked, and models that got
 * a price later. Steps kept from an earlier run show their cost but do not count in this run's total, like their tokens.
 */
export function backfillCost<T extends PricedState>(state: T, rules: PriceRule[] = []): T {
  const missing = new Set<string>();
  for (const n of Object.values(state.nodes || {})) {
    if (!n.model || n.costUsd !== undefined || !n.usage || !(n.usage.input || n.usage.output)) continue;
    const own = !(n.finishedAt && state.startedAt && n.finishedAt < state.startedAt);
    const price = priceFor(n.model, rules);
    if (!price) {
      if (own) missing.add(n.model);
      continue;
    }
    n.costUsd = costOf(n.usage, price);
    if (own) state.costUsd = (state.costUsd || 0) + n.costUsd;
  }
  for (const m of state.unpriced || []) if (!priceFor(m, rules)) missing.add(m);
  state.unpriced = missing.size ? [...missing] : undefined;
  return state;
}

export const builtinPriceTable = () => [
  { models: 'Claude Fable / Mythos 5.2', ...P(8, 40, 0.2) },
  { models: 'Claude Opus 5.5, 5.6', ...P(4, 20, 0.2) },
  { models: 'Claude Opus 4.5 – 5', ...P(5, 25, 0.5) },
  { models: 'Claude Sonnet 5.5, 5.6', ...P(2, 10, 0.1) },
  { models: 'Claude Sonnet 4.x', ...P(3, 15, 0.3) },
  { models: 'Claude Haiku 5.5', ...P(0.1, 0.5, 0.01) },
  { models: 'Claude Haiku 4.5', ...P(1, 5, 0.1) },
  { models: 'GPT-6.2, 6.3 Astra', ...P(8, 40, 0.4) },
  { models: 'GPT-6 Astra', ...P(10, 50, 1) },
  { models: 'GPT-6.1, 6.2 Sol', ...P(2, 10, 0.1) },
  { models: 'GPT-6 Sol', ...P(2, 10, 0.2) },
  { models: 'GPT-6.1 Terra', ...P(1, 5, 0.05) },
  { models: 'GPT-6 Luna', ...P(0.1, 0.5, 0.01) },
  { models: 'GPT-5.6 Sol', ...P(5, 30, 0.5) },
  { models: 'GPT-5.6 Terra', ...P(2, 12, 0.2) },
  { models: 'GPT-5.6 Luna', ...P(0.2, 1.2, 0.02) },
];
