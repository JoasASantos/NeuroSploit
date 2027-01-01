/**
 * Several API keys for one provider: calls are spread over them, and a key that hit its limit or stopped working is
 * left alone for a while. One conversation stays on one key while it can, because prompt caches belong to a key's
 * account. Only for API keys: a subscription (CLI) is one person's own login and is never pooled.
 */
import type { ProviderRecord } from '../types.ts';

export const MAIN_KEY = 'main';
interface KeyState { busy: number; usedAt: number; restUntil: number; why?: string }
const states = new Map<string, KeyState>();
const homes = new Map<string, string>();
const stateOf = (providerId: string, keyId: string) => {
  const k = `${providerId}/${keyId}`;
  let s = states.get(k);
  if (!s) states.set(k, (s = { busy: 0, usedAt: 0, restUntil: 0 }));
  return s;
};

/** What the person sees about a key: resting until when, and why. */
export function keyHealth(providerId: string, keyId: string, at = Date.now()) {
  const s = states.get(`${providerId}/${keyId}`);
  return s && s.restUntil > at ? { restUntil: s.restUntil, why: s.why } : {};
}
export const forgetKey = (providerId: string, keyId: string) => states.delete(`${providerId}/${keyId}`);

/** How long a key rests after this error; 0 = the error has nothing to do with the key. */
export function restFor(e: any): number {
  const msg = String(e?.message || e);
  const status = Number(e?.status) || Number(msg.match(/(?:^|\b(?:HTTP|status|error)\D{0,3})([45]\d\d)\b/i)?.[1]) || 0;
  if (/insufficient.{0,12}(credit|balance|quota|funds)|credit balance|billing|payment required/i.test(msg) || status === 402) return 60 * 60_000;
  if (status === 401 || /invalid (x-)?api[- ]?key|incorrect api key/i.test(msg)) return 60 * 60_000;
  if (status === 429 || /rate[- ]?limit|too many requests|quota/i.test(msg)) {
    const h = e?.headers?.get?.('retry-after') ?? e?.headers?.['retry-after'];
    const s = Number(h) || Number(msg.match(/(?:retry|try again) (?:after|in) ([\d.]+) ?s/i)?.[1]) || 60;
    return Math.min(Math.max(s, 1), 3600) * 1000;
  }
  return 0;
}

/** Runs one call with the best key, going on to the next one when a key is out. */
export async function withKeys<T>(p: ProviderRecord, conversation: string | undefined, started: () => boolean, call: (p: ProviderRecord, keyId: string) => Promise<T>): Promise<T> {
  const keys = [{ id: MAIN_KEY, key: p.apiKey }, ...(p.keys || [])].filter((k) => k.key || !p.keys?.length);
  if (keys.length < 2) return call(keys[0] ? { ...p, apiKey: keys[0].key } : p, keys[0]?.id || MAIN_KEY);
  const tried = new Set<string>();
  let last: unknown;
  while (tried.size < keys.length) {
    const at = Date.now();
    const left = keys.filter((k) => !tried.has(k.id));
    const awake = left.filter((k) => stateOf(p.id, k.id).restUntil <= at);
    // Every key resting: try the one due first, once, rather than failing without asking.
    if (!awake.length && tried.size) break;
    const home = conversation && homes.get(`${p.id}/${conversation}`);
    const order = (awake.length ? awake : left).sort((a, b) => {
      const [x, y] = [stateOf(p.id, a.id), stateOf(p.id, b.id)];
      if (!awake.length) return x.restUntil - y.restUntil;
      return Number(b.id === home) - Number(a.id === home) || x.busy - y.busy || x.usedAt - y.usedAt;
    });
    const k = order[0];
    tried.add(k.id);
    const s = stateOf(p.id, k.id);
    if (conversation) {
      homes.delete(`${p.id}/${conversation}`);
      homes.set(`${p.id}/${conversation}`, k.id);
      if (homes.size > 5000) homes.delete(homes.keys().next().value!);
    }
    s.busy++;
    s.usedAt = at;
    try {
      const r = await call({ ...p, apiKey: k.key }, k.id);
      s.restUntil = 0;
      s.why = undefined;
      return r;
    } catch (e: any) {
      last = e;
      const rest = restFor(e);
      if (!rest) throw e;
      s.restUntil = Date.now() + rest;
      s.why = String(e?.message || e).slice(0, 200);
      // Part of the answer is already on screen: a second key would write it twice.
      if (started()) throw e;
    } finally {
      s.busy--;
    }
  }
  throw last;
}
