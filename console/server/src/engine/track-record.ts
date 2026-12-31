/**
 * How each model did in this person's own work, by kind of step: how often it got it right the first time, what it
 * cost and how long it took. Used to choose models, to tell the planner, and to estimate a run before it starts.
 */
import { all, get, run as sqlRun } from '../db.ts';
import { listProviders, userSettings } from '../providers/registry.ts';
import type { Graph, GraphNode, ModelRef } from '../types.ts';
import { priceFor, type PriceRule } from './pricing.ts';
import type { RunState } from './reducer.ts';

export const STEP_KINDS = ['code', 'research', 'page', 'data', 'media', 'review', 'writing'] as const;
export type StepKind = (typeof STEP_KINDS)[number];

/** What kind of work a step is, from its settings. */
export function stepKind(n: GraphNode): StepKind {
  const d = n.data || {};
  const tools: string[] = Array.isArray(d.tools) ? d.tools.map(String) : [];
  const text = `${d.label || ''} ${d.agentName || ''}`.toLowerCase();
  if (/review|revis|critic|verif|audit|\bqa\b|check/.test(text)) return 'review';
  if (d.outputFormat === 'code') return 'code';
  if (d.outputFormat === 'html') return 'page';
  if (tools.some((t) => ['run_media_pipeline', 'generate_image'].includes(t))) return 'media';
  if (d.outputFormat === 'json') return 'data';
  if (tools.some((t) => /web_fetch|http_request|browser_control|download|search|dns_|port_|tls_|subdomain|security_/.test(t))) return 'research';
  return 'writing';
}

/** Keep how each agent step of a finished run went. */
export function recordRun(runId: string, userId: string, workflowId: string | null | undefined, state: RunState, graph: Graph) {
  if (state.status === 'cancelled') return;
  const fixed = new Set(state.logs.filter((l) => l.nodeId && /auto-fix|auto-repair|not delivered yet/.test(l.message)).map((l) => l.nodeId));
  for (const n of graph.nodes) {
    const s = state.nodes[n.id];
    if (n.type !== 'agent' || !s?.model || !['done', 'error'].includes(s.status) || !(s.usage.input || s.usage.output)) continue;
    // Results kept from an earlier run were counted there.
    if (s.finishedAt && s.finishedAt < state.startedAt) continue;
    // Running out of credits or a dead connection says nothing about the model's work.
    if (s.status === 'error' && /usage limit|rate limit|quota|credits|ECONN|network|cancelled|not (installed|signed in)/i.test(s.error || '')) continue;
    const firstTry = s.status === 'done' && !fixed.has(n.id) && !s.workers?.['auto-repair'] && !s.workers?.finish;
    sqlRun(
      'INSERT OR REPLACE INTO step_results (run_id,node_id,user_id,workflow_id,kind,provider_id,model,ok,cost,tokens,ms,created_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)',
      runId, n.id, userId, workflowId ?? null, stepKind(n), n.data?.providerId || '', s.model, firstTry ? 1 : 0, s.costUsd ?? null, s.usage.input + s.usage.output, Math.max(0, (s.finishedAt || 0) - (s.startedAt || 0)), s.finishedAt || Date.now(),
    );
  }
}

export interface ModelRecord {
  kind: StepKind;
  providerId: string;
  provider: string;
  model: string;
  n: number;
  /** Right the first time, 0–1. */
  rate: number;
  cost: number | null;
  ms: number;
}

const median = (l: number[]) => {
  const s = [...l].sort((a, b) => a - b);
  return s.length ? (s[(s.length - 1) >> 1] + s[s.length >> 1]) / 2 : 0;
};

/** The person's record per kind and model, from their last results. */
export function modelRecords(userId: string): ModelRecord[] {
  const names = new Map(listProviders(userId).map((p) => [p.id, p.name]));
  const groups = new Map<string, any[]>();
  for (const r of all('SELECT * FROM step_results WHERE user_id=? ORDER BY created_at DESC LIMIT 3000', userId)) {
    const k = `${r.kind}\u0000${r.provider_id}\u0000${r.model}`;
    const g = groups.get(k) || groups.set(k, []).get(k)!;
    if (g.length < 40) g.push(r); // recent work: models and workflows change
  }
  return [...groups.values()].map((g) => {
    const costs = g.map((r) => r.cost).filter((c) => c !== null);
    return { kind: g[0].kind, providerId: g[0].provider_id, provider: names.get(g[0].provider_id) || '', model: g[0].model, n: g.length, rate: g.filter((r) => r.ok).length / g.length, cost: costs.length ? median(costs) : null, ms: median(g.map((r) => r.ms)) };
  }).sort((a, b) => a.kind.localeCompare(b.kind) || b.n - a.n);
}

const MIN_RESULTS = 3;
const GOOD = 0.7;
/** Success rate, held back while there are few results. */
const trust = (r: Pick<ModelRecord, 'n' | 'rate'>) => (r.rate * r.n + 1) / (r.n + 2);

/** Models the router may choose from: the person's list, else the ones they already set up as default and fallbacks. */
export function routeCandidates(userId: string, own?: ModelRef): ModelRef[] {
  const s = userSettings(userId) as any;
  const list: ModelRef[] = Array.isArray(s.autoModels) && s.autoModels.length ? s.autoModels : [s.defaultModel, ...(Array.isArray(s.fallbackModels) ? s.fallbackModels : [])];
  const providers = listProviders(userId);
  const seen = new Set<string>();
  return [...list, ...(own?.providerId ? [own] : [])].filter((m): m is ModelRef => {
    const p = m?.providerId && m.model ? providers.find((x) => x.id === m.providerId) : undefined;
    const key = `${m?.providerId}::${m?.model}`;
    if (!p || p.kind === 'sandbox' || seen.has(key) || p.models.some((x) => x.id === m.model && x.status === 'unavailable')) return false;
    seen.add(key);
    return true;
  });
}

/**
 * The model for a step: the cheapest one that has proved itself at this kind of work. Now and then a cheaper model
 * without a record gets a try (every step is checked, and a failed check goes back to the planned model).
 * Null = not enough to go on: keep the plan's choice.
 */
export function chooseModel(userId: string, n: GraphNode, prices: PriceRule[] = []): { ref: ModelRef; why: string } | null {
  const own: ModelRef = { providerId: n.data?.providerId, model: n.data?.model };
  const kind = stepKind(n);
  const records = modelRecords(userId).filter((r) => r.kind === kind);
  const list = routeCandidates(userId, own).map((ref) => ({ ref, rec: records.find((r) => r.providerId === ref.providerId && r.model === ref.model), price: priceFor(ref.model || '', prices) }));
  if (list.length < 2) return null;
  const unit = (p: (typeof list)[number]) => (p.price ? p.price.input + p.price.output : Infinity);
  const proven = list.filter((c) => c.rec && c.rec.n >= MIN_RESULTS && trust(c.rec) >= GOOD)
    .sort((a, b) => (a.rec!.cost ?? Infinity) - (b.rec!.cost ?? Infinity) || a.rec!.ms - b.rec!.ms);
  const best = proven[0];
  const total = records.reduce((s, r) => s + r.n, 0);
  const reference = best || list.find((c) => c.ref.providerId === own.providerId && c.ref.model === own.model);
  if (reference && total % 4 === 3) {
    const fresh = list.filter((c) => c !== reference && (c.rec?.n || 0) < MIN_RESULTS && !(c.rec && c.rec.rate === 0) && unit(c) < unit(reference)).sort((a, b) => unit(a) - unit(b))[0];
    if (fresh) return { ref: fresh.ref, why: `trying ${fresh.ref.model}, a cheaper model with little record in ${kind} work` };
  }
  if (!best || (best.ref.providerId === own.providerId && best.ref.model === own.model)) return null;
  return { ref: best.ref, why: `${best.ref.model} got ${kind} work right the first time ${Math.round(best.rec!.rate * best.rec!.n)} of ${best.rec!.n} times${best.rec!.cost !== null ? `, about $${best.rec!.cost.toFixed(best.rec!.cost < 0.1 ? 3 : 2)} each` : ''}` };
}

/** For the planner: what worked before, so it assigns models from evidence. */
export function recordForPlanner(userId: string): string {
  const known = new Set(listProviders(userId).flatMap((p) => p.models.map((m) => `${p.id}::${m.id}`)));
  return modelRecords(userId).filter((r) => r.n >= MIN_RESULTS && known.has(`${r.providerId}::${r.model}`)).slice(0, 24)
    .map((r) => `- ${r.kind}: ${r.providerId}::${r.model} — right the first time ${Math.round(r.rate * 100)}% of ${r.n}${r.cost !== null ? `, ~$${r.cost.toFixed(3)}` : ''}, ~${Math.max(1, Math.round(r.ms / 60_000))} min`).join('\n');
}

export interface Estimate {
  usd: [number, number] | null;
  minutes: [number, number];
  /** What it rests on. */
  basis: 'runs' | 'steps';
  samples: number;
  /** Agent steps with something to go on, of all. */
  covered: [number, number];
}

/** What a run will cost and take, from earlier runs of the workflow, else from similar steps. Null when unknown. */
export function estimateRun(userId: string, graph: Graph, workflowId?: string | null): Estimate | null {
  const agents = graph.nodes.filter((n) => n.type === 'agent');
  if (!agents.length) return null;
  const quant = (l: number[], q: number) => [...l].sort((a, b) => a - b)[Math.min(l.length - 1, Math.floor(q * l.length))];
  const range = (l: number[]): [number, number] => (l.length >= 4 ? [quant(l, 0.2), quant(l, 0.8)] : [median(l) * 0.6, median(l) * 1.7]);
  const per = new Map<string, { cost: [number, number] | null; ms: [number, number]; own: boolean; n: number }>();
  for (const n of agents) {
    const own = workflowId ? all('SELECT cost, ms FROM step_results WHERE user_id=? AND workflow_id=? AND node_id=? ORDER BY created_at DESC LIMIT 12', userId, workflowId, n.id) : [];
    const rows = own.length ? own : all('SELECT cost, ms FROM step_results WHERE user_id=? AND kind=? AND model=? ORDER BY created_at DESC LIMIT 20', userId, stepKind(n), String(n.data?.model || ''));
    const use = rows.length ? rows : all('SELECT cost, ms FROM step_results WHERE user_id=? AND kind=? ORDER BY created_at DESC LIMIT 20', userId, stepKind(n));
    if (!use.length) continue;
    const costs = use.map((r) => r.cost).filter((c): c is number => c !== null);
    per.set(n.id, { cost: costs.length ? range(costs) : null, ms: range(use.map((r) => r.ms)), own: own.length > 0, n: use.length });
  }
  if (per.size * 2 < agents.length) return null;
  // Steps without history count like the average of the others.
  const missing = agents.length / per.size;
  const costed = [...per.values()].filter((p) => p.cost);
  const usd: [number, number] | null = costed.length * 2 >= agents.length ? [0, 1].map((i) => costed.reduce((s, p) => s + p.cost![i as 0 | 1], 0) * (agents.length / costed.length)) as [number, number] : null;
  // Time is the longest path, since independent steps run together.
  const longest = (i: 0 | 1) => {
    const memo = new Map<string, number>();
    const visit = (id: string, stack: Set<string>): number => {
      if (memo.has(id)) return memo.get(id)!;
      if (stack.has(id)) return 0;
      stack.add(id);
      const before = Math.max(0, ...graph.edges.filter((e) => e.target === id).map((e) => visit(e.source, stack)));
      stack.delete(id);
      const v = before + (per.get(id)?.ms[i] || 0);
      memo.set(id, v);
      return v;
    };
    return Math.max(...graph.nodes.map((n) => visit(n.id, new Set())));
  };
  const owned = [...per.values()].filter((p) => p.own).length;
  return { usd, minutes: [longest(0) * missing / 60_000, longest(1) * missing / 60_000], basis: owned * 2 >= agents.length ? 'runs' : 'steps', samples: Math.max(...[...per.values()].map((p) => p.n)), covered: [per.size, agents.length] };
}

export const hasRecords = (userId: string) => !!get('SELECT 1 AS ok FROM step_results WHERE user_id=? LIMIT 1', userId);
