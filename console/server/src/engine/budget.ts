/**
 * What models cost over time, and the limits a person sets on it: per day or month, for everything or for one
 * project. Every model call goes through here (agents, chat, planner, checks), whatever started it.
 */
import { all, get, id as newId, parse, run as sqlRun } from '../db.ts';
import { costOf, priceFor, type PriceRule } from './pricing.ts';

export interface Spending {
  userId: string;
  projectId?: string | null;
  runId?: string | null;
  providerId: string;
  keyId: string;
  model: string;
  /** False for subscriptions (CLIs): the dollars are what the work would have cost through the API. */
  billed: boolean;
  usage: { input: number; output: number; cached?: number; written?: number };
}
export interface Budget {
  id: string;
  projectId: string | null;
  period: 'day' | 'month';
  usd: number | null;
  tokens: number | null;
  /** Count subscriptions too, at API prices. */
  subscriptions: boolean;
}
export interface BudgetStatus extends Budget {
  project?: string;
  spentUsd: number;
  spentTokens: number;
  /** Share used, 0 to 1 and beyond, of whichever limit is closest. */
  used: number;
  since: number;
  resetsAt: number;
}

export const ALERT_AT = 0.8;

/** Start and end of the current day or month, on this machine's clock. */
export function periodOf(period: 'day' | 'month', at = Date.now()) {
  const d = new Date(at);
  const [y, m, day] = [d.getFullYear(), d.getMonth(), d.getDate()];
  return period === 'day' ? { since: new Date(y, m, day).getTime(), until: new Date(y, m, day + 1).getTime() } : { since: new Date(y, m, 1).getTime(), until: new Date(y, m + 1, 1).getTime() };
}

const fromRow = (r: Record<string, any>): Budget => ({ id: r.id, projectId: r.project_id, period: r.period, usd: r.usd, tokens: r.tokens, subscriptions: !!r.subscriptions });

function statusOf(userId: string, b: Budget, at = Date.now()): BudgetStatus {
  const { since, until } = periodOf(b.period, at);
  const s = get(`SELECT COALESCE(SUM(cost),0) AS usd, COALESCE(SUM(input-cached+output),0) AS tokens FROM spending
    WHERE user_id=? AND created_at>=? ${b.projectId ? 'AND project_id=?' : ''} ${b.subscriptions ? '' : 'AND billed=1'}`, ...[userId, since, ...(b.projectId ? [b.projectId] : [])])!;
  return {
    ...b,
    project: b.projectId ? get('SELECT name FROM projects WHERE id=?', b.projectId)?.name : undefined,
    spentUsd: s.usd, spentTokens: s.tokens, since, resetsAt: until,
    used: Math.max(b.usd ? s.usd / b.usd : 0, b.tokens ? s.tokens / b.tokens : 0),
  };
}

export const budgetsOf = (userId: string): BudgetStatus[] => all('SELECT * FROM budgets WHERE user_id=? ORDER BY created_at', userId).map((r) => statusOf(userId, fromRow(r)));

export function saveBudget(userId: string, b: Omit<Budget, 'id'>, id?: string): string {
  if (!b.usd && !b.tokens) throw new Error('Set a limit in dollars, in tokens, or both');
  if (b.projectId && !get('SELECT id FROM projects WHERE id=? AND user_id=?', b.projectId, userId)) throw new Error('Project not found');
  if (get('SELECT id FROM budgets WHERE user_id=? AND period=? AND project_id IS ? AND id<>?', userId, b.period, b.projectId, id || '')) throw new Error(`There is already a ${b.period === 'day' ? 'daily' : 'monthly'} budget for that. Change it instead.`);
  const vals = [b.projectId, b.period, b.usd || null, b.tokens || null, b.subscriptions ? 1 : 0];
  if (id) {
    // A changed budget warns again.
    if (!sqlRun("UPDATE budgets SET project_id=?, period=?, usd=?, tokens=?, subscriptions=?, alerted='' WHERE id=? AND user_id=?", ...vals, id, userId).changes) throw new Error('Budget not found');
    return id;
  }
  const bid = newId('bud_');
  sqlRun('INSERT INTO budgets (project_id,period,usd,tokens,subscriptions,id,user_id,created_at) VALUES (?,?,?,?,?,?,?,?)', ...vals, bid, userId, Date.now());
  return bid;
}
export const removeBudget = (userId: string, id: string) => sqlRun('DELETE FROM budgets WHERE id=? AND user_id=?', id, userId).changes > 0;

const money = (n: number) => `$${n.toFixed(2)}`;
export const budgetName = (b: BudgetStatus) => `${b.period === 'day' ? 'Daily' : 'Monthly'} budget${b.project ? ` of the project "${b.project}"` : ''}`;
const spent = (b: BudgetStatus) => (b.usd && b.spentUsd / b.usd >= b.used ? `${money(b.spentUsd)} of ${money(b.usd)}` : `${b.spentTokens.toLocaleString('en')} of ${(b.tokens || 0).toLocaleString('en')} tokens`);

/** Why no more model calls may be made now; null = go ahead. */
export function budgetStop(userId: string, projectId?: string | null, billed = true): string | null {
  for (const r of all('SELECT * FROM budgets WHERE user_id=? AND (project_id IS NULL OR project_id IS ?)', userId, projectId ?? null)) {
    // A subscription costs nothing extra: only a budget that counts it can stop it.
    if (!billed && !r.subscriptions) continue;
    const b = statusOf(userId, fromRow(r));
    if (b.used >= 1) return `${budgetName(b)} is used up: ${spent(b)}. It starts again on ${new Date(b.resetsAt).toLocaleString('en', { dateStyle: 'medium', timeStyle: 'short' })}. Raise it in Usage to go on now.`;
  }
  return null;
}
export class BudgetError extends Error {}

let notify: ((userId: string, n: { title: string; status: string; text: string }) => Promise<unknown>) | undefined;
export const setBudgetNotifier = (f: typeof notify) => (notify = f);

/** Write a call down, and warn once per period at 80% and at 100%. */
export function recordSpending(s: Spending): number | null {
  if (!s.usage.input && !s.usage.output) return null;
  const rules = parse<any>(get('SELECT settings_json FROM users WHERE id=?', s.userId)?.settings_json, {}).limits?.prices as PriceRule[] | undefined;
  const price = priceFor(s.model, Array.isArray(rules) ? rules : [], s.billed ? s.usage.input : 0);
  const cost = price ? costOf(s.usage, price) : null;
  sqlRun('INSERT INTO spending (user_id,project_id,run_id,provider_id,key_id,model,billed,input,output,cached,cost,created_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)',
    s.userId, s.projectId ?? null, s.runId ?? null, s.providerId, s.keyId, s.model, s.billed ? 1 : 0, s.usage.input, s.usage.output, Math.min(s.usage.cached || 0, s.usage.input), cost, Date.now());
  for (const r of all('SELECT * FROM budgets WHERE user_id=? AND (project_id IS NULL OR project_id IS ?)', s.userId, s.projectId ?? null)) {
    if (!s.billed && !r.subscriptions) continue;
    const b = statusOf(s.userId, fromRow(r));
    const level = b.used >= 1 ? 100 : b.used >= ALERT_AT ? 80 : 0;
    const [when, had] = String(r.alerted || '').split(':').map(Number);
    if (!level || (when === b.since && had >= level)) continue;
    sqlRun('UPDATE budgets SET alerted=? WHERE id=?', `${b.since}:${level}`, b.id);
    notify?.(s.userId, { title: `${budgetName(b)}: ${level === 100 ? 'used up' : `${Math.round(b.used * 100)}% used`}`, status: level === 100 ? 'failed' : 'warning', text: `${spent(b)}.${level === 100 ? ' Runs stop until it starts again or you raise it.' : ''}` }).catch((e) => console.error('[budget]', e));
  }
  return cost;
}

/** What each key of a provider was used for this month. */
export const keyUsage = (userId: string, providerId: string) =>
  Object.fromEntries(all('SELECT key_id, COUNT(*) AS calls, SUM(input+output) AS tokens, SUM(cost) AS cost FROM spending WHERE user_id=? AND provider_id=? AND created_at>=? GROUP BY key_id', userId, providerId, periodOf('month').since).map((r) => [r.key_id, { calls: r.calls, tokens: r.tokens, cost: r.cost }]));

/** This month, by project. */
export const projectSpending = (userId: string) =>
  all('SELECT s.project_id AS id, p.name, SUM(s.cost) AS cost, SUM(CASE WHEN s.billed=1 THEN s.cost ELSE 0 END) AS billed, SUM(s.input+s.output) AS tokens, COUNT(*) AS calls FROM spending s LEFT JOIN projects p ON p.id=s.project_id WHERE s.user_id=? AND s.created_at>=? GROUP BY s.project_id ORDER BY cost DESC LIMIT 50', userId, periodOf('month').since);
