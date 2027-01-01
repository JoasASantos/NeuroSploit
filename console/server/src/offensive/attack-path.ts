/**
 * What was proven possible, inside one engagement.
 *
 * A step here says: from *this* thing we reached *that* thing, by this technique, and here is the finding
 * that proves it. The things at either end are nodes of the memory graph, which is what keeps the two apart
 * and useful — memory says app.example.com exists and runs nginx; the attack path says that from an
 * anonymous position we reached an order of another tenant, and names the exchange that shows it.
 *
 * Three rules shape everything below:
 *
 *   1. A step belongs to an engagement. Memory outlives engagements; proven access does not, because the
 *      authorization it was obtained under does not.
 *   2. A step is proven or it is a candidate, and the two never blur. A path made of candidates is a
 *      hypothesis, and `paths()` says so rather than presenting it as access.
 *   3. Severity belongs to the step, not to the finding class. The same bug is worth more at the end of a
 *      chain than at its start, and the chain is what a report is actually about.
 */
import { all, db, get, id as newId, now, parse, run as sqlRun } from '../db.ts';
import { nodeById, type MemoryNode } from './memory.ts';

db.exec(`
CREATE TABLE IF NOT EXISTS attack_steps (
  id TEXT PRIMARY KEY, engagement_id TEXT NOT NULL, run_id TEXT NOT NULL DEFAULT '',
  -- Either end is a memory node: what existed before, and what was reached.
  src TEXT NOT NULL, dst TEXT NOT NULL,
  technique TEXT NOT NULL, title TEXT NOT NULL DEFAULT '',
  severity TEXT NOT NULL DEFAULT 'info', proven INTEGER NOT NULL DEFAULT 0,
  finding_id TEXT, evidence TEXT NOT NULL DEFAULT '', props_json TEXT NOT NULL DEFAULT '{}',
  created_at INTEGER NOT NULL,
  UNIQUE (engagement_id, src, dst, technique)
);
CREATE INDEX IF NOT EXISTS idx_attack_steps_eng ON attack_steps(engagement_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_attack_steps_src ON attack_steps(engagement_id, src);
`);

export type Severity = 'info' | 'low' | 'medium' | 'high' | 'critical';
export const SEVERITIES: Severity[] = ['info', 'low', 'medium', 'high', 'critical'];
const rank = (s: Severity) => SEVERITIES.indexOf(s);

export interface AttackStep {
  id: string;
  engagementId: string;
  runId: string;
  src: string;
  dst: string;
  /** How it was done, in the report's words: "BOLA on /api/orders/{id}", "Kerberoast", "SSRF to IMDS". */
  technique: string;
  title: string;
  severity: Severity;
  /** Re-proved independently. A step that is not proven is a candidate, never access. */
  proven: boolean;
  findingId: string | null;
  evidence: string;
  props: Record<string, unknown>;
  createdAt: number;
}

const toStep = (r: Record<string, any>): AttackStep => ({
  id: r.id, engagementId: r.engagement_id, runId: r.run_id, src: r.src, dst: r.dst,
  technique: r.technique, title: r.title, severity: r.severity, proven: !!r.proven,
  findingId: r.finding_id ?? null, evidence: r.evidence, props: parse(r.props_json, {}), createdAt: r.created_at,
});

/**
 * Record a step, or update the one already recorded for the same move.
 *
 * A step can only ever be promoted: a candidate becomes proven when something proves it, and a proven step
 * is never quietly demoted by a later run that failed to reproduce it. Losing access is its own event — a
 * retest — and it belongs in the retest's report, not in a silent edit of the graph.
 */
export function record(o: {
  engagementId: string; src: string; dst: string; technique: string;
  title?: string; severity?: Severity; proven?: boolean; findingId?: string;
  evidence?: string; runId?: string; props?: Record<string, unknown>;
}): AttackStep {
  const existing = get('SELECT * FROM attack_steps WHERE engagement_id=? AND src=? AND dst=? AND technique=?', o.engagementId, o.src, o.dst, o.technique);
  if (existing) {
    const was = toStep(existing);
    const severity = o.severity && rank(o.severity) > rank(was.severity) ? o.severity : was.severity;
    sqlRun(
      'UPDATE attack_steps SET proven=?, severity=?, title=?, evidence=?, finding_id=?, props_json=? WHERE id=?',
      was.proven || o.proven ? 1 : 0, severity, o.title || was.title,
      o.evidence || was.evidence, o.findingId ?? was.findingId, JSON.stringify({ ...was.props, ...(o.props ?? {}) }), was.id,
    );
    return toStep(get('SELECT * FROM attack_steps WHERE id=?', was.id)!);
  }
  const id = newId('atk_');
  sqlRun(
    'INSERT INTO attack_steps (id, engagement_id, run_id, src, dst, technique, title, severity, proven, finding_id, evidence, props_json, created_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)',
    id, o.engagementId, o.runId ?? '', o.src, o.dst, o.technique, o.title ?? o.technique,
    o.severity ?? 'info', o.proven ? 1 : 0, o.findingId ?? null, o.evidence ?? '', JSON.stringify(o.props ?? {}), now(),
  );
  return toStep(get('SELECT * FROM attack_steps WHERE id=?', id)!);
}

export const stepsOf = (engagementId: string): AttackStep[] =>
  all('SELECT * FROM attack_steps WHERE engagement_id=? ORDER BY created_at', engagementId).map(toStep);

export interface Path {
  steps: AttackStep[];
  /** The worst severity on the path: a chain is as valuable as its best link, not its average. */
  severity: Severity;
  /** Every step on it was proven. A path with one candidate is a hypothesis. */
  proven: boolean;
}

/**
 * Every way to get from `from` to somewhere, longest first.
 *
 * Walked in TypeScript rather than in SQL on purpose: a recursive CTE gives the reachable set easily and the
 * actual routes painfully, and the routes are the thing a report needs. Graphs of this size — hundreds of
 * steps in an engagement, not millions — make that the simpler correct answer rather than a compromise.
 * Cycles are cut by never revisiting a node within one path, so a credential that unlocks a host that yields
 * the same credential does not loop.
 */
export function paths(engagementId: string, opts: { from?: string; to?: string; maxDepth?: number; provenOnly?: boolean } = {}): Path[] {
  const maxDepth = Math.min(opts.maxDepth ?? 8, 20);
  const steps = stepsOf(engagementId).filter((s) => !opts.provenOnly || s.proven);
  const out = new Map<string, AttackStep[]>();
  for (const s of steps) (out.get(s.src) ?? out.set(s.src, []).get(s.src)!).push(s);

  const sources = [...new Set(steps.map((s) => s.src))];
  // Normally a route starts where nothing leads: a foothold. In a graph that is all cycle — a pivots to b,
  // b pivots back — there is no such node, and starting nowhere would report no paths at all. Then every
  // source is a starting point, and the cycle guard below keeps each route finite.
  const entries = sources.filter((src) => !steps.some((s) => s.dst === src));
  const starts = opts.from ? [opts.from] : entries.length ? entries : sources;
  const found: Path[] = [];

  const walk = (node: string, trail: AttackStep[], seen: Set<string>) => {
    const next = (out.get(node) ?? []).filter((s) => !seen.has(s.dst));
    // Nowhere further: this trail is a complete route, if it went anywhere and reached what was asked for.
    if (!next.length || trail.length >= maxDepth) {
      if (trail.length && (!opts.to || trail.at(-1)!.dst === opts.to)) found.push(summarize(trail));
      return;
    }
    if (opts.to && node === opts.to && trail.length) found.push(summarize(trail));
    for (const s of next) walk(s.dst, [...trail, s], new Set([...seen, s.dst]));
  };
  for (const s of starts) walk(s, [], new Set([s]));

  return found.sort((a, b) => rank(b.severity) - rank(a.severity) || b.steps.length - a.steps.length);
}

const summarize = (steps: AttackStep[]): Path => ({
  steps,
  severity: steps.reduce<Severity>((worst, s) => (rank(s.severity) > rank(worst) ? s.severity : worst), 'info'),
  proven: steps.every((s) => s.proven),
});

/** The graph for a page: the steps, and the memory nodes at either end of them. */
export function graph(userId: string, engagementId: string): { nodes: MemoryNode[]; steps: AttackStep[] } {
  const steps = stepsOf(engagementId);
  const ids = [...new Set(steps.flatMap((s) => [s.src, s.dst]))];
  return { nodes: ids.map((id) => nodeById(userId, id)).filter((n): n is MemoryNode => !!n), steps };
}

/**
 * The engagement's proven access, in one paragraph, for a report or the next run's prompt.
 *
 * Only proven paths appear. A summary that mixes in candidates is how "we think we could" becomes "we did"
 * somewhere between the graph and the client.
 */
export function summary(userId: string, engagementId: string, max = 8): string {
  const best = paths(engagementId, { provenOnly: true }).slice(0, max);
  if (!best.length) return '';
  const name = (id: string) => nodeById(userId, id)?.key ?? id;
  const lines = best.map((p) => {
    const route = [name(p.steps[0].src), ...p.steps.map((s) => name(s.dst))].join(' → ');
    return `- [${p.severity}] ${route}  (${p.steps.map((s) => s.technique).join(', ')})`;
  });
  return `PROVEN ACCESS in this engagement so far — each step demonstrated, not assumed:\n${lines.join('\n')}`;
}
