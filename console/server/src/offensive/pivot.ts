/**
 * Pivots: reaching a network that is not reachable from here.
 *
 * A pivot is a host already compromised, running a tunnel, through which other hosts become reachable.
 * The Rust engine stands the tunnel up (chisel, a SOCKS port, proxychains around the tool); this module is
 * the console's record of what exists, and it answers one question the engine does not: *may* we.
 *
 * Three rules it enforces, and the reason each is here rather than left to the operator:
 *
 *   1. **Scope is checked on the far end, never on the pivot.** Reaching 10.0.5.7 through a tunnel is
 *      touching 10.0.5.7. A compromised host inside the engagement is not a licence to reach whatever that
 *      host can see — the internal network it opens onto routinely contains systems nobody authorized, and
 *      sometimes a third party's. Every route is checked against the engagement's own boundary.
 *
 *   2. **A chain is only as authorized as its weakest hop.** A two-hop route touches the middle host too:
 *      the first pivot carries the traffic, so it is part of the action and is checked as well. A hop that
 *      has fallen out of scope invalidates every route through it, not just its own.
 *
 *   3. **Reachability is a claim until something proves it.** A tunnel reports the ranges it can see; that
 *      is what the pivot host believes about its own interfaces, which is a claim from a machine under test.
 *      A route built on it is a candidate until a call through it succeeds, exactly as a finding is a
 *      candidate until it is proved, and `route` says which of the two it is.
 *
 * No cycle can be built: a tunnel's `via` must already exist, so the graph is a forest by construction and
 * walking a chain terminates without a visited set.
 */
import { id as newId, now } from '../db.ts';
import { all, bool, dialect, one, props as readProps, run as sqlRun, schema } from './store.ts';
import { check, hostOf, type Scope } from './scope.ts';

schema(dialect(`
CREATE TABLE IF NOT EXISTS pivots (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL,
  engagement_id TEXT NOT NULL,
  run_id TEXT,
  /** The compromised host the tunnel runs on, as it is addressed from the hop before it. */
  host TEXT NOT NULL,
  /** The tunnel this one was built through, or NULL for one reachable from here. */
  via TEXT,
  kind TEXT NOT NULL DEFAULT 'socks',
  /** Where the tunnel is listening, on this machine. */
  socks_port INTEGER,
  status TEXT NOT NULL DEFAULT 'pending',
  /** What the pivot host says it can see: CIDRs and hostnames. A claim, not a proof. */
  reaches_json JSONB NOT NULL DEFAULT '[]',
  /** Whether a call has actually gone through this tunnel. */
  proven BOOLEAN NOT NULL DEFAULT FALSE,
  note TEXT NOT NULL DEFAULT '',
  props_json JSONB NOT NULL DEFAULT '{}',
  created_at BIGINT NOT NULL,
  closed_at BIGINT
);
CREATE INDEX IF NOT EXISTS idx_pivots_engagement ON pivots(engagement_id);
CREATE INDEX IF NOT EXISTS idx_pivots_run ON pivots(run_id);
`));

export type PivotStatus = 'pending' | 'up' | 'failed' | 'closed';
export type PivotKind = 'socks' | 'port-forward' | 'c2-session' | 'ssh';

export interface Pivot {
  id: string;
  engagementId: string;
  runId: string | null;
  host: string;
  via: string | null;
  kind: PivotKind;
  socksPort: number | null;
  status: PivotStatus;
  /** What it claims to reach. */
  reaches: string[];
  proven: boolean;
  note: string;
  props: Record<string, unknown>;
  createdAt: number;
  closedAt: number | null;
}

/** Refused because of the boundary, not because of a bug: the caller turns this into a 403. */
export class PivotError extends Error {
  status = 400;
  constructor(message: string, status = 400) {
    super(message);
    this.status = status;
  }
}

/** A JSON array of strings out of the row, however the driver handed it over. */
function list(v: unknown): string[] {
  if (Array.isArray(v)) return v.map(String);
  try {
    const parsed = JSON.parse(String(v ?? '[]'));
    return Array.isArray(parsed) ? parsed.map(String) : [];
  } catch {
    return [];
  }
}

const toPivot = (r: Record<string, any>): Pivot => ({
  id: r.id,
  engagementId: r.engagement_id,
  runId: r.run_id ?? null,
  host: r.host,
  via: r.via ?? null,
  kind: r.kind,
  socksPort: r.socks_port ?? null,
  status: r.status,
  reaches: list(r.reaches_json),
  proven: bool(r.proven),
  note: r.note,
  props: readProps(r.props_json, {} as Record<string, unknown>),
  createdAt: Number(r.created_at),
  closedAt: r.closed_at == null ? null : Number(r.closed_at),
});

export const pivotsOf = async (engagementId: string): Promise<Pivot[]> =>
  (await all('SELECT * FROM pivots WHERE engagement_id = $1 ORDER BY created_at', engagementId)).map(toPivot);

export const pivotById = async (id: string): Promise<Pivot | null> => {
  const r = await one('SELECT * FROM pivots WHERE id = $1', id);
  return r ? toPivot(r) : null;
};

/**
 * Record a tunnel.
 *
 * The host it runs on must be inside the engagement: a tunnel is software put on a machine, which is as
 * intrusive as anything else done to it. When it is built through another tunnel, that one must exist and
 * be open — which is also what makes a cycle impossible, since `via` can only point at something older.
 */
export async function openPivot(o: {
  userId: string;
  engagementId: string;
  runId?: string | null;
  host: string;
  scope: Scope;
  via?: string | null;
  kind?: PivotKind;
  socksPort?: number | null;
  reaches?: string[];
  note?: string;
  props?: Record<string, unknown>;
}): Promise<Pivot> {
  const host = hostOf(o.host);
  if (!host) throw new PivotError('A pivot needs the host it runs on.');

  const verdict = check(o.scope, host);
  if (!verdict.allowed) throw new PivotError(`${host} is not in this engagement: ${verdict.why}`, 403);

  let via: Pivot | null = null;
  if (o.via) {
    via = await pivotById(o.via);
    if (!via) throw new PivotError('The tunnel this one goes through does not exist.');
    if (via.engagementId !== o.engagementId) throw new PivotError('A tunnel cannot be chained onto another engagement’s.');
    if (via.status === 'closed' || via.status === 'failed') throw new PivotError(`The tunnel it goes through is ${via.status}.`);
  }

  const id = newId('piv_');
  const row = await one(
    `INSERT INTO pivots (id, user_id, engagement_id, run_id, host, via, kind, socks_port, status, reaches_json, proven, note, props_json, created_at)
     VALUES ($1,$2,$3,$4,$5,$6,$7,$8,'pending',$9,FALSE,$10,$11,$12) RETURNING *`,
    id,
    o.userId,
    o.engagementId,
    o.runId ?? null,
    host,
    via?.id ?? null,
    o.kind ?? 'socks',
    o.socksPort ?? null,
    JSON.stringify([...new Set((o.reaches ?? []).map((r) => r.trim().toLowerCase()).filter(Boolean))]),
    (o.note ?? '').slice(0, 300),
    JSON.stringify(o.props ?? {}),
    now(),
  );
  return toPivot(row!);
}

/** The tunnel came up. `reaches` replaces what it claimed before, because interfaces are re-read each time. */
export async function pivotUp(id: string, o: { socksPort?: number | null; reaches?: string[] } = {}): Promise<Pivot> {
  const cur = await pivotById(id);
  if (!cur) throw new PivotError('No pivot by that id.', 404);
  if (cur.status === 'closed') throw new PivotError('That tunnel is closed. Open a new one.');
  const row = await one(
    'UPDATE pivots SET status = $1, socks_port = COALESCE($2, socks_port), reaches_json = COALESCE($3, reaches_json) WHERE id = $4 RETURNING *',
    'up',
    o.socksPort ?? null,
    o.reaches ? JSON.stringify([...new Set(o.reaches.map((r) => r.trim().toLowerCase()).filter(Boolean))]) : null,
    id,
  );
  return toPivot(row!);
}

export async function pivotFailed(id: string, why: string): Promise<Pivot> {
  const row = await one('UPDATE pivots SET status = $1, note = $2 WHERE id = $3 RETURNING *', 'failed', why.slice(0, 300), id);
  if (!row) throw new PivotError('No pivot by that id.', 404);
  return toPivot(row);
}

/**
 * Close a tunnel, and everything built on top of it.
 *
 * A tunnel whose carrier is gone is not a tunnel, and leaving it marked open would have `route` hand back a
 * chain that cannot carry a packet. Closing is recorded, never deleted: what was reached through it stays
 * in the attack path.
 */
export async function closePivot(id: string): Promise<number> {
  const open = await all('SELECT id, via FROM pivots WHERE status <> $1', 'closed');
  const children = new Map<string, string[]>();
  for (const r of open) if (r.via) (children.get(String(r.via)) ?? children.set(String(r.via), []).get(String(r.via))!).push(String(r.id));

  const doomed: string[] = [];
  const walk = (node: string) => {
    doomed.push(node);
    for (const c of children.get(node) ?? []) walk(c);
  };
  walk(id);

  let closed = 0;
  for (const d of doomed) {
    const r = await one('UPDATE pivots SET status = $1, closed_at = $2 WHERE id = $3 AND status <> $1 RETURNING id', 'closed', now(), d);
    if (r) closed++;
  }
  return closed;
}

/** The hops from here to a pivot, nearest first. Throws if the chain is broken. */
async function chainTo(pivot: Pivot): Promise<Pivot[]> {
  const chain: Pivot[] = [pivot];
  let cur = pivot;
  while (cur.via) {
    const parent = await pivotById(cur.via);
    if (!parent) throw new PivotError('The chain is broken: a tunnel it goes through is gone.');
    chain.unshift(parent);
    cur = parent;
  }
  return chain;
}

/** Whether what a tunnel claims to reach covers a target. The same matcher the boundary uses. */
const claims = (p: Pivot, target: string): boolean => p.reaches.some((r) => check({ inScope: [r], outOfScope: [] }, target).allowed);

export interface Route {
  /** Whether the target can be reached at all, under this engagement. */
  reachable: boolean;
  /** The hops, nearest first. Empty when the target is reachable from here. */
  hops: Pivot[];
  /** Where a tool should send its traffic. */
  proxy: string | null;
  /** True only when every hop has carried a call. Otherwise the route is a claim. */
  proven: boolean;
  why: string;
}

/**
 * How to reach a target, if it may be reached at all.
 *
 * The boundary is checked first and on the target itself, then on every hop, because a route touches every
 * machine it passes through. Among routes that are allowed, the shortest wins, and a proven one wins over a
 * claimed one of the same length: a chain nobody has pushed a packet through is a plan, not a path.
 */
export async function route(o: { engagementId: string; target: string; scope: Scope; direct?: boolean }): Promise<Route> {
  const target = hostOf(o.target);
  if (!target) return { reachable: false, hops: [], proxy: null, proven: false, why: 'No target.' };

  const verdict = check(o.scope, target);
  if (!verdict.allowed) return { reachable: false, hops: [], proxy: null, proven: false, why: `${target} is not in this engagement: ${verdict.why}` };

  // Reachable without a tunnel: the caller says so, because only it knows whether the last attempt worked.
  if (o.direct) return { reachable: true, hops: [], proxy: null, proven: true, why: 'Reachable from here.' };

  const up = (await pivotsOf(o.engagementId)).filter((p) => p.status === 'up');
  const candidates: Route[] = [];
  for (const p of up) {
    if (!claims(p, target)) continue;
    let chain: Pivot[];
    try {
      chain = await chainTo(p);
    } catch {
      continue;
    }
    // Rule 2: every hop is touched, so every hop is checked — and a hop that has fallen out of scope
    // invalidates the whole route, however good the far end looks.
    const bad = chain.find((h) => !check(o.scope, h.host).allowed);
    if (bad) continue;
    if (chain.some((h) => h.status !== 'up')) continue;
    candidates.push({
      reachable: true,
      hops: chain,
      proxy: p.socksPort ? `socks5://127.0.0.1:${p.socksPort}` : null,
      proven: chain.every((h) => h.proven),
      why: `Through ${chain.map((h) => h.host).join(' → ')}.`,
    });
  }

  if (!candidates.length)
    return {
      reachable: false,
      hops: [],
      proxy: null,
      proven: false,
      why: up.length ? `${target} is in scope, but no open tunnel reaches it.` : `${target} is in scope, and there is no tunnel to reach it through.`,
    };

  candidates.sort((a, b) => a.hops.length - b.hops.length || Number(b.proven) - Number(a.proven));
  return candidates[0];
}

/** A call went through: every hop carried it, so every hop is proved. */
export async function provedThrough(hops: Pivot[]): Promise<void> {
  for (const h of hops) if (!h.proven) await sqlRun('UPDATE pivots SET proven = TRUE WHERE id = $1', h.id);
}

/**
 * What an agent is told about the tunnels it has.
 *
 * It names the proxy for each and says plainly which routes are claims, because an agent that treats an
 * unproved range as reachable reports "host down" for something it never actually addressed.
 */
export async function pivotBlock(engagementId: string): Promise<string> {
  const up = (await pivotsOf(engagementId)).filter((p) => p.status === 'up');
  if (!up.length) return '';
  const byId = new Map(up.map((p) => [p.id, p]));
  const path = (p: Pivot): string => {
    const names: string[] = [];
    let cur: Pivot | undefined = p;
    while (cur) {
      names.unshift(cur.host);
      cur = cur.via ? byId.get(cur.via) : undefined;
    }
    return names.join(' → ');
  };
  return [
    'PIVOTS — networks reachable only through a host already compromised in this engagement.',
    'Send traffic for a range below through that tunnel’s proxy. Reaching a host through a tunnel is still touching that host: it must be in scope on its own, and being able to see it is not permission to test it.',
    ...up.map(
      (p) =>
        `- ${path(p)}${p.socksPort ? ` via socks5://127.0.0.1:${p.socksPort}` : ''} — reaches ${p.reaches.join(', ') || 'nothing it has told us about'}${
          p.proven ? '' : ' (claimed by the host, not yet proved: treat a silent target as unreached, not as down)'
        }`,
    ),
  ].join('\n');
}
