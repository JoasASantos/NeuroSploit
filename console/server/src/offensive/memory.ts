/**
 * What this instance knows, as a graph that outlives any one run.
 *
 * This is the memory graph, and it is deliberately not the attack path (see attack-path.ts). The difference
 * is the whole point of keeping two:
 *
 *   - The memory graph holds **what exists**: hosts, services, endpoints, identities, technologies, and how
 *     they are attached to each other. It is cumulative, it is true whether or not anybody attacked anything,
 *     and a later run starts from it instead of rediscovering it.
 *   - The attack path holds **what was proven possible** between those things, inside one engagement.
 *
 * Mixing them is the usual mistake, and it costs both. A memory graph with attacks in it cannot be shared or
 * kept after an engagement ends; an attack graph with every discovered host in it is unreadable, and says a
 * path exists where only a hostname does. Kept apart, recon accumulates forever and each engagement's proven
 * paths stay its own.
 *
 * Nodes are deduped by a canonical key, so the same host found by four runs is one node with four sightings.
 * That provenance is what makes the memory auditable: every fact can name the run that saw it and when.
 *
 * It lives in the graph store (store.ts), which is Postgres where one is configured.
 */
import { id as newId, now } from '../db.ts';
import { all, bool, json, one, postgres, props as readProps, run as sqlRun, schema } from './store.ts';
import { hostOf } from './scope.ts';

schema(`
CREATE TABLE IF NOT EXISTS memory_nodes (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL,
  kind TEXT NOT NULL,
  key TEXT NOT NULL,
  label TEXT NOT NULL,
  props_json JSONB NOT NULL DEFAULT '{}',
  first_seen BIGINT NOT NULL,
  last_seen BIGINT NOT NULL,
  UNIQUE (user_id, kind, key)
);
CREATE INDEX IF NOT EXISTS idx_memory_nodes_kind ON memory_nodes(user_id, kind, last_seen DESC);
CREATE INDEX IF NOT EXISTS idx_memory_nodes_key ON memory_nodes(user_id, key);

CREATE TABLE IF NOT EXISTS memory_edges (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL,
  -- Both ends are nodes of this graph, and an edge to something that no longer exists is not a fact.
  src TEXT NOT NULL REFERENCES memory_nodes(id) ON DELETE CASCADE,
  dst TEXT NOT NULL REFERENCES memory_nodes(id) ON DELETE CASCADE,
  kind TEXT NOT NULL,
  props_json JSONB NOT NULL DEFAULT '{}',
  first_seen BIGINT NOT NULL,
  last_seen BIGINT NOT NULL,
  UNIQUE (user_id, src, dst, kind)
);
CREATE INDEX IF NOT EXISTS idx_memory_edges_src ON memory_edges(user_id, src);
CREATE INDEX IF NOT EXISTS idx_memory_edges_dst ON memory_edges(user_id, dst);

CREATE TABLE IF NOT EXISTS memory_sightings (
  node_id TEXT NOT NULL REFERENCES memory_nodes(id) ON DELETE CASCADE,
  run_id TEXT NOT NULL,
  engagement_id TEXT NOT NULL DEFAULT '',
  at BIGINT NOT NULL,
  PRIMARY KEY (node_id, run_id)
);
CREATE INDEX IF NOT EXISTS idx_memory_sightings_run ON memory_sightings(run_id);
`);

/**
 * What a node can be.
 *
 * Kept short on purpose. Every kind here is something a later run can act on; a taxonomy with forty kinds
 * reads well in a diagram and is never queried.
 */
export type NodeKind = 'host' | 'service' | 'endpoint' | 'identity' | 'credential' | 'technology' | 'note';
export const NODE_KINDS: NodeKind[] = ['host', 'service', 'endpoint', 'identity', 'credential', 'technology', 'note'];

/** How things are attached. `same_as` is for two keys that turned out to be one thing. */
export type EdgeKind = 'hosts' | 'serves' | 'runs' | 'authenticates' | 'belongs_to' | 'same_as' | 'seen_with';

/**
 * What kind of thing a name looks like.
 *
 * A guess, and deliberately a cheap one: having the thing in the graph at all is worth far more than
 * classifying it perfectly, and `note` is an honest answer for whatever does not look like the rest.
 * It lives here rather than at a call site because two places need the same answer — the tool that
 * records an attack step, and the graph that has to draw an end recorded before that tool existed.
 * Two guesses would mean the same host drawn as a host in one view and a note in the other.
 */
export function guessKind(value: string): NodeKind {
  const v = value.trim();
  if (/^https?:\/\//i.test(v) || /^(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s/i.test(v) || v.startsWith('/')) return 'endpoint';
  if (/^\d{1,3}(\.\d{1,3}){3}(:\d+)?$/.test(v)) return 'host';
  if (/^[a-z0-9-]+(\.[a-z0-9-]+)+(:\d+)?$/i.test(v)) return 'host';
  if (/^[a-z0-9-]+:\/\//i.test(v) || /\b(ssh|smb|rdp|ldap|mysql|postgres|redis|mssql)\b/i.test(v)) return 'service';
  if (/\b(senha|password|token|hash|chave|key|cookie|jwt)\b/i.test(v)) return 'credential';
  if (/\b(anonymous|an[oô]nimo|unauthenticated|guest|usu[aá]rio|user|admin|root|conta|account)\b/i.test(v)) return 'identity';
  return 'note';
}

export interface MemoryNode {
  id: string;
  kind: NodeKind;
  /** The canonical key this node is deduped by, within its kind. */
  key: string;
  label: string;
  props: Record<string, unknown>;
  firstSeen: number;
  lastSeen: number;
  /** How many runs have seen it. Filled in by the queries that need it. */
  sightings?: number;
}

export interface MemoryEdge {
  id: string;
  src: string;
  dst: string;
  kind: EdgeKind;
  props: Record<string, unknown>;
  firstSeen: number;
  lastSeen: number;
}

const toNode = (r: Record<string, any>): MemoryNode => ({
  id: r.id, kind: r.kind, key: r.key, label: r.label, props: readProps(r.props_json, {}),
  firstSeen: Number(r.first_seen), lastSeen: Number(r.last_seen),
  ...(r.sightings === undefined || r.sightings === null ? {} : { sightings: Number(r.sightings) }),
});
const toEdge = (r: Record<string, any>): MemoryEdge => ({
  id: r.id, src: r.src, dst: r.dst, kind: r.kind, props: readProps(r.props_json, {}),
  firstSeen: Number(r.first_seen), lastSeen: Number(r.last_seen),
});

/**
 * The key a node is deduped by.
 *
 * It is the one decision that decides whether the memory is useful: too loose and two hosts become one, too
 * tight and the same host is rediscovered every run. Hosts fold case and drop the port; a service is the
 * host with its port; an endpoint is the host with its path, query dropped, because `?id=1` and `?id=2` are
 * the same endpoint and remembering both is how a graph fills with noise.
 */
export function canonical(kind: NodeKind, value: string): string {
  const v = value.trim();
  if (!v) return '';
  if (kind === 'host') return hostOf(v);
  if (kind === 'service') {
    const m = v.match(/^(.*?):(\d+)(?:\/(\w+))?$/);
    return m ? `${hostOf(m[1])}:${m[2]}${m[3] ? `/${m[3].toLowerCase()}` : ''}` : hostOf(v);
  }
  if (kind === 'endpoint') {
    try {
      const u = new URL(v.includes('://') ? v : `https://${v}`);
      // A trailing slash is the same endpoint; a query string is the same endpoint with different data.
      const path = u.pathname.replace(/\/+$/, '') || '/';
      return `${u.hostname.toLowerCase()}${path}`;
    } catch {
      return v.toLowerCase();
    }
  }
  if (kind === 'identity' || kind === 'credential') return v.toLowerCase();
  if (kind === 'technology') return v.toLowerCase().replace(/\s+/g, ' ');
  return v;
}

/**
 * Record that something exists, and that this run saw it.
 *
 * Seeing it again never duplicates it: the node keeps its first sighting, moves its last, and merges what is
 * newly known into its properties. Nothing is ever overwritten with less — a later run that knows only the
 * hostname does not erase the version a thorough one recorded.
 */
export async function remember(o: {
  userId: string; kind: NodeKind; value: string; label?: string;
  props?: Record<string, unknown>; runId?: string; engagementId?: string;
}): Promise<MemoryNode> {
  const key = canonical(o.kind, o.value);
  if (!key) throw new Error(`A ${o.kind} needs a value to be remembered by.`);
  const at = now();
  const existing = await one('SELECT * FROM memory_nodes WHERE user_id=$1 AND kind=$2 AND key=$3', o.userId, o.kind, key);

  let id: string;
  let row: Record<string, any> | null;
  if (existing) {
    id = existing.id;
    const merged = { ...readProps<Record<string, unknown>>(existing.props_json, {}), ...(o.props ?? {}) };
    row = await one(
      'UPDATE memory_nodes SET last_seen=$1, label=$2, props_json=$3 WHERE id=$4 RETURNING *',
      at, o.label || existing.label, json(merged), id,
    );
  } else {
    id = newId('mem_');
    row = await one(
      `INSERT INTO memory_nodes (id, user_id, kind, key, label, props_json, first_seen, last_seen)
       VALUES ($1,$2,$3,$4,$5,$6,$7,$8) RETURNING *`,
      id, o.userId, o.kind, key, o.label || key, json(o.props ?? {}), at, at,
    );
  }
  if (o.runId)
    await sqlRun(
      `INSERT INTO memory_sightings (node_id, run_id, engagement_id, at) VALUES ($1,$2,$3,$4)
       ON CONFLICT (node_id, run_id) DO NOTHING`,
      id, o.runId, o.engagementId ?? '', at,
    );
  return toNode(row ?? (await one('SELECT * FROM memory_nodes WHERE id=$1', id))!);
}

/** Attach two things to each other. Seeing the same attachment again only moves its last-seen. */
export async function relate(o: { userId: string; src: string; dst: string; kind: EdgeKind; props?: Record<string, unknown> }): Promise<MemoryEdge> {
  const at = now();
  const existing = await one('SELECT * FROM memory_edges WHERE user_id=$1 AND src=$2 AND dst=$3 AND kind=$4', o.userId, o.src, o.dst, o.kind);
  if (existing) {
    const merged = { ...readProps<Record<string, unknown>>(existing.props_json, {}), ...(o.props ?? {}) };
    const row = await one('UPDATE memory_edges SET last_seen=$1, props_json=$2 WHERE id=$3 RETURNING *', at, json(merged), existing.id);
    return toEdge(row!);
  }
  const id = newId('rel_');
  const row = await one(
    `INSERT INTO memory_edges (id, user_id, src, dst, kind, props_json, first_seen, last_seen)
     VALUES ($1,$2,$3,$4,$5,$6,$7,$8) RETURNING *`,
    id, o.userId, o.src, o.dst, o.kind, json(o.props ?? {}), at, at,
  );
  return toEdge(row!);
}

export async function findNode(userId: string, kind: NodeKind, value: string): Promise<MemoryNode | null> {
  const r = await one('SELECT * FROM memory_nodes WHERE user_id=$1 AND kind=$2 AND key=$3', userId, kind, canonical(kind, value));
  return r ? toNode(r) : null;
}

export async function nodeById(userId: string, id: string): Promise<MemoryNode | null> {
  const r = await one('SELECT * FROM memory_nodes WHERE id=$1 AND user_id=$2', id, userId);
  return r ? toNode(r) : null;
}

export interface Neighbour {
  edge: MemoryEdge;
  node: MemoryNode;
  direction: 'out' | 'in';
}

/** Everything attached to a node, one step out, in both directions. */
export async function neighbours(userId: string, id: string): Promise<Neighbour[]> {
  const rows = await all(
    `SELECT e.*, CASE WHEN e.src = $2 THEN 'out' ELSE 'in' END AS direction
     FROM memory_edges e WHERE e.user_id = $1 AND (e.src = $2 OR e.dst = $2)`,
    userId, id,
  );
  const out: Neighbour[] = [];
  for (const r of rows) {
    const edge = toEdge(r);
    const other = await nodeById(userId, r.direction === 'out' ? edge.dst : edge.src);
    if (other) out.push({ edge, node: other, direction: r.direction });
  }
  return out;
}

/** Every edge whose two ends are both in this set. An edge with one end outside is not part of the picture. */
async function edgesAmong(userId: string, nodes: MemoryNode[]): Promise<MemoryEdge[]> {
  if (!nodes.length) return [];
  const ids = new Set(nodes.map((n) => n.id));
  const rows = await all('SELECT * FROM memory_edges WHERE user_id=$1', userId);
  return rows.map(toEdge).filter((e) => ids.has(e.src) && ids.has(e.dst));
}

/** The graph for a page: nodes with how often they were seen, and the edges between them. */
export async function graph(userId: string, opts: { kind?: NodeKind; limit?: number } = {}): Promise<{ nodes: MemoryNode[]; edges: MemoryEdge[] }> {
  const limit = Math.min(opts.limit ?? 500, 2000);
  const rows = opts.kind
    ? await all(
        `SELECT n.*, (SELECT COUNT(*) FROM memory_sightings s WHERE s.node_id = n.id) AS sightings
         FROM memory_nodes n WHERE n.user_id=$1 AND n.kind=$2 ORDER BY n.last_seen DESC LIMIT $3`,
        userId, opts.kind, limit,
      )
    : await all(
        `SELECT n.*, (SELECT COUNT(*) FROM memory_sightings s WHERE s.node_id = n.id) AS sightings
         FROM memory_nodes n WHERE n.user_id=$1 ORDER BY n.last_seen DESC LIMIT $2`,
        userId, limit,
      );
  const nodes = rows.map(toNode);
  return { nodes, edges: await edgesAmong(userId, nodes) };
}

/** What one run contributed. The provenance behind every fact above. */
export async function seenInRun(userId: string, runId: string): Promise<MemoryNode[]> {
  const rows = await all(
    `SELECT n.* FROM memory_nodes n JOIN memory_sightings s ON s.node_id = n.id
     WHERE n.user_id=$1 AND s.run_id=$2 ORDER BY n.kind, n.key`,
    userId, runId,
  );
  return rows.map(toNode);
}

export interface Recall {
  nodes: MemoryNode[];
  edges: MemoryEdge[];
}

/**
 * What is already known about the hosts an engagement covers.
 *
 * This is what makes a second run cheaper than the first, and it is the only reason the memory graph is
 * worth keeping: recon that was done once is read, not repeated.
 */
export async function recall(userId: string, targets: string[], limit = 200): Promise<Recall> {
  const hosts = targets.map((t) => hostOf(t)).filter(Boolean);
  if (!hosts.length) return { nodes: [], edges: [] };
  /*
   * A key starts with its host and may carry more: `app.example.com:443/tcp`, `app.example.com/api/orders`.
   * So matching on "ends with the domain" finds the hosts and silently loses every service and endpoint on
   * them — and then the edges between them, because an edge needs both ends. These patterns match the host
   * itself, anything beneath it, and either of those with a port or a path after it, and nothing else:
   * `example.common.org` is not matched by any of them.
   */
  const patterns = (h: string) => [h, `%.${h}`, `${h}:%`, `%.${h}:%`, `${h}/%`, `%.${h}/%`];
  const args: unknown[] = [userId];
  const clauses = hosts.map((h) => {
    const ps = patterns(h);
    const parts = ps.map((p, i) => {
      args.push(p);
      return i === 0 ? `n.key = $${args.length}` : `n.key LIKE $${args.length}`;
    });
    return `(${parts.join(' OR ')})`;
  });
  args.push(limit);
  const rows = await all(
    `SELECT * FROM memory_nodes n WHERE n.user_id=$1 AND (${clauses.join(' OR ')})
     ORDER BY n.last_seen DESC LIMIT $${args.length}`,
    ...args,
  );
  const nodes = rows.map(toNode);
  return { nodes, edges: await edgesAmong(userId, nodes) };
}

/**
 * The memory as a block an agent can read, oldest facts last.
 *
 * Deliberately terse, and capped: a recon step that is handed four hundred lines of prior knowledge stops
 * reading it. What earns a line is a thing the step can act on, with what is known about it.
 */
export async function recallBlock(userId: string, targets: string[], max = 60): Promise<string> {
  const { nodes } = await recall(userId, targets, max);
  if (!nodes.length) return '';
  const byKind = new Map<NodeKind, MemoryNode[]>();
  for (const n of nodes) (byKind.get(n.kind) ?? byKind.set(n.kind, []).get(n.kind)!).push(n);
  const lines = [...byKind].map(([kind, list]) => {
    const items = list.slice(0, 20).map((n) => {
      const extra = Object.entries(n.props).slice(0, 3).map(([k, v]) => `${k}=${String(v).slice(0, 40)}`).join(' ');
      return extra ? `${n.key} (${extra})` : n.key;
    });
    return `- ${kind}: ${items.join(', ')}${list.length > items.length ? `, and ${list.length - items.length} more` : ''}`;
  });
  return `ALREADY KNOWN about these targets, from earlier runs on this instance. Treat it as a starting point to confirm, not as fact: things change, and a stale port is worse than no port.\n${lines.join('\n')}`;
}

/**
 * Forget everything about one host and what hangs off it. For a target that leaves an engagement's scope.
 *
 * The deletes are written out rather than left to the cascade, because a database created by an earlier
 * version has these tables without the foreign keys, and a forget that quietly left the edges behind would
 * be worse than one that is a little more verbose.
 */
export async function forget(userId: string, value: string): Promise<number> {
  const host = hostOf(value);
  if (!host) return 0;
  // The same six patterns `recall` matches on, so what a host is remembered by is also what it is forgotten
  // by. A looser `%host%` would take `notexample.com` down with `example.com`.
  const doomed = (await all(
    `SELECT id FROM memory_nodes WHERE user_id=$1
     AND (key = $2 OR key LIKE $3 OR key LIKE $4 OR key LIKE $5 OR key LIKE $6 OR key LIKE $7)`,
    userId, host, `%.${host}`, `${host}:%`, `%.${host}:%`, `${host}/%`, `%.${host}/%`,
  )).map((r) => String(r.id));
  for (const id of doomed) {
    await sqlRun('DELETE FROM memory_edges WHERE user_id=$1 AND (src=$2 OR dst=$2)', userId, id);
    await sqlRun('DELETE FROM memory_sightings WHERE node_id=$1', id);
    await sqlRun('DELETE FROM memory_nodes WHERE id=$1', id);
  }
  return doomed.length;
}

/** Whether the graph is in Postgres. The pages say so, because a laptop store is not a shared one. */
export const shared = postgres;
export { bool };
