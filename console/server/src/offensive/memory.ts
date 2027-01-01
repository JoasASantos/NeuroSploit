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
 */
import { all, db, get, id as newId, now, parse, run as sqlRun } from '../db.ts';
import { hostOf } from './scope.ts';

db.exec(`
CREATE TABLE IF NOT EXISTS memory_nodes (
  id TEXT PRIMARY KEY, user_id TEXT NOT NULL, kind TEXT NOT NULL, key TEXT NOT NULL,
  label TEXT NOT NULL, props_json TEXT NOT NULL DEFAULT '{}',
  first_seen INTEGER NOT NULL, last_seen INTEGER NOT NULL,
  UNIQUE (user_id, kind, key)
);
CREATE INDEX IF NOT EXISTS idx_memory_nodes_kind ON memory_nodes(user_id, kind, last_seen DESC);
CREATE TABLE IF NOT EXISTS memory_edges (
  id TEXT PRIMARY KEY, user_id TEXT NOT NULL, src TEXT NOT NULL, dst TEXT NOT NULL, kind TEXT NOT NULL,
  props_json TEXT NOT NULL DEFAULT '{}', first_seen INTEGER NOT NULL, last_seen INTEGER NOT NULL,
  UNIQUE (user_id, src, dst, kind)
);
CREATE INDEX IF NOT EXISTS idx_memory_edges_src ON memory_edges(user_id, src);
CREATE INDEX IF NOT EXISTS idx_memory_edges_dst ON memory_edges(user_id, dst);
CREATE TABLE IF NOT EXISTS memory_sightings (
  node_id TEXT NOT NULL, run_id TEXT NOT NULL, engagement_id TEXT NOT NULL DEFAULT '', at INTEGER NOT NULL,
  UNIQUE (node_id, run_id)
);
CREATE INDEX IF NOT EXISTS idx_memory_sightings ON memory_sightings(node_id, at DESC);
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
  id: r.id, kind: r.kind, key: r.key, label: r.label, props: parse(r.props_json, {}),
  firstSeen: r.first_seen, lastSeen: r.last_seen, ...(r.sightings === undefined ? {} : { sightings: Number(r.sightings) }),
});
const toEdge = (r: Record<string, any>): MemoryEdge => ({
  id: r.id, src: r.src, dst: r.dst, kind: r.kind, props: parse(r.props_json, {}), firstSeen: r.first_seen, lastSeen: r.last_seen,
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
export function remember(o: {
  userId: string; kind: NodeKind; value: string; label?: string;
  props?: Record<string, unknown>; runId?: string; engagementId?: string;
}): MemoryNode {
  const key = canonical(o.kind, o.value);
  if (!key) throw new Error(`A ${o.kind} needs a value to be remembered by.`);
  const at = now();
  const existing = get('SELECT * FROM memory_nodes WHERE user_id=? AND kind=? AND key=?', o.userId, o.kind, key);

  let id: string;
  if (existing) {
    id = existing.id;
    const props = { ...parse<Record<string, unknown>>(existing.props_json, {}), ...(o.props ?? {}) };
    sqlRun('UPDATE memory_nodes SET last_seen=?, label=?, props_json=? WHERE id=?', at, o.label || existing.label, JSON.stringify(props), id);
  } else {
    id = newId('mem_');
    sqlRun(
      'INSERT INTO memory_nodes (id, user_id, kind, key, label, props_json, first_seen, last_seen) VALUES (?,?,?,?,?,?,?,?)',
      id, o.userId, o.kind, key, o.label || key, JSON.stringify(o.props ?? {}), at, at,
    );
  }
  if (o.runId) sqlRun('INSERT OR IGNORE INTO memory_sightings (node_id, run_id, engagement_id, at) VALUES (?,?,?,?)', id, o.runId, o.engagementId ?? '', at);
  return toNode(get('SELECT * FROM memory_nodes WHERE id=?', id)!);
}

/** Attach two things to each other. Seeing the same attachment again only moves its last-seen. */
export function relate(o: { userId: string; src: string; dst: string; kind: EdgeKind; props?: Record<string, unknown> }): MemoryEdge {
  const at = now();
  const existing = get('SELECT * FROM memory_edges WHERE user_id=? AND src=? AND dst=? AND kind=?', o.userId, o.src, o.dst, o.kind);
  if (existing) {
    const props = { ...parse<Record<string, unknown>>(existing.props_json, {}), ...(o.props ?? {}) };
    sqlRun('UPDATE memory_edges SET last_seen=?, props_json=? WHERE id=?', at, JSON.stringify(props), existing.id);
    return toEdge(get('SELECT * FROM memory_edges WHERE id=?', existing.id)!);
  }
  const id = newId('rel_');
  sqlRun(
    'INSERT INTO memory_edges (id, user_id, src, dst, kind, props_json, first_seen, last_seen) VALUES (?,?,?,?,?,?,?,?)',
    id, o.userId, o.src, o.dst, o.kind, JSON.stringify(o.props ?? {}), at, at,
  );
  return toEdge(get('SELECT * FROM memory_edges WHERE id=?', id)!);
}

export const findNode = (userId: string, kind: NodeKind, value: string): MemoryNode | null => {
  const r = get('SELECT * FROM memory_nodes WHERE user_id=? AND kind=? AND key=?', userId, kind, canonical(kind, value));
  return r ? toNode(r) : null;
};

export const nodeById = (userId: string, id: string): MemoryNode | null => {
  const r = get('SELECT * FROM memory_nodes WHERE id=? AND user_id=?', id, userId);
  return r ? toNode(r) : null;
};

/** Everything attached to a node, one step out, in both directions. */
export function neighbours(userId: string, id: string): { edge: MemoryEdge; node: MemoryNode; direction: 'out' | 'in' }[] {
  const out = all('SELECT * FROM memory_edges WHERE user_id=? AND src=?', userId, id).map((r) => ({ edge: toEdge(r), direction: 'out' as const }));
  const into = all('SELECT * FROM memory_edges WHERE user_id=? AND dst=?', userId, id).map((r) => ({ edge: toEdge(r), direction: 'in' as const }));
  return [...out, ...into]
    .map((x) => {
      const other = nodeById(userId, x.direction === 'out' ? x.edge.dst : x.edge.src);
      return other && { ...x, node: other };
    })
    .filter((x): x is { edge: MemoryEdge; node: MemoryNode; direction: 'out' | 'in' } => !!x);
}

/** The graph for a page: nodes with how often they were seen, and the edges between them. */
export function graph(userId: string, opts: { kind?: NodeKind; limit?: number } = {}): { nodes: MemoryNode[]; edges: MemoryEdge[] } {
  const limit = Math.min(opts.limit ?? 500, 2000);
  const nodes = all(
    `SELECT n.*, (SELECT COUNT(*) FROM memory_sightings s WHERE s.node_id = n.id) AS sightings
     FROM memory_nodes n WHERE n.user_id=? ${opts.kind ? 'AND n.kind=?' : ''}
     ORDER BY n.last_seen DESC LIMIT ?`,
    ...(opts.kind ? [userId, opts.kind, limit] : [userId, limit]),
  ).map(toNode);
  const ids = new Set(nodes.map((n) => n.id));
  const edges = all('SELECT * FROM memory_edges WHERE user_id=?', userId).map(toEdge).filter((e) => ids.has(e.src) && ids.has(e.dst));
  return { nodes, edges };
}

/** What one run contributed. The provenance behind every fact above. */
export const seenInRun = (userId: string, runId: string): MemoryNode[] =>
  all('SELECT n.* FROM memory_nodes n JOIN memory_sightings s ON s.node_id = n.id WHERE n.user_id=? AND s.run_id=? ORDER BY n.kind, n.key', userId, runId).map(toNode);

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
export function recall(userId: string, targets: string[], limit = 200): Recall {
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
  const like = hosts.map(() => `(n.key = ? OR ${patterns('x').slice(1).map(() => 'n.key LIKE ?').join(' OR ')})`).join(' OR ');
  const args = hosts.flatMap((h) => patterns(h));
  const nodes = all(`SELECT * FROM memory_nodes n WHERE n.user_id=? AND (${like}) ORDER BY n.last_seen DESC LIMIT ?`, userId, ...args, limit).map(toNode);
  const ids = new Set(nodes.map((n) => n.id));
  const edges = all('SELECT * FROM memory_edges WHERE user_id=?', userId).map(toEdge).filter((e) => ids.has(e.src) && ids.has(e.dst));
  return { nodes, edges };
}

/**
 * The memory as a block an agent can read, oldest facts last.
 *
 * Deliberately terse, and capped: a recon step that is handed four hundred lines of prior knowledge stops
 * reading it. What earns a line is a thing the step can act on, with what is known about it.
 */
export function recallBlock(userId: string, targets: string[], max = 60): string {
  const { nodes } = recall(userId, targets, max);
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

/** Forget everything about one host and what hangs off it. For a target that leaves an engagement's scope. */
export function forget(userId: string, value: string): number {
  const host = hostOf(value);
  if (!host) return 0;
  const doomed = all('SELECT id FROM memory_nodes WHERE user_id=? AND (key = ? OR key LIKE ?)', userId, host, `%${host}%`).map((r) => String(r.id));
  for (const id of doomed) {
    sqlRun('DELETE FROM memory_edges WHERE user_id=? AND (src=? OR dst=?)', userId, id, id);
    sqlRun('DELETE FROM memory_sightings WHERE node_id=?', id);
    sqlRun('DELETE FROM memory_nodes WHERE id=?', id);
  }
  return doomed.length;
}
