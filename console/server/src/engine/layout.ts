/** Where steps go on the canvas. Shared with the web app: no Node imports here. */
import type { Graph, GraphNode } from '../types.ts';

// Includes room for the result box that appears while running.
const nodeHeight = (n: GraphNode) =>
  n.type === 'agent' ? 330 + (n.data.workers?.length || 0) * 36 + (n.data.tools?.length ? 30 : 0) : n.type === 'tool' ? 290 : n.type === 'trigger' ? 210 : 190;

export function layoutGraph(g: Graph): Graph {
  const depth = new Map<string, number>();
  const visit = (id: string, stack = new Set<string>()): number => {
    if (depth.has(id)) return depth.get(id)!;
    if (stack.has(id)) return 0;
    stack.add(id);
    const ins = g.edges.filter((e) => e.target === id);
    const d = ins.length ? Math.max(...ins.map((e) => visit(e.source, stack) + 1)) : 0;
    depth.set(id, d);
    return d;
  };
  g.nodes.forEach((n) => visit(n.id));
  const layers = new Map<number, GraphNode[]>();
  for (const n of g.nodes) {
    const d = depth.get(n.id)!;
    layers.set(d, [...(layers.get(d) || []), n]);
  }
  for (const [d, list] of layers) {
    const total = list.reduce((a, n) => a + nodeHeight(n) + 60, -60);
    let y = -total / 2;
    for (const n of list) {
      n.position = { x: d * 420, y: Math.round(y) };
      y += nodeHeight(n) + 60;
    }
  }
  return g;
}

/** The least a card takes up, before it has any result: less than this apart, cards cover each other. */
const CARD_WIDTH = 280;
const minHeight = (n: GraphNode) => (n.type === 'agent' ? 200 : 110);

export function overlaps(g: Graph): boolean {
  return g.nodes.some((a, i) => g.nodes.slice(i + 1).some((b) => {
    const [top, low] = a.position.y <= b.position.y ? [a, b] : [b, a];
    return Math.abs(a.position.x - b.position.x) < CARD_WIDTH && low.position.y - top.position.y < minHeight(top);
  }));
}

/** The graph as it is when its cards are clear of each other (also when arranged by hand), or laid out again. */
export const untangle = (g: Graph): Graph => (overlaps(g) ? layoutGraph({ ...g, nodes: g.nodes.map((n) => ({ ...n })) }) : g);
