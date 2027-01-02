/**
 * Where each thing sits in the attack picture, and how much canvas the picture needs.
 *
 * Kept apart from the component that draws it because it is arithmetic, not rendering: a depth walk
 * and two multiplications decide whether the graph reads as a path or as a pile, and that is worth
 * being able to check without a browser.
 */
export type Severity = 'info' | 'low' | 'medium' | 'high' | 'critical';

export interface GraphStep {
  id: string;
  findingId?: string | null;
  src: string;
  dst: string;
  technique: string;
  title: string;
  severity: Severity;
  proven: boolean;
  evidence: string;
}

export interface GraphThing {
  id: string;
  kind: string;
  key: string;
  label: string;
}

export interface GraphFinding {
  id: string;
  target: string;
  title?: string;
  severity?: Severity;
  status?: 'candidate' | 'confirmed' | 'dropped';
  technique?: string;
}

/** Distance between columns and between things in the same column, in pixels. */
export const COLUMN = 290;
export const ROW = 132;

/**
 * Lay the things out in columns by how far they are from an entry point.
 *
 * Depth, not a force simulation: an attack path is read left to right, and a picture that settles
 * somewhere different on every load is one nobody can point at in a meeting. A cycle keeps the depth
 * it was first reached at, so a loop cannot push a node rightwards for ever.
 */
export function layout(things: GraphThing[], steps: GraphStep[]): Map<string, { x: number; y: number }> {
  const targets = new Set(steps.map((s) => s.dst));
  const entries = things.filter((t) => !targets.has(t.id)).map((t) => t.id);
  const depth = new Map<string, number>();
  const queue = entries.length ? [...entries] : things.slice(0, 1).map((t) => t.id);
  for (const id of queue) depth.set(id, 0);

  for (let i = 0; i < queue.length; i++) {
    const id = queue[i];
    const d = depth.get(id)!;
    for (const s of steps.filter((x) => x.src === id)) {
      if (depth.has(s.dst)) continue;
      depth.set(s.dst, d + 1);
      queue.push(s.dst);
    }
  }
  // Anything no step reaches still belongs on the canvas: it was observed.
  for (const t of things) if (!depth.has(t.id)) depth.set(t.id, 0);

  const byDepth = new Map<number, string[]>();
  for (const t of things) {
    const d = depth.get(t.id)!;
    (byDepth.get(d) ?? byDepth.set(d, []).get(d)!).push(t.id);
  }

  const pos = new Map<string, { x: number; y: number }>();
  for (const [d, ids] of byDepth) {
    // Centred per column, so a single entry point sits opposite the fan it opens rather than at the top.
    const span = (ids.length - 1) * ROW;
    ids.forEach((id, i) => pos.set(id, { x: d * COLUMN, y: i * ROW - span / 2 }));
  }
  return pos;
}

/**
 * How tall the canvas has to be for this drawing, in pixels.
 *
 * It used to be counted off the number of things, and the two are not the same question: six things
 * in a line need one row, and the other five rows' worth of canvas was empty board under a picture
 * already squeezed small by the width. This measures the layout the graph will actually use, so a
 * chain gets a strip and a fan gets the room a fan needs.
 */
export function graphHeight(things: GraphThing[], steps: GraphStep[], min = 260, max = 620): number {
  const ys = [...layout(things, steps).values()].map((p) => p.y);
  const span = ys.length ? Math.max(...ys) - Math.min(...ys) : 0;
  // The node itself (disc, two label lines, kind) plus the breathing room fitView asks for.
  return Math.round(Math.min(max, Math.max(min, span + 190)));
}
