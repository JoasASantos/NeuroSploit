/**
 * The attack path, drawn.
 *
 * A list of steps tells you what happened. A graph tells you what it adds up to — that four separate
 * findings all hang off one unauthenticated endpoint, that one host is the hinge everything passes
 * through. That is the reading the list cannot give you, and it is the reading a client pays for.
 *
 * Two rules it keeps from the list, because they are the whole point of the feature:
 *
 *   Proven and candidate never look alike. A proved edge is solid and coloured by severity; one that
 *   was never demonstrated is dashed and grey, whatever severity was claimed for it. Somebody
 *   glancing at this must not come away believing we got somewhere we did not.
 *
 *   Nothing is invented to make the picture neat. Every node is a thing that was recorded and every
 *   edge is a step that was taken. There is no "probably reachable" layer.
 */
import { useMemo } from 'react';
import {
  Background,
  Controls,
  Handle,
  Position,
  ReactFlow,
  type Edge,
  type Node as FlowNode,
} from '@xyflow/react';
import clsx from 'clsx';
import { Box, Globe, KeyRound, Network, ShieldAlert, Terminal, User } from 'lucide-react';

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

const SEV_COLOR: Record<Severity, string> = {
  critical: '#f0504a',
  high: '#f0504a',
  medium: '#e0a33a',
  low: '#3fb9d4',
  info: '#6f7480',
};

const KIND_ICON: Record<string, any> = {
  host: Network,
  service: Box,
  endpoint: Globe,
  identity: User,
  credential: KeyRound,
  technology: Terminal,
};

/** The worst severity among the steps that leave a thing: how dangerous standing there turned out to be. */
function toneOf(id: string, steps: GraphStep[]): Severity {
  const order: Severity[] = ['critical', 'high', 'medium', 'low', 'info'];
  const out = steps.filter((s) => s.src === id && s.proven);
  for (const sev of order) if (out.some((s) => s.severity === sev)) return sev;
  return 'info';
}

function ThingNode({ data }: { data: any }) {
  const Icon = KIND_ICON[data.kind] ?? Box;
  return (
    <div
      className={clsx(
        'rounded-lg border px-3 py-2 min-w-[150px] max-w-[230px] bg-ink-850',
        data.entry ? 'border-acc-400/50' : 'border-edge/[0.10]',
      )}
    >
      <Handle type="target" position={Position.Left} className="!bg-ink-600 !border-0 !size-1.5" />
      <div className="flex items-center gap-1.5">
        <Icon className="size-3.5 shrink-0" style={{ color: SEV_COLOR[data.tone as Severity] }} />
        <span className="text-[10px] uppercase tracking-[0.1em] text-ink-500">{data.kind}</span>
        {data.entry && <span className="ms-auto text-[9.5px] uppercase tracking-[0.1em] text-acc-300">entry</span>}
      </div>
      <div dir="ltr" className="mt-1 text-[12px] text-ink-50 leading-snug break-words">{data.label}</div>
      {data.findings > 0 && (
        <div className="mt-1 flex items-center gap-1 text-[10.5px] text-ink-400">
          <ShieldAlert className="size-3" /> {data.findings} finding{data.findings === 1 ? '' : 's'}
        </div>
      )}
      <Handle type="source" position={Position.Right} className="!bg-ink-600 !border-0 !size-1.5" />
    </div>
  );
}

const nodeTypes = { thing: ThingNode };

/**
 * Lay the things out in columns by how far they are from an entry point.
 *
 * Depth, not a force simulation: an attack path is read left to right, and a picture that settles
 * somewhere different on every load is one nobody can point at in a meeting. A cycle keeps the depth
 * it was first reached at, so it cannot push anything infinitely right.
 */
function layout(things: GraphThing[], steps: GraphStep[]): Map<string, { x: number; y: number }> {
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
    ids.forEach((id, i) => pos.set(id, { x: d * 300, y: i * 110 }));
  }
  return pos;
}

export function AttackGraph({
  things,
  steps,
  findings,
  height = 420,
}: {
  things: GraphThing[];
  steps: GraphStep[];
  findings?: { id: string; target: string }[];
  height?: number;
}) {
  const { nodes, edges } = useMemo(() => {
    const pos = layout(things, steps);
    const targets = new Set(steps.map((s) => s.dst));
    const count = (t: GraphThing) => (findings ?? []).filter((f) => f.target === t.key || f.target === t.label).length;

    const nodes: FlowNode[] = things.map((t) => ({
      id: t.id,
      type: 'thing',
      position: pos.get(t.id) ?? { x: 0, y: 0 },
      data: { kind: t.kind, label: t.label || t.key, tone: toneOf(t.id, steps), entry: !targets.has(t.id), findings: count(t) },
      draggable: true,
    }));

    const edges: Edge[] = steps.map((s) => ({
      id: s.id,
      source: s.src,
      target: s.dst,
      label: s.technique,
      animated: s.proven,
      // Dashed and grey when it was never demonstrated: the picture must not promise access we did
      // not get. Severity colours only what was proved.
      style: s.proven
        ? { stroke: SEV_COLOR[s.severity], strokeWidth: 1.8 }
        : { stroke: '#4a4f58', strokeWidth: 1.2, strokeDasharray: '4 3' },
      labelStyle: { fill: s.proven ? SEV_COLOR[s.severity] : '#7a808b', fontSize: 10, fontFamily: 'var(--font-mono)' },
      labelBgStyle: { fill: 'var(--color-ink-900)' },
      labelBgPadding: [4, 2] as [number, number],
    }));

    return { nodes, edges };
  }, [things, steps, findings]);

  if (!things.length)
    return (
      <div className="grid place-items-center rounded-lg border border-edge/[0.06] bg-ink-900/40 text-[12px] text-ink-500" style={{ height }}>
        Nothing has been recorded to draw.
      </div>
    );

  return (
    <div className="rounded-lg border border-edge/[0.07] overflow-hidden bg-ink-900/40" style={{ height }} dir="ltr">
      <ReactFlow
        nodes={nodes}
        edges={edges}
        nodeTypes={nodeTypes}
        fitView
        fitViewOptions={{ padding: 0.18 }}
        proOptions={{ hideAttribution: true }}
        nodesConnectable={false}
        edgesFocusable={false}
      >
        <Background gap={22} size={1} color="var(--color-edge)" />
        <Controls showInteractive={false} className="!bg-ink-850 !border-edge/10" />
      </ReactFlow>
    </div>
  );
}
