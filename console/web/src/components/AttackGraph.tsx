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
  MarkerType,
  Position,
  ReactFlow,
  type Edge,
  type Node as FlowNode,
} from '@xyflow/react';
import clsx from 'clsx';
import { Box, Database, Globe, KeyRound, Network, ShieldAlert, Terminal, User } from 'lucide-react';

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
  service: Database,
  endpoint: Globe,
  identity: User,
  credential: KeyRound,
  technology: Terminal,
  note: Box,
};

/**
 * A colour per kind, the way the reference tools do it.
 *
 * The icon says what a thing *is*; the ring around it says how bad standing there turned out to be.
 * Two channels, so neither has to carry both jobs: a blue key that sits on a critical path still
 * reads as a credential, and still reads as critical.
 */
const KIND_COLOR: Record<string, string> = {
  host: '#4a9fd4',
  service: '#7a6fd0',
  endpoint: '#e0913a',
  identity: '#8f6fd6',
  credential: '#3fb9d4',
  technology: '#6f7480',
  note: '#6f7480',
};

/**
 * A label that fits two lines, keeping the end.
 *
 * These are mostly endpoints, and a column of them all beginning "GET /rest/admin/application-" read
 * as five copies of the same node. The tail is what distinguishes them, so the head is what goes.
 */
function shorten(text: string, max = 42): string {
  const t = text.trim();
  return t.length <= max ? t : `…${t.slice(t.length - max + 1)}`;
}

/** The worst severity among the steps that leave a thing: how dangerous standing there turned out to be. */
function toneOf(id: string, steps: GraphStep[]): Severity {
  const order: Severity[] = ['critical', 'high', 'medium', 'low', 'info'];
  const out = steps.filter((s) => s.src === id && s.proven);
  for (const sev of order) if (out.some((s) => s.severity === sev)) return sev;
  return 'info';
}

function ThingNode({ data }: { data: any }) {
  const Icon = KIND_ICON[data.kind] ?? Box;
  const kindColor = KIND_COLOR[data.kind] ?? KIND_COLOR.note;
  const sev = SEV_COLOR[data.tone as Severity];
  // The label under the disc, as in the reference: the icon is what you scan for and the words are
  // what you read once you have found it.
  /*
   * The disc is the anchor and the words hang beneath it, which is what makes a graph scannable: the
   * eye finds shapes and colours far faster than it reads, so the shape carries the identity and the
   * text is only confirmation once you have stopped.
   *
   * The label is two lines at most, and it is the *tail* that is kept. These are endpoints, and
   * "GET /rest/admin/application-version — versão 20.5.0" all start with the same fifteen
   * characters: clipping the end leaves five nodes that read identically.
   */
  return (
    <div className="flex w-[150px] flex-col items-center" title={data.full}>
      <Handle type="target" position={Position.Left} className="!size-2 !border-0 !bg-transparent !top-[26px]" />
      <div className="relative">
        <div
          className="grid size-[52px] place-items-center rounded-full transition"
          style={{
            background: `${kindColor}1a`,
            boxShadow: data.danger
              ? `inset 0 0 0 2px ${sev}, 0 0 0 5px ${sev}14`
              : `inset 0 0 0 1.5px ${kindColor}66`,
          }}
        >
          <Icon className="size-[22px]" style={{ color: kindColor }} />
        </div>
        {data.findings > 0 && (
          <span
            className="absolute -right-1.5 -top-1 grid min-w-[18px] place-items-center rounded-full px-1 text-[10px] font-bold leading-[18px] text-ink-950"
            style={{ background: sev }}
            title={`${data.findings} finding${data.findings === 1 ? '' : 's'} here`}
          >
            {data.findings}
          </span>
        )}
      </div>
      <div dir="ltr" className="mt-2 text-center text-[11.5px] font-medium leading-tight text-ink-50 line-clamp-2">{data.label}</div>
      <div className="mt-1 text-[9px] uppercase tracking-[0.14em] text-ink-500">
        {data.entry ? <span className="text-acc-300">entry · {data.kind}</span> : data.kind}
      </div>
      <Handle type="source" position={Position.Right} className="!size-2 !border-0 !bg-transparent !top-[26px]" />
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
    // Centred per column, so a single entry point sits opposite the fan it opens rather than at the top.
    const span = (ids.length - 1) * 132;
    ids.forEach((id, i) => pos.set(id, { x: d * 290, y: i * 132 - span / 2 }));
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
      data: {
        kind: t.kind,
        label: shorten(t.label || t.key),
        full: t.label || t.key,
        tone: toneOf(t.id, steps),
        entry: !targets.has(t.id),
        findings: count(t),
        // Ring the disc in the severity colour only where something was actually proved from here.
        danger: steps.some((x) => x.src === t.id && x.proven),
      },
      draggable: true,
    }));

    /*
     * No text on the lines.
     *
     * A technique here is a sentence — "GET não autenticado em rota administrativa" — and five of
     * them laid across the middle of the canvas covered the nodes, each other, and the lines they
     * belonged to. The reference tools label nothing on an edge for the same reason. The line says
     * *that* one thing led to another and how bad that was; *how* is in the step list underneath
     * and on hover, where there is room for a sentence.
     *
     * Arrowheads, because an attack path without direction is a diagram of nothing: every reading of
     * it has to guess which way the attacker moved.
     */
    const edges: Edge[] = steps.map((s) => {
      const color = s.proven ? SEV_COLOR[s.severity] : '#525760';
      return {
        id: s.id,
        source: s.src,
        target: s.dst,
        type: 'smoothstep',
        // Dashed and grey when it was never demonstrated: the picture must not promise access we did
        // not get. Severity colours only what was proved.
        style: s.proven
          ? { stroke: color, strokeWidth: 2 }
          : { stroke: color, strokeWidth: 1.4, strokeDasharray: '5 4' },
        markerEnd: { type: MarkerType.ArrowClosed, width: 15, height: 15, color },
        // Hover says what the hop was; the canvas stays a picture.
        data: { title: s.technique },
        ariaLabel: `${s.technique}${s.proven ? '' : ' (not demonstrated)'}`,
      } satisfies Edge;
    });

    return { nodes, edges };
  }, [things, steps, findings]);

  if (!things.length)
    return (
      <div className="grid place-items-center rounded-lg border border-edge/[0.06] bg-ink-900/40 text-[12px] text-ink-500" style={{ height }}>
        Nothing has been recorded to draw.
      </div>
    );

  const anyUnproven = steps.some((s) => !s.proven);
  return (
    <div className="space-y-1.5">
      <div className="relative rounded-xl border border-edge/[0.07] overflow-hidden bg-ink-900/60" style={{ height }} dir="ltr">
        <ReactFlow
          nodes={nodes}
          edges={edges}
          nodeTypes={nodeTypes}
          fitView
          fitViewOptions={{ padding: 0.22, minZoom: 0.3, maxZoom: 1.1 }}
          minZoom={0.25}
          maxZoom={1.6}
          proOptions={{ hideAttribution: true }}
          nodesConnectable={false}
          edgesFocusable={false}
          nodesFocusable={false}
        >
          <Background gap={26} size={1} color="var(--color-edge)" />
          <Controls showInteractive={false} position="bottom-right" className="!bg-ink-850 !border-edge/10 !shadow-none" />
        </ReactFlow>
      </div>
      {/* What a line means, said once, rather than in a paragraph above every graph. */}
      <div className="flex flex-wrap items-center gap-x-3 gap-y-1 px-1 text-[10px] text-ink-500">
        <span className="flex items-center gap-1.5">
          <svg width="22" height="6" aria-hidden><line x1="0" y1="3" x2="22" y2="3" stroke={SEV_COLOR.high} strokeWidth="2" /></svg>
          proved
        </span>
        {anyUnproven && (
          <span className="flex items-center gap-1.5">
            <svg width="22" height="6" aria-hidden><line x1="0" y1="3" x2="22" y2="3" stroke="#525760" strokeWidth="1.4" strokeDasharray="5 4" /></svg>
            not demonstrated
          </span>
        )}
        <span>hover a line for the technique</span>
      </div>
    </div>
  );
}
