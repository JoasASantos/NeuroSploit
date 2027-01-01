import { untangle } from '@shared/layout';
import { Background, BackgroundVariant, Controls, ReactFlow, ReactFlowProvider, useReactFlow, type Edge, type Node } from '@xyflow/react';
import { useEffect, useMemo, useRef, useState } from 'react';
import type { Graph, RunState } from '@/lib/types';
import { CanvasContext } from './context';
import { edgeTypes } from './edges';
import { nodeTypes } from './nodes';
import { NodeDetails } from './NodeDetails';

/**
 * Animated canvas for chat + run views.
 * `revealKey` changing replays the "build" animation (nodes pop in layer by layer, edges draw).
 * Pass `editable` + `onUpdate` to let the user change models on agent nodes (e.g. when auto-run is off).
 */
export function GraphView(props: {
  graph: Graph | null;
  run: RunState | null;
  revealKey?: string | number;
  onApprove?: (nodeId: string, ok: boolean, reply?: string) => void;
  onOpenNode?: (nodeId: string) => void;
  /** Called from the details panel's "Preview" button. */
  onPreview?: () => void;
  focusRunning?: boolean;
  /** The run shown: lets the details panel change the model of steps that haven't started. */
  runId?: string | null;
  /** Let the user edit model pickers on agent nodes. */
  editable?: boolean;
  onUpdate?: (nodeId: string, patch: Record<string, any>) => void;
  onRun?: () => void;
}) {
  return (
    <ReactFlowProvider>
      <Inner {...props} />
    </ReactFlowProvider>
  );
}

function Inner({ graph: given, run, revealKey, onApprove, onOpenNode, onPreview, focusRunning = true, runId, editable = false, onUpdate, onRun }: Parameters<typeof GraphView>[0]) {
  const rf = useReactFlow();
  // Workflows saved with cards on top of each other are shown laid out.
  const graph = useMemo(() => given && untangle(given), [given]);
  const order = useMemo(() => (graph ? [...graph.nodes].sort((a, b) => a.position.x - b.position.x || a.position.y - b.position.y).map((n) => n.id) : []), [graph]);
  const [visible, setVisible] = useState<number>(Infinity);
  const lastReveal = useRef<string | number | undefined>(undefined);
  const orderLen = useRef(0);
  orderLen.current = order.length;

  // Depends only on revealKey: the graph object may be swapped (planner → run snapshot) mid-animation.
  useEffect(() => {
    if (revealKey === undefined || revealKey === lastReveal.current) return;
    lastReveal.current = revealKey;
    setVisible(0);
    let i = 0;
    let done: ReturnType<typeof setTimeout> | undefined;
    const t = setInterval(() => {
      i++;
      setVisible(i);
      if (i >= Math.max(1, orderLen.current)) {
        clearInterval(t);
        done = setTimeout(() => setVisible(Infinity), 900);
      }
    }, 260);
    return () => {
      clearInterval(t);
      if (done) clearTimeout(done);
      lastReveal.current = undefined; // lets StrictMode's re-mount replay the animation
      setVisible(Infinity);
    };
  }, [revealKey]);

  const shown = useMemo(() => new Set(order.slice(0, visible === Infinity ? order.length : visible)), [order, visible]);
  const animating = visible !== Infinity;

  const nodes: Node[] = useMemo(
    () =>
      (graph?.nodes || [])
        .filter((n) => shown.has(n.id))
        .map((n) => ({ id: n.id, type: n.type, position: n.position, data: n.data, className: animating ? 'node-enter' : undefined, draggable: false })),
    [graph, shown, animating],
  );
  const edges: Edge[] = useMemo(
    () =>
      (graph?.edges || [])
        .filter((e) => shown.has(e.source) && shown.has(e.target))
        .map((e) => ({ id: e.id, source: e.source, target: e.target, sourceHandle: e.sourceHandle || undefined, targetHandle: e.targetHandle || undefined, type: 'flow', data: { reveal: animating } })),
    [graph, shown, animating],
  );

  // Keep everything framed while building; follow the running node afterwards.
  useEffect(() => {
    if (!nodes.length) return;
    const t = setTimeout(() => rf.fitView({ padding: 0.18, duration: 500, maxZoom: 1 }), 60);
    return () => clearTimeout(t);
  }, [nodes.length, graph]);

  const runningIds = run ? Object.entries(run.nodes).filter(([, s]) => s.status === 'running' || s.status === 'waiting').map(([id]) => id).join(',') : '';
  useEffect(() => {
    if (!focusRunning || !runningIds || animating) return;
    const ids = runningIds.split(',');
    const ns = rf.getNodes().filter((n) => ids.includes(n.id));
    if (!ns.length) return;
    rf.fitView({ nodes: ns.map((n) => ({ id: n.id })), padding: ns.length > 1 ? 0.4 : 1.1, duration: 700, maxZoom: 0.95 });
  }, [runningIds]);

  // When nothing is running any more, frame the whole graph again.
  const prevRunning = useRef('');
  useEffect(() => {
    if (prevRunning.current && !runningIds && !animating) {
      const t = setTimeout(() => rf.fitView({ padding: 0.18, duration: 600, maxZoom: 1 }), 400);
      prevRunning.current = runningIds;
      return () => clearTimeout(t);
    }
    prevRunning.current = runningIds;
  }, [runningIds]);

  const [selected, setSelected] = useState<string | null>(null);
  const [focusWorkerId, setFocusWorkerId] = useState<string | undefined>();
  const selectedNode = graph?.nodes.find((n) => n.id === selected) || null;

  const ctx = useMemo(() => ({ run, editable, onApprove, onOpenNode, onUpdate, onRun }), [run, editable, onApprove, onOpenNode, onUpdate, onRun]);

  return (
    <CanvasContext.Provider value={ctx}>
      <ReactFlow
        nodes={nodes}
        edges={edges}
        nodeTypes={nodeTypes}
        edgeTypes={edgeTypes}
        nodesConnectable={false}
        elementsSelectable={false}
        minZoom={0.2}
        maxZoom={1.6}
        fitView
        onNodeClick={(e, n) => {
          if ((e.target as HTMLElement).closest('button,select,a')) return;
          const workerEl = (e.target as HTMLElement).closest('[data-worker-id]') as HTMLElement | null;
          const wid = workerEl?.dataset.workerId;
          setFocusWorkerId(wid || undefined);
          setSelected((cur) => (cur === n.id && !wid ? null : n.id));
        }}
        onPaneClick={() => setSelected(null)}
      >
        <Background variant={BackgroundVariant.Dots} gap={20} size={1.2} color="rgba(255,255,255,.08)" />
        <Controls showInteractive={false} position="bottom-left" />
      </ReactFlow>
      <NodeDetails node={selectedNode} run={run} runId={runId} onClose={() => setSelected(null)} onPreview={onPreview} focusWorkerId={focusWorkerId} />
    </CanvasContext.Provider>
  );
}
