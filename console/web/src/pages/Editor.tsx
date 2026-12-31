import { untangle } from '@shared/layout';
import { copyWorkflowFile, exportWorkflowFile } from '@/components/WorkflowImport';
import clsx from 'clsx';
import { ArrowLeft, Check, ChevronDown, Download, FileJson, History, LayoutGrid, Loader2, Maximize2, Minimize2, Play, PanelBottomClose, PanelBottomOpen } from 'lucide-react';
import { useCallback, useEffect, useMemo, useRef, useState, type DragEvent } from 'react';
import { useNavigate, useParams } from 'react-router-dom';
import {
  addEdge,
  Background,
  BackgroundVariant,
  Controls,
  MiniMap,
  ReactFlow,
  ReactFlowProvider,
  useEdgesState,
  useNodesState,
  useReactFlow,
  type Connection,
  type Edge,
  type Node,
} from '@xyflow/react';
import { api } from '@/lib/api';
import { fmtTokens, timeAgo, uid } from '@/lib/format';
import type { Graph, GraphNode, NodeType, RunSummary, WorkflowSummary } from '@/lib/types';
import { useRunStream } from '@/lib/useRunStream';
import { CanvasContext } from '@/canvas/context';
import { edgeTypes } from '@/canvas/edges';
import { Inspector } from '@/canvas/Inspector';
import { NODE_META, defaultData } from '@/canvas/meta';
import { nodeTypes } from '@/canvas/nodes';
import { EditorChat } from '@/components/EditorChat';
import { RunHeader, RunPanel, useLiveHtml, type RunTab } from '@/components/RunPanel';
import { Button, Modal, Popover, StatusBadge, toast } from '@/components/ui';

export function EditorPage() {
  return (
    <ReactFlowProvider>
      <Editor />
    </ReactFlowProvider>
  );
}

const toRF = (g: Graph): { nodes: Node[]; edges: Edge[] } => ({
  nodes: g.nodes.map((n) => ({ id: n.id, type: n.type, position: n.position, data: n.data })),
  edges: g.edges.map((e) => ({ id: e.id, source: e.source, target: e.target, sourceHandle: e.sourceHandle ?? undefined, targetHandle: e.targetHandle ?? undefined, type: 'flow' })),
});
const fromRF = (nodes: Node[], edges: Edge[]): Graph => ({
  nodes: nodes.map((n) => ({ id: n.id, type: n.type as NodeType, position: { x: Math.round(n.position.x), y: Math.round(n.position.y) }, data: n.data as Record<string, any> })),
  edges: edges.map((e) => ({ id: e.id, source: e.source, target: e.target, sourceHandle: e.sourceHandle ?? null, targetHandle: e.targetHandle ?? null })),
});

function Editor() {
  const { id } = useParams();
  const nav = useNavigate();
  const rf = useReactFlow();
  const [wf, setWf] = useState<WorkflowSummary | null>(null);
  const [name, setName] = useState('');
  const [nodes, setNodes, onNodesChange] = useNodesState<Node>([]);
  const [edges, setEdges, onEdgesChange] = useEdgesState<Edge>([]);
  const [selected, setSelected] = useState<string | null>(null);
  const [saveState, setSaveState] = useState<'saved' | 'saving' | 'dirty'>('saved');
  const [runId, setRunId] = useState<string | null>(null);
  const [runs, setRuns] = useState<RunSummary[]>([]);
  const [panel, setPanel] = useState<'closed' | 'open' | 'max'>('closed');
  const [tab, setTab] = useState<RunTab>('output');
  const [runInputOpen, setRunInputOpen] = useState(false);
  const [runInput, setRunInput] = useState('');
  const loaded = useRef(false);
  // While the chat works on the workflow, the canvas is read-only and nothing is saved over its result.
  const [building, setBuilding] = useState(false);
  const buildingRef = useRef(false);

  const loadRuns = useCallback(() => id && api.get<RunSummary[]>(`/runs?workflowId=${id}`).then(setRuns), [id]);

  useEffect(() => {
    loaded.current = false;
    api
      .get<WorkflowSummary>(`/workflows/${id}`)
      .then((w) => {
        setWf(w);
        setName(w.name);
        const g = toRF(untangle(w.graph!));
        setNodes(g.nodes);
        setEdges(g.edges);
        // Fit once quickly, then again after nodes are measured so wide graphs aren't clipped.
        setTimeout(() => {
          rf.fitView({ padding: 0.2, maxZoom: 1 });
          loaded.current = true;
        }, 50);
        setTimeout(fitAboveChat, 450);
      })
      .catch(() => nav('/workflows'));
    loadRuns();
  }, [id]);

  // ---- autosave
  const graph = useMemo(() => fromRF(nodes, edges), [nodes, edges]);
  const graphKey = useMemo(() => JSON.stringify(graph), [graph]);
  useEffect(() => {
    if (!loaded.current || !wf || buildingRef.current) return;
    setSaveState('dirty');
    const t = setTimeout(async () => {
      if (buildingRef.current) return;
      setSaveState('saving');
      try {
        await api.put(`/workflows/${wf.id}`, { name, graph });
        setSaveState('saved');
      } catch (e: any) {
        toast(`Save failed: ${e.message}`, 'error');
        setSaveState('dirty');
      }
    }, 700);
    return () => clearTimeout(t);
  }, [graphKey, name]);
  const saveNow = async () => {
    buildingRef.current = true;
    try {
      await api.put(`/workflows/${id}`, { name: name.trim() || wf!.name, graph });
      setSaveState('saved');
    } catch (e) {
      buildingRef.current = false;
      throw e;
    }
  };
  /** Fit the steps in the part of the canvas the chat does not cover. */
  const fitAboveChat = () => {
    const chat = document.querySelector('[data-editor-chat]')?.getBoundingClientRect().height || 0;
    rf.fitView({ padding: { top: '40px', left: '180px', right: '60px', bottom: `${Math.round(chat) + 36}px` }, maxZoom: 1, duration: 300 });
  };
  const showGraph = (g: Graph) => {
    const next = toRF(untangle(g));
    setSelected(null);
    setNodes(next.nodes);
    setEdges(next.edges);
    setTimeout(fitAboveChat, 350);
  };

  // ---- run
  const live = useRunStream(runId);
  const runGraph = live.graph || graph;
  const liveHtml = useLiveHtml(runGraph, live.state);
  const switched = useRef<string | null>(null);
  useEffect(() => {
    if (liveHtml.streaming && liveHtml.html && runId && switched.current !== runId) {
      switched.current = runId;
      setTab('preview');
      setPanel((p) => (p === 'closed' ? 'open' : p));
    }
  }, [liveHtml.streaming, liveHtml.html, runId]);
  const runDone = live.state && !['running', 'waiting'].includes(live.state.status);
  useEffect(() => {
    if (runDone) loadRuns();
  }, [runDone]);

  const trigger = nodes.find((n) => n.type === 'trigger');
  const startRun = async (input?: string) => {
    try {
      const r = await api.post<{ runId: string }>(`/workflows/${id}/run`, { input: input ?? (trigger?.data as any)?.input ?? '', graph });
      setRunId(r.runId);
      setRunInputOpen(false);
      setTab('output');
      setPanel((p) => (p === 'closed' ? 'open' : p));
      loadRuns();
    } catch (e: any) {
      toast(e.message, 'error');
    }
  };
  const openRunDialog = () => {
    setRunInput((trigger?.data as any)?.input || '');
    setRunInputOpen(true);
  };

  const approve = useCallback((nodeId: string, approved: boolean, reply?: string) => runId && api.post(`/runs/${runId}/approve`, { nodeId, approved, reply }).catch((e) => toast(e.message, 'error')), [runId]);

  // ---- graph editing
  const updateNode = useCallback((nodeId: string, patch: Record<string, any>) => setNodes((ns) => ns.map((n) => (n.id === nodeId ? { ...n, data: { ...n.data, ...patch } } : n))), [setNodes]);
  const onConnect = useCallback((c: Connection) => setEdges((es) => addEdge({ ...c, id: uid('e_'), type: 'flow' }, es)), [setEdges]);

  const addNode = (type: NodeType, position?: { x: number; y: number }) => {
    if (type === 'trigger' && nodes.some((n) => n.type === 'trigger')) return toast('A workflow has one trigger', 'error');
    const pos = position || rf.screenToFlowPosition({ x: window.innerWidth / 2, y: window.innerHeight / 2 - 80 });
    const nid = uid(`${type.slice(0, 3)}_`);
    setNodes((ns) => [...ns.map((n) => ({ ...n, selected: false })), { id: nid, type, position: pos, data: defaultData(type), selected: true }]);
    setSelected(nid);
  };
  const onDrop = (e: DragEvent) => {
    e.preventDefault();
    const type = e.dataTransfer.getData('application/neurosploit-node') as NodeType;
    if (!type) return;
    addNode(type, rf.screenToFlowPosition({ x: e.clientX - 140, y: e.clientY - 40 }));
  };

  const autoLayout = () => {
    const depth = new Map<string, number>();
    const visit = (nid: string, seen = new Set<string>()): number => {
      if (depth.has(nid)) return depth.get(nid)!;
      if (seen.has(nid)) return 0;
      seen.add(nid);
      const ins = edges.filter((e) => e.target === nid);
      const d = ins.length ? Math.max(...ins.map((e) => visit(e.source, seen) + 1)) : 0;
      depth.set(nid, d);
      return d;
    };
    nodes.forEach((n) => visit(n.id));
    const layers = new Map<number, Node[]>();
    nodes.forEach((n) => layers.set(depth.get(n.id)!, [...(layers.get(depth.get(n.id)!) || []), n]));
    const pos = new Map<string, { x: number; y: number }>();
    for (const [d, list] of layers) {
      const h = (n: Node) => (n.measured?.height || 200) + 70;
      let y = -list.reduce((a, n) => a + h(n), 0) / 2;
      for (const n of list) {
        pos.set(n.id, { x: d * 420, y });
        y += h(n);
      }
    }
    setNodes((ns) => ns.map((n) => ({ ...n, position: pos.get(n.id) || n.position })));
    setTimeout(() => rf.fitView({ padding: 0.2, duration: 500, maxZoom: 1 }), 50);
  };

  const selNode = nodes.find((n) => n.id === selected);
  const ctx = useMemo(() => ({ run: live.state, editable: true, onApprove: approve, onRun: openRunDialog, onUpdate: updateNode, onOpenNode: () => { setPanel('open'); setTab(liveHtml.html ? 'preview' : 'output'); } }), [live.state, approve, updateNode, liveHtml.html, trigger]);

  useEffect(() => {
    const k = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key === 'Enter') {
        e.preventDefault();
        openRunDialog();
      }
    };
    window.addEventListener('keydown', k);
    return () => window.removeEventListener('keydown', k);
  });

  if (!wf) return <div className="h-full grid place-items-center"><Loader2 className="size-5 animate-spin text-lav-400" /></div>;

  return (
    <div className="h-full flex flex-col">
      {/* top bar */}
      <div className="h-12 shrink-0 flex items-center gap-2 px-3 border-b border-white/[0.05] bg-ink-900/60">
        <Button size="sm" variant="ghost" icon={<ArrowLeft className="size-3.5" />} onClick={() => nav('/workflows')} />
        <input value={name} onChange={(e) => setName(e.target.value)} className="bg-transparent outline-none text-[14px] font-medium text-ink-50 hover:bg-white/[0.04] focus:bg-white/[0.05] rounded-md px-2 py-1 w-[280px]" />
        <span className="text-[11px] text-ink-400 inline-flex items-center gap-1">
          {saveState === 'saving' ? <Loader2 className="size-3 animate-spin" /> : saveState === 'saved' ? <Check className="size-3 text-ok" /> : <span className="size-1.5 rounded-full bg-warn" />}
          {saveState === 'saving' ? 'Saving' : saveState === 'saved' ? 'Saved' : 'Unsaved'}
        </span>
        <div className="flex-1 min-w-0 px-3">{live.state && runId && <RunHeader run={live.state} runId={runId} />}</div>
        {id && (
          <Popover
            align="right"
            width={200}
            trigger={() => (
              <Button size="sm" variant="ghost" icon={<Download className="size-3.5" />} title="Download this workflow as a .neurosploit.json file">
                Export
              </Button>
            )}
          >
            {(close) => (
              <div className="p-1">
                <button className="w-full flex items-center gap-2 px-2.5 py-1.5 rounded-md text-[12.5px] text-ink-100 hover:bg-white/5" onClick={() => (close(), exportWorkflowFile(id))}>
                  <Download className="size-3.5" /> Download file
                </button>
                <button className="w-full flex items-center gap-2 px-2.5 py-1.5 rounded-md text-[12.5px] text-ink-100 hover:bg-white/5" onClick={() => (close(), copyWorkflowFile(id))}>
                  <FileJson className="size-3.5" /> Copy as JSON
                </button>
              </div>
            )}
          </Popover>
        )}
        <Popover
          align="right"
          width={340}
          trigger={() => (
            <Button size="sm" variant="ghost" icon={<History className="size-3.5" />}>
              Runs <ChevronDown className="size-3" />
            </Button>
          )}
        >
          {(close) => (
            <div className="max-h-[360px] overflow-auto p-1">
              {runs.map((r) => (
                <button
                  key={r.id}
                  onClick={() => {
                    setRunId(r.id);
                    setPanel((p) => (p === 'closed' ? 'open' : p));
                    close();
                  }}
                  className={clsx('w-full flex items-center gap-2 px-2.5 py-2 rounded-md hover:bg-white/5 text-left', r.id === runId && 'bg-white/[0.06]')}
                >
                  <StatusBadge status={r.status} />
                  <span className="text-[11.5px] text-ink-300 truncate flex-1">{r.input || r.trigger}</span>
                  <span className="font-mono text-[10.5px] text-ink-400">{fmtTokens(r.tokensIn + r.tokensOut)}</span>
                  <span className="text-[10.5px] text-ink-400 w-14 text-right">{timeAgo(r.startedAt)}</span>
                </button>
              ))}
              {!runs.length && <div className="text-[12px] text-ink-400 p-4 text-center">No runs yet</div>}
            </div>
          )}
        </Popover>
        <Button size="sm" variant="ghost" icon={panel === 'closed' ? <PanelBottomOpen className="size-3.5" /> : <PanelBottomClose className="size-3.5" />} onClick={() => setPanel(panel === 'closed' ? 'open' : 'closed')} />
        <Button size="sm" variant="accent" disabled={building} icon={<Play className="size-3.5" />} onClick={openRunDialog}>
          Run
        </Button>
      </div>

      <div className="flex-1 min-h-0 flex">
        <div className="flex-1 min-w-0 flex flex-col">
          {/* canvas */}
          <div className={clsx('relative min-h-0 dots-bg', panel === 'max' ? 'hidden' : 'flex-1')} onDragOver={(e) => e.preventDefault()} onDrop={(e) => !building && onDrop(e)}>
            <CanvasContext.Provider value={ctx}>
              <ReactFlow
                nodes={nodes}
                edges={edges}
                nodeTypes={nodeTypes}
                edgeTypes={edgeTypes}
                onNodesChange={onNodesChange}
                onEdgesChange={onEdgesChange}
                onConnect={onConnect}
                onNodeClick={(_, n) => setSelected(n.id)}
                onPaneClick={() => setSelected(null)}
                onNodesDelete={(ns) => ns.some((n) => n.id === selected) && setSelected(null)}
                deleteKeyCode={building ? null : ['Backspace', 'Delete']}
                nodesDraggable={!building}
                nodesConnectable={!building}
                defaultEdgeOptions={{ type: 'flow' }}
                minZoom={0.15}
                maxZoom={1.8}
                snapToGrid
                snapGrid={[10, 10]}
              >
                <Background variant={BackgroundVariant.Dots} gap={20} size={1.2} color="rgba(255,255,255,.08)" />
                <Controls position="bottom-right" showInteractive={false} />
                <MiniMap position="top-right" pannable zoomable nodeColor={(n) => NODE_META[n.type as NodeType]?.color + '66'} maskColor="rgba(8,8,10,.7)" style={{ width: 150, height: 96 }} />
              </ReactFlow>
            </CanvasContext.Provider>
            {!building && <Palette onAdd={(t) => addNode(t)} onLayout={autoLayout} />}
            <EditorChat workflowId={wf.id} blank={nodes.length <= 1} beforeSend={saveNow} onBusy={(b) => { buildingRef.current = b; setBuilding(b); }} onGraph={showGraph} />
          </div>

          {/* run drawer */}
          {panel !== 'closed' && (
            <div className={clsx('border-t border-white/[0.06] bg-ink-900 flex flex-col min-h-0', panel === 'max' ? 'flex-1' : 'h-[42%]')}>
              <div className="relative flex-1 min-h-0">
                <RunPanel run={live.state} graph={runGraph} runId={runId} tab={tab} onTab={setTab} onApprove={approve} />
                <button onClick={() => setPanel(panel === 'max' ? 'open' : 'max')} className="absolute right-3 top-2 size-7 grid place-items-center rounded-md text-ink-400 hover:text-ink-50 hover:bg-white/5">
                  {panel === 'max' ? <Minimize2 className="size-3.5" /> : <Maximize2 className="size-3.5" />}
                </button>
              </div>
            </div>
          )}
        </div>

        {/* inspector */}
        {selNode && !building && (
          <div className="w-[370px] shrink-0 border-l border-white/[0.06] bg-ink-900">
            <Inspector
              key={selNode.id}
              node={selNode as unknown as GraphNode}
              workflowId={wf.id}
              webhookToken={wf.webhookToken}
              graph={{ nodes: nodes as unknown as GraphNode[], edges: [] }}
              onChange={(p) => updateNode(selNode.id, p)}
              onClose={() => setSelected(null)}
              onDelete={() => {
                setNodes((ns) => ns.filter((n) => n.id !== selNode.id));
                setEdges((es) => es.filter((e) => e.source !== selNode.id && e.target !== selNode.id));
                setSelected(null);
              }}
              onDuplicate={() => {
                if (selNode.type === 'trigger') return;
                const nid = uid(`${selNode.type!.slice(0, 3)}_`);
                setNodes((ns) => [...ns, { ...selNode, id: nid, selected: false, position: { x: selNode.position.x + 40, y: selNode.position.y + 60 }, data: structuredClone(selNode.data) }]);
                setSelected(nid);
              }}
            />
          </div>
        )}
      </div>

      <Modal
        open={runInputOpen}
        onClose={() => setRunInputOpen(false)}
        title="Run workflow"
        width={520}
        footer={
          <>
            <Button variant="ghost" onClick={() => setRunInputOpen(false)}>
              Cancel
            </Button>
            <Button variant="accent" icon={<Play className="size-3.5" />} onClick={() => startRun(runInput)}>
              Start run
            </Button>
          </>
        }
      >
        <label className="label">Input</label>
        <textarea
          autoFocus
          rows={5}
          className="field mt-1.5"
          value={runInput}
          onChange={(e) => setRunInput(e.target.value)}
          onKeyDown={(e) => (e.metaKey || e.ctrlKey) && e.key === 'Enter' && startRun(runInput)}
          placeholder="Passed to the trigger and available to every step as {{input}}"
        />
        <div className="text-[11.5px] text-ink-400 mt-2">
          {graph.nodes.filter((n) => n.type === 'agent').length} agents · {graph.nodes.reduce((a, n) => a + (n.data.workers?.length || 0), 0)} workers · <span className="kbd">⌘ Enter</span> to start
        </div>
      </Modal>
    </div>
  );
}

function Palette({ onAdd, onLayout }: { onAdd: (t: NodeType) => void; onLayout: () => void }) {
  const types: NodeType[] = ['trigger', 'agent', 'tool', 'condition', 'approval', 'output'];
  return (
    <div className="absolute left-3 top-3 panel p-1.5 flex flex-col gap-0.5 shadow-2xl shadow-black/50">
      {types.map((t) => {
        const m = NODE_META[t];
        return (
          <button
            key={t}
            draggable
            onDragStart={(e) => {
              e.dataTransfer.setData('application/neurosploit-node', t);
              e.dataTransfer.effectAllowed = 'move';
            }}
            onClick={() => onAdd(t)}
            title={m.hint}
            className="group flex items-center gap-2.5 h-9 pl-2 pr-3 rounded-lg hover:bg-white/[0.06] text-left cursor-grab active:cursor-grabbing"
          >
            <span className="size-6 rounded-md grid place-items-center" style={{ background: m.color + '1f' }}>
              <m.icon className="size-3.5" style={{ color: m.color }} />
            </span>
            <span className="text-[12.5px] text-ink-200 group-hover:text-ink-50">{m.label}</span>
          </button>
        );
      })}
      <div className="h-px bg-white/[0.06] my-1" />
      <button onClick={onLayout} className="flex items-center gap-2.5 h-9 pl-2 pr-3 rounded-lg hover:bg-white/[0.06] text-[12.5px] text-ink-300 hover:text-ink-50">
        <span className="size-6 grid place-items-center">
          <LayoutGrid className="size-3.5" />
        </span>
        Auto-layout
      </button>
    </div>
  );
}
