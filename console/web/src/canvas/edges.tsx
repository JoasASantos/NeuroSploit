import { BaseEdge, EdgeLabelRenderer, getBezierPath, useReactFlow, type EdgeProps } from '@xyflow/react';
import { X } from 'lucide-react';
import { memo } from 'react';
import { useCanvas } from './context';

export const FlowEdge = memo(function FlowEdge(p: EdgeProps) {
  const { run, editable } = useCanvas();
  const rf = useReactFlow();
  const [path, lx, ly] = getBezierPath({ ...p, curvature: 0.45 });
  const src = run?.nodes[p.source];
  const tgt = run?.nodes[p.target];
  const handle = p.sourceHandleId;

  // Was this edge taken? (condition/approval branches)
  const taken =
    src?.status === 'done' &&
    (handle && handle !== 'out' ? src.branch === handle : !src.branch || src.branch === 'true' || src.branch === 'approved');
  const active = taken && (tgt?.status === 'running' || tgt?.status === 'waiting');
  const traversed = taken && (tgt?.status === 'done' || tgt?.status === 'error');
  const dead = (src?.status === 'done' && !taken) || tgt?.status === 'skipped';
  const reveal = (p.data as any)?.reveal;

  const color = active || traversed ? '#b79cff' : p.selected ? '#cdbcff' : '#4a4a53';
  const branchColor = handle === 'true' || handle === 'approved' ? '#5ee08f' : handle === 'false' || handle === 'rejected' ? '#ff6b6b' : null;

  return (
    <>
      {active && <path d={path} fill="none" stroke="#b79cff" strokeWidth={8} strokeOpacity={0.18} style={{ filter: 'blur(4px)' }} />}
      <BaseEdge
        id={p.id}
        path={path}
        className={reveal ? 'edge-draw' : undefined}
        style={{
          stroke: color,
          strokeWidth: active || traversed ? 1.8 : 1.4,
          strokeDasharray: !run || active || traversed ? (reveal ? undefined : undefined) : dead ? '2 6' : '5 6',
          opacity: dead ? 0.35 : 1,
          transition: 'stroke .3s',
        }}
      />
      {active && <path d={path} fill="none" stroke="#f2ecff" strokeWidth={2} className="edge-flow" strokeLinecap="round" />}
      {active && (
        <circle r="3.5" fill="#f2ecff" style={{ filter: 'drop-shadow(0 0 6px #b79cff)' }}>
          <animateMotion dur="1.3s" repeatCount="indefinite" path={path} />
        </circle>
      )}
      {(branchColor || (editable && p.selected)) && (
        <EdgeLabelRenderer>
          <div className="absolute nodrag nopan pointer-events-auto" style={{ transform: `translate(-50%,-50%) translate(${lx}px,${ly}px)` }}>
            {editable && p.selected ? (
              <button onClick={() => rf.deleteElements({ edges: [{ id: p.id }] })} className="size-6 rounded-full bg-ink-700 border border-white/15 grid place-items-center text-ink-200 hover:text-bad hover:border-bad/40">
                <X className="size-3" />
              </button>
            ) : (
              branchColor && (
                <span className="px-1.5 py-px rounded-md text-[10px] font-semibold border bg-ink-850" style={{ color: branchColor, borderColor: branchColor + '44' }}>
                  {handle}
                </span>
              )
            )}
          </div>
        </EdgeLabelRenderer>
      )}
    </>
  );
});

export const edgeTypes = { flow: FlowEdge };
