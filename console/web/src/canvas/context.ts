import { createContext, useContext } from 'react';
import type { RunState } from '@/lib/types';

export interface CanvasCtx {
  run: RunState | null;
  editable: boolean;
  onApprove?: (nodeId: string, approved: boolean, reply?: string) => void;
  onRun?: () => void;
  onUpdate?: (nodeId: string, patch: Record<string, any>) => void;
  onOpenNode?: (nodeId: string) => void;
}

export const CanvasContext = createContext<CanvasCtx>({ run: null, editable: false });
export const useCanvas = () => useContext(CanvasContext);
export const useNodeRun = (id: string) => useContext(CanvasContext).run?.nodes[id];
