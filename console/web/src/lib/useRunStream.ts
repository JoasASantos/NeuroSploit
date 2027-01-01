import { useEffect, useRef, useState } from 'react';
import { applyEvent } from '@shared/reducer.ts';
import { streamNdjson } from './api';
import type { Graph, NodeRunState, RunEvent, RunState } from './types';

function cloneNode(n: NodeRunState | undefined): NodeRunState | undefined {
  if (!n) return n;
  const workers: NodeRunState['workers'] = {};
  for (const [k, w] of Object.entries(n.workers)) workers[k] = { ...w, usage: { ...w.usage } };
  return { ...n, usage: { ...n.usage }, tools: n.tools.map((t) => ({ ...t })), workers };
}

/** Apply a batch of events immutably at node granularity so React sees changes. */
function applyBatch(prev: RunState, events: RunEvent[]): RunState {
  const next: RunState = { ...prev, nodes: { ...prev.nodes }, usage: { ...prev.usage }, logs: prev.logs };
  const touched = new Set<string>();
  for (const e of events) {
    const nid = (e as any).nodeId as string | undefined;
    if (nid && !touched.has(nid)) {
      touched.add(nid);
      next.nodes[nid] = cloneNode(next.nodes[nid])!;
    }
    if (e.type === 'log' && next.logs === prev.logs) next.logs = [...prev.logs];
    applyEvent(next, e);
  }
  return next;
}

export interface LiveRun {
  state: RunState | null;
  graph: Graph | null;
  live: boolean;
  error?: string;
}

export const announceRunRestarted = (runId: string) => window.dispatchEvent(new CustomEvent('neurosploit:run-restarted', { detail: { runId } }));

/** Subscribe to a run (live or finished). Events are batched per animation frame. */
export function useRunStream(runId: string | null | undefined): LiveRun {
  const [view, setView] = useState<LiveRun>({ state: null, graph: null, live: false });
  const queue = useRef<RunEvent[]>([]);
  const frame = useRef<number>(0);
  // A finished run that was started again (steps redone) under the same id: reconnect to its stream.
  const [nonce, setNonce] = useState(0);
  useEffect(() => {
    const h = (e: Event) => (e as CustomEvent).detail?.runId === runId && setNonce((n) => n + 1);
    window.addEventListener('neurosploit:run-restarted', h);
    return () => window.removeEventListener('neurosploit:run-restarted', h);
  }, [runId]);

  useEffect(() => {
    setView({ state: null, graph: null, live: false });
    if (!runId) return;
    const ctrl = new AbortController();
    let cancelled = false;

    const flush = () => {
      frame.current = 0;
      const batch = queue.current;
      queue.current = [];
      if (!batch.length || cancelled) return;
      setView((v) => (v.state ? { ...v, state: applyBatch(v.state, batch), live: !batch.some((e) => e.type === 'run:done') && v.live } : v));
    };
    // requestAnimationFrame never fires in a hidden tab: fall back to a timer so the view keeps up.
    const schedule = () => {
      if (frame.current) return;
      frame.current = document.hidden ? (setTimeout(flush, 250) as unknown as number) : requestAnimationFrame(flush);
    };

    let live = false;
    let current: AbortController | null = null;
    const connect = async (attempt = 0): Promise<void> => {
      // Each connection has its own abort, so a silent one (half-open socket, sleeping laptop, a proxy that kept
      // the page side open while the server died) can be dropped and redone: the server pings every 15 s.
      const conn = new AbortController();
      current = conn;
      const onOuter = () => conn.abort();
      ctrl.signal.addEventListener('abort', onOuter);
      let stalled = false;
      let last = Date.now();
      const watchdog = setInterval(() => {
        if (Date.now() - last > 45_000) {
          stalled = true;
          conn.abort();
        }
      }, 5000);
      try {
        await streamNdjson(`/runs/${runId}/stream`, {
          signal: conn.signal,
          onLine: (o) => {
            last = Date.now();
            if (o.type === 'ping') return;
            if (o.type === 'snapshot') {
              attempt = 0; // connected: a later drop starts the backoff over
              queue.current = [];
              const st = o.state && o.state.nodes ? (o.state as RunState) : null;
              live = !!st && (st.status === 'running' || st.status === 'waiting');
              setView({ state: st && { ...st, logs: st.logs || [] }, graph: o.graph?.nodes ? o.graph : null, live });
              return;
            }
            if (o.type === 'run:done') live = false;
            queue.current.push(o as RunEvent);
            schedule();
          },
        });
        // Stream closed while the run is still live (proxy timeout, server restart): reconnect; the snapshot restores state.
        if (live && !cancelled) setTimeout(() => connect(attempt + 1), Math.min(800 * 2 ** attempt, 10_000));
      } catch (e: any) {
        if (cancelled) return;
        if (stalled || (e?.name === 'AbortError' && current !== conn)) {
          if (stalled && current === conn) setTimeout(() => connect(attempt + 1), 500);
          return;
        }
        if (e?.name === 'AbortError') return;
        // Keep trying while the run may still be going (server restarting); a finished run gives up after a while.
        if (live || attempt < 20) setTimeout(() => connect(attempt + 1), Math.min(1000 + attempt * 500, 10_000));
        else setView((v) => ({ ...v, error: String(e?.message || e) }));
      } finally {
        clearInterval(watchdog);
        ctrl.signal.removeEventListener('abort', onOuter);
      }
    };
    connect();
    // Coming back to the tab (or waking the laptop) on a live run: reconnect at once for a fresh snapshot.
    const onVisible = () => {
      if (!document.hidden && live && !cancelled) {
        current?.abort();
        connect();
      }
    };
    document.addEventListener('visibilitychange', onVisible);
    return () => {
      cancelled = true;
      document.removeEventListener('visibilitychange', onVisible);
      ctrl.abort();
      if (frame.current) {
        cancelAnimationFrame(frame.current);
        clearTimeout(frame.current);
      }
      frame.current = 0;
      queue.current = [];
    };
  }, [runId, nonce]);

  return view;
}
