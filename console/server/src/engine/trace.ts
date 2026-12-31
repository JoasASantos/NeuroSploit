/**
 * A trace of every run: which step ran when, each model call with its cost, each tool call, and the decisions taken on
 * the way (retries, repairs, model changes, approvals). Kept here for 30 days, and sent to an OpenTelemetry backend if
 * the person sets one up (telemetry.ts). Secrets are masked before anything is written.
 */
import crypto from 'node:crypto';
import { all, get, parse, run as sqlRun } from '../db.ts';
import { redact } from './actions.ts';
import { masker } from './mask.ts';
import type { RunEvent, TokenUsage } from './reducer.ts';

export type SpanKind = 'run' | 'step' | 'worker' | 'model' | 'tool';
export interface SpanEvent { ts: number; level: 'info' | 'warn' | 'error'; text: string }
export interface Span {
  id: string;
  parent: string | null;
  runId: string;
  kind: SpanKind;
  name: string;
  nodeId: string | null;
  started: number;
  ended: number | null;
  status: 'ok' | 'error' | null;
  error?: string;
  attrs: Record<string, string | number | boolean>;
  events: SpanEvent[];
}

const KEEP_MS = 30 * 86_400_000;
const MAX_EVENTS = 200;
const spanId = () => crypto.randomBytes(8).toString('hex');
/** One trace per run, the same after a restart. */
export const traceId = (runId: string) => crypto.createHash('sha256').update(`run:${runId}`).digest('hex').slice(0, 32);
const clip = (s: string, n: number) => (s.length > n ? `${s.slice(0, n)}… (${s.length} characters)` : s);

export interface Tracer {
  observe(e: RunEvent): void;
  model(m: ModelCall): void;
}
export interface ModelCall {
  nodeId?: string;
  workerId?: string;
  /** What the call was for, when it is not the agent's own work. */
  purpose?: string;
  provider: string;
  kind: string;
  model: string;
  keyId?: string;
  effort?: string;
  started: number;
  firstToken?: number;
  usage?: TokenUsage & { cached?: number };
  cost?: number | null;
  toolCalls?: number;
  error?: string;
}
const live = new Map<string, Tracer>();
export const tracerOf = (runId?: string) => (runId ? live.get(runId) : undefined);

export function startTrace(o: { runId: string; userId: string; name: string; trigger: string; workflowId?: string | null; projectId?: string | null; steps: Record<string, string> }): Tracer {
  const mask = masker(o.userId);
  const exporting = !!parse<any>(get('SELECT telemetry_json FROM users WHERE id=?', o.userId)?.telemetry_json, {}).enabled;
  // A run cut short by a restart left spans open: they ended with it.
  sqlRun("UPDATE spans SET ended=MAX(started, COALESCE((SELECT MAX(COALESCE(s.ended, s.started)) FROM spans s WHERE s.run_id=spans.run_id), started)), status='error', error='Interrupted' WHERE run_id=? AND ended IS NULL", o.runId);
  const attempt = get("SELECT COUNT(*) AS n FROM spans WHERE run_id=? AND kind='run'", o.runId)!.n + 1;

  const open = (kind: SpanKind, name: string, parent: string | null, nodeId: string | null, started: number, attrs: Span['attrs'] = {}): Span => {
    const s: Span = { id: spanId(), parent, runId: o.runId, kind, name: clip(name, 200), nodeId, started, ended: null, status: null, attrs, events: [] };
    sqlRun('INSERT INTO spans (id,parent,run_id,user_id,kind,name,node_id,started,attrs_json,sent) VALUES (?,?,?,?,?,?,?,?,?,?)', s.id, parent, o.runId, o.userId, kind, s.name, nodeId, started, JSON.stringify(attrs), exporting ? 0 : 2);
    return s;
  };
  const save = (s: Span) => sqlRun('UPDATE spans SET ended=?, status=?, error=?, attrs_json=?, events_json=? WHERE id=?', s.ended, s.status, s.error ?? null, JSON.stringify(s.attrs), JSON.stringify(s.events), s.id);
  const close = (s: Span | undefined, ts: number, error?: string) => {
    if (!s || s.ended) return;
    s.ended = Math.max(ts, s.started);
    s.status = error ? 'error' : 'ok';
    if (error) s.error = clip(mask(error), 600);
    save(s);
  };

  const root = open('run', o.name, null, null, Date.now(), {
    trigger: o.trigger, ...(o.workflowId ? { workflowId: o.workflowId } : {}), ...(o.projectId ? { projectId: o.projectId } : {}), ...(attempt > 1 ? { attempt } : {}),
  });
  const steps = new Map<string, Span>();
  /** A step's last span: its delivery is checked after it ended. */
  const last = new Map<string, string>();
  const workers = new Map<string, Span>();
  const tools = new Map<string, Span>();
  const stepOf = (nodeId?: string, workerId?: string) => (workerId && workers.get(`${nodeId}/${workerId}`)) || (nodeId && steps.get(nodeId)) || root;
  const endStep = (nodeId: string, ts: number, error?: string) => {
    for (const [k, w] of workers) if (k.startsWith(`${nodeId}/`)) (close(w, ts, error), workers.delete(k));
    for (const [k, t] of tools) if (t.nodeId === nodeId) (close(t, ts, 'No result was recorded'), tools.delete(k));
    close(steps.get(nodeId), ts, error);
    steps.delete(nodeId);
  };
  const note = (s: Span, level: SpanEvent['level'], text: string, ts: number) => {
    if (s.events.length >= MAX_EVENTS) return;
    s.events.push({ ts, level, text: clip(mask(text), 500) });
    save(s);
  };

  const on = (e: RunEvent) => {
    const at = Date.now();
    switch (e.type) {
      case 'node:status':
        if (e.status === 'running') {
          const s = steps.get(e.nodeId) || open('step', o.steps[e.nodeId] || e.nodeId, root.id, e.nodeId, at);
          steps.set(e.nodeId, s);
          last.set(e.nodeId, s.id);
          if (e.model) s.attrs.model = e.model;
          if (e.provider) s.attrs.provider = e.provider;
        } else if (e.status === 'queued') endStep(e.nodeId, at, 'Tried again');
        else if (e.status === 'skipped') endStep(e.nodeId, at);
        break;
      case 'worker:status': {
        const k = `${e.nodeId}/${e.workerId}`;
        if (e.status === 'running') {
          if (!workers.has(k)) workers.set(k, open('worker', e.name, stepOf(e.nodeId).id, e.nodeId, at));
        } else if (['done', 'error', 'skipped'].includes(e.status)) {
          close(workers.get(k), at, e.error || (e.status === 'error' ? 'Failed' : undefined));
          workers.delete(k);
        }
        break;
      }
      case 'node:tool': {
        const parent = (e.call.parentId && tools.get(e.call.parentId)) || stepOf(e.nodeId, e.workerId);
        tools.set(e.call.id, open('tool', e.call.name, parent.id, e.nodeId, at, { input: clip(mask(JSON.stringify(redact(e.call.args ?? {}, 400))), 1200) }));
        break;
      }
      case 'node:tool_result': {
        const s = tools.get(e.callId);
        if (!s) break;
        if (e.result !== undefined) Object.assign(s.attrs, { output: clip(mask(String(e.result)), 600), outputChars: String(e.result).length });
        close(s, at, e.error);
        tools.delete(e.callId);
        break;
      }
      case 'node:approval':
        note(stepOf(e.nodeId), 'info', `Waiting for a person: ${e.question}`, at);
        break;
      case 'node:done':
        if (e.branch) note(stepOf(e.nodeId), 'info', `Went on with "${e.branch}"`, at);
        endStep(e.nodeId, at);
        break;
      case 'node:error':
        endStep(e.nodeId, at, e.error);
        break;
      case 'log':
        note(stepOf(e.nodeId), e.level, e.message, e.ts);
        break;
      case 'run:done':
        for (const id of [...steps.keys()]) endStep(id, at, e.status === 'completed' ? undefined : 'The run ended first');
        root.attrs.result = e.status;
        close(root, at, e.status === 'completed' ? undefined : e.error || e.status);
        live.delete(o.runId);
        break;
    }
  };
  // A fault in tracing must never reach the run.
  const safe = <A>(f: (a: A) => void) => (a: A) => {
    try {
      f(a);
    } catch (e: any) {
      console.error('[trace]', o.runId, e?.message || e);
    }
  };
  const tracer: Tracer = {
    observe: safe(on),
    model: safe((m: ModelCall) => {
      const attrs: Span['attrs'] = { provider: m.provider, providerKind: m.kind, model: m.model };
      if (m.purpose) attrs.purpose = m.purpose;
      if (m.keyId && m.keyId !== 'main') attrs.key = m.keyId;
      if (m.effort) attrs.effort = m.effort;
      if (m.firstToken) attrs.firstTokenMs = m.firstToken - m.started;
      if (m.usage) Object.assign(attrs, { input: m.usage.input, output: m.usage.output, ...(m.usage.cached ? { cached: m.usage.cached } : {}) });
      if (m.cost != null) attrs.costUsd = m.cost;
      if (m.toolCalls) attrs.toolCalls = m.toolCalls;
      const at = stepOf(m.nodeId, m.workerId);
      close(open('model', m.model, at === root && m.nodeId ? last.get(m.nodeId) || root.id : at.id, m.nodeId ?? null, m.started, attrs), Date.now(), m.error);
    }),
  };
  live.set(o.runId, tracer);
  return tracer;
}

export const spanOf = (r: Record<string, any>): Span => ({
  id: r.id, parent: r.parent, runId: r.run_id, kind: r.kind, name: r.name, nodeId: r.node_id, started: r.started, ended: r.ended, status: r.status,
  error: r.error ?? undefined, attrs: parse(r.attrs_json, {}), events: parse(r.events_json, []),
});
export const MAX_SPANS = 3000;
export const spansOf = (runId: string, userId: string): Span[] => all('SELECT * FROM spans WHERE run_id=? AND user_id=? ORDER BY started, rowid LIMIT ?', runId, userId, MAX_SPANS).map(spanOf);
export const dropOldSpans = () => sqlRun('DELETE FROM spans WHERE started<?', Date.now() - KEEP_MS);
