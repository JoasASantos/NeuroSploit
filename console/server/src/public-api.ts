/** What programs outside NeuroSploit can do. The HTTP API and the MCP server are thin layers over these functions, so both follow the same rules. */
import crypto from 'node:crypto';
import fs from 'node:fs';
import { ApiError, keySees, type ApiKey } from './api-keys.ts';
import { all, get, id as newId, now, parse, run as sqlRun, type Row } from './db.ts';
import { contractOf, type ContractItem, type Deliverable } from './engine/contract.ts';
import { parseRequirements } from './engine/requirements.ts';
import { cancelRun, getLiveRun, resumeRunById, runLimits, startRun } from './engine/executor.ts';
import { planWorkflow } from './engine/planner.ts';
import type { RunState } from './engine/reducer.ts';
import { runOutputs, TEXT, type Output } from './engine/verify-contract.ts';
import { exportWorkflow, saveImport } from './engine/workflow-file.ts';
import type { Graph } from './types.ts';

const iso = (ms: number | null | undefined) => (ms ? new Date(ms).toISOString() : null);
const EMPTY: Graph = { nodes: [], edges: [] };

// ---------------------------------------------------------------- workflows

function workflowRow(k: ApiKey, id: string): Row {
  const w = get('SELECT * FROM workflows WHERE id=? AND user_id=?', id, k.userId);
  if (!w || !keySees(k, w.id)) throw new ApiError(404, 'not_found', 'No such workflow.');
  return w;
}
const workflowOut = (w: Row) => ({ id: w.id as string, name: w.name as string, description: w.description as string, created_at: iso(w.created_at), updated_at: iso(w.updated_at) });

export const listWorkflows = (k: ApiKey) => all('SELECT * FROM workflows WHERE user_id=? ORDER BY updated_at DESC', k.userId).filter((w) => keySees(k, w.id)).map(workflowOut);
export const readWorkflow = (k: ApiKey, id: string) => workflowOut(workflowRow(k, id));
export const workflowDefinition = (k: ApiKey, id: string) => exportWorkflow(k.userId, workflowRow(k, id).id);

/** Run limits written in a workflow may lower the account's, not raise them, when a program made the workflow. */
function clampLimits(k: ApiKey, graph: Graph): boolean {
  const t = graph.nodes.find((n) => n.type === 'trigger');
  if (!t?.data?.limits) return false;
  const account = runLimits(k.userId);
  const asked = t.data.limits as Record<string, unknown>;
  const kept: Record<string, number> = {};
  let lowered = false;
  for (const f of ['maxTokens', 'maxMinutes', 'maxUsd'] as const) {
    const v = Number(asked[f]);
    if (!(v > 0)) continue;
    kept[f] = account[f] > 0 ? Math.min(v, account[f]) : v;
    if (kept[f] < v) lowered = true;
  }
  t.data.limits = kept;
  return lowered;
}

/**
 * Create a workflow from a file's content, or have the planner design one from a request. What it may do stays
 * narrow: agents work in the project, never the whole machine; schedules start paused; no action is allowed in advance.
 */
export async function createWorkflow(k: ApiKey, o: { definition?: unknown; prompt?: string; requirements?: string; name?: string }, signal?: AbortSignal) {
  const warnings: string[] = [];
  let id: string;
  if (o.definition !== undefined) {
    let done: ReturnType<typeof saveImport>;
    try {
      done = saveImport(k.userId, o.definition, { canFull: false });
    } catch (e: any) {
      throw new ApiError(400, 'invalid_request', `definition: ${e?.message || e}`);
    }
    id = done.workflowId;
    const r = done.report;
    for (const m of r.models) if (!m.got || /no match/.test(m.got)) warnings.push(`${m.step}: the model ${m.wanted} is not connected; ${m.got ? `using ${m.got}` : 'the default model is used'}.`);
    if (r.missingSkills.length) warnings.push(`Missing skills: ${r.missingSkills.join(', ')}.`);
    if (r.missingTools.length) warnings.push(`Unknown tools: ${r.missingTools.join(', ')}.`);
    if (r.missingMcp.length) warnings.push(`Missing connectors: ${r.missingMcp.join(', ')}.`);
    warnings.push(...r.warnings);
  } else {
    let plan: Awaited<ReturnType<typeof planWorkflow>>;
    let requirements: Deliverable[] = [];
    if (o.requirements !== undefined) {
      try {
        requirements = parseRequirements(o.requirements);
      } catch (e: any) {
        throw new ApiError(400, 'invalid_request', `requirements: ${e?.message || e}`);
      }
      if (!requirements.length) throw new ApiError(400, 'invalid_request', 'requirements: no items found. List them under a "Requirements" heading, or as checkboxes.');
    }
    const doc = o.requirements ? `# Requirements\n${o.requirements.trim()}` : '';
    try {
      plan = await planWorkflow({ userId: k.userId, requirements, message: [doc, o.prompt || 'Build what the requirements ask for.'].filter(Boolean).join('\n\n---\n\n'), history: [], current: null, signal });
    } catch (e: any) {
      throw new ApiError(502, 'model_error', `The model could not design the workflow: ${String(e?.message || e).slice(0, 500)}`);
    }
    if (!plan.workflow) throw new ApiError(422, 'no_workflow', `No workflow was needed or possible. The planner answered: ${plan.reply.slice(0, 2000)}`);
    const { graph, input } = plan.workflow;
    const t = graph.nodes.find((n) => n.type === 'trigger');
    if (t) t.data = { ...t.data, input: [t.data?.input || input, doc].filter(Boolean).join('\n\n') };
    if (t && ['schedule', 'event'].includes(t.data.mode) && t.data.enabled !== false) {
      t.data.enabled = false;
      warnings.push('The trigger is paused. Turn it on in Schedules after checking the workflow.');
    }
    id = newId('wf_');
    sqlRun('INSERT INTO workflows (id,user_id,name,description,graph_json,webhook_token,created_at,updated_at) VALUES (?,?,?,?,?,?,?,?)',
      id, k.userId, plan.workflow.name, plan.workflow.description, JSON.stringify(graph), crypto.randomBytes(18).toString('base64url'), now(), now());
  }
  const row = get('SELECT * FROM workflows WHERE id=?', id)!;
  const graph = parse<Graph>(row.graph_json, EMPTY);
  if (clampLimits(k, graph)) warnings.push("The workflow's run limits were lowered to your account's.");
  sqlRun('UPDATE workflows SET graph_json=?, name=? WHERE id=?', JSON.stringify(graph), o.name || row.name, id);
  // A key limited to some workflows also sees the ones it makes.
  if (k.workflows) {
    k.workflows = [...k.workflows, id];
    sqlRun('UPDATE api_keys SET workflows_json=? WHERE id=?', JSON.stringify(k.workflows), k.id);
  }
  return { ...readWorkflow(k, id), steps: graph.nodes.map((n) => ({ id: n.id, type: n.type, name: String(n.data?.label || n.type) })), deliverables: contractOf(graph).map((d) => d.title), warnings };
}

// ---------------------------------------------------------------- runs

export const RUN_STATUS = ['running', 'waiting', 'paused', 'completed', 'failed', 'cancelled'] as const;
export type PublicStatus = (typeof RUN_STATUS)[number];
export const isOver = (s: string) => ['completed', 'failed', 'cancelled'].includes(s);

function runRow(k: ApiKey, id: string): Row {
  const r = get('SELECT * FROM runs WHERE id=? AND user_id=?', id, k.userId);
  if (!r || !keySees(k, r.workflow_id)) throw new ApiError(404, 'not_found', 'No such run.');
  return r;
}

const PROOF: Record<ContractItem['status'], 'pending' | 'passed' | 'failed' | 'not_verified'> = { pending: 'pending', checking: 'pending', met: 'passed', not_met: 'failed', unverified: 'not_verified' };

function briefOf(r: Row) {
  const live = getLiveRun(r.id)?.state;
  const raw = live?.status || r.status;
  const opts = parse<{ retryAt?: number }>(r.options_json, {});
  // Out of usage on every model: it goes on by itself, so it is not over.
  const paused = raw === 'failed' && !!opts.retryAt;
  return {
    id: r.id as string, workflow_id: r.workflow_id as string | null, workflow_name: r.workflow_name as string,
    status: (paused ? 'paused' : raw === 'idle' ? 'running' : raw) as PublicStatus,
    error: (live ? live.error : r.error) ?? null, resumes_at: paused ? iso(opts.retryAt) : null,
    started_at: iso(r.started_at), finished_at: paused ? null : iso(live ? live.finishedAt : r.finished_at),
  };
}

export function readRun(k: ApiKey, id: string) {
  const r = runRow(k, id);
  const live = getLiveRun(id);
  const s: Partial<RunState> = live?.state || parse<Partial<RunState>>(r.state_json, {});
  const graph = { ...EMPTY, ...((live?.graph as Graph | undefined) || parse<Graph>(r.graph_json, EMPTY)) };
  const steps = graph.nodes.filter((n) => n.type !== 'trigger').map((n) => {
    const st = s.nodes?.[n.id];
    return { id: n.id, name: String(n.data?.label || n.type), status: st?.status && st.status !== 'idle' ? (st.status as string) : 'queued', error: st?.error ?? null };
  });
  const items: ContractItem[] = s.contract || contractOf(graph).map((d) => ({ ...d, status: 'pending' as const }));
  return {
    ...briefOf(r),
    output: s.output ?? null,
    // Only the person decides these, in the app or through a notification link.
    waiting_for: Object.entries(s.nodes || {}).filter(([, n]) => n.status === 'waiting').map(([step, n]) => ({ step, question: n.question ?? '' })),
    steps,
    deliverables: items.map((d) => ({ requirement: d.requirement ?? null, title: d.title, path: d.path ?? null, required: !d.optional, criteria: d.criteria, status: PROOF[d.status], evidence: d.evidence ?? null, proof: d.proof ?? null, missing: d.missing ?? null, files: d.files ?? [] })),
    usage: { input_tokens: s.usage?.input ?? r.tokens_in ?? 0, output_tokens: s.usage?.output ?? r.tokens_out ?? 0, estimated_cost_usd: s.costUsd ?? null },
  };
}
export type PublicRun = ReturnType<typeof readRun>;

export function listRuns(k: ApiKey, o: { workflow_id?: string; limit?: number; cursor?: string }) {
  const limit = o.limit ?? 20;
  if (o.workflow_id) workflowRow(k, o.workflow_id);
  const from = o.cursor ? runRow(k, o.cursor) : null;
  const only = o.workflow_id ? [o.workflow_id] : k.workflows;
  const rows = all(
    `SELECT * FROM runs WHERE user_id=? ${only ? `AND workflow_id IN (${only.map(() => '?').join(',')})` : ''} ${from ? 'AND (started_at < ? OR (started_at = ? AND id < ?))' : ''} ORDER BY started_at DESC, id DESC LIMIT ?`,
    k.userId, ...(only || []), ...(from ? [from.started_at, from.started_at, from.id] : []), limit + 1,
  );
  return { data: rows.slice(0, limit).map(briefOf), next_cursor: rows.length > limit ? (rows[limit - 1].id as string) : null };
}

/** `once` (an Idempotency-Key): asking again with it answers with the run already started, so a retry never pays twice. */
export function startWorkflow(k: ApiKey, workflowId: string, o: { input?: string; once?: string }): { run: PublicRun; created: boolean } {
  const w = workflowRow(k, workflowId);
  const graph = parse<Graph>(w.graph_json, EMPTY);
  if (!graph.nodes.length) throw new ApiError(409, 'empty_workflow', 'This workflow has no steps.');
  const input = o.input ?? String(graph.nodes.find((n) => n.type === 'trigger')?.data?.input ?? '');
  const mark = o.once && crypto.createHash('sha256').update(`${k.id}\n${o.once}`).digest('hex');
  if (mark) {
    const before = get("SELECT id, workflow_id, input FROM runs WHERE user_id=? AND json_extract(options_json,'$.once')=? ORDER BY started_at LIMIT 1", k.userId, mark);
    if (before && (before.workflow_id !== w.id || before.input !== input)) throw new ApiError(409, 'idempotency_conflict', 'This Idempotency-Key was already used for another request.');
    if (before) return { run: readRun(k, before.id), created: false };
  }
  const id = startRun({ userId: w.user_id, graph, workflowId: w.id, workflowName: w.name, input, trigger: 'api' });
  if (mark) sqlRun("UPDATE runs SET options_json=json_set(options_json,'$.once',?) WHERE id=?", mark, id);
  return { run: readRun(k, id), created: true };
}

export function stopRun(k: ApiKey, id: string): PublicRun {
  const r = runRow(k, id);
  if (isOver(briefOf(r).status)) throw new ApiError(409, 'run_over', 'This run is already over.');
  cancelRun(id);
  return readRun(k, id);
}

export function resumeRun(k: ApiKey, id: string): PublicRun {
  runRow(k, id);
  try {
    resumeRunById(id, k.userId);
  } catch (e: any) {
    throw new ApiError(409, 'cannot_resume', String(e?.message || e));
  }
  return readRun(k, id);
}

const pause = (ms: number, signal?: AbortSignal) => new Promise<void>((done) => {
  const t = setTimeout(end, ms);
  function end() {
    clearTimeout(t);
    signal?.removeEventListener('abort', end);
    done();
  }
  signal?.addEventListener('abort', end);
});

/** Wait until the run is over, or needs someone (an approval, more usage), for `seconds` at most. */
export async function waitForRun(k: ApiKey, id: string, seconds: number, signal?: AbortSignal): Promise<PublicRun> {
  for (const end = now() + seconds * 1000; ; await pause(300, signal)) {
    if (briefOf(runRow(k, id)).status !== 'running' || now() >= end || signal?.aborted) return readRun(k, id);
  }
}

/** Each change of a run as it happens: first how it stands now, last the finished run. Stops if the key does. */
export async function* watchRun(k: ApiKey, id: string, allowed: () => boolean, signal: AbortSignal): AsyncGenerator<{ event: 'run' | 'step' | 'done' | 'ping'; data: unknown }> {
  const seen = new Map<string, string>();
  const changed = (key: string, v: unknown) => {
    const s = JSON.stringify(v);
    return seen.get(key) !== s && !!seen.set(key, s);
  };
  for (let quiet = 0; !signal.aborted && allowed(); await pause(500, signal)) {
    const r = readRun(k, id);
    let sent = false;
    for (const s of r.steps) if (changed(s.id, s)) (yield { event: 'step', data: s }), (sent = true);
    if (isOver(r.status)) return void (yield { event: 'done', data: r });
    if (changed('', [r.status, r.waiting_for])) (yield { event: 'run', data: r }), (sent = true);
    quiet = sent ? 0 : quiet + 1;
    if (quiet && quiet % 30 === 0) yield { event: 'ping', data: {} };
  }
}

export const runFiles = (k: ApiKey, id: string) => (runRow(k, id), runOutputs(id, k.userId).map((f) => ({ name: f.name, size: f.size, changed: f.fresh })));
/** A text file's content, for clients that cannot download. */
export function runFileText(k: ApiKey, id: string, name: string): string {
  const f = runFile(k, id, name);
  if (f.content !== undefined) return f.content;
  if (!TEXT.test(f.name) || f.size > 20_000_000) throw new ApiError(415, 'not_text', `${f.name} is not a text file, or is too large. Download it with the HTTP API.`);
  try {
    return fs.readFileSync(f.file!, 'utf8');
  } catch {
    throw new ApiError(404, 'not_found', 'The file is no longer on disk.');
  }
}
export function runFile(k: ApiKey, id: string, name: string): Output {
  runRow(k, id);
  const f = runOutputs(id, k.userId).find((x) => x.name === name);
  if (!f) throw new ApiError(404, 'not_found', 'This run has no such file.');
  return f;
}
