/**
 * The NeuroSploit workflow file (".neurosploit.json"): a whole workflow — steps, wiring, per-step models, effort, tools,
 * skills, workers, approvals, trigger and schedule, default model, permissions and approval mode — in a portable
 * JSON document that can be written by hand or by an AI, shared, and imported into any NeuroSploit.
 *
 * Models are written as { provider: <provider kind>, model: <model id> } (never an account's ids or keys) and
 * matched to the importing person's own providers; what cannot be matched falls back to their default model.
 * Secrets (API keys, tokens, webhook tokens) and run history are never exported.
 * Format reference: docs/workflow-format.md · JSON Schema: docs/schema/neurosploit-workflow.v1.json
 */
import { deepDepth, deepSetting } from './deep.ts';
import { parseContract, setContract } from './contract.ts';
import crypto from 'node:crypto';
import { all, get, id as newId, now, parse, run as sqlRun } from '../db.ts';
import { listProviders, userSettings } from '../providers/registry.ts';
import { isToolName } from '../tools/registry.ts';
import type { Graph, GraphEdge, GraphNode, ModelRef } from '../types.ts';
import { layoutGraph } from './layout.ts';

export const FORMAT = 'neurosploit.workflow';
export const FORMAT_VERSION = 1;
export const SCHEMA_URL = 'https://raw.githubusercontent.com/JoasASantos/NeuroSploit/main/docs/schema/neurosploit-workflow.v1.json';
const STEP_TYPES = new Set(['trigger', 'agent', 'tool', 'condition', 'approval', 'output']);
const EFFORTS = new Set(['low', 'medium', 'high']);
/** Node fields that belong to one account (ids) or to a run, never to the file. */
// allowActions: what the person allowed for good stays on their installation; a file never grants itself actions.
const PRIVATE_FIELDS = new Set(['allowActions', 'providerId', 'model', 'workers', 'webhookToken', 'token', 'lastRun', 'status', 'output', 'error']);

export interface PortableModel {
  provider: string;
  model: string;
  /** The provider's display name where it was exported (a hint when matching). */
  providerName?: string;
}

export interface WorkflowFile {
  $schema?: string;
  format: typeof FORMAT;
  version: number;
  name: string;
  description?: string;
  exportedAt?: string;
  generator?: string;
  defaults?: { model?: PortableModel | null; fallbacks?: PortableModel[]; access?: 'project' | 'full'; mode?: 'manual' | 'auto' };
  requires?: { skills?: string[]; tools?: string[]; mcp?: string[] };
  skills?: { name: string; title?: string; description?: string; instructions: string; tools?: string[]; category?: string; color?: string }[];
  steps: any[];
}

// ---------- export ----------

function portable(userId: string, ref?: { providerId?: string; model?: string } | null): PortableModel | null {
  if (!ref?.providerId || !ref.model) return null;
  const p = listProviders(userId).find((x) => x.id === ref.providerId);
  return p ? { provider: p.kind, model: ref.model, providerName: p.name } : null;
}

export function exportWorkflow(userId: string, workflowId: string, generator?: string): WorkflowFile {
  const w = get('SELECT * FROM workflows WHERE id=? AND user_id=?', workflowId, userId);
  if (!w) throw new Error('Workflow not found');
  const g = parse<Graph>(w.graph_json, { nodes: [], edges: [] });
  const settings = userSettings(userId) as any;
  const skillNames = new Set<string>();
  const tools = new Set<string>();
  const steps = g.nodes.map((n) => {
    const after = g.edges.filter((e) => e.target === n.id).map((e) => (e.sourceHandle ? `${e.source}:${e.sourceHandle}` : e.source));
    const step: Record<string, any> = { id: n.id, type: n.type, label: n.data?.label || n.type, after };
    for (const [k, v] of Object.entries(n.data || {})) if (!PRIVATE_FIELDS.has(k) && k !== 'label' && v !== undefined && v !== null && v !== '') step[k] = v;
    if (n.type === 'agent') {
      const m = portable(userId, n.data);
      if (m) step.model = m;
      if (Array.isArray(n.data.workers) && n.data.workers.length)
        step.workers = n.data.workers.map((wk: any) => {
          const o: Record<string, any> = { name: wk.name, instruction: wk.instruction || '' };
          if (wk.effort) o.effort = wk.effort;
          const wm = portable(userId, wk);
          if (wm) o.model = wm;
          return o;
        });
      for (const s of n.data.skills || []) skillNames.add(String(s));
      for (const t of n.data.tools || []) tools.add(String(t));
    }
    if (n.type === 'tool' && n.data.tool) tools.add(String(n.data.tool));
    step.position = n.position;
    return step;
  });
  // Skills written inline travel with the file; ones linked to a folder on disk are listed as requirements.
  const skills = [...skillNames]
    .map((name) => get('SELECT * FROM skills WHERE user_id=? AND name=?', userId, name))
    .filter((s): s is Record<string, any> => !!s && !s.dir)
    .map((s) => ({ name: s.name, title: s.title, description: s.description, instructions: s.instructions, tools: parse<string[]>(s.tools_json, []), category: s.category || undefined, color: s.color }));
  const mcp = [...new Set([...tools].map((t) => /^mcp__([a-z0-9_]+)__/.exec(t)?.[1]).filter(Boolean) as string[])];
  return {
    $schema: SCHEMA_URL,
    format: FORMAT,
    version: FORMAT_VERSION,
    name: w.name,
    description: w.description || '',
    exportedAt: new Date().toISOString(),
    generator,
    defaults: {
      model: portable(userId, settings.defaultModel),
      fallbacks: (Array.isArray(settings.fallbackModels) ? settings.fallbackModels : []).map((m: ModelRef) => portable(userId, m)).filter(Boolean) as PortableModel[],
      access: w.access === 'full' ? 'full' : 'project',
      mode: w.mode === 'auto' ? 'auto' : 'manual',
    },
    requires: { skills: [...skillNames], tools: [...tools].filter((t) => !t.startsWith('mcp__')), mcp },
    skills,
    steps,
  };
}

// ---------- import ----------

export interface ImportReport {
  name: string;
  steps: number;
  /** Models matched to the person's providers: "Writer: anthropic/claude-sonnet-5-5 → Claude Code / sonnet". */
  models: { step: string; wanted: string; got: string | null }[];
  missingSkills: string[];
  createdSkills: string[];
  missingTools: string[];
  missingMcp: string[];
  warnings: string[];
  access: 'project' | 'full';
  mode: 'manual' | 'auto';
}

function parseFile(input: unknown): WorkflowFile {
  let f: any = input;
  if (typeof f === 'string') {
    try {
      f = JSON.parse(f);
    } catch (e: any) {
      throw new Error(`Not valid JSON: ${e.message}`);
    }
  }
  if (!f || typeof f !== 'object' || Array.isArray(f)) throw new Error('A workflow file is a JSON object');
  if (f.format !== FORMAT) throw new Error(`Not a NeuroSploit workflow file (expected "format": "${FORMAT}")`);
  if (typeof f.version !== 'number' || f.version > FORMAT_VERSION) throw new Error(`This file uses format version ${f.version}; this NeuroSploit reads up to version ${FORMAT_VERSION}. Update NeuroSploit to import it.`);
  if (!Array.isArray(f.steps) || !f.steps.length) throw new Error('The file has no "steps"');
  if (f.steps.length > 200) throw new Error('Too many steps (200 at most)');
  return f as WorkflowFile;
}

/** Match a portable model to one of the person's providers: same kind, then any provider listing that model id. */
function matchModel(userId: string, m: unknown): ModelRef | null {
  if (!m) return null;
  const want: PortableModel | null = typeof m === 'string'
    ? m.includes('::') || m.includes('/') ? { provider: m.split(/::|\//)[0], model: m.split(/::|\//).slice(1).join('/') } : null
    : typeof m === 'object' && typeof (m as any).model === 'string' ? (m as PortableModel) : null;
  if (!want?.model) return null;
  const providers = listProviders(userId).filter((p) => p.kind !== 'sandbox');
  const has = (p: (typeof providers)[number]) => p.models.some((x: any) => x.id === want.model);
  const byKind = providers.filter((p) => p.kind === want.provider);
  const pick = byKind.find(has) || byKind[0] || providers.find(has);
  if (!pick) return null;
  // Same kind but the model is not listed: keep the id when the provider accepts free-form models (CLIs "default").
  const model = has(pick) ? want.model : pick.models.some((x: any) => x.id === 'default') ? 'default' : want.model;
  return { providerId: pick.id, model };
}

const fmtWant = (m: any) => (typeof m === 'string' ? m : m ? `${m.provider}/${m.model}` : '');
const fmtGot = (userId: string, r: ModelRef | null, fallback?: boolean): string | null => {
  if (!r) return null;
  if (fallback) return `${fmtGot(userId, r)} (default — no match)`;
  const p = listProviders(userId).find((x) => x.id === r.providerId);
  return p ? `${p.name} / ${r.model}` : null;
};

export function buildImport(userId: string, input: unknown): { file: WorkflowFile; graph: Graph; report: ImportReport; skillsToCreate: NonNullable<WorkflowFile['skills']> } {
  const f = parseFile(input);
  const report: ImportReport = { name: String(f.name || 'Imported workflow').slice(0, 80), steps: 0, models: [], missingSkills: [], createdSkills: [], missingTools: [], missingMcp: [], warnings: [], access: f.defaults?.access === 'full' ? 'full' : 'project', mode: f.defaults?.mode === 'auto' ? 'auto' : 'manual' };
  const defModel = f.defaults?.model ? matchModel(userId, f.defaults.model) : null;
  if (f.defaults?.model) report.models.push({ step: 'Default model', wanted: fmtWant(f.defaults.model), got: fmtGot(userId, defModel) });

  const ownSkills = new Set(all('SELECT name FROM skills WHERE user_id=?', userId).map((s) => String(s.name)));
  const ownCategories = new Set(all('SELECT DISTINCT category FROM skills WHERE user_id=?', userId).map((s) => String(s.category || '').trim().toLowerCase()).filter(Boolean));
  const embedded = new Map((Array.isArray(f.skills) ? f.skills : []).filter((s) => s?.name && typeof s.instructions === 'string').map((s) => [String(s.name), s]));
  const skillsToCreate: NonNullable<WorkflowFile['skills']> = [];
  const servers = new Set(all('SELECT slug FROM mcp_servers WHERE user_id=?', userId).map((s) => String(s.slug)));

  const steps = f.steps.filter((s) => s && typeof s === 'object');
  const idMap = new Map<string, string>();
  const nodes: GraphNode[] = [];
  let hasPositions = true;
  for (const s of steps) {
    if (!STEP_TYPES.has(s.type)) {
      report.warnings.push(`Skipped step "${s.label || s.id}": unknown type "${s.type}"`);
      continue;
    }
    if (s.type === 'trigger' && nodes.some((n) => n.type === 'trigger')) {
      report.warnings.push('Only one trigger is kept');
      continue;
    }
    const nid = newId(`${s.type.slice(0, 3)}_`);
    idMap.set(String(s.id ?? nid), nid);
    const { id: _i, type, after: _a, position, model, workers, ...rest } = s;
    const data: Record<string, any> = {};
    for (const [k, v] of Object.entries(rest)) if (!PRIVATE_FIELDS.has(k)) data[k] = v;
    data.label = String(s.label || s.agentName || type[0].toUpperCase() + type.slice(1)).slice(0, 120);
    if (type === 'agent') {
      if (typeof data.agentName !== 'string') data.agentName = data.label;
      data.instruction = String(data.instruction || '');
      if (data.effort && !EFFORTS.has(data.effort)) delete data.effort;
      if (data.deep !== undefined && !(data.deep = deepSetting(data.deep, deepDepth((userSettings(userId) as any).deep)))) delete data.deep;
      const m = (model && matchModel(userId, model)) || defModel;
      if (m) Object.assign(data, m);
      if (model) report.models.push({ step: data.label, wanted: fmtWant(model), got: fmtGot(userId, m, !matchModel(userId, model)) });
      data.workers = (Array.isArray(workers) ? workers : []).slice(0, 20).map((wk: any) => {
        const o: Record<string, any> = { id: newId('w_'), name: String(wk?.name || 'Worker').slice(0, 80), instruction: String(wk?.instruction || '') };
        if (EFFORTS.has(wk?.effort)) o.effort = wk.effort;
        const wm = (wk?.model && matchModel(userId, wk.model)) || defModel;
        if (wm) Object.assign(o, wm);
        if (wk?.model) report.models.push({ step: `${data.label} › ${o.name}`, wanted: fmtWant(wk.model), got: fmtGot(userId, wm, !matchModel(userId, wk.model)) });
        return o;
      });
      const tools = (Array.isArray(data.tools) ? data.tools : []).filter((t: unknown) => typeof t === 'string') as string[];
      for (const t of tools) {
        const srv = /^mcp__([a-z0-9_]+)__/.exec(t)?.[1];
        if (srv) {
          if (!servers.has(srv) && !report.missingMcp.includes(srv)) report.missingMcp.push(srv);
        } else if (!isToolName(userId, t) && !report.missingTools.includes(t)) report.missingTools.push(t);
      }
      data.tools = tools.filter((t) => isToolName(userId, t));
      data.outputFormat = ['markdown', 'html', 'json', 'code', 'text'].includes(data.outputFormat) ? data.outputFormat : 'markdown';
      data.skills = (Array.isArray(data.skills) ? data.skills : []).filter((k: unknown) => typeof k === 'string');
      for (const k of data.skills as string[]) {
        // A step can ask for a whole category of the importer's own library. Nothing is created for one:
        // it resolves against whatever they have filed there, and is only worth reporting when that is nothing.
        if (k.toLowerCase().startsWith('cat:')) {
          const cat = k.slice(4).trim().toLowerCase();
          const has = cat && [...ownCategories].some((c) => c === cat);
          if (!has && !report.missingSkills.includes(k)) report.missingSkills.push(k);
          continue;
        }
        if (ownSkills.has(k) || skillsToCreate.some((x) => x.name === k)) continue;
        const e = embedded.get(k);
        if (e) skillsToCreate.push(e);
        else if (!report.missingSkills.includes(k)) report.missingSkills.push(k);
      }
    }
    if (type === 'tool' && data.tool && !isToolName(userId, String(data.tool)) && !report.missingTools.includes(String(data.tool))) report.missingTools.push(String(data.tool));
    if (type === 'trigger') data.mode = ['manual', 'schedule', 'webhook', 'event'].includes(data.mode) ? data.mode : 'manual';
    if (!(position && Number.isFinite(position.x) && Number.isFinite(position.y))) hasPositions = false;
    nodes.push({ id: nid, type, position: hasPositions ? { x: Number(position.x), y: Number(position.y) } : { x: 0, y: 0 }, data });
  }
  if (!nodes.some((n) => n.type === 'trigger')) {
    const t: GraphNode = { id: newId('tri_'), type: 'trigger', position: { x: 0, y: 0 }, data: { label: 'Trigger', mode: 'manual' } };
    nodes.unshift(t);
    hasPositions = false;
  }
  const edges: GraphEdge[] = [];
  let k = 0;
  for (const s of steps) {
    const target = idMap.get(String(s.id));
    if (!target) continue;
    for (const a of Array.isArray(s.after) ? s.after : []) {
      const [src, handle] = String(a).split(':');
      const source = idMap.get(src);
      if (!source || source === target) {
        if (!source) report.warnings.push(`Step "${s.label || s.id}" waits for "${src}", which is not in the file`);
        continue;
      }
      edges.push({ id: `e_${++k}_${crypto.randomBytes(3).toString('hex')}`, source, target, sourceHandle: handle === 'true' || handle === 'false' ? handle : null, targetHandle: null });
    }
  }
  const trig = nodes.find((n) => n.type === 'trigger')!;
  for (const n of nodes) if (n !== trig && !edges.some((e) => e.target === n.id)) edges.push({ id: `e_${++k}_${crypto.randomBytes(3).toString('hex')}`, source: trig.id, target: n.id, sourceHandle: null, targetHandle: null });
  if (trig.data.contract !== undefined) setContract({ nodes }, parseContract(trig.data.contract, (id) => idMap.get(id)));
  report.steps = nodes.length;
  report.createdSkills = skillsToCreate.map((s) => s.name);
  const graph = hasPositions ? { nodes, edges } : layoutGraph({ nodes, edges });
  return { file: f, graph, report, skillsToCreate };
}

/** Save an imported workflow (and the inline skills it brings that the person lacks). */
export function saveImport(userId: string, input: unknown, opts: { canFull: boolean }): { workflowId: string; report: ImportReport } {
  const { file, graph, report, skillsToCreate } = buildImport(userId, input);
  for (const s of skillsToCreate) {
    const name = String(s.name).toLowerCase().replace(/[^a-z0-9-]/g, '-').slice(0, 60);
    if (!name || get('SELECT 1 AS ok FROM skills WHERE user_id=? AND name=?', userId, name)) continue;
    sqlRun(
      'INSERT INTO skills (id,user_id,name,title,description,instructions,tools_json,color,category,created_at,updated_at) VALUES (?,?,?,?,?,?,?,?,?,?,?)',
      newId('sk_'), userId, name, String(s.title || name).slice(0, 120), String(s.description || '').slice(0, 500), String(s.instructions).slice(0, 200_000),
      JSON.stringify((s.tools || []).filter((t) => typeof t === 'string' && isToolName(userId, t))), typeof s.color === 'string' ? s.color : '#45b4ff', String(s.category || '').slice(0, 60), now(), now(),
    );
  }
  if (report.access === 'full' && !opts.canFull) {
    report.access = 'project';
    report.warnings.push('The file asks for whole-machine access; this account may not grant it, so agents stay in the project.');
  }
  const id = newId('wf_');
  const trig = graph.nodes.find((n) => n.type === 'trigger');
  // A schedule starts paused: the person arms it after checking the imported workflow.
  if (trig && ['schedule', 'event'].includes(trig.data?.mode) && trig.data.enabled !== false) {
    trig.data.enabled = false;
    report.warnings.push('The trigger was imported paused — turn it on in Schedules after checking the workflow.');
  }
  sqlRun(
    'INSERT INTO workflows (id,user_id,name,description,graph_json,webhook_token,access,mode,created_at,updated_at) VALUES (?,?,?,?,?,?,?,?,?,?)',
    id, userId, report.name, String(file.description || '').slice(0, 2000), JSON.stringify(graph), crypto.randomBytes(18).toString('base64url'), report.access, report.mode, now(), now(),
  );
  return { workflowId: id, report };
}
