/**
 * What Ask mode can look up to answer a question, read-only: every workflow of the person (a short catalog),
 * and, for the chat's own workflow and any workflow the question names, the last run step by step (full
 * results) plus the text files it produced. Files are read only when the question names them ("o roteiro",
 * "relatorio.md"), so the context stays small. Works with any planner model, CLIs included: no tool calls.
 */
import fs from 'node:fs';
import path from 'node:path';
import { all, get, parse } from '../db.ts';
import type { Graph } from '../types.ts';

const BUDGET = 60_000;
const STEP_CHARS = 2500;
const FILE_CHARS = 20_000;
const TEXT_EXT = /\.(md|markdown|txt|json|srt|vtt|csv|tsv|ya?ml|html?|log|xml)$/i;

/** Lowercase, no accents, words only: "Episódio 2 – A Serbian Film" → "episodio 2 a serbian film". */
export const norm = (t: string) => t.normalize('NFD').replace(/[\u0300-\u036f]/g, '').toLowerCase().replace(/[^a-z0-9]+/g, ' ').trim();

/** Whether the question names this workflow: its whole name, or most of its meaningful words. */
export function namesWorkflow(question: string, name: string): boolean {
  const q = ` ${norm(question)} `;
  const n = norm(name);
  if (!n) return false;
  if (q.includes(` ${n} `)) return true;
  const words = [...new Set(n.split(' ').filter((w) => w.length >= 3 && !STOP.has(w)))];
  if (words.length < 2) return false;
  const hits = words.filter((w) => q.includes(` ${w} `) || q.includes(` ${w}s `)).length;
  // Enough of its own words: three, or most of a short name.
  return hits >= 3 || (hits >= 2 && hits / words.length >= 0.4);
}

const STOP = new Set(['the', 'and', 'for', 'com', 'para', 'dos', 'das', 'uma', 'por', 'sem', 'como', 'que', 'mais', 'parte', 'part']);

const when = (ms: number | null | undefined) => (ms ? new Date(ms).toISOString().slice(0, 16).replace('T', ' ') : '—');

function runBlock(uid: string, run: any, question: string, stepChars = STEP_CHARS): string {
  const g = parse<Graph>(run.graph_json, { nodes: [], edges: [] });
  const st = parse<any>(run.state_json, {});
  const steps = g.nodes.filter((n) => n.type !== 'trigger').map((n) => {
    const ns = st.nodes?.[n.id] || {};
    const text = String(ns.error || ns.output || '').trim();
    const reply = ns.reply ? `\n  answer given: ${String(ns.reply).slice(0, 600)}` : '';
    return `### ${n.data?.label || n.type} (${n.type}) — ${ns.status || 'not run'}${reply}${text ? `\n${text.slice(0, stepChars)}${text.length > stepChars ? '\n…[cut]' : ''}` : ''}`;
  });
  const files = all("SELECT name, path, mime, size FROM artifacts WHERE run_id=? AND user_id=? AND source<>'app-check' ORDER BY created_at", run.id, uid);
  const q = ` ${norm(question)} `;
  const named = files.filter((f) => {
    if (!(TEXT_EXT.test(f.name) || /^text\/|json/.test(f.mime))) return false;
    const base = norm(path.basename(f.name).replace(/\.[^.]+$/, ''));
    return base.length >= 3 && (q.includes(` ${base} `) || q.includes(` ${norm(path.basename(f.name))} `));
  });
  const contents = named.slice(0, 4).map((f) => {
    try {
      const real = fs.realpathSync(f.path);
      const text = fs.readFileSync(real, 'utf8');
      return `#### File ${f.name}\n${text.slice(0, FILE_CHARS)}${text.length > FILE_CHARS ? '\n…[cut]' : ''}`;
    } catch {
      return `#### File ${f.name}: no longer on disk`;
    }
  });
  const list = files.length ? `Files it produced: ${files.slice(0, 60).map((f) => `${f.name} (${Math.round(f.size / 1024)} KB)`).join(', ')}${files.length > 60 ? ', …' : ''}` : 'It produced no files.';
  return [`Run ${run.id} — ${run.status}, started ${when(run.started_at)}`, ...steps, list, ...contents].join('\n\n');
}

export function askContext(uid: string, sid: string, question: string): string {
  const s = get('SELECT workflow_id FROM sessions WHERE id=? AND user_id=?', sid, uid);
  const flows = all('SELECT id, name, graph_json, updated_at FROM workflows WHERE user_id=? ORDER BY updated_at DESC LIMIT 80', uid);
  const lastOf = (wid: string) => get('SELECT id, status, started_at, graph_json, state_json FROM runs WHERE workflow_id=? ORDER BY started_at DESC LIMIT 1', wid);
  const catalog = flows.map((w) => {
    const r = get('SELECT status, started_at FROM runs WHERE workflow_id=? ORDER BY started_at DESC LIMIT 1', w.id);
    const steps = parse<Graph>(w.graph_json, { nodes: [], edges: [] }).nodes.filter((n) => n.type !== 'trigger').length;
    return `- ${w.name} — ${steps} steps, last run: ${r ? `${r.status} ${when(r.started_at)}` : 'never'}`;
  });
  const blocks: string[] = [];
  const seen = new Set<string>();
  // The chat's own run first (it may have been planned again under a new workflow), then workflows the question names.
  const own = get('SELECT id, status, started_at, graph_json, state_json, workflow_id FROM runs WHERE session_id=? ORDER BY started_at DESC LIMIT 1', sid);
  const others = flows.filter((w) => namesWorkflow(question, w.name)).length;
  if (own) {
    seen.add(own.workflow_id || s?.workflow_id || '');
    blocks.push(`## This chat's workflow — its last run\n${runBlock(uid, own, question, others ? 1200 : STEP_CHARS)}`);
  }
  for (const w of flows) {
    if (seen.has(w.id) || !namesWorkflow(question, w.name)) continue;
    seen.add(w.id);
    const r = lastOf(w.id);
    blocks.push(`## Workflow "${w.name}" — ${r ? 'its last run' : 'never run'}\n${r ? runBlock(uid, r, question, 1200) : ''}`);
    if (blocks.length >= 4) break;
  }
  let out = [
    'READ-ONLY LOOKUP for this question (real data; answer from it, quote it, and say plainly when something is not here). To see another workflow in detail, the person can name it; to read a file, name the file.',
    `## All workflows of this person (${flows.length})\n${catalog.join('\n') || '(none)'}`,
    ...blocks,
  ].join('\n\n');
  if (out.length > BUDGET) out = out.slice(0, BUDGET) + '\n…[cut to fit]';
  return out;
}
