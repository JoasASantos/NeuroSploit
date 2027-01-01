/**
 * The conversation inside the visual editor: each message builds the workflow or changes it. Nothing runs from here.
 * The work goes on when the person leaves the page, and every change can be undone.
 */
import { all, get, id as newId, now, parse, run as sqlRun } from '../db.ts';
import { userSettings } from '../providers/registry.ts';
import { invokedSkills, skillsByName, skillsForPlanner } from '../routes/library.ts';
import { arsenalForPlanner, invokedAgents } from '../offensive/agent-pack.ts';
import type { Graph, ModelRef } from '../types.ts';
import { activeLessons, lessonBlock, lessonFromPlanner } from './learning.ts';
import { planWorkflow } from './planner.ts';
import { scheduleTrigger } from './scheduler.ts';
import { applyEdit, diffGraphs, hasChanges, saveVersion } from './workflow-edit.ts';

const jobs = new Map<string, AbortController>();
const EMPTY: Graph = { nodes: [], edges: [] };
const graphOf = (workflowId: string) => parse<Graph>(get('SELECT graph_json FROM workflows WHERE id=?', workflowId)?.graph_json, EMPTY);

export const editorChatBusy = (workflowId: string) => jobs.has(workflowId);
export const stopEditorChat = (workflowId: string) => jobs.get(workflowId)?.abort();
export const editorChat = (workflowId: string) => ({
  busy: jobs.has(workflowId),
  messages: all('SELECT * FROM workflow_chat WHERE workflow_id=? ORDER BY created_at, rowid', workflowId).map((m) => ({ id: m.id as string, role: m.role as 'user' | 'assistant', content: m.content as string, meta: parse<Record<string, any>>(m.meta_json, {}), createdAt: m.created_at as number })),
});

function say(workflowId: string, role: 'user' | 'assistant', content: string, meta: Record<string, unknown> = {}) {
  if (!get('SELECT 1 AS ok FROM workflows WHERE id=?', workflowId)) return;
  sqlRun('INSERT INTO workflow_chat (id,workflow_id,role,content,meta_json,created_at) VALUES (?,?,?,?,?,?)', newId('wm_'), workflowId, role, content, JSON.stringify(meta), now());
}

/** Only a manual trigger, untouched: the first message designs the whole workflow. */
const isBlank = (g: Graph) => g.nodes.length === 0 || (g.nodes.length === 1 && g.nodes[0].type === 'trigger' && !scheduleTrigger(g) && (g.nodes[0].data?.mode || 'manual') === 'manual');

/** Starts the work and returns at once; `done` is for tests. */
export function sendToEditorChat(o: { userId: string; workflowId: string; content: string; ref?: ModelRef }): { done: Promise<void> } {
  if (jobs.has(o.workflowId)) throw new Error('The previous message is still being worked on.');
  const ctrl = new AbortController();
  jobs.set(o.workflowId, ctrl);
  const history = editorChat(o.workflowId).messages.filter((m) => !m.meta.error).map((m) => ({ role: m.role, content: m.content }));
  say(o.workflowId, 'user', o.content, o.ref ? { ref: o.ref } : {});
  const done = work(o, history, ctrl.signal)
    .catch((e: any) => say(o.workflowId, 'assistant', ctrl.signal.aborted ? 'Stopped. The workflow was not changed.' : String(e?.message || e), { error: true }))
    .finally(() => jobs.delete(o.workflowId));
  return { done };
}

async function work(o: { userId: string; workflowId: string; content: string; ref?: ModelRef }, history: { role: 'user' | 'assistant'; content: string }[], signal: AbortSignal) {
  const before = graphOf(o.workflowId);
  const blank = isBlank(before);
  const named = invokedSkills(o.userId, o.content);
  const inUse = skillsByName(o.userId, [...new Set(before.nodes.flatMap((n) => (Array.isArray(n.data?.skills) ? n.data.skills.map(String) : [])))]);
  // `/playbook` and `/category` from the offensive library, which lives on disk rather than in the skills table.
  const arsenal = arsenalForPlanner(invokedAgents(o.content, new Set(named.map((k) => k.name))));
  const rules = lessonBlock(activeLessons(o.userId, { workflowId: o.workflowId }), true);
  const message = [
    'The person is in the visual editor, building this workflow with you message by message. A change is saved when you answer, and nothing runs until they press Run: never say that it is running or ran. A schedule or event you set stays off until the person turns it on in the Trigger: never say that it is armed or active. When a request is open, make a sensible choice and say which.',
    skillsForPlanner(named, inUse),
    arsenal,
    rules && `Rules this user set in earlier work. Design with them (every agent is given them too, so do not copy them into instructions):\n${rules}`,
    o.content,
  ].filter(Boolean).join('\n\n---\n\n');
  const plan = await planWorkflow({ userId: o.userId, message, history, current: blank ? null : before, ref: o.ref || userSettings(o.userId).plannerModel, signal });
  if (signal.aborted) throw new Error('Stopped');

  const w = get('SELECT * FROM workflows WHERE id=? AND user_id=?', o.workflowId, o.userId);
  if (!w) return;
  const learned = lessonFromPlanner(o.userId, plan.lesson, { workflowId: o.workflowId }, o.content);
  const meta: Record<string, unknown> = { model: plan.model, provider: plan.provider, usage: plan.usage, ...(learned ? { learned: learned.lesson.id } : {}) };
  // Read again: the workflow may have been edited in another window meanwhile. Step edits go on top of that.
  const prev = parse<Graph>(w.graph_json, EMPTY);
  const next = plan.workflow ? plan.workflow.graph : plan.edit ? applyEdit(prev, plan.edit, o.userId) : null;
  let reply = plan.reply;
  if (next) {
    const trig = next.nodes.find((n) => n.type === 'trigger');
    if (plan.workflow?.input && trig && !trig.data?.input) trig.data = { ...trig.data, input: plan.workflow.input === message ? o.content : plan.workflow.input };
    // A schedule or event asked for here stays off until the person turns it on: the workflow is still being built.
    const was = scheduleTrigger(prev);
    const t = scheduleTrigger(next);
    if (t && t.data.enabled !== false && !(was && was.data.enabled !== false)) {
      t.data = { ...t.data, enabled: false };
      meta.scheduleOff = true;
    }
    const changes = diffGraphs(prev, next);
    // The first design replaces the empty start: that is not a change worth listing.
    if (blank) {
      const start = new Set([...prev.nodes, ...next.nodes].filter((n) => n.type === 'trigger').map((n) => n.id));
      changes.added = changes.added.filter((c) => !start.has(c.id));
      changes.removed = changes.removed.filter((c) => !start.has(c.id));
    }
    if (hasChanges(changes)) meta.changes = changes;
    if (JSON.stringify(prev) !== JSON.stringify(next)) {
      meta.versionId = saveVersion(o.workflowId, prev, w.name, 'editor chat');
      sqlRun('UPDATE workflows SET graph_json=?, description=?, last_scheduled_at=?, updated_at=? WHERE id=?', JSON.stringify(next), w.description || plan.workflow?.description || '', t ? now() : w.last_scheduled_at, now(), o.workflowId);
    }
  }
  say(o.workflowId, 'assistant', reply, meta);
}
