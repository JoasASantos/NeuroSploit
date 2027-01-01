import { all, get, id as newId, now, parse, run as sqlRun } from '../db.ts';
import type { Graph } from '../types.ts';
import { resumeRunsAfterLimits, startRun } from './executor.ts';
import { describeEvent } from './event-trigger.ts';
import { checkEvent, eventInput, nextCheck } from './events.ts';
import { describeSchedule, nextRun, type Schedule } from './schedule.ts';

export { nextRun };

/** The trigger of a workflow that starts by itself: on a schedule, or when something it watches changes. */
export function scheduleTrigger(graph: Graph) {
  return graph.nodes.find((n) => n.type === 'trigger' && ['schedule', 'event'].includes(n.data?.mode));
}

export const describeTrigger = (trig?: { data?: Record<string, any> }) => (trig?.data?.mode === 'event' ? describeEvent(trig.data.event) : describeSchedule(trig?.data?.schedule));

/** When a workflow's schedule fires next, or when what it watches is looked at next (null if paused, finished or neither). */
export function nextRunOf(w: Record<string, any>): number | null {
  const trig = scheduleTrigger(parse<Graph>(w.graph_json, { nodes: [], edges: [] }));
  if (!trig || trig.data?.enabled === false) return null;
  if (trig.data?.mode === 'event') return nextCheck(w.id, trig.data.event);
  return nextRun(trig.data?.schedule as Schedule, w.last_scheduled_at || w.updated_at);
}

/** Start a workflow now (from its schedule or "Run now"); the run lands in the chat session that created it, if any. */
export function fireWorkflow(w: Record<string, any>, trigger: 'schedule' | 'manual' | 'event', input?: string, what?: string): string {
  const graph = parse<Graph>(w.graph_json, { nodes: [], edges: [] });
  const trig = scheduleTrigger(graph);
  const session = get('SELECT id FROM sessions WHERE workflow_id=? AND user_id=? ORDER BY updated_at DESC LIMIT 1', w.id, w.user_id);
  const runId = startRun({
    userId: w.user_id,
    graph,
    workflowId: w.id,
    workflowName: w.name,
    sessionId: session?.id ?? null,
    input: input ?? String(trig?.data?.input || ''),
    trigger,
  });
  if (session) {
    const label = trigger === 'event' ? `⚡ ${what || 'Something new'}` : trigger === 'schedule' ? `⏰ Scheduled run · ${describeSchedule(trig?.data?.schedule)}` : '▶ Run started from Schedules';
    sqlRun(
      'INSERT INTO messages (id,session_id,role,content,meta_json,created_at) VALUES (?,?,?,?,?,?)',
      newId('msg_'), session.id, 'assistant', label, JSON.stringify({ runId, scheduled: true, workflowId: w.id }), now(),
    );
    sqlRun('UPDATE sessions SET updated_at=? WHERE id=?', now(), session.id);
  }
  return runId;
}

/** One look at a time per workflow (a slow site must not pile up checks). */
const looking = new Set<string>();
export async function watch(w: Record<string, any>, data: Record<string, any>): Promise<string | null> {
  if (looking.has(w.id)) return null;
  looking.add(w.id);
  try {
    const items = await checkEvent(w as { id: string; user_id: string }, data.event);
    if (!items) return null;
    const what = items.length === 1 ? items[0].title : `${items.length} new items: ${items.slice(0, 3).map((i) => i.title).join(', ')}${items.length > 3 ? '…' : ''}`;
    console.log(`[events] ${w.name}: ${items.length} new`);
    return fireWorkflow(w, 'event', eventInput(String(data.input || ''), items, w.id), what.slice(0, 300));
  } catch (e) {
    console.error('[events]', w.id, e);
    return null;
  } finally {
    looking.delete(w.id);
  }
}

export function startScheduler() {
  const tick = () => {
    for (const w of all('SELECT * FROM workflows')) {
      const due = nextRunOf(w);
      if (due === null || due > now()) continue;
      const trig = scheduleTrigger(parse<Graph>(w.graph_json, { nodes: [], edges: [] }));
      if (trig?.data?.mode === 'event') {
        void watch(w, trig.data);
        continue;
      }
      sqlRun('UPDATE workflows SET last_scheduled_at=? WHERE id=?', now(), w.id);
      try {
        fireWorkflow(w, 'schedule');
        console.log(`[scheduler] fired ${w.name}`);
      } catch (e) {
        console.error('[scheduler]', w.id, e);
      }
    }
    // Runs that ran out of usage on every model continue once the limit has reset.
    try {
      resumeRunsAfterLimits();
    } catch (e) {
      console.error('[scheduler] limit resumes', e);
    }
  };
  setInterval(tick, 30_000).unref();
  setTimeout(tick, 5_000).unref();
}
