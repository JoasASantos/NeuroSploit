import './helpers.ts';
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { run as sqlRun } from '../src/db.ts';
import { decideApproval, getLiveRun, liveRunOf, persistRunGraph, startFollowUpRun, startRun } from '../src/engine/executor.ts';
import { adjustLiveRun, applyEdit, diffGraphs, redoSet } from '../src/engine/workflow-edit.ts';

sqlRun("INSERT INTO users (id,email,name,password_hash,created_at) VALUES ('u_f','f@t','F','x',0)");
sqlRun("INSERT INTO sessions (id,user_id,title,created_at,updated_at) VALUES ('s_f','u_f','t',0,0)");

const agent = (id: string, instruction: string) => ({ id, type: 'agent', position: { x: 0, y: 0 }, data: { label: id, agentName: id, instruction, providerId: 'sandbox', model: 'sim-swift', outputFormat: 'markdown', tools: [], workers: [] } });
const chain = (): any => ({
  nodes: [{ id: 't', type: 'trigger', position: { x: 0, y: 0 }, data: { mode: 'manual' } }, agent('research', 'Research the film'), agent('script', 'Write the script'), agent('publish', 'Write the description')],
  edges: [{ id: 'e1', source: 't', target: 'research' }, { id: 'e2', source: 'research', target: 'script' }, { id: 'e3', source: 'script', target: 'publish' }],
});
const wait = async (id: string, want: (s: string) => boolean) => {
  for (let i = 0; i < 300; i++) {
    const s = getLiveRun(id)?.state.status;
    if (s && want(s)) return getLiveRun(id)!.state;
    await new Promise((r) => setTimeout(r, 25));
  }
  throw new Error('timeout: ' + getLiveRun(id)?.state.status);
};

test('an edit changes only the steps it names; the rest keeps id and data', () => {
  const g = chain();
  const next = applyEdit(g, { change: [{ id: 'script', set: { instruction: 'Write the script with trivia and director quotes' } }], add: [{ id: 'trivia', type: 'agent', label: 'Trivia', instruction: 'Find trivia', after: ['research'] }] }, 'u_f');
  const c = diffGraphs(g, next);
  assert.deepEqual(c.changed.map((x) => x.id), ['script']);
  assert.deepEqual(c.changed[0].fields, ['instruction']);
  assert.deepEqual(c.added.map((x) => x.label), ['Trivia']);
  assert.deepEqual(next.nodes.find((n) => n.id === 'research')!.data, g.nodes[1].data);
  // Only the changed step and what follows it run again; research is reused.
  assert.deepEqual([...redoSet(g, next)].sort(), ['publish', 'script', next.nodes.find((n) => n.data.label === 'Trivia')!.id].sort());
  // Removing a step keeps the flow connected.
  const cut = applyEdit(g, { remove: ['script'] }, 'u_f');
  assert.ok(cut.edges.some((e) => e.source === 'research' && e.target === 'publish'));
});

test('a follow-up run keeps the steps that did not change and runs only the rest', async () => {
  const g = chain();
  const first = await wait(startRun({ userId: 'u_f', sessionId: 's_f', graph: g, workflowName: 'ep', input: 'A Serbian Film', trigger: 'chat' }), (s) => s === 'completed');
  const researchOut = first.nodes.research.output;
  const next = applyEdit(g, { change: [{ id: 'publish', set: { instruction: 'Write the description in English' } }] }, 'u_f');
  const f = startFollowUpRun({ prevRunId: first.id, userId: 'u_f', graph: next, workflowName: 'ep' })!;
  assert.equal(f.kept, 3, 'trigger, research and script are kept');
  const st = await wait(f.runId, (s) => s === 'completed');
  assert.equal(st.nodes.research.output, researchOut);
  assert.equal(st.nodes.research.kept, true);
  assert.equal(st.nodes.script.kept, true);
  assert.notEqual(st.nodes.publish.kept, true);
  assert.match(st.nodes.publish.output || '', /Write the description in English/);
});

test('a change to a step that has not started reaches the run in progress', async () => {
  const g = chain();
  // An approval before the script holds the run so the edit lands while it waits.
  g.nodes.push({ id: 'ok', type: 'approval', position: { x: 0, y: 0 }, data: { question: 'Go?' } });
  g.edges = [{ id: 'e1', source: 't', target: 'research' }, { id: 'e2', source: 'research', target: 'ok' }, { id: 'e2b', source: 'ok', sourceHandle: 'approved', target: 'script' }, { id: 'e3', source: 'script', target: 'publish' }];
  const id = startRun({ userId: 'u_f', sessionId: 's_f', graph: g, workflowName: 'ep', input: 'x', trigger: 'chat' });
  await wait(id, (s) => s === 'waiting');
  const lr = liveRunOf(id)!;
  const next = applyEdit(lr.graph, { change: [{ id: 'script', set: { instruction: 'Write the script with director quotes' } }, { id: 'research', set: { instruction: 'Research again' } }] }, 'u_f');
  const r = adjustLiveRun({ runGraph: lr.graph, state: lr.state, next });
  persistRunGraph(id);
  assert.deepEqual(r.applied, ['script']);
  assert.equal(r.later, true, 'research already ran: it needs a follow-up');
  decideApproval(id, 'ok', true);
  const st = await wait(id, (s) => s === 'completed');
  assert.match(st.nodes.script.output || '', /director quotes/);
});
