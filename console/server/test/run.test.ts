import './helpers.ts';
import assert from 'node:assert/strict';
import { test } from 'node:test';

const { run: sqlRun } = await import('../src/db.ts');
const { getLiveRun, startRun } = await import('../src/engine/executor.ts');

sqlRun("INSERT INTO users (id,email,name,password_hash,created_at) VALUES ('u_test','t@test.dev','Test','x',0)");

const agent = (id: string, instruction: string, extra = {}) => ({ id, type: 'agent', position: { x: 0, y: 0 }, data: { label: id, agentName: id, instruction, providerId: 'sandbox', model: 'sim-swift', outputFormat: 'markdown', ...extra } });
const waitDone = async (runId: string) => {
  for (let i = 0; i < 600; i++) {
    const st = getLiveRun(runId)?.state;
    if (st && !['running', 'waiting'].includes(st.status)) return st;
    await new Promise((r) => setTimeout(r, 100));
  }
  throw new Error('run did not finish');
};

test('a run retries a passing failure and tolerates a failed step marked continueOnError', { timeout: 60_000 }, async () => {
  const graph: any = {
    nodes: [
      { id: 'tri', type: 'trigger', position: { x: 0, y: 0 }, data: { label: 'T', mode: 'manual' } },
      agent('flaky', `Summarise. #fail-once ${Date.now()}`),
      agent('broken', 'Check. #fail', { continueOnError: true, retries: 0 }),
      agent('writer', 'Write the final note.'),
    ],
    edges: [
      { id: 'e1', source: 'tri', target: 'flaky' },
      { id: 'e2', source: 'flaky', target: 'broken' },
      { id: 'e3', source: 'broken', target: 'writer' },
    ],
  };
  const id = startRun({ userId: 'u_test', graph, workflowName: 'test', input: 'hello', trigger: 'manual' });
  const st = await waitDone(id);
  assert.equal(st.nodes.flaky.status, 'done');
  assert.equal(st.nodes.broken.status, 'error');
  assert.equal(st.nodes.writer.status, 'done');
  assert.equal(st.status, 'completed');
  assert.ok(st.logs.some((l) => /retrying in 5s/.test(l.message)));
});

test('a circular graph fails without starting agents', async () => {
  const graph: any = { nodes: [agent('a','a'), agent('b','b')], edges: [
    { id: 'ab', source: 'a', target: 'b' }, { id: 'ba', source: 'b', target: 'a' },
  ] };
  const state = await waitDone(startRun({ userId: 'u_test', graph, workflowName: 'cycle', input: '', trigger: 'manual' }));
  assert.equal(state.status, 'failed');
  assert.match(state.error!, /Circular/);
  assert.equal(state.nodes.a.startedAt, undefined);
});

test('checks are skipped, not failed, when a project has nothing to check', async () => {
  const graph: any = { nodes: [{ id: 't', type: 'trigger', position: { x: 0, y: 0 }, data: {} }], edges: [] };
  const state = await waitDone(startRun({ userId: 'u_test', graph, workflowName: 'verify', input: '', trigger: 'manual', verify: true,
    base: { runId: 'workspace', files: [{ path: 'notes.txt', content: 'Hello' }] } }));
  assert.equal(state.status, 'completed');
  assert.match(Object.values(state.nodes).at(-1)?.output || '', /^Skipped/);
  assert.ok(state.logs.some((l) => /Project checks skipped/.test(l.message)));
});

test('a check asked for on its own still fails closed when there is nothing to check', async () => {
  const graph: any = { nodes: [{ id: 't', type: 'trigger', position: { x: 0, y: 0 }, data: {} }], edges: [] };
  const state = await waitDone(startRun({ userId: 'u_test', graph, workflowName: 'verify', input: '', trigger: 'manual', verify: true, manualCheck: { repair: false },
    base: { runId: 'workspace', files: [{ path: 'notes.txt', content: 'Hello' }] } }));
  assert.equal(state.status, 'failed');
  assert.match(Object.values(state.nodes).at(-1)?.error || '', /found no build or tests it knows how to run/);
});
