import './helpers.ts';
import assert from 'node:assert/strict';
import { after, test } from 'node:test';
import { finished, lineGraph, mockModel, type MockRequest } from './mock-model.ts';

const { contractOf, parseContract, parseVerdicts, setContract, stepContract } = await import('../src/engine/contract.ts');
const { matchOutputs, outputTools, sourcesRead } = await import('../src/engine/verify-contract.ts');
const { applyEdit, diffGraphs, hasChanges } = await import('../src/engine/workflow-edit.ts');
const { specToGraph } = await import('../src/engine/planner.ts');
const { resumeRunById, startRun } = await import('../src/engine/executor.ts');

/** What the fake verifier says for an item; the default is that everything is there. */
let judge: (id: string, round: number) => Record<string, unknown> = () => ({ status: 'met', evidence: 'seen' });
let rounds = 0;
let answer = (r: MockRequest) => (/Still to deliver/.test(r.user) ? 'Added:\n```md notes.md\n# Notes\n```' : 'Here:\n```md report.md\n# Report\nAll good\n```');
const mock = await mockModel('u_con', (r) => {
  if (/NEUROSPLOIT_DELIVERY_CHECK/.test(r.system)) return '{"delivered":true}';
  if (/NEUROSPLOIT_CONTRACT_CHECK/.test(r.system)) {
    if (!r.lastTool) return { tool: 'list_outputs', args: {} };
    rounds++;
    const ids = [...r.user.matchAll(/"id": "([\w-]+)"/g)].map((m) => m[1]);
    return JSON.stringify({ items: ids.map((id) => ({ id, ...judge(id, rounds) })) });
  }
  return answer(r);
});
after(mock.close);

const contract = [
  { id: 'rep', title: 'Report', kind: 'document', path: 'report.md', criteria: ['has a title'], step: 's1' },
  { id: 'notes', title: 'Notes', kind: 'document', path: 'notes.md', criteria: [], step: 's1' },
];
const run = (items: any = contract, steps: any[] = [{ outputFormat: 'code' }, {}]) => {
  rounds = 0;
  mock.requests.length = 0;
  return startRun({ userId: 'u_con', graph: lineGraph(mock.providerId, steps, { contract: items }), workflowName: 'c', input: 'Write a report', trigger: 'manual' });
};
const check = () => mock.requests.filter((r) => /NEUROSPLOIT_CONTRACT_CHECK/.test(r.system));

test('a contract is cleaned up: kinds, unknown steps, ids; the step is told what it owes', () => {
  const c = parseContract([{ title: ' A  b ', path: 'x.csv', criteria: 'one', step: 'zz' }, { title: '' }, null, { id: 'k', title: 'K', kind: 'nope', criteria: [1, ''], step: 's' }, { id: 'k', title: 'dup' }], (s) => (s === 's' ? 'n1' : undefined));
  assert.equal(c.length, 3);
  assert.deepEqual({ kind: c[0].kind, title: c[0].title, step: c[0].step, criteria: c[0].criteria }, { kind: 'file', title: 'A b', step: undefined, criteria: ['one'] });
  assert.equal(c[1].step, 'n1');
  assert.notEqual(c[2].id, 'k');
  const g: any = { nodes: [{ id: 't', type: 'trigger', data: {} }, { id: 'n1', type: 'agent' }] };
  setContract(g, c);
  assert.match(stepContract(g, 'n1'), /K[\s\S]*Proof:/);
  assert.equal(stepContract(g, 'other'), '');
  setContract(g, []);
  assert.deepEqual(contractOf(g), []);
});

test('verdicts: an item that was not clearly judged is unverified, never met', () => {
  const items = parseContract([{ id: 'a', title: 'A' }, { id: 'b', title: 'B' }, { id: 'c', title: 'C' }]);
  const v = parseVerdicts('I looked. {"x":1}\n```json\n{"items":[{"id":"a","status":"met","evidence":"ok"},{"id":"b","status":"probably"},{"id":"zzz","status":"met"}]}\n```', items);
  assert.deepEqual(v.map((x) => x.status), ['met', 'unverified', 'unverified']);
  assert.deepEqual(parseVerdicts('all fine!', items).map((x) => x.status), ['unverified', 'unverified', 'unverified']);
});

test('files are found by path, pattern, or the same name in the folder the agent chose', () => {
  const outs = ['show/ep1/publication.md', 'show/ep1/thumb/a.jpg', 'show/ep1/thumb/b.jpg'].map((name) => ({ name, size: 1, fresh: true }));
  assert.equal(matchOutputs({ path: 'publication.md' }, outs).length, 1);
  assert.equal(matchOutputs({ path: 'other-folder/publication.md' }, outs).length, 1);
  assert.equal(matchOutputs({ path: 'thumb/*.jpg' }, outs).length, 2);
  assert.equal(matchOutputs({ path: 'missing.md' }, outs).length, 0);
});

test('the plan puts the contract on the trigger with real step ids; an edit can change it alone', () => {
  const g = specToGraph({ steps: [{ id: 'w', type: 'agent', agentName: 'Writer', instruction: 'x', after: [] }], deliverables: [{ id: 'd1', title: 'Text', step: 'w' }] }, 'u_con');
  const writer = g.nodes.find((n) => n.type === 'agent')!;
  assert.equal(contractOf(g)[0].step, writer.id);
  const e = applyEdit(g, { add: [{ id: 'new', type: 'agent', agentName: 'Pic', instruction: 'y', after: [writer.id] }], deliverables: [{ id: 'd1', title: 'Text', step: writer.id }, { id: 'd2', title: 'Picture', step: 'new' }] }, 'u_con');
  assert.equal(contractOf(e)[1].step, e.nodes.find((n) => n.data.agentName === 'Pic')!.id);
  const removed = applyEdit(e, { remove: [contractOf(e)[1].step!] }, 'u_con');
  assert.equal(contractOf(removed)[1].step, undefined, 'no dangling step');
  const only = applyEdit(g, { deliverables: [] }, 'u_con');
  assert.equal(hasChanges(diffGraphs(g, only)), false, 'no step has to run again');
});

test('everything delivered: the run completes with evidence for each item', { timeout: 40_000 }, async () => {
  judge = (id) => ({ status: 'met', evidence: `read ${id}`, files: ['report.md'] });
  const st = await finished(run());
  assert.equal(st.status, 'completed', st.error);
  assert.deepEqual(st.contract.map((i: any) => [i.status, i.evidence]), [['met', 'read rep'], ['met', 'read notes']]);
  const c = check();
  assert.deepEqual(c[0].tools.filter((t) => !['list_outputs', 'read_output', 'web_fetch', 'run_script'].includes(t)), ['recall'], 'read-only tools');
  assert.match(c[0].user, /"Report" \(report\.md\): report\.md/);
  assert.match(c[0].user, /"Notes" \(notes\.md\): no output with that name/);
  assert.match(c[1].lastTool, /report\.md/);
  assert.equal(st.nodes['contract-check'], undefined, 'the verifier is not a step');
  assert.ok(mock.requests.find((r) => /DELIVERY CONTRACT/.test(r.system)));
});

test('something missing is finished by the step that owes it, without running the rest again', { timeout: 40_000 }, async () => {
  judge = (id, round) => (id === 'notes' && round === 1 ? { status: 'not_met', evidence: 'no file', missing: 'notes.md does not exist' } : { status: 'met', evidence: 'ok' });
  const st = await finished(run());
  assert.equal(st.status, 'completed', st.error);
  assert.deepEqual(st.contract.map((i: any) => i.status), ['met', 'met']);
  assert.equal(st.nodes.s1.workers.finish.status, 'done');
  assert.match(st.nodes.s1.output, /notes\.md/);
  assert.equal(mock.requests.filter((r) => /You are Step 2/.test(r.system)).length, 1, 'the next step did not run twice');
  assert.match(check().at(-1)!.user, /"Notes" \(notes\.md\): notes\.md/, 'the new file is seen');
});

test('still missing: the run fails saying what, and Resume does that step again', { timeout: 60_000 }, async () => {
  judge = (id) => (id === 'notes' ? { status: 'not_met', evidence: 'no', missing: 'notes.md is empty' } : { status: 'met', evidence: 'ok' });
  const id = run();
  const st = await finished(id);
  assert.equal(st.status, 'failed');
  assert.match(st.error, /Not delivered: Notes — notes\.md is empty/);
  assert.equal(st.nodes.s1.status, 'error');
  assert.equal(st.nodes.s2.status, 'done');
  judge = () => ({ status: 'met', evidence: 'ok' });
  mock.requests.length = 0;
  resumeRunById(id, 'u_con');
  const again = await finished(id);
  assert.equal(again.status, 'completed', again.error);
  assert.ok(mock.requests.some((r) => /did not deliver "Notes"/.test(r.user)));
});

test('optional and uncheckable items do not fail a run; small text work is not checked twice; it can be turned off', { timeout: 60_000 }, async () => {
  judge = (id) => (id === 'notes' ? { status: 'not_met', missing: 'x' } : { status: 'unverified', evidence: 'no access' });
  assert.equal((await finished(run([contract[0], { ...contract[1], optional: true }]))).status, 'completed');
  const small = await finished(run([{ id: 'a', title: 'A joke', kind: 'other', criteria: [] }], [{}]));
  assert.equal(small.contract[0].status, 'met');
  assert.equal(check().length, 0);
  mock.set({ verifyDeliverables: false });
  await finished(run());
  assert.equal(check().length, 0);
  mock.set();
});

test('the verifier can read the sources, and only read', async () => {
  const calls: any[] = [];
  const media: any = { def: { name: 'run_media_pipeline' }, run: async (a: any) => (calls.push(a), 'x') };
  const t = outputTools('none', 'u_con', media).find((x) => x.def.name === 'read_source')!;
  await t.run({ path: 'sales.csv', program: 'ffmpeg', args: ['-y'], content: 'evil' });
  await t.run({ path: 'data', list: true });
  assert.deepEqual(calls, [{ program: 'read_file', path: 'sales.csv' }, { program: 'list_dir', path: 'data' }]);
  assert.ok(!outputTools('none', 'u_con').some((x) => x.def.name === 'read_source'));
  const tool = (program: string, path: string, status = 'done') => ({ name: 'run_media_pipeline', status, args: { program, path } });
  assert.deepEqual(sourcesRead({ a: { tools: [tool('read_file', 'in.csv'), tool('write_file', 'out.csv'), tool('read_file', 'out.csv'), tool('read_file', 'gone', 'error')] } }), ['in.csv']);
});
