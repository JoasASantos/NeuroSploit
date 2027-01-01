import './helpers.ts';
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { finished, mockModel, type MockReply, type MockRequest } from './mock-model.ts';
import { get, run as sqlRun } from '../src/db.ts';
import { hasConflict, merge3 } from '../src/engine/worktree.ts';
import { projectFiles } from '../src/engine/project.ts';
import { resumeRunById, startRun } from '../src/engine/executor.ts';

const BASE = 'one\ntwo\nthree\nfour\nfive\nsix\nseven\n';

test('three-way merge: separate lines join, the same lines are marked, deletions are not lost', () => {
  const a = BASE.replace('one', 'ONE');
  const b = BASE.replace('seven', 'SEVEN');
  assert.deepEqual(merge3(BASE, a, b), { content: BASE.replace('one', 'ONE').replace('seven', 'SEVEN'), clean: true });
  const clash = merge3(BASE, a, BASE.replace('one', 'uno'));
  assert.equal(clash.clean, false);
  assert.ok(hasConflict(clash.content) && clash.content!.includes('ONE') && clash.content!.includes('uno'));
  assert.deepEqual(merge3(BASE, null, BASE), { content: null, clean: true });
  assert.equal(merge3(BASE, null, b).clean, false, 'one deleted what the other changed');
  assert.equal(merge3(null, 'x\n', 'y\n').clean, false, 'both created it');
  assert.equal(hasConflict('<<<<<<< HEAD\na\n=======\nb\n>>>>>>> main\n'), false, 'a file about git is not a conflict of ours');
});

/** Two agents side by side and a third after both, on a project with one file. */
const graph = (providerId: string) => ({
  nodes: [
    { id: 't', type: 'trigger', data: { label: 'Start', mode: 'manual' } },
    ...['A', 'B', 'C'].map((k) => ({ id: k.toLowerCase(), type: 'agent', data: { label: k, instruction: `You are step ${k}.`, outputFormat: 'code', providerId, model: 'm', retries: 0 } })),
  ].map((n) => ({ ...n, position: { x: 0, y: 0 } })),
  edges: [['t', 'a'], ['t', 'b'], ['a', 'c'], ['b', 'c']].map(([source, target], i) => ({ id: `e${i}`, source, target })),
}) as any;

/** Scripts the agents. A and B meet twice: before editing, and after both have edited. */
function script(edit: Record<string, [string, string]>, onMerge: (r: MockRequest) => MockReply, seen: Record<string, string>) {
  const meet = () => { let n = 0; let go!: () => void; const p = new Promise<void>((r) => (go = r)); return () => (++n >= 2 && go(), p); };
  const [before, after] = [meet(), meet()];
  return async (r: MockRequest): Promise<MockReply> => {
    if (r.system.includes('NEUROSPLOIT_DELIVERY_CHECK')) return '{"delivered": true}';
    if (r.system.includes('NEUROSPLOIT_MERGE')) return onMerge(r);
    const k = r.user.match(/You are step ([ABC])/)?.[1];
    if (!k) return 'ok';
    const turns = r.messages.filter((m) => m.role === 'tool').length;
    if (k === 'C') { if (!turns) return { tool: 'read_file', args: { path: 'f.txt' } }; seen.C = r.lastTool; return 'Read it.'; }
    if (!turns) { await before(); return { tool: 'edit_file', args: { path: 'f.txt', old_string: edit[k][0], new_string: edit[k][1] } }; }
    if (turns === 1) { await after(); return { tool: 'read_file', args: { path: 'f.txt' } }; }
    seen[k] = r.lastTool;
    return `Step ${k} changed f.txt.`;
  };
}
const start = (userId: string, g: any) => startRun({ userId, workflowName: 'w', input: 'x', trigger: 'manual', graph: g, base: { runId: 'base', files: [{ path: 'f.txt', content: BASE }] } } as any);
const file = (id: string) => projectFiles(id).find((f) => f.path === 'f.txt')?.content;

test('two agents edit one file at the same time: neither sees the other, and both changes arrive', { timeout: 40_000 }, async () => {
  const seen: Record<string, string> = {};
  const m = await mockModel('u_wt1', script({ A: ['one', 'ONE'], B: ['seven', 'SEVEN'] }, () => 'no', seen));
  const id = start('u_wt1', graph(m.providerId));
  const st = await finished(id);
  m.close();
  assert.equal(st.status, 'completed', st.error);
  assert.ok(seen.A.includes('ONE') && !seen.A.includes('SEVEN'), seen.A);
  assert.ok(seen.B.includes('SEVEN') && !seen.B.includes('ONE'), seen.B);
  assert.ok(seen.C.includes('ONE') && seen.C.includes('SEVEN'), seen.C);
  assert.equal(file(id), BASE.replace('one', 'ONE').replace('seven', 'SEVEN'));
  assert.ok(st.logs.some((l: any) => /merged with what other steps changed/.test(l.message)));
});

test('the same line changed twice: the agent that finishes second combines both', { timeout: 40_000 }, async () => {
  const seen: Record<string, string> = {};
  const m = await mockModel('u_wt2', script({ A: ['one', 'from A'], B: ['one', 'from B'] }, (r) =>
    r.messages.some((x) => x.role === 'tool') ? 'Kept both.' : { tool: 'write_file', args: { path: 'f.txt', content: BASE.replace('one', 'from A and B') } }, seen));
  const id = start('u_wt2', graph(m.providerId));
  const st = await finished(id);
  m.close();
  assert.equal(st.status, 'completed', st.error);
  assert.equal(file(id), BASE.replace('one', 'from A and B'));
  assert.ok(seen.C.includes('from A and B'));
});

test('a conflict nobody resolves stops the run and says where, with both versions kept', { timeout: 40_000 }, async () => {
  const m = await mockModel('u_wt3', script({ A: ['one', 'from A'], B: ['one', 'from B'] }, () => 'Done.', {}));
  const id = start('u_wt3', graph(m.providerId));
  const st = await finished(id);
  m.close();
  assert.equal(st.status, 'failed');
  const failed = Object.values<any>(st.nodes).find((n) => n.status === 'error');
  assert.match(failed.error, /same lines of f\.txt/);
  assert.equal(st.nodes.c.status, 'skipped');
});

test('stopped after a step finished and before its merge: Resume merges it and redoes nothing', { timeout: 40_000 }, async () => {
  const seen: Record<string, string> = {};
  const m = await mockModel('u_wt4', script({ A: ['one', 'ONE'], B: ['seven', 'SEVEN'] }, () => 'no', seen));
  const id = start('u_wt4', graph(m.providerId));
  await finished(id);
  // Put it back to the moment both were done and only A had been merged.
  const st = JSON.parse(get('SELECT state_json FROM runs WHERE id=?', id)!.state_json);
  Object.assign(st.nodes.a, { files: { 'f.txt': BASE.replace('one', 'ONE') }, mergedAt: 5, merged: [], finishedAt: 4 });
  Object.assign(st.nodes.b, { files: { 'f.txt': BASE.replace('seven', 'SEVEN') }, tree: [], mergedAt: undefined, merged: undefined, finishedAt: 3 });
  Object.assign(st.nodes.c, { status: 'queued', tools: [], output: undefined, text: '', tree: undefined, mergedAt: undefined });
  st.status = 'failed';
  sqlRun("UPDATE runs SET state_json=?, status='failed' WHERE id=?", JSON.stringify(st), id);
  const worked = () => m.requests.filter((r) => /You are step [AB]/.test(r.user) && !r.system.includes('NEUROSPLOIT_DELIVERY_CHECK')).length;
  const before = worked();
  resumeRunById(id, 'u_wt4');
  const end = await finished(id);
  m.close();
  assert.equal(end.status, 'completed', end.error);
  assert.equal(file(id), BASE.replace('one', 'ONE').replace('seven', 'SEVEN'));
  assert.equal(worked(), before, 'A and B did not run again');
});

test('a step that finishes while two others are being combined does not lose their work', { timeout: 40_000 }, async () => {
  // A changes line one. B changes it too, and combining takes a while. D changes the last line and finishes meanwhile.
  let release!: () => void;
  const combining = new Promise<void>((r) => (release = r));
  let edited = 0;
  let all!: () => void;
  const ready = new Promise<void>((r) => (all = r));
  const m = await mockModel('u_wt5', async (r) => {
    if (r.system.includes('NEUROSPLOIT_DELIVERY_CHECK')) return '{"delivered": true}';
    if (r.system.includes('NEUROSPLOIT_MERGE')) {
      if (r.messages.some((x) => x.role === 'tool')) return 'Kept both.';
      await combining;
      return { tool: 'write_file', args: { path: 'f.txt', content: BASE.replace('one', 'A and B') } };
    }
    const k = r.user.match(/You are step ([ABC])/)?.[1];
    if (!k) return 'ok';
    if (!r.messages.some((x) => x.role === 'tool')) return { tool: 'edit_file', args: { path: 'f.txt', old_string: k === 'C' ? 'seven' : 'one', new_string: k === 'C' ? 'SEVEN' : `from ${k}` } };
    if (++edited === 3) all();
    await ready;
    if (k === 'B') await new Promise((s) => setTimeout(s, 250));
    if (k === 'C') { await new Promise((s) => setTimeout(s, 700)); setTimeout(release, 400); }
    return `Step ${k} is done.`;
  });
  const g = graph(m.providerId);
  g.edges = ['a', 'b', 'c'].map((target) => ({ id: `e${target}`, source: 't', target }));
  const id = start('u_wt5', g);
  const st = await finished(id);
  m.close();
  assert.equal(st.status, 'completed', st.error);
  assert.equal(file(id), BASE.replace('one', 'A and B').replace('seven', 'SEVEN'));
});

test('a step on a longer branch builds on what an unconnected step finished before it: that is no conflict', { timeout: 40_000 }, async () => {
  const m = await mockModel('u_wt6', async (r) => {
    if (r.system.includes('NEUROSPLOIT_DELIVERY_CHECK')) return '{"delivered": true}';
    const k = r.user.match(/You are step ([ABC])/)?.[1];
    if (!k) return 'ok';
    if (k === 'B') { await new Promise((s) => setTimeout(s, 800)); return 'Thought about it.'; }
    if (r.messages.some((x) => x.role === 'tool')) return 'Done.';
    return { tool: 'edit_file', args: { path: 'f.txt', old_string: k === 'A' ? 'one' : 'from A', new_string: k === 'A' ? 'from A' : 'from A, then C' } };
  });
  const g = graph(m.providerId);
  g.edges = [['t', 'a'], ['t', 'b'], ['b', 'c']].map(([source, target], i) => ({ id: `e${i}`, source, target }));
  const id = start('u_wt6', g);
  const st = await finished(id);
  m.close();
  assert.equal(st.status, 'completed', st.error);
  assert.equal(file(id), BASE.replace('one', 'from A, then C'));
});

test('a merge that could not be done is done again by Resume, and only the merge', { timeout: 60_000 }, async () => {
  let broken = true;
  const m = await mockModel('u_wt7', script({ A: ['one', 'from A'], B: ['one', 'from B'] }, (r) => {
    if (broken) return 'I did nothing.';
    return r.messages.some((x) => x.role === 'tool') ? 'Kept both.' : { tool: 'write_file', args: { path: 'f.txt', content: BASE.replace('one', 'A and B') } };
  }, {}));
  const worked = () => m.requests.filter((r) => /You are step [AB]/.test(r.user) && !/NEUROSPLOIT_(DELIVERY_CHECK|MERGE)/.test(r.system)).length;
  const byAgent = start('u_wt7', graph(m.providerId));
  assert.equal((await finished(byAgent)).status, 'failed');
  const before = worked();
  broken = false;
  resumeRunById(byAgent, 'u_wt7');
  const st = await finished(byAgent);
  assert.equal(st.status, 'completed', st.error);
  assert.equal(file(byAgent), BASE.replace('one', 'A and B'));
  assert.equal(worked(), before, 'the finished steps did not run again');
  m.close();
});

test('the person corrects the marked file in Code, and Resume accepts it', { timeout: 60_000 }, async () => {
  const m = await mockModel('u_wt8', script({ A: ['one', 'from A'], B: ['one', 'from B'] }, () => 'I did nothing.', {}));
  const id = start('u_wt8', graph(m.providerId));
  assert.equal((await finished(id)).status, 'failed');
  sqlRun('INSERT INTO run_files (run_id,path,content,deleted,updated_at) VALUES (?,?,?,0,0)', id, 'f.txt', BASE.replace('one', 'by hand'));
  resumeRunById(id, 'u_wt8');
  const st = await finished(id);
  m.close();
  assert.equal(st.status, 'completed', st.error);
  assert.equal(file(id), BASE.replace('one', 'by hand'));
});
