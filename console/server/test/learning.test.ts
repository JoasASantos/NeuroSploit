import './helpers.ts';
import assert from 'node:assert/strict';
import { after, test } from 'node:test';
import { finished, lineGraph, mockModel } from './mock-model.ts';

const L = await import('../src/engine/learning.ts');
const T = await import('../src/engine/track-record.ts');
const { startRun } = await import('../src/engine/executor.ts');
const { diffGraphs, hasChanges } = await import('../src/engine/workflow-edit.ts');
const { all, get, parse, run: q } = await import('../src/db.ts');

let deliver = () => true;
let suggest = '{"rules":[]}';
const mock = await mockModel('u_l', (r) => (/NEUROSPLOIT_DELIVERY_CHECK/.test(r.system) ? JSON.stringify(deliver() ? { delivered: true } : { delivered: false, missing: 'the table' }) : /NEUROSPLOIT_LEARN/.test(r.system) ? suggest : /NEUROSPLOIT_REPAIR/.test(r.system) ? 'FIXED: added the table' : 'Work done'), {}, ['m', 'cheap', 'mid']);
after(mock.close);
q("INSERT INTO projects (id,user_id,name,created_at,updated_at) VALUES ('p1','u_l','Shop',0,0)");
q("INSERT INTO workflows (id,user_id,name,description,graph_json,webhook_token,created_at,updated_at) VALUES ('w1','u_l','Reports','','{}','t1',0,0)");
q("INSERT INTO sessions (id,user_id,title,workflow_id,created_at,updated_at) VALUES ('ses1','u_l','S','w1',0,0)");
const start = (steps: any[] = [{}]) => startRun({ userId: 'u_l', graph: lineGraph(mock.providerId, steps), workflowName: 'Reports', workflowId: 'w1', sessionId: 'ses1', input: 'x', trigger: 'manual' });
const later = (ok: () => boolean) => new Promise<void>((res, rej) => { let n = 0; const t = setInterval(() => (ok() ? (clearInterval(t), res()) : ++n > 100 && (clearInterval(t), rej(new Error('timeout')))), 30); });

test('a correction becomes a rule in the right scope, replaces the old one, and is not duplicated', () => {
  const at = { projectId: 'p1', workflowId: 'w1' };
  const a = L.lessonFromPlanner('u_l', { text: 'Always cite sources', scope: 'always' }, at, 'you forgot the sources again')!;
  assert.equal(a.lesson.scope, 'user');
  assert.match(a.lesson.why, /you forgot the sources/);
  assert.equal(L.lessonFromPlanner('u_l', { text: 'always cite SOURCES' }, at, 'x'), null);
  const b = L.lessonFromPlanner('u_l', { text: 'Cite sources only in research', scope: 'always', replaces: a.lesson.id }, at, 'x')!;
  assert.equal(b.replaced!.id, a.lesson.id);
  assert.equal(L.getLesson('u_l', a.lesson.id), null);
  L.addLesson({ userId: 'u_l', scope: 'project', scopeId: 'p1', text: 'Prices in BRL' });
  L.addLesson({ userId: 'u_l', scope: 'workflow', scopeId: 'other', text: 'Not here' });
  L.addLesson({ userId: 'u_l', scope: 'workflow', scopeId: 'w1', text: 'Only a suggestion', status: 'proposed' });
  assert.deepEqual(L.activeLessons('u_l', { projectId: 'p1', workflowId: 'w1' }).map((l) => l.text), ['Prices in BRL', 'Cite sources only in research']);
  assert.equal(L.lessonFromPlanner('u_l', { text: 'P', scope: 'project' }, {}, 'x')!.lesson.scope, 'user', 'no project here');
  assert.equal(L.lessonFromPlanner('u_l', { text: '  ' }, at, 'x'), null);
  assert.equal(L.activeLessons('someone_else', { projectId: 'p1' }).length, 0);
});

test('agents get the rules; a smooth run suggests nothing; a troubled one suggests, and waits for a yes', { timeout: 40_000 }, async () => {
  mock.requests.length = 0;
  await finished(start());
  assert.ok(mock.requests.some((r) => /RULES THE PERSON SET[\s\S]*Cite sources only in research/.test(r.system)));
  assert.ok(!mock.requests.some((r) => /NEUROSPLOIT_LEARN/.test(r.system)));
  let checks = 0;
  deliver = () => ++checks > 2;
  suggest = '{"rules":[{"text":"Build the table before the summary","why":"the table was missing"},{"text":""}]}';
  await finished(start());
  await later(() => L.listLessons('u_l').some((l) => /Build the table/.test(l.text)));
  const l = L.listLessons('u_l').find((x) => /Build the table/.test(x.text))!;
  assert.equal(l.status, 'proposed');
  assert.ok(!L.activeLessons('u_l', { workflowId: 'w1' }).some((x) => x.id === l.id));
  const msg = all("SELECT meta_json FROM messages WHERE session_id='ses1'").map((m) => parse<any>(m.meta_json, {}).lessons).find(Boolean);
  assert.deepEqual(msg, [l.id]);
  L.updateLesson('u_l', l.id, { status: 'active' });
  assert.ok(L.activeLessons('u_l', { workflowId: 'w1' }).some((x) => x.id === l.id));
  deliver = () => true;
});

const seed = (kind: string, model: string, n: number, ok: number, cost: number, ms = 60_000, extra: any = {}) => {
  for (let i = 0; i < n; i++) q('INSERT INTO step_results (run_id,node_id,user_id,workflow_id,kind,provider_id,model,ok,cost,tokens,ms,created_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)', `r_${kind}_${model}_${i}_${extra.node || ''}`, extra.node || 'n', extra.user || 'u_rt', extra.wf || null, kind, extra.p || 'prv_u_rt', model, i < ok ? 1 : 0, cost, 100, ms, i);
};
const router = await mockModel('u_rt', (r) => (/NEUROSPLOIT_DELIVERY_CHECK/.test(r.system) ? JSON.stringify(r.user.includes('BAD') ? { delivered: false, missing: 'x' } : { delivered: true }) : r.model === 'cheap' && bad ? 'BAD' : `by ${r.model}`), { fallbackModels: [{ providerId: 'prv_u_rt', model: 'cheap' }, { providerId: 'prv_u_rt', model: 'mid' }] }, ['m', 'cheap', 'mid']);
let bad = false;
after(router.close);
const node = (d: any = {}): any => ({ id: 'n', type: 'agent', position: { x: 0, y: 0 }, data: { label: 'Write', providerId: 'prv_u_rt', model: 'm', ...d } });

test('steps are recorded by kind, with whether they were right the first time', () => {
  const kinds = ([['code', { outputFormat: 'code' }], ['page', { outputFormat: 'html' }], ['media', { tools: ['run_media_pipeline'] }], ['research', { tools: ['web_fetch'] }], ['review', { label: 'QA final', outputFormat: 'code' }], ['data', { outputFormat: 'json' }], ['writing', {}]] as const);
  for (const [k, d] of kinds) assert.equal(T.stepKind(node(d)), k);
  const rec = all("SELECT node_id, ok FROM step_results WHERE user_id='u_l' ORDER BY created_at").map((r) => r.ok);
  assert.deepEqual(rec, [1, 0], 'the repaired step does not count as right');
});

test('the router needs evidence, picks the cheapest that works, and skips unreliable models', () => {
  assert.equal(T.chooseModel('u_rt', node()), null, 'no record yet');
  seed('writing', 'm', 5, 5, 0.5);
  seed('writing', 'cheap', 8, 2, 0.01);
  seed('writing', 'mid', 7, 7, 0.1);
  const c = T.chooseModel('u_rt', node())!;
  assert.equal(c.ref.model, 'mid');
  assert.match(c.why, /7 of 7/);
  assert.equal(T.chooseModel('u_rt', node({ model: 'mid' })), null, 'already the best');
  assert.equal(T.chooseModel('u_rt', node({ outputFormat: 'code' })), null, 'each kind has its own record');
  assert.match(T.recordForPlanner('u_rt'), /writing: prv_u_rt::mid — right the first time 100% of 7/);
});

test('automatic choice is off by default, respects a model picked by hand, and goes back when the choice fails', { timeout: 40_000 }, async () => {
  const run = (d: any = {}) => startRun({ userId: 'u_rt', graph: lineGraph(router.providerId, [d]), workflowName: 'x', input: '', trigger: 'manual' });
  assert.equal((await finished(run())).nodes.s1.output, 'by m');
  router.set({ autoRoute: true });
  assert.equal((await finished(run())).nodes.s1.output, 'by mid');
  assert.equal((await finished(run({ modelLocked: true }))).nodes.s1.output, 'by m');
  q("DELETE FROM step_results WHERE user_id='u_rt'");
  seed('writing', 'cheap', 5, 5, 0.001);
  bad = true;
  const id = run();
  const st = await finished(id);
  assert.equal(st.status, 'completed', st.error);
  assert.equal(st.nodes.s1.output, 'by m');
  assert.ok(st.logs.some((l: any) => /going back to the planned model, m/.test(l.message)));
  // What the run used does not look like an edit of the workflow.
  const used = parse<any>(get('SELECT graph_json FROM runs WHERE id=?', id)!.graph_json, {});
  assert.equal(hasChanges(diffGraphs(lineGraph(router.providerId, [{}]), used)), false);
  router.set();
});

test('estimates: from the workflow\'s own runs, from similar steps, or none; parallel steps count once in time', () => {
  const g = lineGraph('prv_u_rt', [{ id: 'a' }, { id: 'b' }]);
  g.edges = [{ id: '1', source: 't', target: 'a' }, { id: '2', source: 't', target: 'b' }];
  assert.equal(T.estimateRun('nobody', g), null);
  for (const n of ['a', 'b']) seed('writing', 'm', 5, 5, 1, 120_000, { node: n, wf: 'we', user: 'u_l', p: 'prv_u_l' });
  const own = T.estimateRun('u_l', g, 'we')!;
  assert.equal(own.basis, 'runs');
  assert.deepEqual(own.usd, [2, 2]);
  assert.deepEqual(own.minutes, [2, 2]);
  g.edges[1].source = 'a';
  assert.deepEqual(T.estimateRun('u_l', g, 'we')!.minutes, [4, 4]);
  assert.equal(T.estimateRun('u_l', g, 'unknown')!.basis, 'steps');
});

test('with a thousand rules, the ones no agent reads are pointed out', () => {
  for (let i = 0; i < 1000; i++) L.addLesson({ userId: 'u_l', scope: 'user', text: `Rule number ${i} about how to do the work` });
  L.addLesson({ userId: 'u_l', scope: 'workflow', scopeId: 'w1', text: 'The workflow comes first' });
  const list = L.listLessons('u_l');
  const out = L.leftOut('u_l', list);
  const read = L.lessonBlock(L.activeLessons('u_l', {})).split('\n').map((x) => x.slice(2));
  assert.ok(read.length > 0 && read.length <= 60);
  for (const l of list.filter((x) => x.scope === 'user')) assert.equal(out.has(l.id), !read.includes(l.text), l.text);
  assert.ok(!out.has(list.find((l) => l.text === 'The workflow comes first')!.id));
  assert.ok(!list.some((l) => l.status === 'proposed' && out.has(l.id)));
});
