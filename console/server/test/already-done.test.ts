import './helpers.ts';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { test } from 'node:test';
import { lineGraph, mockModel, finished } from './mock-model.ts';
import { get, run as q } from '../src/db.ts';
import { artifactsOfRun, chatFilesSummary, registerArtifact } from '../src/engine/artifacts.ts';
import { acceptSteps, deliveryCheck, resumeRunById, setRunNodeModel, startFollowUpRun, startRun } from '../src/engine/executor.ts';
import { commitRun, workspaceFiles } from '../src/engine/project.ts';
import { dockerStatus } from '../src/engine/sandbox.ts';
import { extractFiles, runFiles } from '../src/engine/reducer.ts';
import { layoutGraph, overlaps, untangle } from '../src/engine/layout.ts';
import { applyEdit, diffGraphs, followUpState, redoSet } from '../src/engine/workflow-edit.ts';


test('work the person calls done is not made again, nor what only fed it; new steps use it', async (t) => {
  let block = true;
  const m = await mockModel('u_done', (r) => {
    if (r.system.includes('NEUROSPLOIT_DELIVERY_CHECK')) return JSON.stringify({ delivered: !block || !/Render the parts/.test(r.user), missing: 'x' });
    if (block && !/^(?![\s\S]*Render the parts)[\s\S]*Write the script/.test(r.user)) throw new Error('boom');
    return /Make thumbnails/.test(r.user) ? 'THUMBS' : /Edit the video/.test(r.user) ? 'EDITED' : 'OTHER';
  });
  t.after(m.close);
  q("INSERT INTO sessions (id,user_id,title,created_at,updated_at) VALUES ('s_done','u_done','x',0,0)");
  const g = lineGraph(m.providerId, [{ id: 'script', instruction: 'Write the script' }, { id: 'parts', instruction: 'Render the parts' }, { id: 'edit', instruction: 'Edit the video' }]);
  const first = startRun({ userId: 'u_done', sessionId: 's_done', graph: g, workflowName: 'v', input: 'x', trigger: 'chat' });
  assert.equal((await finished(first)).status, 'failed');
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'done-'));
  const file = path.join(dir, 'final.mp4');
  fs.writeFileSync(file, 'video');
  registerArtifact({ userId: 'u_done', runId: first, file, name: 'ep/final.mp4' });

  const next = applyEdit(g, { done: ['edit'], add: [{ id: 'th', type: 'agent', label: 'Thumbs', instruction: 'Make thumbnails', after: ['edit'] }] }, 'u_done', [{ providerId: m.providerId, model: 'm' }]);
  const seen = m.requests.length;
  block = false;
  acceptSteps(first, ['edit']);
  const f = startFollowUpRun({ prevRunId: first, userId: 'u_done', graph: next, workflowName: 'v' })!;
  const st = await finished(f.runId);
  assert.equal(st.status, 'completed', st.error);
  const asked = m.requests.slice(seen).filter((r) => !r.system.includes('NEUROSPLOIT_DELIVERY_CHECK')).map((r) => r.user).join('\n');
  assert.doesNotMatch(asked, /Edit the video|Render the parts|Write the script/);
  assert.match(asked, /ep\/final\.mp4/, 'the next step is told which file is there');
  assert.equal(f.redo, 1);
  // The follow-up shows the earlier run's files, and its own follow-ups do not inherit the mark.
  assert.deepEqual(artifactsOfRun('u_done', f.runId).map((a) => a.name), ['ep/final.mp4']);
  assert.equal(JSON.parse(get('SELECT options_json FROM runs WHERE id=?', f.runId)!.options_json).accepted, undefined);
  assert.match(chatFilesSummary('u_done', 's_done'), /ep\/final\.mp4/);
  fs.rmSync(file);
  assert.equal(chatFilesSummary('u_done', 's_done'), '');
});

test('unfinished steps still run when something else needs them or they were changed', () => {
  const g = lineGraph('p', [{ id: 'a' }, { id: 'b' }, { id: 'c' }]);
  g.edges.push({ id: 'x', source: 'a', target: 'd' });
  g.nodes.push({ id: 'd', type: 'agent', position: { x: 0, y: 0 }, data: { instruction: 'needs a' } });
  const state: any = { id: 'r', nodes: {}, logs: [], usage: { input: 0, output: 0 } };
  const s = followUpState(g, state, g, 'r2', new Map([['c', 'made']])).state;
  assert.equal(s.nodes.c.status, 'done');
  assert.equal(s.nodes.b.status, 'done', 'b only fed c');
  assert.equal(s.nodes.a.status, 'error', 'd needs a');
  const changed = applyEdit(g, { change: [{ id: 'b', set: { instruction: 'new' } }] }, 'u_none');
  assert.equal(followUpState(g, state, changed, 'r3', new Map([['c', 'made']])).state.nodes.b.status, 'error');
});

test('a model picked for one run does not make a finished step count as changed', async (t) => {
  const m = await mockModel('u_pick', (r) => { if (!r.system.includes('NEUROSPLOIT_DELIVERY_CHECK')) throw new Error('down'); return '{"delivered": false, "missing": "x"}'; }, {}, ['m', 'other']);
  t.after(m.close);
  const g = lineGraph(m.providerId, [{ id: 's1' }]);
  const id = startRun({ userId: 'u_pick', graph: structuredClone(g), workflowName: 'v', input: 'x', trigger: 'manual' });
  await finished(id);
  setRunNodeModel(id, 'u_pick', 's1', { providerId: m.providerId, model: 'other' });
  const ran = JSON.parse(get('SELECT graph_json FROM runs WHERE id=?', id)!.graph_json);
  assert.equal(ran.nodes[1].data.model, 'other');
  assert.deepEqual([...redoSet(ran, g)], []);
  // Asking for another model in the workflow is still a change.
  const other = structuredClone(g);
  other.nodes[1].data.model = 'other';
  assert.equal(diffGraphs(ran, other).changed.length, 1);
});

test('the delivery check knows the files that are there and accepts reused work', async (t) => {
  const m = await mockModel('u_chk', () => '{"delivered": true}');
  t.after(m.close);
  q("INSERT INTO sessions (id,user_id,title,created_at,updated_at) VALUES ('s_chk','u_chk','x',0,0)");
  q("INSERT INTO runs (id,user_id,session_id,workflow_name,trigger,status,input,graph_json,state_json,started_at) VALUES ('r_chk','u_chk','s_chk','v','chat','failed','','{}','{}',0)");
  const file = path.join(fs.mkdtempSync(path.join(os.tmpdir(), 'chk-')), 'report.pdf');
  fs.writeFileSync(file, 'pdf');
  registerArtifact({ userId: 'u_chk', runId: 'r_chk', file, name: 'out/report.pdf' });
  const n: any = { id: 'a', type: 'agent', data: { instruction: 'Make the report' } };
  const ctx: any = { userId: 'u_chk', runId: 'r_chk', sessionId: 's_chk', signal: new AbortController().signal, emit() {}, log() {}, incoming: new Map(), nodes: new Map(), graph: { nodes: [n], edges: [] }, input: '', lr: { state: { nodes: { a: { status: 'done', output: 'Reused out/report.pdf', tools: [], files: [] } } } } };
  assert.equal(await deliveryCheck(ctx, n), null);
  assert.match(m.requests[0].user, /out\/report\.pdf/);
  assert.match(m.requests[0].system, /reusing it is delivered/);
});

test('steps added in the chat never land on top of others', () => {
  const g = layoutGraph(lineGraph('p', [{ id: 'edit' }, { id: 'qa' }, { id: 'out', type: 'output' }]));
  const next = applyEdit(g, { add: [{ id: 'th', type: 'agent', label: 'Thumbs', after: ['edit'] }, { id: 'pub', type: 'agent', label: 'Publish', after: ['th', 'qa'] }], change: [{ id: 'out', set: { after: ['qa', 'pub'] } }] }, 'u_none');
  assert.equal(overlaps(next), false);
  const x = (id: string) => next.nodes.find((n) => n.id === id)!.position.x;
  for (const e of next.edges) assert.ok(x(e.target) > x(e.source));
  // A saved workflow that already has the problem is laid out when shown; a clear one stays as arranged.
  const bad = structuredClone(g);
  bad.nodes[2].position = { x: bad.nodes[1].position.x + 80, y: bad.nodes[1].position.y + 140 };
  assert.equal(overlaps(bad), true);
  assert.equal(overlaps(untangle(bad)), false);
  assert.equal(untangle(g), g);
});

test('Resume gives the step what it had written, and files it does not rewrite stay in the result', async (t) => {
  let round = 0;
  const m = await mockModel('u_draft', (r) => {
    if (r.system.includes('NEUROSPLOIT_DELIVERY_CHECK')) return round ? '{"delivered": true}' : '{"delivered": false, "missing": "a test"}';
    return round ? '```c app/main.c\nint main(){return 2;}\n```' : 'Notes\n```c app/main.c\nint main(){return 1;}\n```\n```make app/Makefile\nall:\n\tcc main.c\n```';
  });
  t.after(m.close);
  const g = lineGraph(m.providerId, [{ id: 'dev', outputFormat: 'code' }]);
  const id = startRun({ userId: 'u_draft', graph: g, workflowName: 'v', input: 'x', trigger: 'manual' });
  assert.equal((await finished(id)).status, 'failed');
  const check = m.requests.find((r) => r.system.includes('NEUROSPLOIT_DELIVERY_CHECK'))!;
  assert.match(check.user, /app\/Makefile \(/, 'the check sees files written in the answer');
  // Said only where it is true: with Docker running, a step that writes code can build it.
  assert.equal(/no tools to run programs/.test(check.user), !(await dockerStatus()).ok);
  round = 1;
  const seen = m.requests.length;
  resumeRunById(id, 'u_draft');
  const st = await finished(id);
  assert.equal(st.status, 'completed', st.error);
  assert.match(m.requests[seen].user, /Your earlier attempt[\s\S]*return 1;/);
  const files = Object.fromEntries(runFiles(st, [{ id: 'dev', outputFormat: 'code' }]).map((f) => [f.path, f.content]));
  assert.match(files['app/main.c'], /return 2/);
  assert.match(files['app/Makefile'], /cc main\.c/);
});

test('a follow-up does not ask for a checks step that only an older run had', async (t) => {
  const m = await mockModel('u_ck', () => '{"delivered": true}');
  t.after(m.close);
  const g = lineGraph(m.providerId, [{ id: 'a' }]);
  const first = startRun({ userId: 'u_ck', graph: structuredClone(g), workflowName: 'v', input: 'x', trigger: 'chat' });
  await finished(first);
  q("UPDATE runs SET options_json=json_set(options_json,'$.checkId','check_gone') WHERE id=?", first);
  const next = applyEdit(g, { add: [{ id: 'b', type: 'agent', label: 'B', instruction: 'More', after: ['a'] }] }, 'u_ck', [{ providerId: m.providerId, model: 'm' }]);
  const st = await finished(startFollowUpRun({ prevRunId: first, userId: 'u_ck', graph: next, workflowName: 'v' })!.runId);
  assert.equal(st.status, 'completed', st.error);
});

test('files known by their name alone, dotfiles and route files are recognised in an answer', () => {
  const f = (t: string) => extractFiles(t, { namedOnly: true }).map((x) => x.path);
  const block = (info: string, before = '') => `${before}\n\`\`\`${info}\nx\n\`\`\`\n`;
  for (const p of ['app/Makefile', 'Makefile', 'docker/Dockerfile', '.gitignore', 'web/.env.example', 'LICENSE', 'app/[id]/page.tsx', 'src/routes/+page.svelte', 'src/a.ts'])
    assert.deepEqual(f(block(`text ${p}`)), [p]);
  assert.deepEqual(f(block('make', '### `app/Makefile`')), ['app/Makefile']);
  assert.deepEqual(f(block('make', '**Makefile**')), ['Makefile']);
  assert.deepEqual(f(block('bash', 'Follow the README and run:')), []);
});

test('a follow-up of a checked run gets its own checks step and ends', async (t) => {
  const m = await mockModel('u_ck2', () => '{"delivered": true}');
  t.after(m.close);
  const g = lineGraph(m.providerId, [{ id: 'a' }]);
  const first = startRun({ userId: 'u_ck2', graph: structuredClone(g), workflowName: 'v', input: 'x', trigger: 'chat', verify: true });
  const one = await finished(first);
  assert.equal(one.status, 'completed', one.error);
  const next = applyEdit(g, { add: [{ id: 'b', type: 'agent', label: 'B', instruction: 'More', after: ['a'] }] }, 'u_ck2', [{ providerId: m.providerId, model: 'm' }]);
  const st = await finished(startFollowUpRun({ prevRunId: first, userId: 'u_ck2', graph: next, workflowName: 'v' })!.runId);
  assert.equal(st.status, 'completed', st.error);
  assert.equal(Object.keys(st.nodes).filter((k) => k.startsWith('check_')).length, 1);
});

test('a run that writes code from nothing gets file tools, keeps the files, and is told when it cannot build', async (t) => {
  let n = 0;
  const m = await mockModel('u_new', (r) => {
    if (r.system.includes('NEUROSPLOIT_DELIVERY_CHECK')) return '{"delivered": true}';
    n++;
    return 'Done.';
  });
  t.after(m.close);
  const g = lineGraph(m.providerId, [{ id: 'dev', outputFormat: 'code' }, { id: 'review', outputFormat: 'markdown' }]);
  const st = await finished(startRun({ userId: 'u_new', graph: g, workflowName: 'v', input: 'x', trigger: 'manual' }));
  assert.equal(st.status, 'completed', st.error);
  const [dev, , review] = m.requests;
  assert.match(dev.system, /You are creating a project/);
  assert.doesNotMatch(dev.system, /Patch mode/);
  assert.match(JSON.stringify(m.requests.map((r) => r.system)), /You are creating a project/);
  assert.ok(review);
});

test('a chat never conflicts with files its own earlier runs published, and an unnamed page never replaces a project file', () => {
  q("INSERT OR IGNORE INTO users(id,email,name,password_hash,created_at) VALUES('u_pub','pub@test','t','x',0)");
  q("INSERT INTO projects(id,user_id,name,created_at,updated_at) VALUES('p_pub','u_pub','p',0,0)");
  for (const s of ['s_pub', 's_other']) q("INSERT INTO sessions(id,user_id,title,created_at,updated_at,project_id) VALUES(?,'u_pub','c',0,0,'p_pub')", s);
  const g = JSON.stringify({ nodes: [{ id: 'a', type: 'agent', data: { outputFormat: 'html' } }], edges: [] });
  const add = (id: string, session: string, node: any, opts = {}) => q("INSERT INTO runs(id,user_id,session_id,workflow_name,trigger,status,graph_json,state_json,started_at,options_json) VALUES(?,'u_pub',?,'w','chat','completed',?,?,0,?)", id, session, g, JSON.stringify({ nodes: { a: node } }), JSON.stringify(opts));
  const content = (p: string) => workspaceFiles('p_pub').find((f) => f.path === p)?.content;
  add('pub1', 's_pub', { files: { 'x.ts': '1' }, html: '<p>one</p>' });
  assert.equal(commitRun('pub1').length, 2);
  add('pub2', 's_pub', { files: { 'x.ts': '2' }, html: '<p>two</p>' }, { followUpOf: 'pub1' });
  commitRun('pub2');
  assert.equal(content('x.ts'), '2');
  assert.equal(content('index.html'), '<p>two</p>');
  // Another chat of the project: its unnamed page is left out, a file it names still conflicts.
  add('pub3', 's_other', { files: { 'y.ts': 'y' }, html: '<p>other</p>' });
  commitRun('pub3');
  assert.equal(content('index.html'), '<p>two</p>');
  assert.equal(content('y.ts'), 'y');
  add('pub4', 's_other', { files: { 'x.ts': 'other' } });
  assert.throws(() => commitRun('pub4'), /conflict/i);
  assert.equal(content('x.ts'), '2');
});
