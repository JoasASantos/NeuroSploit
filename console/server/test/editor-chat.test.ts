import './helpers.ts';
import assert from 'node:assert/strict';
import { after, beforeEach, test } from 'node:test';
import { mockModel } from './mock-model.ts';

const C = await import('../src/engine/editor-chat.ts');
const { restoreVersion } = await import('../src/engine/workflow-edit.ts');
const { all, get, parse, run: q } = await import('../src/db.ts');

let answer: (r: any) => any = () => ({});
const mock = await mockModel('u_ec', async (r) => { const a = await answer(r); return typeof a === 'string' ? a : JSON.stringify(a); }, {});
after(mock.close);
const ref = { providerId: mock.providerId, model: 'm' };
const trigger = { id: 't', type: 'trigger', position: { x: 0, y: 0 }, data: { mode: 'manual' } };
beforeEach(() => {
  mock.requests.length = 0;
  q("DELETE FROM workflows WHERE user_id='u_ec'");
  q("INSERT INTO workflows (id,user_id,name,description,graph_json,webhook_token,created_at,updated_at) VALUES ('we','u_ec','test','',?,'te',0,0)", JSON.stringify({ nodes: [trigger], edges: [] }));
});
const graph = () => parse<any>(get("SELECT graph_json FROM workflows WHERE id='we'")!.graph_json, null);
const send = (content: string) => C.sendToEditorChat({ userId: 'u_ec', workflowId: 'we', content, ref }).done;
const plan = (extra: any = {}) => ({ reply: 'Here it is.', workflow: { name: 'Other name', description: 'Reports', input: 'Acme', steps: [{ id: 't', type: 'trigger', ...extra }, { id: 'a', type: 'agent', label: 'Research', instruction: 'Research it', after: ['t'] }, { id: 'o', type: 'output', after: ['a'] }], deliverables: [] } });
const last = () => C.editorChat('we').messages.at(-1)!;

test('messages build the workflow, then change only what was asked, and each change can be undone', async () => {
  answer = () => plan();
  await send('Research a company');
  assert.deepEqual(graph().nodes.map((n: any) => n.type).sort(), ['agent', 'output', 'trigger']);
  assert.equal(get("SELECT name FROM workflows WHERE id='we'")!.name, 'test', 'the name the person gave stays');
  assert.equal(graph().nodes.find((n: any) => n.type === 'trigger').data.input, 'Acme');
  assert.equal(all("SELECT id FROM runs WHERE user_id='u_ec'").length, 0, 'nothing runs');

  const first = graph();
  const agent = first.nodes.find((n: any) => n.type === 'agent');
  answer = () => ({ reply: 'Shorter now.', edit: { change: [{ id: agent.id, set: { instruction: 'Research it in five lines' } }] } });
  await send('Make it shorter');
  assert.equal(graph().nodes.find((n: any) => n.id === agent.id).data.instruction, 'Research it in five lines');
  assert.deepEqual(last().meta.changes.changed.map((c: any) => c.id), [agent.id]);
  assert.match(JSON.stringify(mock.requests.at(-1)), /Research a company/, 'it knows what was said before');

  restoreVersion('u_ec', 'we', last().meta.versionId);
  assert.deepEqual(graph(), first);
});

test('a question, a failure and a stop leave the workflow as it was', async () => {
  const before = JSON.stringify(graph());
  answer = () => ({ reply: 'It starts by hand.', workflow: null });
  await send('How does it start?');
  assert.equal(last().content, 'It starts by hand.');
  assert.equal(last().meta.versionId, undefined);
  answer = () => 'not json';
  await send('Do it');
  assert.equal(last().meta.error, true);
  let release = () => {};
  answer = () => new Promise((r) => (release = () => r(plan())));
  const slow = send('Build it');
  assert.equal(C.editorChat('we').busy, true);
  assert.throws(() => C.sendToEditorChat({ userId: 'u_ec', workflowId: 'we', content: 'Again', ref }), /still being worked on/);
  C.stopEditorChat('we');
  release();
  await slow;
  assert.match(last().content, /Stopped/);
  assert.equal(JSON.stringify(graph()), before);
  assert.equal(C.editorChat('we').busy, false);
});

test('a schedule asked for in the editor is set but stays off', async () => {
  answer = () => plan({ mode: 'schedule', schedule: { kind: 'daily', time: '08:00' } });
  await send('Every day at 8');
  const t = graph().nodes.find((n: any) => n.type === 'trigger');
  assert.equal(t.data.mode, 'schedule');
  assert.equal(t.data.enabled, false);
  assert.equal(last().meta.scheduleOff, true);
});
