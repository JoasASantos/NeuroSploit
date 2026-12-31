import './helpers.ts';
import assert from 'node:assert/strict';
import http from 'node:http';
import { after, test } from 'node:test';
import { finished, lineGraph, mockModel } from './mock-model.ts';

const { ALWAYS, browserQuestion, classifyAction, classifyBrowser, listActions, redact } = await import('../src/engine/actions.ts');
const { decideApproval, getLiveRun, startRun } = await import('../src/engine/executor.ts');
const { run: q } = await import('../src/db.ts');

const hits: string[] = [];
const target = http.createServer((req, res) => (hits.push(req.method!), res.end('{"ok":true}')));
await new Promise<void>((r) => target.listen(0, '127.0.0.1', () => r()));
const url = `http://127.0.0.1:${(target.address() as any).port}/x`;
const mock = await mockModel('u_act', (r) => (/NEUROSPLOIT_DELIVERY_CHECK/.test(r.system) ? '{"delivered":true}' : r.lastTool ? `Result: ${r.lastTool.slice(0, 300)}` : { tool: 'http_request', args: { url, method: 'DELETE', headers: { Authorization: 'Bearer abc' } } }), { allowPrivateNetwork: true });
after(() => (mock.close(), target.close()));

const start = (extra: any = {}, workflowId?: string) => {
  hits.length = 0;
  return startRun({ userId: 'u_act', graph: lineGraph(mock.providerId, [{ tools: ['http_request'] }], extra), workflowName: 'w', input: '', trigger: 'manual', workflowId });
};
const waiting = async (id: string) => {
  for (let i = 0; i < 200; i++) {
    const n = getLiveRun(id)?.state.nodes.s1;
    if (n?.status === 'waiting') return n;
    await new Promise((r) => setTimeout(r, 25));
  }
  throw new Error('it never asked');
};
const records = (id: string) => listActions('u_act', { runId: id }).map((a) => [a.kind, a.decision, a.outcome]);

test('calls are classified by what they do', () => {
  const mcp = (tool: string, readOnly?: boolean) => classifyAction(`mcp__x__${tool}`, {}, { def: { name: tool }, server: { name: 'X', tool, readOnly } });
  for (const t of ['list_orders', 'get_payment', 'searchMessages', 'read_email', 'get_deleted_items']) assert.equal(mcp(t), 'read', t);
  for (const t of ['send_email', 'createComment', 'slack_post_message', 'merge_pull_request']) assert.equal(mcp(t), 'send', t);
  for (const t of ['delete_page', 'removeMember', 'fetch_and_delete']) assert.equal(mcp(t, true), 'delete', t);
  assert.equal(mcp('create_refund'), 'pay');
  assert.equal(mcp('create_issue'), 'change');
  assert.equal(mcp('issue_details', true), 'read');
  assert.equal(classifyAction('http_request', { url: 'https://a.com' }), 'read');
  assert.equal(classifyAction('http_request', { url: 'https://a.com', method: 'post' }), 'send');
  assert.equal(classifyAction('http_request', { url: 'http://localhost:3000/api', method: 'POST' }), 'change');
  assert.equal(classifyAction('http_request', { url: 'https://localhost.evil.com', method: 'POST' }), 'send');
  assert.equal(classifyAction('run_command', { command: 'rm -rf /' }), 'read', 'the sandbox container touches nothing');
  assert.equal(classifyAction('run_command', { command: 'rm -rf build' }, undefined, true), 'delete');
  assert.equal(classifyAction('web_fetch', {}), 'read');
});

test('secrets are not shown or stored', () => {
  const t = JSON.stringify(redact({ headers: { Authorization: 'Bearer x', a: 1 }, api_key: 'k', nested: { password: 'p' }, body: 'z'.repeat(2000) }));
  assert.doesNotMatch(t, /Bearer|"k"|"p"/);
  assert.match(t, /2000 characters/);
});

test('ask first: it waits, shows what will happen, runs only after a yes, and is recorded', { timeout: 30_000 }, async () => {
  const id = start();
  const n = await waiting(id);
  assert.match(n.question!, /wants to delete something[\s\S]*DELETE/);
  assert.doesNotMatch(n.question!, /abc/);
  assert.deepEqual(hits, []);
  decideApproval(id, 's1', true);
  const st = await finished(id);
  assert.equal(st.status, 'completed', st.error);
  assert.deepEqual(hits, ['DELETE']);
  assert.deepEqual(records(id), [['delete', 'approved', 'done']]);
});

test('declined, or answered with other instructions: it does not run and the agent is told', { timeout: 30_000 }, async () => {
  for (const [ok, reply, told] of [[false, undefined, /declined this action/], [true, 'delete the other one', /They said: \\"delete the other one|They said: "delete the other one/]] as const) {
    const id = start();
    await waiting(id);
    mock.requests.length = 0;
    decideApproval(id, 's1', ok, reply);
    await finished(id);
    assert.deepEqual(hits, []);
    assert.match(mock.requests.map((r) => r.lastTool).join('\n'), told);
    assert.deepEqual(records(id), [['delete', 'declined', 'not_run']]);
  }
});

test('"always allow" is kept on the workflow; "block" always holds', { timeout: 30_000 }, async () => {
  q("INSERT INTO workflows (id,user_id,name,description,graph_json,webhook_token,created_at,updated_at) VALUES ('wf_a','u_act','W','',?,'t',0,0)", JSON.stringify(lineGraph(mock.providerId, [{ tools: ['http_request'] }])));
  const id = start({}, 'wf_a');
  await waiting(id);
  decideApproval(id, 's1', true, ALWAYS);
  await finished(id);
  assert.deepEqual(hits, ['DELETE']);
  const { get, parse } = await import('../src/db.ts');
  const saved = parse<any>(get("SELECT graph_json FROM workflows WHERE id='wf_a'")!.graph_json, {}).nodes[0].data.allowActions;
  assert.deepEqual(saved, ['http_request:delete']);
  const second = start({ allowActions: saved }, 'wf_a');
  await finished(second);
  assert.deepEqual(records(second), [['delete', 'allowed', 'done']]);

  // Auto mode respects both rules too: allowed goes through, blocked does not.
  q("UPDATE workflows SET mode='auto' WHERE id='wf_a'");
  const auto = start({ allowActions: saved }, 'wf_a');
  await finished(auto);
  assert.deepEqual(records(auto), [['delete', 'allowed', 'done']]);

  mock.set({ actionPolicy: { delete: 'block' } });
  const blocked = start({ allowActions: saved }, 'wf_a');
  await finished(blocked);
  mock.set();
  assert.deepEqual(hits, []);
  assert.deepEqual(records(blocked), [['delete', 'blocked', 'not_run']]);
});

test('auto mode never answers for what cannot be taken back', { timeout: 30_000 }, async () => {
  const { approvePendingInSession } = await import('../src/engine/executor.ts');
  q("INSERT INTO sessions (id,user_id,title,created_at,updated_at,mode) VALUES ('s_auto','u_act','t',0,0,'auto')");
  const go = (graph = lineGraph(mock.providerId, [{ tools: ['http_request'] }])) => (hits.length = 0, startRun({ userId: 'u_act', sessionId: 's_auto', graph, workflowName: 'w', input: '', trigger: 'chat' }));
  const id = go();
  await waiting(id);
  // Turning auto mode on (again) while it waits does not let it through either.
  assert.deepEqual(approvePendingInSession('s_auto', 'u_act'), { approved: 0, stillAsking: 1 });
  assert.equal(getLiveRun(id)!.state.nodes.s1.status, 'waiting');
  assert.deepEqual(hits, []);
  assert.ok(getLiveRun(id)!.state.logs.some((l) => /cannot be taken back/.test(l.message)));
  decideApproval(id, 's1', true);
  await finished(id);
  assert.deepEqual(hits, ['DELETE']);
  assert.deepEqual(records(id), [['delete', 'approved', 'done']]);

  // The person's own rule in Settings lets it through.
  mock.set({ actionPolicy: { delete: 'allow' } });
  const allowed = go();
  await finished(allowed);
  assert.deepEqual(records(allowed), [['delete', 'allowed', 'done']]);

  // A tool step (no agent) follows the same rule.
  mock.set({ allowPrivateNetwork: true });
  const g = lineGraph(mock.providerId, [{}]);
  Object.assign(g.nodes.find((n) => n.id === 's1')!, { type: 'tool', data: { label: 's1', tool: 'http_request', params: { url, method: 'DELETE' } } });
  const direct = go(g);
  await waiting(direct);
  assert.deepEqual(hits, []);
  decideApproval(direct, 's1', false);
  // A no ends the step: no repair agent, no second question.
  const no = await finished(direct);
  assert.equal(no.status, 'failed');
  assert.match(no.nodes.s1.error, /not allowed/);
  assert.deepEqual(records(direct), [['delete', 'declined', 'not_run']]);
  assert.deepEqual(hits, []);

  // What can be changed back still goes on by itself, even when set to ask.
  mock.set({ actionPolicy: { change: 'ask' } });
  const change = lineGraph(mock.providerId, [{}]);
  Object.assign(change.nodes.find((n) => n.id === 's1')!, { type: 'tool', data: { label: 's1', tool: 'http_request', params: { url, method: 'POST' } } });
  const edit = go(change);
  await finished(edit);
  mock.set();
  assert.deepEqual(hits, ['POST']);
  assert.deepEqual(records(edit), [['change', 'auto', 'done']]);
});

test('an agent that repeats a declined action is refused without asking again', { timeout: 30_000 }, async () => {
  let calls = 0;
  const again = await mockModel('u_again', (r) => (/NEUROSPLOIT_DELIVERY_CHECK/.test(r.system) ? '{"delivered":true}' : ++calls <= 2 ? { tool: 'http_request', args: { url, method: 'DELETE' } } : 'Left undone.'), { allowPrivateNetwork: true });
  hits.length = 0;
  const id = startRun({ userId: 'u_again', graph: lineGraph(again.providerId, [{ tools: ['http_request'] }]), workflowName: 'w', input: '', trigger: 'manual' });
  await waiting(id);
  decideApproval(id, 's1', false);
  await finished(id);
  again.close();
  assert.deepEqual(hits, []);
  assert.equal(listActions('u_again', { runId: id }).length, 2);
  assert.ok(listActions('u_again', { runId: id }).every((a) => a.decision === 'declined'));
});

test('stopping a run that is waiting for a yes ends it, and nothing runs', { timeout: 30_000 }, async () => {
  const { cancelRun } = await import('../src/engine/executor.ts');
  const id = start();
  await waiting(id);
  cancelRun(id);
  assert.equal((await finished(id)).status, 'cancelled');
  assert.deepEqual(hits, []);
});

test('buttons in the browser follow the same rules, in several languages', () => {
  const click = (name: string, t: any = {}) => classifyBrowser({ command: 'click' }, { name, role: 'button', ...t });
  for (const n of ['Buy now', 'Finalizar compra', 'Confirmar Pix', 'Place your order', 'Assinar plano']) assert.equal(click(n), 'pay', n);
  for (const n of ['Delete', 'Excluir conversa', 'Cancelar assinatura', 'Eliminar']) assert.equal(click(n), 'delete', n);
  for (const n of ['Send', 'Publicar', 'Enviar e-mail', 'Postar', 'Submit application']) assert.equal(click(n), 'send', n);
  for (const n of ['Next', 'Menu', 'Postgres docs', 'Sendgrid settings', 'Entrar', 'Ver mais']) assert.equal(click(n), 'read', n);
  assert.equal(click('Delete account', { role: 'link' }), 'read', 'a link only opens a page');
  assert.equal(click('Save', { submits: true }), 'change');
  assert.equal(click('Pesquisar', { submits: true }), 'read');
  assert.equal(click('A long news card about how to buy a house and send money abroad without fees'), 'read');
  assert.equal(classifyBrowser({ command: 'press' }, { formButton: 'Pagar' }), 'pay');
  assert.equal(classifyBrowser({ command: 'press', key: 'Escape' }, { formButton: 'Pagar' }), 'read');
  assert.equal(classifyBrowser({ command: 'type' }, { secret: 'password' }), 'send');
  assert.equal(classifyBrowser({ command: 'form_input' }, { secret: 'card' }), 'pay');
  assert.equal(classifyBrowser({ command: 'type' }, { name: 'Search' }), 'read');
  assert.equal(classifyBrowser({ command: 'execute_js', code: 'document.title' }, {}), 'read');
  assert.equal(classifyBrowser({ command: 'execute_js', code: 'document.querySelector("b").click()' }, {}), 'send');
  assert.match(browserQuestion('Shop', 'pay', { command: 'click' }, { name: 'Buy now', title: 'Store', url: 'https://s.test/x' }), /spend or move money in your browser\nClick "Buy now"\non Store/);
});

test('positions, keys and embedded frames in the browser follow the same rules', () => {
  const at = { command: 'click', x: 10, y: 20 };
  assert.equal(classifyBrowser(at, { name: 'Buy now', role: 'button' }), 'pay');
  assert.equal(classifyBrowser(at, { name: 'Map', role: 'element' }), 'read');
  // What is inside another site's frame cannot be read: ask.
  assert.equal(classifyBrowser(at, { role: 'frame', opaque: true }), 'send');
  assert.equal(classifyBrowser({ command: 'type', text: 'x' }, { role: 'frame', opaque: true }), 'send');
  assert.match(browserQuestion('Shop', 'send', at, { name: 'Pay frame', opaque: true }), /embedded frame/);
  // Real keys press the focused button.
  for (const key of ['Enter', ' ', 'Space']) assert.equal(classifyBrowser({ command: 'press', key }, { name: 'Delete account', role: 'button' }), 'delete');
  assert.equal(classifyBrowser({ command: 'press', key: ' ' }, { name: 'Notes', role: 'textbox', formButton: 'Send' }), 'read');
  assert.equal(classifyBrowser({ command: 'press', key: 'a' }, { name: 'Delete', role: 'button' }), 'read');
});

test('attaching a file and saying yes to a page follow the rules', () => {
  assert.equal(classifyBrowser({ command: 'attach_file', file: 'cv.pdf' }, { name: 'CV' }), 'send');
  const yes = (accept_dialog: string, name = 'OK') => classifyBrowser({ command: 'click', accept_dialog }, { name, role: 'button' });
  assert.equal(yes('Are you sure you want to delete this item?'), 'delete');
  assert.equal(yes('Tem certeza que deseja excluir?'), 'delete');
  assert.equal(yes('Leave this page?'), 'change', 'never just reading');
  assert.equal(yes('Are you sure?', 'Pay now'), 'pay', 'a vague question does not hide what the button does');
  assert.match(browserQuestion('Shop', 'send', { command: 'attach_file', file: 'cv.pdf' }, { name: 'CV', title: 'Jobs' }), /the file "cv\.pdf" \("CV"\)/);
  assert.match(browserQuestion('Shop', 'delete', { command: 'click', accept_dialog: 'Delete it?' }, { name: 'Remove' }), /Answer yes to: "Delete it\?"\nafter pressing "Remove"/);
});
