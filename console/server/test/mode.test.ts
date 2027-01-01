import './helpers.ts';
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { run as sqlRun } from '../src/db.ts';
import { approvePendingInSession, getLiveRun, startRun } from '../src/engine/executor.ts';
import { taskContent } from '../src/extension-tasks.ts';

sqlRun("INSERT INTO users (id,email,name,password_hash,created_at) VALUES ('u_m','m@t','M','x',0)");
sqlRun("INSERT INTO sessions (id,user_id,title,created_at,updated_at) VALUES ('s_m','u_m','t',0,0)");

const graph: any = {
  nodes: [
    { id: 't', type: 'trigger', position: { x: 0, y: 0 }, data: {} },
    { id: 'ok', type: 'approval', position: { x: 0, y: 0 }, data: { question: 'Publish?' } },
  ],
  edges: [{ id: 'e', source: 't', target: 'ok' }],
};
const wait = async (id: string, want: (s: string) => boolean) => {
  for (let i = 0; i < 200; i++) {
    const s = getLiveRun(id)?.state.status;
    if (s && want(s)) return getLiveRun(id)!.state;
    await new Promise((r) => setTimeout(r, 25));
  }
  throw new Error('timeout: ' + getLiveRun(id)?.state.status);
};

test('/mode auto: approval steps approve themselves', async () => {
  sqlRun("UPDATE sessions SET mode='auto' WHERE id='s_m'");
  const st = await wait(startRun({ userId: 'u_m', sessionId: 's_m', graph, workflowName: 'w', input: '', trigger: 'chat' }), (s) => s === 'completed');
  assert.equal(st.nodes.ok.branch, 'approved');
  assert.ok(st.logs.some((l) => /Auto-approved/.test(l.message)));
});

test('turning auto mode on approves what a run is already waiting for', async () => {
  sqlRun("UPDATE sessions SET mode='manual' WHERE id='s_m'");
  const id = startRun({ userId: 'u_m', sessionId: 's_m', graph, workflowName: 'w', input: '', trigger: 'chat' });
  await wait(id, (s) => s === 'waiting');
  assert.equal(approvePendingInSession('s_m', 'u_other').approved, 0);
  assert.deepEqual(approvePendingInSession('s_m', 'u_m'), { approved: 1, stillAsking: 0 });
  const st = await wait(id, (s) => s === 'completed');
  assert.equal(st.nodes.ok.branch, 'approved');
});

test('a task from the extension tells the planner which tab it came from', () => {
  assert.equal(taskContent('Resuma a página'), 'Resuma a página');
  const c = taskContent('Resuma a página', { id: 42, url: 'https://news.example/a', title: 'Artigo' });
  assert.match(c, /tab id 42/);
  assert.match(c, /use_tab/);
  assert.match(c, /https:\/\/news\.example\/a/);
});

test('remote approval: a link decides the waiting step; GET only shows the question', async () => {
  const { __openTokens, approvalPage, decideByToken } = await import('../src/engine/remote-approval.ts');
  sqlRun("UPDATE sessions SET mode='manual' WHERE id='s_m'");
  sqlRun("UPDATE users SET settings_json=? WHERE id='u_m'", JSON.stringify({ remoteApprovals: true }));
  const id = startRun({ userId: 'u_m', sessionId: 's_m', graph, workflowName: 'Publish flow', input: '', trigger: 'chat' });
  await wait(id, (s) => s === 'waiting');
  for (let i = 0; i < 40 && !__openTokens().length; i++) await new Promise((r) => setTimeout(r, 25));
  const [token] = __openTokens();
  assert.ok(token);
  assert.match(approvalPage(token), /Publish\?/);
  assert.equal(getLiveRun(id)!.state.status, 'waiting', 'showing the page decides nothing');
  assert.equal(decideByToken('wrong', true, 'test').ok, false);
  assert.equal(decideByToken(token, false, 'test').ok, true);
  const st = await wait(id, (s) => s === 'completed');
  assert.equal(st.nodes.ok.branch, 'rejected');
  assert.equal(decideByToken(token, true, 'test').ok, false, 'a link works once');
});

test('an approval answer (typed or a choice) reaches the next step', async () => {
  const { decideApproval } = await import('../src/engine/executor.ts');
  sqlRun("UPDATE sessions SET mode='manual' WHERE id='s_m'");
  sqlRun("UPDATE users SET settings_json='{}' WHERE id='u_m'");
  const g: any = {
    nodes: [
      { id: 't', type: 'trigger', position: { x: 0, y: 0 }, data: {} },
      { id: 'ask', type: 'approval', position: { x: 0, y: 0 }, data: { question: 'Where do the trailers come from?', choices: ['I send YouTube links', 'Search for them'] } },
      { id: 'next', type: 'agent', position: { x: 0, y: 0 }, data: { label: 'next', instruction: 'Use the answer', providerId: 'sandbox', model: 'sim-swift' } },
    ],
    edges: [{ id: 'a', source: 't', target: 'ask' }, { id: 'b', source: 'ask', sourceHandle: 'approved', target: 'next' }],
  };
  const id = startRun({ userId: 'u_m', sessionId: 's_m', graph: g, workflowName: 'w', input: '', trigger: 'chat' });
  const waiting = await wait(id, (s) => s === 'waiting');
  assert.deepEqual(waiting.nodes.ask.choices, ['I send YouTube links', 'Search for them']);
  assert.equal(decideApproval(id, 'ask', true, 'Search for them'), true);
  const st = await wait(id, (s) => s === 'completed');
  assert.equal(st.nodes.ask.reply, 'Search for them');
  assert.match(st.nodes.ask.output || '', /The person's answer to "Where do the trailers come from\?"\nSearch for them/);
  assert.equal(st.nodes.ask.choices, undefined);
  // Auto mode reuses the answer this chat already gave to the same question…
  sqlRun("UPDATE sessions SET mode='auto' WHERE id='s_m'");
  const auto = await wait(startRun({ userId: 'u_m', sessionId: 's_m', graph: g, workflowName: 'w', input: '', trigger: 'chat' }), (s) => s === 'completed');
  assert.equal(auto.nodes.ask.reply, 'Search for them');
  // …and with no earlier answer, takes the first choice.
  sqlRun("INSERT INTO sessions (id,user_id,title,created_at,updated_at,mode) VALUES ('s_fc','u_m','t',0,0,'auto')");
  const fresh = await wait(startRun({ userId: 'u_m', sessionId: 's_fc', graph: g, workflowName: 'w', input: '', trigger: 'chat' }), (s) => s === 'completed');
  assert.equal(fresh.nodes.ask.reply, 'I send YouTube links');
  sqlRun("UPDATE sessions SET mode='manual' WHERE id='s_m'");
});

test('auto mode reuses the answer given to the same question in an earlier run of the chat', async () => {
  const { decideApproval } = await import('../src/engine/executor.ts');
  sqlRun("INSERT INTO sessions (id,user_id,title,created_at,updated_at) VALUES ('s_ea','u_m','t',0,0)");
  const g: any = {
    nodes: [
      { id: 't', type: 'trigger', position: { x: 0, y: 0 }, data: {} },
      { id: 'src', type: 'approval', position: { x: 0, y: 0 }, data: { label: 'Origem dos trailers', question: 'Links ou busca?' } },
    ],
    edges: [{ id: 'e', source: 't', target: 'src' }],
  };
  const first = startRun({ userId: 'u_m', sessionId: 's_ea', graph: g, workflowName: 'w', input: '', trigger: 'chat' });
  await wait(first, (s) => s === 'waiting');
  decideApproval(first, 'src', true, 'Use https://www.youtube.com/watch?v=abc');
  await wait(first, (s) => s === 'completed');
  // A new plan of the same chat (new ids, same label), now in auto mode.
  sqlRun("UPDATE sessions SET mode='auto' WHERE id='s_ea'");
  const g2 = JSON.parse(JSON.stringify(g).replaceAll('"src"', '"src2"'));
  const st = await wait(startRun({ userId: 'u_m', sessionId: 's_ea', graph: g2, workflowName: 'w', input: '', trigger: 'chat' }), (s) => s === 'completed');
  assert.match(st.nodes.src2.output, /youtube\.com\/watch\?v=abc/);
  // With no earlier answer and no choices, the next steps are told to decide on their own.
  sqlRun("INSERT INTO sessions (id,user_id,title,created_at,updated_at,mode) VALUES ('s_ea2','u_m','t',0,0,'auto')");
  const st2 = await wait(startRun({ userId: 'u_m', sessionId: 's_ea2', graph: g, workflowName: 'w', input: '', trigger: 'chat' }), (s) => s === 'completed');
  assert.match(st2.nodes.src.output, /Decide yourself/);
});

test('a step that answers "BLOCKED:" is recognized, in text or JSON', async () => {
  const { blockedReason } = await import('../src/engine/executor.ts');
  assert.match(blockedReason('BLOCKED: trechos-do-filme/ está vazia') || '', /vazia/);
  assert.match(blockedReason('**BLOCKED:** no trailer') || '', /no trailer/);
  assert.match(blockedReason('{"status":"blocked","reason":"scripts not reachable"}') || '', /scripts/);
  assert.equal(blockedReason('Revisão: nada BLOCKED aqui, tudo ok'), null);
  assert.equal(blockedReason('All done.'), null);
});
