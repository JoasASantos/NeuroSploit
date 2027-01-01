import './helpers.ts';
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { once } from 'node:events';
import express from 'express';
import { api } from '../src/routes/api.ts';
import { get, run } from '../src/db.ts';
import { signToken } from '../src/security.ts';

test('Ask and Plan leave execution to the user, then the chosen plan runs', async (t) => {
  run("INSERT INTO users(id,email,name,password_hash,created_at) VALUES('u','test','test','x',0)");
  const server = express().use(express.json()).use(api).listen(0, '127.0.0.1');
  t.after(() => server.close());
  await once(server, 'listening');
  const address = server.address();
  assert.ok(address && typeof address !== 'string');
  const post = async (path: string, body: unknown) => {
    const response = await fetch(`http://127.0.0.1:${address.port}${path}`, {
      method: 'POST', body: JSON.stringify(body),
      headers: { 'Content-Type': 'application/json', Authorization: 'Bearer ' + signToken('u') },
    });
    const data = await response.text();
    assert.ok(response.ok, data);
    return JSON.parse(data.trim().split('\n').at(-1)!);
  };
  const { id } = await post('/sessions', {});
  const send = (mode: string) => post(`/sessions/${id}/messages`, { mode, content: 'Write a short note about music', providerId: 'sandbox', model: 'sim-swift' });
  const ask = await send('ask');
  assert.equal(ask.message.meta.workflow, null);
  assert.equal(get('SELECT id FROM workflows'), undefined);
  const plan = await send('plan');
  assert.ok(plan.message.meta.workflowId);
  assert.equal(get('SELECT id FROM runs'), undefined);
  assert.equal(get('SELECT workflow_id FROM sessions')?.workflow_id, null);
  const workflowId = plan.message.meta.workflowId;
  const graph = { nodes: [{ id: 't', type: 'trigger', position: { x: 0, y: 0 }, data: {} }], edges: [] };
  run('UPDATE workflows SET graph_json=? WHERE id=?', JSON.stringify(graph), workflowId);
  const { runId } = await post(`/sessions/${id}/run`, { messageId: plan.message.id });
  assert.equal(get('SELECT workflow_id FROM runs WHERE id=?', runId)?.workflow_id, workflowId);
});

test('timeline blocks a stale revert but permits restoring an untouched file', async t => {
  const { applyWorkspaceChange, workspaceFiles } = await import('../src/engine/project.ts');
  run("INSERT INTO users(id,email,name,password_hash,created_at) VALUES('owner','owner','test','x',0)");
  run("INSERT INTO projects(id,user_id,name,created_at,updated_at) VALUES('p','owner','project',0,0)");
  applyWorkspaceChange('p', { source: 'edit', summary: 'add', files: [{ path: 'a', after: '1' }, { path: 'b', after: '2' }] });
  const change = get("SELECT id FROM project_changes WHERE project_id='p'")!;
  applyWorkspaceChange('p', { source: 'edit', summary: 'update', files: [{ path: 'a', after: '3' }] });
  const server = express().use(express.json()).use(api).listen(0, '127.0.0.1');
  t.after(() => server.close());
  await once(server, 'listening');
  const address = server.address();
  assert.ok(address && typeof address !== 'string');
  const revert = (path?: string) => fetch(`http://127.0.0.1:${address.port}/projects/p/changes/${change.id}/revert`, {
    method: 'POST', body: JSON.stringify({ path }),
    headers: { 'Content-Type': 'application/json', Authorization: 'Bearer ' + signToken('owner') },
  });
  assert.equal((await revert()).status, 409);
  assert.equal(workspaceFiles('p').length, 2);
  assert.equal((await revert('b')).status, 200);
  assert.deepEqual(workspaceFiles('p').map(f => [f.path, f.content]), [['a', '3']]);
});

test('project version restore requires the reviewed head and recovery checks ownership and file contents', async t => {
  const { applyWorkspaceChange, workspaceFiles } = await import('../src/engine/project.ts');
  run("INSERT INTO users(id,email,name,password_hash,created_at) VALUES('v','v','v','x',0)");
  run("INSERT INTO users(id,email,name,password_hash,created_at) VALUES('other','other','other','x',0)");
  run("INSERT INTO projects(id,user_id,name,created_at,updated_at) VALUES('versioned','v','project',0,0)");
  const edit = (path: string, after: string | null) => applyWorkspaceChange('versioned', { source: 'edit', summary: path, files: [{ path, after }] });
  edit('x', 'one');
  const target = get("SELECT id FROM project_changes WHERE project_id='versioned'")!;
  edit('x', 'two');
  edit('y', 'new');
  const server = express().use(express.json()).use(api).listen(0, '127.0.0.1');
  t.after(() => server.close());
  await once(server, 'listening');
  const address = server.address();
  assert.ok(address && typeof address !== 'string');
  const request = (path: string, body?: unknown, user = 'v') => fetch(`http://127.0.0.1:${address.port}${path}`, {
    method: body ? 'POST' : 'GET', body: JSON.stringify(body),
    headers: { 'Content-Type': 'application/json', Authorization: 'Bearer ' + signToken(user) },
  });
  const url = '/projects/versioned/changes/' + target.id;
  const preview = async () => (await request(url + '?restore=1')).json() as any;
  const old = await preview();
  assert.equal(old.files.length, 2);
  edit('x', null);
  assert.equal((await request(url + '/restore', { head: old.head })).status, 409);
  assert.equal((await request(url + '/restore', { head: (await preview()).head })).status, 200);
  assert.deepEqual(workspaceFiles('versioned').map(f => f.content), ['one']);
  assert.deepEqual(await (await request('/projects/versioned/paths')).json(), ['x']);
  assert.equal((await request('/checks', { source: 'project', id: 'versioned' }, 'other')).status, 404);
  run("INSERT INTO sessions(id,user_id,title,created_at,updated_at,project_id) VALUES('sv','v','s',0,0,'versioned')");
  run("INSERT INTO runs(id,user_id,session_id,workflow_name,trigger,status,graph_json,state_json,started_at) VALUES('rv','v','sv','test','manual','failed',?,?,0)", JSON.stringify({nodes:[{id:'a'}]}), JSON.stringify({nodes:{a:{files:{y:'recovered'}}}}));
  const recover = { projectId: 'versioned', path: 'y', content: 'recovered' };
  assert.equal((await request('/runs/rv/recover', recover, 'other')).status, 404);
  assert.equal((await request('/runs/rv/recover', recover)).status, 200);
  edit('y', 'newer');
  assert.equal((await request('/runs/rv/recover', recover)).status, 409);
});

test('authenticated Settings download contains a complete browser extension', async t => {
  const { default: JSZip } = await import('jszip');
  run("INSERT INTO users(id,email,name,password_hash,created_at) VALUES('browser','browser','test','x',0)");
  const server = express().use(api).listen(0, '127.0.0.1');
  t.after(() => server.close());
  await once(server, 'listening');
  const address = server.address();
  assert.ok(address && typeof address !== 'string');
  const url = `http://127.0.0.1:${address.port}/browser/extension.zip`;
  assert.equal((await fetch(url)).status, 401);
  const response = await fetch(url, { headers: { Authorization: 'Bearer ' + signToken('browser') } });
  assert.equal(response.status, 200);
  assert.equal(response.headers.get('content-type'), 'application/zip');
  assert.match(response.headers.get('content-disposition')!, /attachment.*neurosploit-browser-extension\.zip/);
  const zip = await JSZip.loadAsync(await response.arrayBuffer(), { checkCRC32: true });
  const manifest = JSON.parse(await zip.file('manifest.json')!.async('string'));
  for (const path of [manifest.background.service_worker, manifest.action.default_popup, 'popup.js', 'task.html', 'task.js',
    'page.js', ...Object.values(manifest.icons)]) {
    assert.ok(zip.file(path), `Missing ${path}`);
  }
});

test('ask mode lookup: finds workflows the question names and reads files it names', async () => {
  const { askContext, namesWorkflow } = await import('../src/engine/ask-context.ts');
  const fs = await import('node:fs');
  const os = await import('node:os');
  const path = await import('node:path');
  const { run: q } = await import('../src/db.ts');
  assert.equal(namesWorkflow('como foi o top 10 malwares?', 'Papo de Cyber – Top 10 Malwares Mais Mortais (Parte 1)'), true);
  assert.equal(namesWorkflow('pesquisa do notpetya maersk deu certo?', 'Pesquisa NotPetya × Maersk'), true);
  assert.equal(namesWorkflow('quais workflows eu tenho?', 'Pesquisa NotPetya × Maersk'), false);
  q("INSERT INTO users (id,email,name,password_hash,created_at) VALUES ('u_ask','ask@t','A','x',0)");
  q("INSERT INTO sessions (id,user_id,title,created_at,updated_at) VALUES ('s_ask','u_ask','t',0,0)");
  const g = { nodes: [{ id: 't', type: 'trigger', position: { x: 0, y: 0 }, data: {} }, { id: 'w', type: 'agent', position: { x: 0, y: 0 }, data: { label: 'Writer' } }], edges: [] };
  q("INSERT INTO workflows (id,user_id,name,graph_json,webhook_token,created_at,updated_at) VALUES ('wf_ask','u_ask','Relatório Semanal de Vendas',?,'tok',0,0)", JSON.stringify(g));
  q("INSERT INTO runs (id,user_id,workflow_id,workflow_name,status,graph_json,state_json,started_at,trigger,input) VALUES ('r_ask','u_ask','wf_ask','Relatório Semanal de Vendas','completed',?,?,1,'manual','')", JSON.stringify(g), JSON.stringify({ nodes: { w: { status: 'done', output: 'Vendas subiram 12%.' } } }));
  const file = path.join(fs.mkdtempSync(path.join(os.tmpdir(), 'ask-')), 'resumo.md');
  fs.writeFileSync(file, 'Resumo completo: região Sul liderou.');
  q("INSERT INTO artifacts (id,user_id,run_id,name,path,mime,size,created_at) VALUES ('a_ask','u_ask','r_ask','resumo.md',?,'text/markdown',40,0)", file);
  const ctx = askContext('u_ask', 's_ask', 'o que diz o resumo do relatório semanal de vendas?');
  assert.match(ctx, /Relatório Semanal de Vendas — 1 steps/);
  assert.match(ctx, /Vendas subiram 12%/);
  assert.match(ctx, /região Sul liderou/);
  assert.doesNotMatch(askContext('u_ask', 's_ask', 'oi'), /região Sul/, 'files are read only when named');
});

test('each chat keeps its own models; older chats get the ones they used', async (t) => {
  run("INSERT INTO users(id,email,name,password_hash,created_at) VALUES('u_tm','tm','tm','x',0)");
  for (const [id, name] of [['p_a', 'Alpha'], ['p_b', 'Beta']]) run("INSERT INTO providers (id,user_id,name,kind,base_url,models_json,created_at) VALUES (?,'u_tm',?,'custom-openai','http://x','[]',0)", id, name);
  const server = express().use(express.json()).use(api).listen(0, '127.0.0.1');
  t.after(() => server.close());
  await once(server, 'listening');
  const call = async (method: string, path: string, body?: unknown) => (await fetch(`http://127.0.0.1:${(server.address() as any).port}${path}`, { method, body: body ? JSON.stringify(body) : undefined, headers: { 'Content-Type': 'application/json', Authorization: 'Bearer ' + signToken('u_tm') } })).json();
  const a = await call('POST', '/sessions', {}), b = await call('POST', '/sessions', {});
  assert.equal((await call('GET', `/sessions/${a.id}`)).team, null);
  await call('PATCH', `/sessions/${a.id}`, { team: [{ providerId: 'p_a', model: 'one' }, { providerId: 'p_b', model: 'two' }] });
  assert.equal((await call('GET', `/sessions/${a.id}`)).team.length, 2);
  assert.equal((await call('GET', `/sessions/${b.id}`)).team, null, 'the other chat is untouched');
  // A chat from before: its planner first, then the models of its workflow.
  run("INSERT INTO workflows (id,user_id,name,description,graph_json,webhook_token,created_at,updated_at) VALUES ('w_tm','u_tm','w','',?,'tk_tm',0,0)", JSON.stringify({ nodes: [{ id: 'x', type: 'agent', data: { providerId: 'p_b', model: 'two', workers: [{ providerId: 'gone', model: 'z' }] } }], edges: [] }));
  run("UPDATE sessions SET workflow_id='w_tm' WHERE id=?", b.id);
  run("INSERT INTO messages (id,session_id,role,content,meta_json,created_at) VALUES ('m_tm',?,'assistant','ok',?,1)", b.id, JSON.stringify({ model: 'one', provider: 'Alpha' }));
  assert.deepEqual((await call('GET', `/sessions/${b.id}`)).team, [{ providerId: 'p_a', model: 'one' }, { providerId: 'p_b', model: 'two' }]);
});
