import './helpers.ts';
import assert from 'node:assert/strict';
import { once } from 'node:events';
import http from 'node:http';
import { after, test } from 'node:test';
import express from 'express';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StreamableHTTPClientTransport } from '@modelcontextprotocol/sdk/client/streamableHttp.js';
import { lineGraph, mockModel } from './mock-model.ts';

const { get, run: q } = await import('../src/db.ts');
const { createKey, revokeKey } = await import('../src/api-keys.ts');
const { childEnv } = await import('../src/providers/cli.ts');
const { api } = await import('../src/routes/api.ts');
const { signToken } = await import('../src/security.ts');
const mock = await mockModel('u_m', (r) => {
  if (/NEUROSPLOIT_DELIVERY_CHECK/.test(r.system)) return '{"delivered":true}';
  if (/PLAN-ME/.test(r.user)) return JSON.stringify({ reply: 'ok', workflow: { name: 'Planned', description: '', input: 'x', steps: [{ id: 't', type: 'trigger', mode: 'manual' }, { id: 'a', type: 'agent', label: 'Writer', instruction: 'Write it', after: ['t'] }] } });
  return 'The answer is 42.';
});
q("INSERT INTO workflows (id,user_id,name,description,graph_json,webhook_token,created_at,updated_at) VALUES ('wf_ask','u_m','Ask','',?,'t',1,1)", JSON.stringify(lineGraph(mock.providerId, [{}, { type: 'approval', question: 'Go on?' }])));
const srv = http.createServer(express().use(express.json()).use('/api', api)).listen(0, '127.0.0.1');
await once(srv, 'listening');
after(() => (srv.close(), srv.closeAllConnections(), mock.close()));
const url = new URL(`http://127.0.0.1:${(srv.address() as any).port}/api/mcp`);

async function connect(scopes: any[]) {
  const { secret, key } = createKey('u_m', { name: 'k', scopes });
  const client = new Client({ name: 'test', version: '1' });
  await client.connect(new StreamableHTTPClientTransport(url, { requestInit: { headers: { authorization: `Bearer ${secret}` } } }) as any);
  const call = async (name: string, args: Record<string, unknown> = {}) => {
    const r = (await client.callTool({ name, arguments: args })) as any;
    return { error: !!r.isError, text: r.content[0].text as string, json: r.isError ? null : JSON.parse(r.content[0].text) };
  };
  return { client, call, key };
}

test('an MCP client creates a workflow, runs it and reads the result', async () => {
  const { client, call } = await connect(['write', 'run']);
  assert.match(client.getInstructions()!, /not_verified/);
  const w = (await call('create_workflow', { prompt: 'PLAN-ME' })).json;
  assert.ok((await call('list_workflows')).json.some((x: any) => x.id === w.id));
  const r = (await call('run_workflow', { workflow_id: w.id, request_id: 'one', wait_seconds: 20 })).json;
  assert.equal(r.status, 'completed');
  assert.match(r.output, /42/);
  assert.equal((await call('run_workflow', { workflow_id: w.id, request_id: 'one' })).json.id, r.id, 'the same request does not run twice');
  assert.deepEqual((await call('list_run_files', { run_id: r.id })).json, []);
  assert.match((await call('get_run', { run_id: 'run_nope' })).text, /^not_found/);
});

test('it comes back as soon as a person is needed, and offers no way to approve', async () => {
  const { client, call } = await connect(['run']);
  const r = (await call('run_workflow', { workflow_id: 'wf_ask' })).json;
  assert.equal(r.status, 'waiting');
  assert.match(r.waiting_for[0].question, /Go on/);
  assert.ok(!(await client.listTools()).tools.some((t) => /approve/.test(t.name)));
  await call('stop_run', { run_id: r.id });
});

test('a key is offered only what it may do, and a revoked one nothing', async () => {
  const { client, call, key } = await connect(['read']);
  const names = (await client.listTools()).tools.map((t) => t.name);
  assert.deepEqual(names.sort(), ['get_run', 'list_run_files', 'list_runs', 'list_workflows', 'read_run_file']);
  const before = get('SELECT count(*) n FROM runs')!.n;
  assert.equal((await call('run_workflow', { workflow_id: 'wf_ask' }).catch(() => ({ error: true }))).error, true);
  assert.equal(get('SELECT count(*) n FROM runs')!.n, before);
  revokeKey('u_m', key.id);
  await assert.rejects(client.listTools());
});

test('it needs a key, and does not get in the way of the app\'s own /mcp routes', async () => {
  const post = (token?: string) => fetch(url, { method: 'POST', headers: { 'content-type': 'application/json', accept: 'application/json, text/event-stream', ...(token ? { authorization: `Bearer ${token}` } : {}) }, body: '{"jsonrpc":"2.0","id":1,"method":"tools/list"}' });
  assert.equal((await post()).status, 401);
  assert.equal((await post(signToken('u_m'))).status, 401);
  assert.equal((await fetch(`${url}/servers`, { headers: { authorization: `Bearer ${signToken('u_m')}` } })).status, 200);
  assert.equal((await fetch(url)).status, 405);
});

test('agents that NeuroSploit starts do not inherit an API key', () => {
  process.env.SOME_KEY = createKey('u_m', { name: 'k', scopes: ['run'] }).secret;
  process.env.OTHER_VAR = 'kept';
  assert.equal(childEnv().SOME_KEY, undefined);
  assert.equal(childEnv().OTHER_VAR, 'kept');
});
