import { DATA } from './helpers.ts';
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { once } from 'node:events';
import fs from 'node:fs';
import path from 'node:path';
import express from 'express';
import { recovery } from '../src/engine/resume.ts';
import { bridgeRoutes } from '../src/tools/bridge.ts';
import { get, run } from '../src/db.ts';
import { cancelRun, getLiveRun, rerunSteps, resumeRunById, setRunNodeModel, startRun } from '../src/engine/executor.ts';

test('resume isolates workers and distinguishes completed, failed and uncertain calls', () => {
  const render = { name: 'run_media_pipeline', args: { program: 'script', script: 'render.py', args: ['a', 'b'] } };
  const mcp = { name: 'mcp__video__create', args: { id: 1 } };
  const saved = recovery([
    { ...render, id: '1', status: 'done', result: '{"exitCode":0}' },
    { ...mcp, id: '2', status: 'running' },
    { id: '3', name: 'generate_image', args: {}, status: 'done', workerId: 'w', result: 'photo' },
    { id: '4', name: 'run_media_pipeline', args: { program: 'list_dir' }, status: 'done', result: 'files' },
  ]);
  assert.equal(saved.lookup({ name: render.name, args: { args: ['a','b'], script: 'render.py', program: 'script' } })?.blocked, false);
  assert.equal(saved.lookup({ ...render, args: { ...render.args, args: ['b', 'a'] } }), undefined);
  assert.equal(saved.lookup(mcp)?.blocked, true);
  assert.equal(saved.lookup({ name: 'generate_image', args: {} }), undefined);
  assert.equal(saved.lookup({ name: render.name, args: { program: 'list_dir' } }), undefined);
  assert.equal(recovery([{ ...render, id: '5', status: 'done', result: '{"exitCode":1}' }]).lookup(render), undefined);
});

test('MCP render persists before the CLI returns, survives a model change and runs again only on explicit Redo', { timeout: 30000 }, async t => {
  const server = express().use(express.json()).use('/api', bridgeRoutes).listen(0, '127.0.0.1');
  await once(server, 'listening');
  const prev = process.env.PORT;
  t.after(() => { server.close(); if (prev) process.env.PORT = prev; else delete process.env.PORT; });
  const address = server.address();
  assert.ok(address && typeof address !== 'string');
  process.env.PORT = String(address.port);
  const outputDir = path.join(DATA, 'output');
  fs.writeFileSync(path.join(DATA, 'render.py'), 'import os\nopen(os.path.join(os.environ["OUTPUT_DIR"],"hits.txt"),"a").write("x")\n');
  const bin = path.join(DATA, 'fake-claude.mjs');
  fs.writeFileSync(bin, `#!/usr/bin/env node
import fs from 'node:fs';
const arg = flag => process.argv[process.argv.indexOf(flag) + 1];
const base = JSON.parse(fs.readFileSync(arg('--mcp-config'))).mcpServers.neurosploit.env.NEUROSPLOIT_BRIDGE_URL;
const prompt = fs.readFileSync(0, 'utf8');
const response = await fetch(base+'/call', { method:'POST', headers:{'content-type':'application/json'},
  body:JSON.stringify({name:'run_media_pipeline',args:{program:'script',script:'render.py'}}) });
const {job} = await response.json();
const result = await (await fetch(base+'/jobs/'+job+'?wait=10')).json();
if (result.error || !result.done) throw new Error(JSON.stringify(result));
if (arg('--model') === 'first') await new Promise(r => setTimeout(r, 20000));
console.log(JSON.stringify({type:'result',result:prompt.includes('completed tool calls')?'recovered':'fresh'}));
`, { mode: 0o755 });
  run("INSERT INTO users(id,email,name,password_hash,created_at,settings_json) VALUES('u','u','u','x',0,?)",
    JSON.stringify({ mediaPipeline: { enabled: true, outputDir, scriptDirs: [DATA] } }));
  run("INSERT INTO providers(id,user_id,name,kind,base_url,api_key_enc,models_json,created_at) VALUES('cli','u','Claude','cli-claude',?,'','[]',0)", bin);
  const id = startRun({ userId: 'u', input: 'Render', workflowName: 'Resume', trigger: 'manual', graph: {
    nodes: [{ id: 'a', type: 'agent', position: { x: 0, y: 0 }, data: { providerId: 'cli', model: 'first', instruction: 'Render', retries: 0, tools: ['run_media_pipeline'] } }], edges: [],
  } });
  const waitFor = async (fn: () => boolean) => {
    for (let i = 0; i < 200; i++) {
      if (fn()) return;
      await new Promise(r => setTimeout(r, 40));
    }
    throw Error(JSON.stringify(getLiveRun(id)?.state).slice(-1200));
  };
  const state = () => getLiveRun(id)!.state;
  const hits = () => fs.readFileSync(path.join(outputDir, 'hits.txt'), 'utf8');
  await waitFor(() => state().nodes.a?.tools[0]?.status === 'done');
  assert.equal(JSON.parse(get('SELECT state_json FROM runs WHERE id=?', id)!.state_json).nodes.a.tools[0].status, 'done');
  assert.equal(hits(), 'x');
  cancelRun(id);
  await waitFor(() => state().status === 'cancelled');
  setRunNodeModel(id, 'u', 'a', { providerId: 'cli', model: 'second' });
  resumeRunById(id, 'u');
  await waitFor(() => state().status === 'completed');
  assert.equal(state().nodes.a.output, 'recovered');
  assert.deepEqual(state().nodes.a.resumed, { completed: 1, reused: 1 });
  assert.equal(hits(), 'x');
  rerunSteps(id, 'u', ['a']);
  await waitFor(() => state().status === 'completed');
  assert.equal(state().nodes.a.output, 'fresh');
  assert.equal(hits(), 'xx');
});
