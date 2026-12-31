import './helpers.ts';
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { get, run } from '../src/db.ts';
import { buildImport, exportWorkflow, saveImport } from '../src/engine/workflow-file.ts';

// Exporter has a Claude Code provider; the importer has its own Claude Code provider (other id) and no OpenAI.
run("INSERT INTO users (id,email,name,password_hash,created_at) VALUES ('wf_a','wfa@t','A','x',0), ('wf_b','wfb@t','B','x',1)");
run(`INSERT INTO providers (id,user_id,name,kind,models_json,created_at) VALUES
  ('p_a','wf_a','Claude Code','cli-claude','[{"id":"default"},{"id":"opus"},{"id":"sonnet"}]',0),
  ('p_a2','wf_a','OpenAI','openai','[{"id":"gpt-6"}]',0),
  ('p_b','wf_b','My Claude','cli-claude','[{"id":"default"},{"id":"opus"}]',0)`);
run("UPDATE users SET settings_json=? WHERE id='wf_a'", JSON.stringify({ defaultModel: { providerId: 'p_a', model: 'sonnet' } }));
run("INSERT INTO skills (id,user_id,name,title,instructions,created_at,updated_at,category) VALUES ('sk1','wf_a','house-style','House style','Write short sentences.',0,0,'Content')");
const graph = {
  nodes: [
    { id: 't', type: 'trigger', position: { x: 0, y: 0 }, data: { label: 'Trigger', mode: 'schedule', schedule: { every: 'daily', time: '09:00' }, enabled: true } },
    { id: 'r', type: 'agent', position: { x: 420, y: 0 }, data: { label: 'Researcher', agentName: 'Researcher', instruction: 'Research it', providerId: 'p_a', model: 'opus', effort: 'high', tools: ['web_fetch'], skills: ['house-style'], outputFormat: 'markdown', workers: [{ id: 'w1', name: 'Scout', instruction: 'Look', providerId: 'p_a2', model: 'gpt-6', effort: 'low' }] } },
    { id: 'c', type: 'condition', position: { x: 840, y: 0 }, data: { label: 'Good?', mode: 'llm', value: 'Is it good?' } },
    { id: 'a', type: 'approval', position: { x: 1260, y: 0 }, data: { label: 'Publish?', question: 'Publish it?', choices: ['Yes', 'Later'] } },
    { id: 'o', type: 'output', position: { x: 1680, y: 0 }, data: { label: 'Report', kind: 'report' } },
  ],
  edges: [
    { id: 'e1', source: 't', target: 'r' },
    { id: 'e2', source: 'r', target: 'c' },
    { id: 'e3', source: 'c', target: 'a', sourceHandle: 'true' },
    { id: 'e4', source: 'a', target: 'o' },
  ],
};
run("INSERT INTO workflows (id,user_id,name,description,graph_json,webhook_token,access,mode,created_at,updated_at) VALUES ('wfx','wf_a','Daily brief','d',?,'secret-token','project','auto',0,0)", JSON.stringify(graph));

test('export carries models by provider kind, skills inline, defaults — and no ids or secrets', () => {
  const f = exportWorkflow('wf_a', 'wfx', 'NeuroSploit test');
  const text = JSON.stringify(f);
  assert.equal(f.format, 'neurosploit.workflow');
  assert.doesNotMatch(text, /secret-token|p_a2|"providerId"/);
  const r = f.steps.find((s) => s.id === 'r');
  assert.deepEqual(r.model, { provider: 'cli-claude', model: 'opus', providerName: 'Claude Code' });
  assert.deepEqual(r.workers[0].model, { provider: 'openai', model: 'gpt-6', providerName: 'OpenAI' });
  assert.deepEqual(f.steps.find((s) => s.id === 'a').after, ['c:true']);
  assert.equal(f.defaults?.mode, 'auto');
  assert.equal(f.defaults?.model?.model, 'sonnet');
  assert.equal(f.skills?.[0].name, 'house-style');
});

test('import maps models to the importer providers, reports what is missing, brings skills and pauses schedules', () => {
  const f = exportWorkflow('wf_a', 'wfx');
  const pre = buildImport('wf_b', JSON.stringify(f));
  const rModel = pre.report.models.find((m) => m.step === 'Researcher')!;
  assert.equal(rModel.got, 'My Claude / opus');
  const worker = pre.report.models.find((m) => m.step.includes('Scout'))!;
  assert.equal(worker.got, 'My Claude / default (default — no match)');
  assert.deepEqual(pre.report.createdSkills, ['house-style']);
  const { workflowId, report } = saveImport('wf_b', f, { canFull: false });
  const w = get('SELECT * FROM workflows WHERE id=?', workflowId)!;
  assert.equal(w.mode, 'auto');
  assert.notEqual(w.webhook_token, 'secret-token');
  const g = JSON.parse(w.graph_json);
  assert.equal(g.nodes.length, 5);
  assert.equal(g.nodes.find((n: any) => n.type === 'trigger').data.enabled, false);
  assert.ok(g.edges.some((e: any) => e.sourceHandle === 'true'));
  const agent = g.nodes.find((n: any) => n.type === 'agent');
  assert.equal(agent.data.providerId, 'p_b');
  assert.ok(get("SELECT 1 AS ok FROM skills WHERE user_id='wf_b' AND name='house-style'"));
  assert.ok(report.warnings.some((x) => /paused/.test(x)));
});

test('import refuses files that are not NeuroSploit workflows or are newer', () => {
  assert.throws(() => buildImport('wf_b', '{"steps":[]}'), /Not a NeuroSploit workflow/);
  assert.throws(() => buildImport('wf_b', { format: 'neurosploit.workflow', version: 99, steps: [{}] }), /version 99/);
  assert.throws(() => buildImport('wf_b', 'nope'), /Not valid JSON/);
});

test('a hand-written file without ids, positions or trigger still imports and gets laid out', () => {
  const { graph, report } = buildImport('wf_b', {
    format: 'neurosploit.workflow', version: 1, name: 'Hand made',
    defaults: { model: { provider: 'cli-claude', model: 'opus' } },
    steps: [
      { id: 'write', type: 'agent', label: 'Writer', instruction: 'Write', tools: ['not_a_tool'], skills: ['nope'] },
      { id: 'out', type: 'output', kind: 'report', after: ['write'] },
    ],
  });
  assert.equal(graph.nodes.length, 3);
  assert.equal(graph.nodes.find((n) => n.type === 'agent')!.data.providerId, 'p_b');
  assert.deepEqual(report.missingTools, ['not_a_tool']);
  assert.deepEqual(report.missingSkills, ['nope']);
  assert.ok(graph.nodes.some((n) => n.position.x > 0));
});

test('the example in docs/workflow-format.md imports cleanly', async () => {
  const fs = await import('node:fs');
  const md = fs.readFileSync(new URL('../../docs/workflow-format.md', import.meta.url), 'utf8');
  const json = /## A complete example\s+```json\n([\s\S]*?)\n```/.exec(md)![1];
  const { graph, report } = buildImport('wf_b', json);
  assert.equal(graph.nodes.length, 5);
  assert.deepEqual(report.missingTools, []);
  assert.deepEqual(report.missingSkills, [], 'inline skills are brought, or already there');
  assert.deepEqual(report.warnings, []);
  const writer = graph.nodes.find((n) => n.data.label === 'Writer')!;
  assert.equal(writer.data.providerId, 'p_b');
});
