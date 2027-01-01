import './helpers.ts';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { test } from 'node:test';

const { agentByName, agentName, agents, agentsByName, categories, packForPlanner, parseAgent, suggest } = await import('../src/offensive/agent-pack.ts');

const FIXTURE = fs.mkdtempSync(path.join(os.tmpdir(), 'ns-agents-'));
const write = (category: string, id: string, text: string) => {
  fs.mkdirSync(path.join(FIXTURE, category), { recursive: true });
  fs.writeFileSync(path.join(FIXTURE, category, `${id}.md`), text);
};
write('vulns', 'bola', `---
triggers: /api, id, object, rest
chains: api_bola_chained, bfla
priority: 26
---
# BOLA Specialist Agent
## User Prompt
Test {target} for Broken Object Level Authorization.
## System Prompt
Report nothing you cannot prove twice.
`);
write('vulns', 'api_bola_chained', `---
triggers: /api, graphql
priority: 30
---
# Chained BOLA Specialist Agent
## User Prompt
Chain it.
`);
write('vulns', 'clickjacking', '# Clickjacking Specialist\n## User Prompt\nFrames.\n');
write('meta', 'recon', `---
triggers: host
priority: 90
---
# Recon Agent
## User Prompt
Map it.
`);
fs.writeFileSync(path.join(FIXTURE, 'vulns', 'notes.txt'), 'not a playbook');
fs.writeFileSync(path.join(FIXTURE, 'README.md'), 'a file at the top is not a category');
process.env.NEUROSPLOIT_AGENTS_DIR = FIXTURE;
process.on('exit', () => fs.rmSync(FIXTURE, { recursive: true, force: true }));

test('a name a step can write: underscores become hyphens, and it stays short', () => {
  assert.equal(agentName('api_bola_chained'), 'api-bola-chained');
  assert.equal(agentName('BOLA'), 'bola');
  assert.ok(agentName('x'.repeat(80)).length <= 48);
});

test('frontmatter, title and both prompts are read as the file holds them', () => {
  const a = parseAgent('bola', 'vulns', fs.readFileSync(path.join(FIXTURE, 'vulns', 'bola.md'), 'utf8'));
  assert.equal(a.name, 'bola');
  assert.equal(a.category, 'vulns');
  assert.equal(a.title, 'BOLA Specialist', 'a trailing "Agent" is not part of the title');
  assert.deepEqual(a.triggers, ['/api', 'id', 'object', 'rest']);
  assert.deepEqual(a.chains, ['api-bola-chained', 'bfla'], 'what it hands off to is named the way a step would');
  assert.equal(a.priority, 26);
  assert.match(a.instructions, /Broken Object Level Authorization/);
  assert.match(a.instructions, /cannot prove twice/, 'the rules come with the methodology, never without it');
  assert.ok(!a.instructions.startsWith('---'), 'the frontmatter is not part of the playbook');
});

test('a file with no frontmatter is still an agent', () => {
  const a = agentByName('clickjacking')!;
  assert.equal(a.title, 'Clickjacking Specialist');
  assert.deepEqual(a.triggers, []);
  assert.equal(a.priority, 0);
});

test('the library is read from the folder, and anything that is not a playbook is passed over', () => {
  const all = agents();
  assert.equal(all.size, 4);
  assert.deepEqual([...all.keys()].sort(), ['api-bola-chained', 'bola', 'clickjacking', 'recon']);
});

test('a step gets the agents it named, and a name that does not exist is simply not one', () => {
  const got = agentsByName(['bola', 'nope', 'api_bola_chained']);
  assert.deepEqual(got.map((a) => a.name), ['bola', 'api-bola-chained'], 'an underscore in a step still finds it');
  assert.deepEqual(agentsByName([]), []);
});

test('the planner is given categories and a few names, not five hundred titles', () => {
  const text = packForPlanner();
  assert.match(text, /vulns \(3\)/);
  assert.match(text, /meta \(1\)/);
  assert.match(text, /bola/);
  assert.ok(text.length < 2000, 'it has to stay small enough to sit in a prompt beside everything else');

  const cats = categories();
  assert.deepEqual(cats.map((c) => c.name), ['vulns', 'meta'], 'the biggest category first');
  assert.equal(cats[0].sample[0].name, 'api-bola-chained', 'highest priority leads the sample');
});

test('what recon found decides what is worth running', () => {
  const onApi = suggest('host app.example.com exposes /api/orders and graphql');
  assert.equal(onApi[0].name, 'api-bola-chained', 'two triggers matched, and it has the higher priority');
  assert.ok(onApi.some((a) => a.name === 'bola'));
  assert.ok(!onApi.some((a) => a.name === 'clickjacking'), 'nothing in recon points at it');

  assert.deepEqual(suggest('nothing relevant here'), [], 'no match is an empty answer, not a guess');
  assert.equal(suggest('/api', 'meta').length, 0, 'a category narrows it');
  assert.equal(suggest('host', 'meta')[0].name, 'recon');
  assert.ok(suggest('host app /api', undefined, 2).length <= 2);
});

test('with no library at all there is no pack, and nothing breaks', () => {
  process.env.NEUROSPLOIT_AGENTS_DIR = path.join(FIXTURE, 'does-not-exist');
  assert.equal(agents().size, 0);
  assert.equal(packForPlanner(), '');
  assert.deepEqual(categories(), []);
  assert.equal(agentByName('bola'), undefined);
  process.env.NEUROSPLOIT_AGENTS_DIR = FIXTURE;
});
