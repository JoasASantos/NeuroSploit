/**
 * Choosing playbooks with `/`.
 *
 * The rules worth pinning here are the ones an operator would be hurt by getting wrong: a token that
 * matches nothing must come back named rather than be dropped, a name must beat a category, and what the
 * planner is shown must stay bounded no matter how much is asked for.
 */
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { after, before, test } from 'node:test';

let dir: string;
let pack: typeof import('../src/offensive/agent-pack.ts');

const write = (category: string, id: string, front: string, body: string) => {
  fs.mkdirSync(path.join(dir, category), { recursive: true });
  fs.writeFileSync(path.join(dir, category, `${id}.md`), `---\n${front}\n---\n${body}`);
};

before(async () => {
  dir = fs.mkdtempSync(path.join(os.tmpdir(), 'ns-pack-'));
  write('vulns', 'bola', 'triggers: /api, id=\nchains: idor_chain\npriority: 90', '# BOLA\n\nWalk every object id.');
  write('vulns', 'sqli', 'triggers: ?id=\npriority: 80', '# SQL injection\n\nProve it with data, not with an error.');
  write('vulns', 'idor_chain', 'priority: 40', '# IDOR chain\n\nOne object id into another account.');
  // A category and a playbook that share a name: the library really has both.
  write('recon', 'recon', 'priority: 99', '# Recon\n\nMap the surface.');
  write('recon', 'dns_sweep', 'priority: 10', '# DNS sweep\n\nEnumerate names.');
  process.env.NEUROSPLOIT_AGENTS_DIR = dir;
  pack = await import('../src/offensive/agent-pack.ts');
});

after(() => fs.rmSync(dir, { recursive: true, force: true }));

test('a name is read as a playbook before it is read as a category', () => {
  const inv = pack.invokedAgents('run /skill recon on the scope');
  assert.deepEqual(inv.named.map((a) => a.name), ['recon']);
  assert.equal(inv.categories.length, 0, 'the playbook wins: it is the thing the operator can point at');
});

test('a category that is not also a playbook selects the whole class', () => {
  const inv = pack.invokedAgents('do /skill vulns against staging');
  assert.equal(inv.named.length, 0);
  assert.deepEqual(inv.categories.map((c) => c.name), ['vulns']);
  assert.equal(inv.categories[0].agents.length, 3);
  assert.equal(inv.categories[0].agents[0].name, 'bola', 'highest priority first, so a truncated list is the useful one');
});

test('a token that matches nothing is named back, not dropped', () => {
  const inv = pack.invokedAgents('/skill bola, blah');
  assert.deepEqual(inv.named.map((a) => a.name), ['bola']);
  assert.deepEqual(inv.unknown, ['blah']);
});

test("a playbook's hand-offs are offered, and never silently run", () => {
  const inv = pack.invokedAgents('/skill bola');
  assert.deepEqual(inv.complements.map((a) => a.name), ['idor-chain']);
  assert.ok(!inv.named.some((a) => a.name === 'idor-chain'), 'a hand-off is a suggestion to the planner, not a selection');
});

test('a hand-off that was named outright is not offered twice', () => {
  const inv = pack.invokedAgents('/skill bola idor-chain');
  assert.deepEqual(inv.named.map((a) => a.name).sort(), ['bola', 'idor-chain']);
  assert.deepEqual(inv.complements, []);
});

test("the user's own skill by the same name is left to the skills path", () => {
  const inv = pack.invokedAgents('/skill bola', new Set(['bola']));
  assert.deepEqual(inv.named, []);
  assert.deepEqual(inv.unknown, [], 'it matched a skill, so it is not unknown either');
});

test('the planner block names every chosen playbook and stays bounded', () => {
  const text = pack.arsenalForPlanner(pack.invokedAgents('/skill bola, vulns'));
  assert.match(text, /bola/);
  assert.match(text, /Category \/vulns \(3 playbooks\)/);
  assert.match(text, /idor-chain/, 'the hand-off is listed');
  assert.ok(text.length < 40_000, `planner block is ${text.length} chars`);
});

test('nothing chosen means nothing added to the prompt', () => {
  assert.equal(pack.arsenalForPlanner(pack.invokedAgents('just test the login page')), '');
});

test('a huge playbook is cut with the cut declared, never silently', () => {
  write('vulns', 'huge', 'priority: 1', `# Huge\n\n${'x'.repeat(200_000)}`);
  fs.utimesSync(dir, new Date(), new Date());
  const text = pack.arsenalForPlanner(pack.invokedAgents('/skill huge'));
  assert.match(text, /extract ends here/);
  assert.ok(text.length < 10_000, `extract is ${text.length} chars`);
});

test('the list ends where the request begins', () => {
  const inv = pack.invokedAgents('/skill bola sqli on staging.example.com tonight');
  assert.deepEqual(inv.named.map((a) => a.name), ['bola', 'sqli']);
  assert.deepEqual(inv.unknown, [], 'ordinary words after the list are the request, not typos');
});

test('group: reaches the category when a playbook shares its name', () => {
  const inv = pack.invokedAgents('/skill group:recon');
  assert.deepEqual(inv.named, []);
  assert.deepEqual(inv.categories.map((c) => c.name), ['recon']);
});

test('a bare /name no longer selects a playbook', () => {
  const inv = pack.invokedAgents('run /bola against the API');
  assert.deepEqual(inv.named, [], '/ is for commands and the operator’s own skills; playbooks go through /skill');
  assert.deepEqual(inv.unknown, []);
});

test('two /skill commands in one message both count', () => {
  const inv = pack.invokedAgents('/skill bola then later /skill dns-sweep');
  assert.deepEqual(inv.named.map((a) => a.name).sort(), ['bola', 'dns-sweep']);
});
