/**
 * The operator validates; the quorum guards the agents.
 *
 * The quorum asks how many agents must each have reproduced something before an *agent* may call it
 * proved — it guards against a model signing off its own work. A person clicking Validate is not a
 * vote to be counted: they are who the quorum was protecting. Making them wait for a second agent
 * would be asking the guard for permission to be the guard.
 */
import './helpers.ts';
import assert from 'node:assert/strict';
import { test } from 'node:test';

const { confirm, drop, report, byId } = await import('../src/offensive/findings.ts');
const { implicitFor } = await import('../src/offensive/engagement.ts');
const { run: q } = await import('../src/db.ts');

const USER = 'u_validate';
q("INSERT INTO users (id, email, name, password_hash, created_at) VALUES ('u_validate','v@example.com','V','x',0)");
const ENG = implicitFor(USER, 'run_validate').id;

const file = (title: string, evidence = 'GET /rest/basket/2 → 200, returned another user’s basket.') =>
  report({
    userId: USER, engagementId: ENG, runId: 'run_validate',
    target: 'shop.example.test', technique: 'bola', title,
    severity: 'high', evidence, impact: '', remediation: '',
  });

test('one agent reports it; the operator validates it, without a second agent', async () => {
  const f = await file('Any user can read another user’s basket');
  assert.equal(f.status, 'candidate');
  assert.equal(f.votes, 1);

  // quorum: 1 is what the HTTP route passes — the person is the authority, not a tally.
  const c = await confirm({ id: f.id, userId: USER, needsEvidence: true, quorum: 1 });
  assert.equal(c.status, 'confirmed');
});

test('an agent confirming its own work still answers to the quorum', async () => {
  const f = await file('Order totals can be set by the client');
  await assert.rejects(
    () => confirm({ id: f.id, userId: USER, needsEvidence: true, quorum: 2 }),
    /2 agents have each reproduced it|reproduced it/,
    'the tool path must still hold an agent to the quorum',
  );
  assert.equal((await byId(USER, f.id))!.status, 'candidate');
});

test('evidence is still required, whoever is signing it off', async () => {
  // Not about who confirms: about whether there is anything to show a client.
  const f = await file('Stored XSS in the feedback form', '');
  await assert.rejects(
    () => confirm({ id: f.id, userId: USER, needsEvidence: true, quorum: 1 }),
    /the exchange that proves it/,
  );
});

test('discarding keeps the row and the reason', async () => {
  const f = await file('Rate limiting is absent on /rest/user/login');
  const d = await drop({ id: f.id, userId: USER, why: 'Cloudflare answers before the app does; not reachable.' });
  assert.equal(d.status, 'dropped');
  assert.match(d.droppedWhy, /Cloudflare/);
  // It stays readable: the next run should not spend its budget re-finding it.
  assert.ok(await byId(USER, f.id));
});

// ---------------------------------------------------------------------------------------------
// The master switch.

const { offensiveSettings, evidenceRules } = await import('../src/offensive/settings.ts');
const { get: getRow, run: sqlRun2 } = await import('../src/db.ts');

const setProof = (on: boolean) => {
  const row = getRow('SELECT settings_json FROM users WHERE id=?', USER);
  const st = JSON.parse(row?.settings_json || '{}');
  st.offensive = { ...(st.offensive || {}), proof: on, requireEvidence: true, requireValidation: true, falsePositiveFilter: true, votingQuorum: 3 };
  sqlRun2('UPDATE users SET settings_json=? WHERE id=?', JSON.stringify(st), USER);
};

test('proof off ignores every rule below it, in one place', () => {
  setProof(false);
  const s = offensiveSettings(USER);
  assert.equal(s.proof, false);
  // The rules are stored as on; a caller asking must still be told no, or each call site would have
  // to remember the master switch and one of them eventually would not.
  assert.equal(s.requireEvidence, false);
  assert.equal(s.requireValidation, false);
  assert.equal(s.falsePositiveFilter, false);
  assert.equal(s.votingQuorum, 1);
});

test('proof off does not touch the request ceiling or the engagement rule', () => {
  setProof(false);
  const s = offensiveSettings(USER);
  // Those are about what this instance may reach, not about what it calls a finding.
  assert.equal(s.requireEngagement, true);
  assert.ok(s.maxRequestsPerRun === null || typeof s.maxRequestsPerRun === 'number');
});

test('with proof off the agents are told so, rather than told nothing', () => {
  setProof(false);
  const text = evidenceRules(offensiveSettings(USER));
  assert.match(text, /proof rules off/);
  assert.match(text, /a person reviews every finding/i);
  // And still not a licence to make things up.
  assert.match(text, /Do not invent/);
});

test('switching it back on restores the rules as they were stored', () => {
  setProof(true);
  const s = offensiveSettings(USER);
  assert.equal(s.proof, true);
  assert.equal(s.requireEvidence, true);
  assert.equal(s.votingQuorum, 3);
});

// ---------------------------------------------------------------------------------------------
// The rules reaching the agent.
//
// Settings that nothing reads are not settings. The switch is only real if a step that can file a
// finding is told which bar it is working to — and told the other thing when the rules are off,
// because a model with no instruction about evidence invents its own bar.

const { mockModel, lineGraph, finished } = await import('./mock-model.ts');
const { startRun } = await import('../src/engine/executor.ts');

const promptFor = async (user: string, tools: string[], proofOff = false) => {
  const m = await mockModel(user, () => 'Done.', { scriptMode: false });
  if (proofOff) m.set({ offensive: { proof: false } });
  const g = lineGraph(m.providerId, [{ data: undefined }]);
  g.nodes[1].data = { ...g.nodes[1].data, instruction: 'Test the host.', providerId: m.providerId, model: 'm', tools, retries: 0 };
  await finished(startRun({ userId: user, graph: g, workflowName: 'P', input: 'go', trigger: 'manual' } as any));
  m.close();
  return m.requests.map((r) => r.system).join('\n');
};

test('a step that can file a finding is told the rules in force', async () => {
  const user = 'u_prompt_on';
  const sys = await promptFor(user, ['report_finding']);
  assert.match(sys, /PROOF — the operator's rules/);
  assert.match(sys, /carries the exchange that proves it/);
  assert.match(sys, /re-proved independently|proved a second time|second attempt/);
});

test('a step that cannot file one is not lectured about findings', async () => {
  const sys = await promptFor('u_prompt_none', ['web_fetch']);
  assert.ok(!/PROOF — /.test(sys), 'the rules are about findings; a step with no way to file one has no use for them');
});

test('with the rules off the step is told that, not left to guess', async () => {
  const sys = await promptFor('u_prompt_off', ['report_finding'], true);
  assert.match(sys, /proof rules off/);
  assert.match(sys, /a person reviews every finding/i);
  assert.ok(!/carries the exchange that proves it/.test(sys), 'the rules below it must not also be sent');
});
