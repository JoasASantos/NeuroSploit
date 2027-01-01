/**
 * A run with no engagement, on an instance that does not require one.
 *
 * This is the state a four-hour Juice Shop run ended in: eleven steps finished, the Findings tab
 * empty, and "This run has no engagement" where the attack path should be. The run was allowed to
 * start because the requirement is off, and then every report_finding and record_attack_step threw
 * on the way in. The testing happened and was thrown away.
 */
import './helpers.ts';
import assert from 'node:assert/strict';
import { test } from 'node:test';

const { getEngagement, implicitFor } = await import('../src/offensive/engagement.ts');
const { report: reportFinding, findingsOfEngagement } = await import('../src/offensive/findings.ts');
const { run: q } = await import('../src/db.ts');

const USER = 'u_implicit';
q("INSERT INTO users (id, email, name, password_hash, created_at) VALUES ('u_implicit','implicit@example.com','Imp','x',0)");

test('a run gets one engagement, not one per call', () => {
  const a = implicitFor(USER, 'run_abc');
  const b = implicitFor(USER, 'run_abc');
  assert.equal(a.id, b.id);
  assert.equal(implicitFor(USER, 'run_xyz').id === a.id, false, 'a different run is a different engagement');
});

test('it is never active and says in its name that nobody authorized it', () => {
  const e = implicitFor(USER, 'run_state');
  // `active` is what authorize() produces, and only a person can call that. An implicit engagement
  // must never look like one that someone signed off.
  assert.equal(e.state, 'draft');
  assert.match(e.name, /no authorization on file/);
  assert.equal(e.letter, null);
});

test('findings filed against it survive, which is the whole point', async () => {
  const e = implicitFor(USER, 'run_findings');
  await reportFinding({
    userId: USER,
    engagementId: e.id,
    runId: 'run_findings',
    target: 'juice-shop.example.test',
    technique: 'bola',
    title: 'Any user can read another user’s basket',
    severity: 'high',
    evidence: 'GET /rest/basket/2 with user 1’s token returned user 2’s basket.',
    impact: '',
    remediation: '',
  });
  const got = await findingsOfEngagement(USER, e.id);
  assert.equal(got.length, 1);
  assert.equal(got[0].target, 'juice-shop.example.test');
});

test('its scope accepts the targets the run was pointed at', () => {
  // Open on purpose: the operator already said so by turning the requirement off. A narrow scope
  // here would make findings vanish again, for a different reason and with a worse message.
  const e = implicitFor(USER, 'run_scope');
  assert.deepEqual(e.scope.outOfScope, []);
  assert.deepEqual(e.scope.inScope, ['*']);
});

test('it is a real engagement, readable like any other', () => {
  const e = implicitFor(USER, 'run_read');
  const back = getEngagement(e.id);
  assert.ok(back, 'it should be in the store, or the UI cannot show what the run found');
  assert.equal(back.id, e.id);
});
