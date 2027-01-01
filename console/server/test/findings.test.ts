import './helpers.ts';
import assert from 'node:assert/strict';
import { test } from 'node:test';

const F = await import('../src/offensive/findings.ts');

const U = 'u_find';
const ENG = 'eng_find';

test('a finding arrives as a candidate, whatever it was told to be', async () => {
  const f = await F.report({ userId: U, engagementId: ENG, runId: 'run_f1', title: 'BOLA on /api/orders/{id}', severity: 'high', target: 'app.example.com/api/orders', technique: 'BOLA' });
  assert.equal(f.status, 'candidate', 'nothing is confirmed by being reported');
  assert.equal(f.votes, 1);
  assert.equal(f.validated, false);
});

test('a finding with no title is not a finding', async () => {
  await assert.rejects(() => F.report({ userId: U, title: '   ' }), /needs a title/);
});

test('the same finding reported again is a second agent agreeing, not a duplicate', async () => {
  const again = await F.report({
    userId: U, engagementId: ENG, runId: 'run_f1', title: 'BOLA on /api/orders/{id}',
    target: 'app.example.com/api/orders', technique: 'BOLA', severity: 'critical',
    evidence: 'GET /api/orders/1041 as B returned A\u2019s order',
  });
  assert.equal(again.votes, 2, 'the vote counts the agreement');
  assert.equal(again.severity, 'critical', 'severity rises');
  assert.ok(again.evidence, 'the one that carried evidence keeps it');
  assert.equal((await F.findingsOfRun(U, 'run_f1')).length, 1, 'still one finding');
});

test('severity never falls, because a later agent being less sure is not new information', async () => {
  const f = await F.report({ userId: U, engagementId: ENG, runId: 'run_f1', title: 'BOLA on /api/orders/{id}', target: 'app.example.com/api/orders', technique: 'BOLA', severity: 'low' });
  assert.equal(f.severity, 'critical');
});

test('an instance that asks for evidence cannot produce a confirmed finding without it', async () => {
  const bare = await F.report({ userId: U, engagementId: ENG, runId: 'run_f2', title: 'Open redirect on /go', target: 'app.example.com/go', technique: 'open redirect' });
  await assert.rejects(() => F.confirm({ id: bare.id, userId: U, needsEvidence: true }), /exchange that proves it/);

  const ok = await F.confirm({ id: bare.id, userId: U, evidence: 'GET /go?to=//evil.test → 302 Location: //evil.test', validated: true, needsEvidence: true });
  assert.equal(ok.status, 'confirmed');
  assert.equal(ok.validated, true);
});

test('dropping keeps the record and the reason', async () => {
  const c = await F.report({ userId: U, engagementId: ENG, runId: 'run_f2', title: 'SQLi on /search', target: 'app.example.com/search', technique: 'SQLi' });
  const gone = await F.drop({ id: c.id, userId: U, why: 'The delay was the CDN, not the database: it reproduced with no payload.' });
  assert.equal(gone.status, 'dropped');
  assert.match(gone.droppedWhy, /CDN/);
  assert.ok((await F.findingsOfRun(U, 'run_f2')).some((f) => f.id === c.id), 'it is still on the record');
  await assert.rejects(() => F.drop({ id: c.id, userId: U, why: '' }), /needs a reason/);
});

test('a dropped finding reported again is a disagreement, not another vote', async () => {
  const [dropped] = (await F.findingsOfRun(U, 'run_f2')).filter((f) => f.status === 'dropped');
  const again = await F.report({ userId: U, engagementId: ENG, runId: 'run_f2', title: dropped.title, target: dropped.target, technique: dropped.technique });
  assert.equal(again.votes, dropped.votes, 'the count does not climb past a rejection');
});

test('a confirmed finding is not dropped: losing it is a retest', async () => {
  const [ok] = (await F.findingsOfRun(U, 'run_f2')).filter((f) => f.status === 'confirmed');
  await assert.rejects(() => F.drop({ id: ok.id, userId: U, why: 'could not reproduce' }), /retest/);
});

test('the tally counts only what was proved as proved', async () => {
  const t = F.tally(await F.findingsOfEngagement(U, ENG));
  assert.ok(t.total >= 3);
  assert.equal(t.confirmed, 1);
  assert.ok(t.candidates >= 1);
  assert.equal(t.dropped, 1);
  assert.equal(t.bySeverity.critical, 0, 'the critical one is still a candidate and is not counted as a finding');
  assert.equal(t.bySeverity.info, 1);
});

test('findings are listed worst first', async () => {
  await F.report({ userId: U, engagementId: ENG, runId: 'run_f3', title: 'Verbose errors', severity: 'low', target: 'app.example.com', technique: 'info leak' });
  await F.report({ userId: U, engagementId: ENG, runId: 'run_f3', title: 'RCE in the importer', severity: 'critical', target: 'app.example.com/import', technique: 'deserialization' });
  const list = await F.findingsOfRun(U, 'run_f3');
  assert.equal(list[0].severity, 'critical');
});

test("one space's findings are not another's", async () => {
  assert.equal((await F.findingsOfEngagement('u_someone_else', ENG)).length, 0);
  assert.equal(await F.byId('u_someone_else', (await F.findingsOfRun(U, 'run_f3'))[0].id), null);
});

test('a quorum is reproduction, not opinion: it counts agents that each obtained it', async () => {
  const e = 'eng_quorum';
  const first = await F.report({
    userId: U, engagementId: e, runId: 'run_q', target: 'api.example.com',
    technique: 'bola', title: 'Any user reads another tenant’s order', severity: 'high',
    evidence: 'GET /orders/8821 as tenant B → 200 with tenant A’s order',
  });
  assert.equal(first.votes, 1);

  // One agent has proved it. With a quorum of two it is still a candidate, and the refusal says what is
  // missing rather than pretending the finding is weak.
  await assert.rejects(
    () => F.confirm({ id: first.id, userId: U, quorum: 2, needsEvidence: true }),
    /2 agents have each reproduced it; 1 has so far/,
  );

  // A second agent runs the same step and obtains the same thing. That is the vote.
  const again = await F.report({
    userId: U, engagementId: e, runId: 'run_q2', target: 'api.example.com',
    technique: 'bola', title: 'Any user reads another tenant’s order', severity: 'high',
    evidence: 'GET /orders/8821 from a fresh session → 200, same body',
  });
  assert.equal(again.votes, 2, 'reporting it again is a second agent having obtained it, not a duplicate');

  const done = await F.confirm({ id: first.id, userId: U, quorum: 2, needsEvidence: true });
  assert.equal(done.status, 'confirmed');
});

test('a quorum of one is the first agent to prove it, which is voting turned off', async () => {
  const f = await F.report({
    userId: U, engagementId: 'eng_quorum1', runId: 'run_q3', target: 'api.example.com',
    technique: 'open-redirect', title: 'Open redirect on /go', severity: 'low', evidence: 'GET /go?to=//evil.test → 302',
  });
  assert.equal((await F.confirm({ id: f.id, userId: U, quorum: 1, needsEvidence: true })).status, 'confirmed');
});
