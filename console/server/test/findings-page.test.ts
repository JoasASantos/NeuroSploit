/**
 * The cross-run view.
 *
 * A run's tab answers "what did this piece of work turn up". This answers "what do we know about
 * this target", which cuts across runs — the same missing header found three times in three weeks
 * is one fact, and you only see that here.
 */
import './helpers.ts';
import assert from 'node:assert/strict';
import { test } from 'node:test';

const { allFindings, report, tally } = await import('../src/offensive/findings.ts');
const { implicitFor } = await import('../src/offensive/engagement.ts');
const { run: q } = await import('../src/db.ts');

const USER = 'u_page';
const OTHER = 'u_page_other';
q("INSERT INTO users (id, email, name, password_hash, created_at) VALUES ('u_page','p@example.com','P','x',0)");
q("INSERT INTO users (id, email, name, password_hash, created_at) VALUES ('u_page_other','o@example.com','O','x',0)");

const fileOne = (userId: string, runId: string, o: { title: string; technique: string; target: string; severity?: any }) =>
  report({
    userId,
    engagementId: implicitFor(userId, runId).id,
    runId,
    target: o.target,
    technique: o.technique,
    title: o.title,
    severity: o.severity ?? 'low',
    evidence: 'GET / → 200, no Strict-Transport-Security.',
  });

test('findings from every run come back together', async () => {
  await fileOne(USER, 'run_a', { title: 'HSTS missing', technique: 'missing-hsts', target: 'shop.example.test' });
  await fileOne(USER, 'run_b', { title: 'CSP missing', technique: 'missing-csp', target: 'shop.example.test' });
  await fileOne(USER, 'run_b', { title: 'Stack trace on 500', technique: 'error-disclosure', target: 'shop.example.test/api', severity: 'medium' });

  const all = await allFindings(USER);
  assert.equal(all.length, 3);
  assert.deepEqual([...new Set(all.map((f) => f.runId))].sort(), ['run_a', 'run_b']);
});

test('it is this account only', async () => {
  await fileOne(OTHER, 'run_z', { title: 'Someone else’s finding', technique: 'missing-hsts', target: 'other.example.test' });
  const mine = await allFindings(USER);
  assert.ok(!mine.some((f) => f.title.includes('else')), 'another account’s findings must not appear');
});

test('worst first, so a grouped page opens on what matters', async () => {
  const all = await allFindings(USER);
  const rank = { info: 1, low: 2, medium: 3, high: 4, critical: 5 } as Record<string, number>;
  for (let i = 1; i < all.length; i++) {
    assert.ok(rank[all[i - 1].severity] >= rank[all[i].severity], 'order should not rise in severity');
  }
});

test('the tally counts validated and waiting apart', async () => {
  const t = tally(await allFindings(USER));
  assert.equal(t.total, 3);
  assert.equal(t.candidates, 3);
  assert.equal(t.confirmed, 0);
  // Candidates are deliberately absent from bySeverity: they are not findings yet, and a page that
  // counted them there would show "1 medium" for something nobody has validated.
  assert.equal(Object.values(t.bySeverity).reduce((a, b) => a + b, 0), 0);
});

test('the cap is a cap, not a silent truncation of one run', async () => {
  const few = await allFindings(USER, 2);
  assert.equal(few.length, 2);
});

test('with the proof rules off the same list counts by severity instead of reading empty', async () => {
  // Same findings, same statuses — only the operator's reading of what "a finding" is has changed.
  // Off, nothing will ever confirm one, so a severity row of zeroes would describe the setting
  // rather than the work.
  const t = tally(await allFindings(USER), { proof: false });
  assert.equal(t.confirmed, 0, 'the statuses themselves are untouched');
  assert.equal(t.candidates, 3);
  assert.equal(t.bySeverity.medium, 1);
  assert.equal(t.bySeverity.low, 2);
});
