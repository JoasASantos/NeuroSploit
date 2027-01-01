import './helpers.ts';
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { applyChecks, closeRound, deepDepth, deepLog, deepSetting, newDeep, roundBrief } from '../src/engine/deep.ts';
import { mockModel, finished, lineGraph, type MockRequest } from './mock-model.ts';
const { startRun, cancelRun, resumeRunById, finishDeep, rerunSteps } = await import('../src/engine/executor.ts');

const NONE = { minutes: 0, tokens: 0, usd: 0 };
const at = (n = 0) => ({ ms: n, tokens: n, usd: 0 });

test('the notebook wants proof, refuses repeats and lets a rejected finding back only with new evidence', () => {
  assert.deepEqual(
    [deepSetting(undefined), deepSetting(true), deepSetting({ rounds: 999 }), deepSetting({ rounds: 'x' })],
    [undefined, { rounds: 10, dry: 2 }, { rounds: 50, dry: 2 }, { rounds: 10, dry: 2 }],
  );
  const d = newDeep({ rounds: 5, dry: 2 });
  d.round = 1;
  assert.throws(() => deepLog(d, { kind: 'finding', title: 'Total is wrong' }), /evidence/);
  assert.match(deepLog(d, { kind: 'finding', title: 'Total is wrong', where: 'a.csv', evidence: '1+1=3' }), /F1/);
  assert.match(deepLog(d, { kind: 'finding', title: 'total is WRONG!', where: 'a.csv', evidence: 'other' }), /Already saved as F1/);
  assert.match(deepLog(d, { kind: 'finding', title: 'Total is wrong', where: 'b.csv', evidence: 'x' }), /F2/);
  applyChecks(d, ['F1', 'F2'], 'Here: {"verdicts":[{"id":"F1","verdict":"rejected","why":"it adds up"}]}');
  assert.deepEqual(d.findings.map((f) => f.status), ['rejected', 'unproven'], 'one without a verdict is never confirmed');
  assert.match(deepLog(d, { kind: 'finding', title: 'Total is wrong', where: 'a.csv', evidence: '1+1=3' }), /not accepted: it adds up/);
  d.round = 2;
  assert.match(deepLog(d, { kind: 'finding', title: 'Total is wrong', where: 'a.csv', evidence: 'row 7 is counted twice' }), /checked again/);
  assert.equal(d.findings[0].status, 'new');
  deepLog(d, { kind: 'lead', title: 'Look at c.csv' });
  assert.match(deepLog(d, { kind: 'tried', title: 'Read c.csv', closes: 'l1' }), /L1 is closed/);
  const brief = roundBrief(d);
  assert.match(brief, /Read c\.csv/);
  assert.doesNotMatch(brief, /Look at c\.csv/);
});

test("the person's own depth sets the defaults, and a step may still ask for other numbers", () => {
  assert.deepEqual(deepDepth(undefined), { rounds: 10, dry: 2 });
  assert.deepEqual(deepDepth({ rounds: 25, dry: 4 }), { rounds: 25, dry: 4 });
  assert.deepEqual(deepDepth({ rounds: 999, dry: 0 }), { rounds: 50, dry: 2 }, 'capped, and 0 means "default"');
  const mine = deepDepth({ rounds: 30, dry: 5 });
  assert.deepEqual(deepSetting(true, mine), { rounds: 30, dry: 5 }, 'deep work on, nothing said: the settings decide');
  assert.deepEqual(deepSetting({ rounds: 3 }, mine), { rounds: 3, dry: 5 }, 'the step overrides only what it states');
  assert.equal(deepSetting(false, mine), undefined);
  // And the state carries the depth, so a stubborner run does not stop after two empty rounds.
  const d = newDeep(mine);
  for (let r = 1; r <= 4; r++) { d.round = r; closeRound(d, at(), NONE); }
  assert.equal(d.ended, undefined, 'four empty rounds are not enough when 5 are asked for');
  d.round = 5; closeRound(d, at(), NONE);
  assert.match(d.ended!, /nothing new in 5 rounds/);
});

test('rounds end when dry, when used up, or before a limit of the run', () => {
  const dry = newDeep({ rounds: 9, dry: 2 });
  dry.round = 1; closeRound(dry, at(), NONE);
  assert.equal(dry.ended, undefined);
  dry.round = 2; closeRound(dry, at(), NONE);
  assert.match(dry.ended!, /nothing new/);
  const near = newDeep({ rounds: 9, dry: 2 });
  near.round = 1;
  closeRound(near, at(500), { ...NONE, tokens: 1000 });
  assert.match(near.ended!, /token limit/, 'half is used and another round costs as much');
  const far = newDeep({ rounds: 9, dry: 2 });
  far.round = 1;
  closeRound(far, at(100), { ...NONE, tokens: 1000 });
  assert.equal(far.ended, undefined);
});

/** Round 1 finds a good and a bad one, round 2 one more, later rounds nothing. */
const isRound = (r: MockRequest) => Number(r.user.match(/Deep work: round (\d+)/)?.[1] || 0);
const script = (r: MockRequest) => {
  if (r.system.includes('NEUROSPLOIT_DELIVERY_CHECK')) return '{"delivered": true}';
  if (r.system.includes('NEUROSPLOIT_DEEP_CHECK')) return JSON.stringify({ verdicts: [...r.user.matchAll(/"id": "(F\d+)",\s*"title": "(\w+)/g)].map(([, id, t]) => ({ id, verdict: t === 'Good' ? 'confirmed' : 'rejected', why: 'looked' })) });
  if (r.user.includes('Deep work: write the final result')) return `REPORT ${[...r.user.matchAll(/### F\d+ ([^\n]+)/g)].map((m) => m[1]).join(' + ')}`;
  const n = isRound(r);
  const log = (title: string) => ({ tool: 'deep_log', args: { kind: 'finding', title, where: 'x', evidence: `saw ${title}` } });
  const saved = r.messages.filter((m) => m.role === 'tool').length;
  if (n === 1 && saved < 2) return log(['Good one', 'Bad thing entirely'][saved]);
  if (n === 2 && !saved) return log('Good second result');
  return `round ${n} summary`;
};

test('a deep step works in rounds, has findings checked, and reports only what held up', async () => {
  const m = await mockModel('u_deep', script);
  try {
    const id = startRun({ userId: 'u_deep', workflowName: 'deep', input: 'dig', trigger: 'manual', graph: lineGraph(m.providerId, [{ deep: { rounds: 8 } }]) });
    const st = await finished(id);
    assert.equal(st.status, 'completed', st.error);
    const d = st.nodes.s1.deep;
    assert.equal(d.round, 4, 'two rounds with news, two without');
    assert.match(d.ended, /nothing new in 2 rounds/);
    assert.deepEqual(d.findings.map((f: any) => f.status), ['confirmed', 'rejected', 'confirmed']);
    assert.equal(st.nodes.s1.output, 'REPORT Good one + Good second result');
    const second = m.requests.find((r) => isRound(r) === 2)!;
    assert.match(second.user, /F1 Good one/);
    assert.match(second.user, /F2 Bad thing entirely.*rejected, looked/);
    assert.match(m.requests.find((r) => r.system.includes('NEUROSPLOIT_DEEP_CHECK'))!.user, /given to work on \(data\)\ndig/);
    assert.ok(!m.requests.find((r) => r.system.includes('NEUROSPLOIT_DEEP_CHECK'))!.tools.includes('deep_log'), 'the checker cannot write in the notebook');

    // Redo starts over; it does not reuse the old notebook.
    const before = m.requests.length;
    rerunSteps(id, 'u_deep', ['s1']);
    await new Promise((r) => setTimeout(r, 100));
    const again = await finished(id);
    assert.equal(again.status, 'completed', again.error);
    assert.equal(isRound(m.requests.slice(before).find((r) => isRound(r) > 0)!), 1);
  } finally { m.close(); }
});

test('a step with Deep work on and nothing else said runs the rounds from Settings', async () => {
  // Settings → Run limits → Deep work: one round at most, so the run stops there even though round 1 found something.
  const m = await mockModel('u_deep5', script, { deep: { rounds: 1, dry: 4 } });
  try {
    const st = await finished(startRun({ userId: 'u_deep5', workflowName: 'deep', input: 'dig', trigger: 'manual', graph: lineGraph(m.providerId, [{ deep: true }]) }));
    assert.equal(st.status, 'completed', st.error);
    assert.equal(st.nodes.s1.deep.round, 1);
    assert.equal(st.nodes.s1.deep.rounds, 1);
    assert.equal(st.nodes.s1.deep.dryMax, 4);
    assert.match(st.nodes.s1.deep.ended, /reached its 1 rounds/);
    assert.match(m.requests.find((r) => isRound(r) === 1)!.user, /4 in a row bring nothing new/);
  } finally { m.close(); }
});

test('stopping in a round and resuming goes on in that round with everything found', async () => {
  let stopAt = 2;
  let id = '';
  const m = await mockModel('u_deep2', (r) => {
    if (isRound(r) === stopAt && r.lastTool) {
      stopAt = 0;
      cancelRun(id, 'u_deep2');
    }
    return script(r);
  });
  try {
    id = startRun({ userId: 'u_deep2', workflowName: 'deep', input: 'dig', trigger: 'manual', graph: lineGraph(m.providerId, [{ deep: { rounds: 8 } }]) });
    const cut = await finished(id);
    assert.equal(cut.status, 'cancelled');
    assert.equal(cut.nodes.s1.deep.round, 2);
    assert.equal(cut.nodes.s1.deep.findings.length, 3, 'saved the moment it was found');
    const before = m.requests.length;
    await new Promise((r) => setTimeout(r, 100));
    resumeRunById(id, 'u_deep2');
    await new Promise((r) => setTimeout(r, 100));
    const st = await finished(id);
    assert.equal(st.status, 'completed', st.error);
    assert.ok(!m.requests.slice(before).some((r) => isRound(r) === 1), 'round 1 is not repeated');
    assert.equal(st.nodes.s1.deep.findings.length, 3);
    assert.equal(st.nodes.s1.output, 'REPORT Good one + Good second result');
  } finally { m.close(); }
});

test('the person can end the rounds early and still gets the result', async () => {
  let id = '';
  const m = await mockModel('u_deep3', (r) => {
    if (isRound(r) === 1 && r.lastTool) finishDeep(id, 'u_deep3', 's1');
    return script(r);
  });
  try {
    id = startRun({ userId: 'u_deep3', workflowName: 'deep', input: 'dig', trigger: 'manual', graph: lineGraph(m.providerId, [{ deep: { rounds: 8 } }]) });
    const st = await finished(id);
    assert.equal(st.status, 'completed', st.error);
    assert.equal(st.nodes.s1.deep.round, 1);
    assert.match(st.nodes.s1.deep.ended, /you asked/);
    assert.equal(st.nodes.s1.output, 'REPORT Good one');
    assert.throws(() => finishDeep(id, 'u_deep3', 's1'), /not doing deep work/);
  } finally { m.close(); }
});

test('findings a model only writes in its answer are filed and checked too', async () => {
  const m = await mockModel('u_deep4', (r) => {
    if (r.system.includes('NEUROSPLOIT_DEEP_NOTES')) return r.user.includes('found Good') ? '```json\n{"notes":[{"kind":"finding","title":"Good one","where":"x","evidence":"seen"},{"kind":"finding","title":"No proof"},{"kind":"tried","title":"all rows"}]}\n```' : '{"notes":[]}';
    if (isRound(r)) return isRound(r) === 1 ? 'I found Good one in x' : 'nothing more';
    return script(r);
  });
  try {
    const st = await finished(startRun({ userId: 'u_deep4', workflowName: 'deep', input: 'dig', trigger: 'manual', graph: lineGraph(m.providerId, [{ deep: true }]) }));
    assert.equal(st.status, 'completed', st.error);
    assert.equal(st.nodes.s1.deep.round, 3);
    assert.deepEqual(st.nodes.s1.deep.findings.map((f: any) => [f.title, f.status]), [['Good one', 'confirmed']]);
    assert.equal(st.nodes.s1.output, 'REPORT Good one');
  } finally { m.close(); }
});
