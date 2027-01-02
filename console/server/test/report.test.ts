/**
 * The report.
 *
 * One gather, four renderings — so the JSON a pipeline consumes and the PDF a client reads cannot
 * disagree about what was found. The rule every format keeps: confirmed findings are the report,
 * candidates go in an appendix described as not validated, and a reader skimming it must not be
 * able to mistake one for the other.
 */
import './helpers.ts';
import assert from 'node:assert/strict';
import { test } from 'node:test';

const { gather, toJson, toMarkdown, toHtml, toTypst, filename, findingRef, saveWithRun } = await import('../src/offensive/report.ts');
const { createEngagement, authorize } = await import('../src/offensive/engagement.ts');
const { report: file, confirm } = await import('../src/offensive/findings.ts');
const { record } = await import('../src/offensive/attack-path.ts');
const { run: q } = await import('../src/db.ts');

const USER = 'u_report';
q("INSERT INTO users (id, email, name, password_hash, created_at) VALUES ('u_report','ana@example.com','Ana Pereira','x',0)");

const e = createEngagement({
  userId: USER,
  name: 'Checkout review',
  objective: 'unauthorized order access',
  grant: { inScope: ['*.example.test'], outOfScope: ['payments.example.test'] },
});
authorize({
  engagementId: e.id, ref: 'SOW-2026-114', authorizedBy: 'Dana Silva, CISO',
  untilAt: Date.now() + 7 * 86400_000, actorId: USER, actor: 'ana@example.com',
});

const ev = 'GET /rest/basket/2 HTTP/1.1\nAuthorization: Bearer <user 1>\n\nHTTP/1.1 200 OK\n{"UserId":2}';

const built = await (async () => {
  const bola = await file({
    userId: USER, engagementId: e.id, runId: 'run_r', target: 'shop.example.test',
    technique: 'bola', title: 'Any user can read another user basket', severity: 'high',
    summary: 'The basket endpoint trusts the id in the path.', evidence: ev,
    reproduction: 'curl -H "Authorization: Bearer $TOKEN" https://shop.example.test/rest/basket/2',
    poc: 'Read the baskets of ids 1..50 in under a minute.',
    impact: 'Any customer can read any other customer order.', remediation: 'Check the basket owner.',
    cwe: 'CWE-639',
  });
  await confirm({ id: bola.id, userId: USER, needsEvidence: true, quorum: 1 });
  await file({
    userId: USER, engagementId: e.id, runId: 'run_r', target: 'shop.example.test',
    technique: 'missing-hsts', title: 'HSTS absent', severity: 'low', evidence: 'no header',
  });
  await record({
    engagementId: e.id, runId: 'run_r', src: 'anonymous', dst: 'shop.example.test',
    technique: 'bola on /rest/basket', severity: 'high', proven: true, findingId: bola.id,
  });
  return gather(USER, e.id);
})();

test('confirmed findings are the report; candidates are not among them', () => {
  assert.equal(built.findings.length, 1);
  assert.equal(built.findings[0].technique, 'bola');
  assert.equal(built.candidates.length, 1);
  assert.equal(built.candidates[0].technique, 'missing-hsts');
  // The severity table counts validated findings only: a candidate counted there would read as
  // "1 low" for something nobody has signed off.
  assert.equal(built.tally.bySeverity.low, 0);
  assert.equal(built.tally.bySeverity.high, 1);
});

test('it carries who authorized it, which is the first thing a reader checks', () => {
  assert.ok(built.authorization);
  assert.equal(built.authorization.ref, 'SOW-2026-114');
  assert.match(built.authorization.by, /Dana Silva/);
  assert.equal(built.author.name, 'Ana Pereira');
});

test('every format says the same thing about what is validated', () => {
  const md = toMarkdown(built);
  const html = toHtml(built);
  const typ = toTypst(built);
  const json = JSON.parse(toJson(built));

  for (const [name, text] of [['markdown', md], ['html', html], ['typst', typ]] as const) {
    assert.ok(text.includes('Any user can read another user basket'), `${name}: the finding`);
    assert.ok(text.includes('SOW-2026-114'), `${name}: the authorization`);
    assert.ok(/not validated/i.test(text), `${name}: the appendix must say so in those words`);
  }
  assert.equal(json.findings.length, 1);
  assert.equal(json.findings[0].ref, 'F-01');
});

test('a candidate never appears in the findings section of a rendered report', () => {
  const md = toMarkdown(built);
  const findingsPart = md.slice(md.indexOf('\n## Findings'), md.indexOf('\n## Appendix A'));
  assert.ok(findingsPart.includes('Any user can read'), 'the confirmed one belongs here');
  assert.ok(!findingsPart.includes('HSTS absent'), 'the candidate must not be in the findings section');
});

test('the evidence is carried whole, not summarised', () => {
  // A report whose evidence has been tidied is a report the reader cannot check.
  for (const text of [toMarkdown(built), toHtml(built)]) {
    assert.ok(text.includes('rest/basket/2'), 'the request');
    assert.ok(text.includes('200 OK'), 'the response');
  }
});

test('HTML escapes what it prints', () => {
  const r = { ...built, engagement: { ...built.engagement, name: '<script>alert(1)</script>' } };
  const html = toHtml(r);
  assert.ok(!html.includes('<script>alert(1)</script>'), 'a finding title is attacker-influenced text');
  assert.ok(html.includes('&lt;script&gt;'));
});

test('Typst escapes the quotes it wraps things in', () => {
  const r = {
    ...built,
    findings: [{ ...built.findings[0], title: 'He said "hello" \\ goodbye' }],
  };
  const typ = toTypst(r);
  assert.ok(typ.includes('\\"hello\\"'), 'a quote inside a Typst string must be escaped');
  assert.ok(!/[^\\]"hello"/.test(typ), 'an unescaped quote would end the string early');
});

test('the attack path is in the report, and only the proved part', () => {
  assert.equal(built.provenPaths.length, 1);
  assert.equal(built.provenPaths[0][0].from, 'anonymous');
  assert.match(toMarkdown(built), /Attack paths/);
});

test('the filename says what it is and when', () => {
  assert.match(filename(built, 'pdf'), /^checkout-review-\d{4}-\d{2}-\d{2}\.pdf$/);
});

test('refs are stable and start at one', () => {
  assert.equal(findingRef(0), 'F-01');
  assert.equal(findingRef(11), 'F-12');
});

test('an engagement belonging to somebody else is not readable', async () => {
  q("INSERT INTO users (id, email, name, password_hash, created_at) VALUES ('u_report2','b@example.com','B','x',0)");
  await assert.rejects(() => gather('u_report2', e.id), /No such engagement/);
});

// ---------------------------------------------------------------------------------------------
// The proof rules off.
//
// Everything above assumes them on, and then "confirmed findings are the report" is the whole rule.
// Off, nothing ever confirms a candidate — no validator, no quorum, no skeptic — so that same rule
// would hand the client an empty document with the engagement in an appendix. The report changes
// shape instead, and says on its face that none of it was proved.

test('with proof off the findings are what was reported, and the document says so', async () => {
  q("INSERT INTO users (id, email, name, password_hash, created_at) VALUES ('u_report_np','np@example.com','N','x',0)");
  q('UPDATE users SET settings_json=? WHERE id=?', JSON.stringify({ offensive: { proof: false } }), 'u_report_np');

  const eng = createEngagement({
    userId: 'u_report_np', name: 'Triage sweep', objective: 'see everything',
    grant: { inScope: ['*.example.test'], outOfScope: [] },
  });
  authorize({
    engagementId: eng.id, ref: 'LAB-1', authorizedBy: 'Self',
    untilAt: Date.now() + 86400_000, actorId: 'u_report_np', actor: 'np@example.com',
  });
  await file({
    userId: 'u_report_np', engagementId: eng.id, runId: 'run_np', target: 'shop.example.test',
    technique: 'sqli', title: 'Possible injection in /search', severity: 'critical',
    summary: 'The error text changes with a quote; not demonstrated further.', evidence: "q=' → 500",
  });

  const r = await gather('u_report_np', eng.id);
  assert.equal(r.proof, false);
  // It is a finding of this report even though nothing confirmed it, and no appendix hides it.
  assert.equal(r.findings.length, 1);
  assert.equal(r.candidates.length, 0);
  // And it is counted, or the severity table would read zero against a critical on the page.
  assert.equal(r.tally.bySeverity.critical, 1);
  assert.equal(r.tally.confirmed, 0, 'the status itself is not rewritten: nothing confirmed it');

  for (const text of [toMarkdown(r), toHtml(r), toTypst(r)]) {
    assert.match(text, /proof rules were off/i, 'every rendering must say the rules were off');
    assert.ok(!/Validated findings/.test(text), 'nothing may be headed as validated');
    assert.match(text, /Possible injection/);
  }
  assert.equal(JSON.parse(toJson(r)).proof, false, 'a pipeline reading the JSON must see it too');
});

test('a dropped finding stays out of the report with the rules off', async () => {
  const { drop } = await import('../src/offensive/findings.ts');
  const eng = createEngagement({
    userId: 'u_report_np', name: 'Triage sweep two', objective: 'see everything',
    grant: { inScope: ['*.example.test'], outOfScope: [] },
  });
  const f = await file({
    userId: 'u_report_np', engagementId: eng.id, runId: 'run_np2', target: 'shop.example.test',
    technique: 'xss', title: 'Reflected parameter', severity: 'medium', evidence: 'reflected',
  });
  await drop({ id: f.id, userId: 'u_report_np', why: 'The response is text/plain.' });
  const r = await gather('u_report_np', eng.id);
  // "Off" means nobody re-proves it, not that a decision already made is undone.
  assert.equal(r.findings.length, 0);
  assert.equal(r.dropped.length, 1);
  assert.equal(r.tally.bySeverity.medium, 0);
});

// ---------------------------------------------------------------------------------------------
// The report as a file of the run.

test('a run that found something leaves the report among its files', async () => {
  const { artifactsOfRun } = await import('../src/engine/artifacts.ts');
  const written = await saveWithRun(USER, e.id, 'run_report_files');
  assert.equal(written.length, 2, 'Markdown for the person, JSON for whatever comes next');

  const files = artifactsOfRun(USER, 'run_report_files');
  const names = files.map((a) => a.name).sort();
  assert.deepEqual(names, [`report/${filename(built, 'json')}`, `report/${filename(built, 'md')}`]);
  // Both open in the viewer rather than as a download: a report nobody can read on the spot is a file, not a report.
  assert.deepEqual([...new Set(files.map((a) => a.kind))], ['doc']);

  const fs = await import('node:fs');
  const md = fs.readFileSync(files.find((a) => a.name.endsWith('.md'))!.location, 'utf8');
  assert.match(md, /Checkout review/);
});

test('a run that found nothing leaves no report behind', async () => {
  const empty = createEngagement({ userId: USER, name: 'Nothing doing', grant: { inScope: ['*.example.test'], outOfScope: [] } });
  assert.deepEqual(await saveWithRun(USER, empty.id, 'run_report_empty'), [], 'an empty document in every reconnaissance run is noise');
});

test('writing the report cannot break the run that is ending', async () => {
  // It is called during teardown, where anything that throws takes the run's own ending with it.
  assert.deepEqual(await saveWithRun(USER, 'eng_does_not_exist', 'run_report_gone'), []);
});
