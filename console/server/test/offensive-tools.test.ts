/**
 * The tools that make a run produce a report.
 *
 * Two rules matter more than the rest, and both are about what an agent cannot do: it cannot file a
 * finding that arrives already confirmed, and it cannot point a command at a host nobody authorized.
 */
import './helpers.ts';
import assert from 'node:assert/strict';
import { test } from 'node:test';

const { OFFENSIVE_TOOLS, targetsIn } = await import('../src/tools/offensive.ts');
const E = await import('../src/offensive/engagement.ts');
const { run: q } = await import('../src/db.ts');

q("INSERT INTO users (id,email,name,password_hash,created_at) VALUES ('u_ot','ot@example.com','OT','x',0)");
const U = 'u_ot';

const tool = (name: string) => {
  const t = OFFENSIVE_TOOLS.find((x) => x.def.name === name);
  assert.ok(t, `no tool named ${name}`);
  return t!;
};

const eng = E.createEngagement({ userId: U, name: 'Test', grant: { inScope: ['*.example.com', '10.0.5.0/24'], outOfScope: ['payments.example.com'] } });
E.authorize({ engagementId: eng.id, ref: 'SOW-1', authorizedBy: 'Client', untilAt: Date.now() + 86_400_000, actorId: U, actor: 'OT' });
const opts = { userId: U, runId: 'run_ot', engagementId: eng.id };

test('a finding arrives as a candidate and says how far it is from being confirmed', async () => {
  const r: any = await tool('report_finding').run(
    { target: 'api.example.com', technique: 'bola', title: 'Any user reads another order', severity: 'high', evidence: 'GET /orders/1 → 200' },
    undefined,
    opts,
  );
  assert.equal(r.status, 'candidate', 'nothing an agent reports is confirmed by reporting it');
  assert.equal(r.reproductions, 1);
  assert.match(r.note, /more agent/);
});

test('a finding cannot be filed about a host the engagement does not cover', async () => {
  await assert.rejects(
    () => tool('report_finding').run({ target: 'payments.example.com', technique: 'sqli', title: 'x', severity: 'high' }, undefined, opts),
    /outside this engagement/,
  );
  await assert.rejects(
    () => tool('report_finding').run({ target: 'someone-else.net', technique: 'sqli', title: 'x', severity: 'high' }, undefined, opts),
    /outside this engagement/,
  );
});

test('nothing can be filed by a run with no engagement', async () => {
  await assert.rejects(
    () => tool('report_finding').run({ target: 'api.example.com', technique: 'x', title: 'x', severity: 'low' }, undefined, { userId: U, runId: 'r' }),
    /no engagement/,
  );
  await assert.rejects(() => tool('record_attack_step').run({ from: 'a', to: 'b', technique: 'x' }, undefined, { userId: U, runId: 'r' }), /no engagement/);
});

test('a move is recorded, and an unproved one stays unproved', async () => {
  const a: any = await tool('record_attack_step').run({ from: 'anonymous', to: 'api.example.com', technique: 'open registration', proven: true }, undefined, opts);
  assert.equal(a.proven, true);
  const b: any = await tool('record_attack_step').run({ from: 'api.example.com', to: '10.0.5.7', technique: 'ssrf, untested' }, undefined, opts);
  assert.equal(b.proven, false, 'a step is a candidate unless the agent says it demonstrated it');
});

test('every host in a command line is found, and a filename is not one', () => {
  assert.deepEqual(targetsIn('nmap -sV 10.0.5.7 10.0.9.9').sort(), ['10.0.5.7', '10.0.9.9']);
  assert.deepEqual(targetsIn('ffuf -u https://api.example.com/FUZZ -w list.txt'), ['api.example.com']);
  assert.deepEqual(targetsIn('cat report.md && python3 setup.py'), [], 'a file name is not a host');
  // The loot an engagement pulls down is named in commands too, and refusing those is the scope check
  // getting in the way of the work it exists to permit.
  assert.deepEqual(targetsIn('curl -sO app.js.map'), [], 'a source map is a file');
  assert.deepEqual(targetsIn('nmap -oX scan.xml api.example.com'), ['api.example.com']);
  assert.deepEqual(targetsIn('echo hello'), []);
});

test('a command naming a host outside the engagement is refused whole', async () => {
  const run = tool('run_tool');
  await assert.rejects(() => run.run({ command: 'nmap -sV evil.net' }, undefined, opts), /Refused/);
  // The authorized half does not save it: running it would put packets on the wire for the other.
  await assert.rejects(() => run.run({ command: 'nmap -sV api.example.com evil.net' }, undefined, opts), /evil\.net/);
  await assert.rejects(() => run.run({ command: 'curl https://payments.example.com' }, undefined, opts), /Refused/);
});

test('a command that names no target at all still needs host execution to be on', async () => {
  const r: any = await tool('run_tool').run({ command: 'echo inside the boundary' }, undefined, opts);
  assert.equal(r.exit, 0);
  assert.match(String(r.output), /inside the boundary/);
});

// ---------------------------------------------------------------------------------------------
// The proof rules off.

test('with the rules off a finding lands, and list_findings stops answering with an empty set', async () => {
  q("INSERT INTO users (id,email,name,password_hash,created_at) VALUES ('u_ot_np','np@example.com','NP','x',0)");
  q('UPDATE users SET settings_json=? WHERE id=?', JSON.stringify({ offensive: { proof: false } }), 'u_ot_np');
  const e2 = E.createEngagement({ userId: 'u_ot_np', name: 'Lab', grant: { inScope: ['*.example.com'], outOfScope: [] } });
  E.authorize({ engagementId: e2.id, ref: 'LAB-2', authorizedBy: 'Self', untilAt: Date.now() + 86_400_000, actorId: 'u_ot_np', actor: 'NP' });
  const o2 = { userId: 'u_ot_np', runId: 'run_np', engagementId: e2.id };

  const r: any = await tool('report_finding').run(
    { target: 'api.example.com', technique: 'idor', title: 'Maybe an IDOR on /orders', severity: 'medium' },
    undefined,
    o2,
  );
  // The status is not rewritten — nothing proved it — but the agent is told what that means here.
  assert.equal(r.status, 'candidate');
  assert.match(r.note, /proof rules are off/i);
  assert.ok(!/more agent/.test(r.note), 'there is no second agent to wait for');

  // The default must follow the switch: asking for "confirmed" would be empty for ever, and an agent
  // reading that writes "the engagement found nothing".
  const l: any = await tool('list_findings').run({}, undefined, o2);
  assert.equal(l.proofRules, false);
  assert.equal(l.findings.length, 1);
  assert.match(l.note, /not confirmed|none of them was re-proved/i);

  // And dropping still removes it from the default view.
  await tool('drop_finding').run({ id: l.findings[0].id, why: 'Same order either way.' }, undefined, o2);
  assert.equal((await tool('list_findings').run({}, undefined, o2) as any).findings.length, 0);
});
