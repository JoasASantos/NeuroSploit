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
