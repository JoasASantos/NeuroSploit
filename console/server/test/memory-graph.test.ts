import './helpers.ts';
import assert from 'node:assert/strict';
import { test } from 'node:test';

const M = await import('../src/offensive/memory.ts');
const A = await import('../src/offensive/attack-path.ts');

const U = 'u_mem';

test('a key folds away what is the same thing written differently', async () => {
  assert.equal(M.canonical('host', 'https://App.Example.com:8443/x'), 'app.example.com');
  assert.equal(M.canonical('service', 'app.example.com:443/TCP'), 'app.example.com:443/tcp');
  assert.equal(M.canonical('endpoint', 'https://app.example.com/api/orders/?id=7'), 'app.example.com/api/orders');
  assert.equal(M.canonical('endpoint', 'app.example.com/api/orders'), 'app.example.com/api/orders', 'the query is data, not a different endpoint');
  assert.equal(M.canonical('identity', 'Ana@Example.com'), 'ana@example.com');
  assert.equal(M.canonical('host', '   '), '');
});

test('seeing something twice keeps one node, two sightings, and the union of what is known', async () => {
  const first = await M.remember({ userId: U, kind: 'host', value: 'app.example.com', props: { os: 'linux' }, runId: 'run_1' });
  const again = await M.remember({ userId: U, kind: 'host', value: 'https://APP.example.com/login', props: { waf: 'cloudflare' }, runId: 'run_2' });

  assert.equal(again.id, first.id, 'one node');
  assert.equal(again.firstSeen, first.firstSeen, 'the first sighting is not moved');
  assert.deepEqual(again.props, { os: 'linux', waf: 'cloudflare' }, 'a later run adds to what is known and erases nothing');

  const g = await M.graph(U);
  assert.equal(g.nodes.filter((n) => n.key === 'app.example.com').length, 1);
  assert.equal(g.nodes.find((n) => n.key === 'app.example.com')!.sightings, 2);
});

test('a thing with no value cannot be remembered', async () => {
  await assert.rejects(() => M.remember({ userId: U, kind: 'host', value: '   ' }), /needs a value/);
});

test('things are attached to each other, once, in both directions', async () => {
  const host = await M.remember({ userId: U, kind: 'host', value: 'app.example.com', runId: 'run_1' });
  const svc = await M.remember({ userId: U, kind: 'service', value: 'app.example.com:443/tcp', runId: 'run_1' });
  const tech = await M.remember({ userId: U, kind: 'technology', value: 'nginx 1.24', runId: 'run_1' });
  await M.relate({ userId: U, src: host.id, dst: svc.id, kind: 'hosts' });
  await M.relate({ userId: U, src: host.id, dst: svc.id, kind: 'hosts' });
  await M.relate({ userId: U, src: svc.id, dst: tech.id, kind: 'runs' });

  const n = await M.neighbours(U, host.id);
  assert.equal(n.length, 1, 'the same attachment recorded twice is one edge');
  assert.equal(n[0].node.id, svc.id);
  assert.equal(n[0].direction, 'out');
  assert.equal((await M.neighbours(U, svc.id)).length, 2, 'the service is attached to the host and to what it runs');
  assert.ok((await M.neighbours(U, tech.id)).some((x) => x.direction === 'in'));
});

test('what one run contributed can be named', async () => {
  const seen = await M.seenInRun(U, 'run_2');
  assert.deepEqual(seen.map((n) => n.key), ['app.example.com']);
  assert.ok((await M.seenInRun(U, 'run_1')).length >= 3);
});

test('a run on a wildcard recalls what was learned about the hosts under it', async () => {
  await M.remember({ userId: U, kind: 'host', value: 'beta.example.com', runId: 'run_3' });
  await M.remember({ userId: U, kind: 'host', value: 'other.test', runId: 'run_3' });

  const r = await M.recall(U, ['example.com']);
  const keys = r.nodes.map((n) => n.key);
  assert.ok(keys.includes('app.example.com'));
  assert.ok(keys.includes('beta.example.com'));
  assert.ok(!keys.includes('other.test'), 'a different domain is not recalled');
  assert.ok(r.edges.length > 0, 'with the attachments between what came back');

  assert.deepEqual((await M.recall(U, [])).nodes, [], 'no targets, nothing recalled');
});

test('the block an agent reads is grouped, capped and honest about staleness', async () => {
  const block = await M.recallBlock(U, ['example.com']);
  assert.match(block, /ALREADY KNOWN/);
  assert.match(block, /- host: /);
  assert.match(block, /a stale port is worse than no port/, 'it must not be read as fact');
  assert.ok(block.length < 4000);
  assert.equal(await M.recallBlock(U, ['nothing.known']), '', 'nothing known, nothing said');
});

// --- the attack path is a different graph -----------------------------------

const eng = 'eng_mem';
const node = async (kind: Parameters<typeof M.remember>[0]['kind'], v: string) => (await M.remember({ userId: U, kind, value: v })).id;

test('a step records a proven move between two things memory already knows', async () => {
  const anon = await node('identity', 'anonymous');
  const orders = await node('endpoint', 'https://app.example.com/api/orders/{id}');
  const s = await A.record({ engagementId: eng, src: anon, dst: orders, technique: 'BOLA', severity: 'high', proven: true, evidence: 'GET /api/orders/1041 as B returned A\u2019s order', runId: 'run_4' });

  assert.equal(s.proven, true);
  assert.equal(s.severity, 'high');
  assert.equal((await A.stepsOf(eng)).length, 1);

  const g = await A.graph(U, eng);
  assert.equal(g.steps.length, 1);
  assert.equal(g.nodes.length, 2, 'the ends are memory nodes, not copies');
});

test('a step is only ever promoted: severity rises, proof is never taken back quietly', async () => {
  const anon = await node('identity', 'anonymous');
  const orders = await node('endpoint', 'https://app.example.com/api/orders/{id}');
  await A.record({ engagementId: eng, src: anon, dst: orders, technique: 'BOLA', severity: 'low', proven: false });

  const [s] = await A.stepsOf(eng);
  assert.equal((await A.stepsOf(eng)).length, 1, 'the same move is one step');
  assert.equal(s.proven, true, 'losing access is a retest, not a silent edit');
  assert.equal(s.severity, 'high');
});

test('a chain is walked end to end, and a candidate never passes for access', async () => {
  const orders = await node('endpoint', 'https://app.example.com/api/orders/{id}');
  const admin = await node('identity', 'admin@example.com');
  const db = await node('host', 'db.example.com');
  await A.record({ engagementId: eng, src: orders, dst: admin, technique: 'token in order payload', severity: 'critical', proven: true });
  await A.record({ engagementId: eng, src: admin, dst: db, technique: 'reused password', severity: 'critical', proven: false });

  const all = await A.paths(eng);
  assert.ok(all.length > 0);
  const longest = all[0];
  assert.equal(longest.steps.length, 3);
  assert.equal(longest.severity, 'critical', 'a chain is worth its best link');
  assert.equal(longest.proven, false, 'one unproven step makes the whole route a hypothesis');

  const proven = await A.paths(eng, { provenOnly: true });
  assert.ok(proven.every((p) => p.proven));
  assert.ok(proven.every((p) => p.steps.length <= 2));
});

test('a cycle does not loop', async () => {
  const a = await node('host', 'a.example.com');
  const b = await node('host', 'b.example.com');
  await A.record({ engagementId: 'eng_cycle', src: a, dst: b, technique: 'pivot', proven: true });
  await A.record({ engagementId: 'eng_cycle', src: b, dst: a, technique: 'pivot back', proven: true });
  const p = await A.paths('eng_cycle');
  assert.ok(p.length > 0);
  assert.ok(p.every((x) => x.steps.length <= 2));
});

test('the summary reports proven access only', async () => {
  const s = await A.summary(U, eng);
  assert.match(s, /PROVEN ACCESS/);
  assert.match(s, /app\.example\.com\/api\/orders/);
  assert.ok(!/reused password/.test(s), 'the unproven step stays out of the summary');
  assert.equal(await A.summary(U, 'eng_none'), '');
});

test('forgetting a host takes what hangs off it with it', async () => {
  const before = (await M.graph(U)).nodes.length;
  const gone = await M.forget(U, 'beta.example.com');
  assert.ok(gone >= 1);
  assert.ok((await M.graph(U)).nodes.length < before);
  assert.equal(await M.findNode(U, 'host', 'beta.example.com'), null);
  assert.ok(await M.findNode(U, 'host', 'app.example.com'), 'and leaves the rest alone');
});
