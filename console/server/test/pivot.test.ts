/**
 * Pivots.
 *
 * Three rules are worth pinning here, because each is a way an engagement quietly grows past what was
 * authorized: scope is checked on the far end and not on the pivot, every hop of a chain is checked too,
 * and a route nobody has pushed a packet through is a claim rather than a path.
 */
import './helpers.ts';
import assert from 'node:assert/strict';
import { test } from 'node:test';

const P = await import('../src/offensive/pivot.ts');
const { run: q } = await import('../src/db.ts');

q("INSERT INTO users (id,email,name,password_hash,created_at) VALUES ('u_piv','piv@example.com','Piv','x',0)");
const U = 'u_piv';

/** The operator's boundary: the DMZ host and one internal range, never the other. */
const SCOPE = { inScope: ['dmz.example.com', '10.0.5.0/24', '10.0.6.0/24'], outOfScope: ['10.0.6.99'] };

let n = 0;
const eng = () => `eng_piv_${++n}`;

test('a tunnel can only be put on a host inside the engagement', async () => {
  const e = eng();
  await assert.rejects(
    () => P.openPivot({ userId: U, engagementId: e, host: 'jump.notours.com', scope: SCOPE }),
    /not in this engagement/,
    'putting software on a machine is as intrusive as anything else done to it',
  );
  const p = await P.openPivot({ userId: U, engagementId: e, host: 'dmz.example.com', scope: SCOPE });
  assert.equal(p.status, 'pending');
  assert.equal(p.proven, false);
});

test('scope is checked on the far end, not on the pivot', async () => {
  const e = eng();
  const p = await P.openPivot({ userId: U, engagementId: e, host: 'dmz.example.com', scope: SCOPE });
  // The host says it can see two ranges. One of them nobody authorized.
  await P.pivotUp(p.id, { socksPort: 1080, reaches: ['10.0.5.0/24', '192.168.40.0/24'] });

  const inside = await P.route({ engagementId: e, target: '10.0.5.7', scope: SCOPE });
  assert.equal(inside.reachable, true);
  assert.equal(inside.proxy, 'socks5://127.0.0.1:1080');

  const outside = await P.route({ engagementId: e, target: '192.168.40.10', scope: SCOPE });
  assert.equal(outside.reachable, false, 'seeing a network is not permission to test it');
  assert.match(outside.why, /not in this engagement/);

  const excluded = await P.route({ engagementId: e, target: '10.0.6.99', scope: SCOPE });
  assert.equal(excluded.reachable, false, 'an exclusion wins through a tunnel exactly as it does from here');
});

test('a route is a claim until a call has gone through it', async () => {
  const e = eng();
  const p = await P.openPivot({ userId: U, engagementId: e, host: 'dmz.example.com', scope: SCOPE });
  await P.pivotUp(p.id, { socksPort: 1081, reaches: ['10.0.5.0/24'] });

  const first = await P.route({ engagementId: e, target: '10.0.5.7', scope: SCOPE });
  assert.equal(first.reachable, true);
  assert.equal(first.proven, false, 'the pivot host told us it can see this; nothing has tested it');

  await P.provedThrough(first.hops);
  const again = await P.route({ engagementId: e, target: '10.0.5.7', scope: SCOPE });
  assert.equal(again.proven, true);
});

test('a chain is only as authorized as its weakest hop', async () => {
  const e = eng();
  const first = await P.openPivot({ userId: U, engagementId: e, host: 'dmz.example.com', scope: SCOPE });
  await P.pivotUp(first.id, { socksPort: 1090, reaches: ['10.0.5.0/24'] });
  const second = await P.openPivot({ userId: U, engagementId: e, host: '10.0.5.7', scope: SCOPE, via: first.id });
  await P.pivotUp(second.id, { socksPort: 1091, reaches: ['10.0.6.0/24'] });

  const deep = await P.route({ engagementId: e, target: '10.0.6.12', scope: SCOPE });
  assert.equal(deep.reachable, true);
  assert.deepEqual(deep.hops.map((h) => h.host), ['dmz.example.com', '10.0.5.7'], 'nearest hop first');
  assert.equal(deep.proxy, 'socks5://127.0.0.1:1091', 'the far end of the chain carries the traffic');

  // The same chain, under a boundary that no longer covers the middle host.
  const narrowed = { inScope: ['dmz.example.com', '10.0.6.0/24'], outOfScope: [] };
  const refused = await P.route({ engagementId: e, target: '10.0.6.12', scope: narrowed });
  assert.equal(refused.reachable, false, 'the traffic still passes through 10.0.5.7, so 10.0.5.7 is still touched');
});

test('a tunnel cannot be chained onto one that is gone, and closing takes what stood on it', async () => {
  const e = eng();
  const first = await P.openPivot({ userId: U, engagementId: e, host: 'dmz.example.com', scope: SCOPE });
  await P.pivotUp(first.id, { socksPort: 1100, reaches: ['10.0.5.0/24'] });
  const second = await P.openPivot({ userId: U, engagementId: e, host: '10.0.5.7', scope: SCOPE, via: first.id });
  await P.pivotUp(second.id, { socksPort: 1101, reaches: ['10.0.6.0/24'] });

  const closed = await P.closePivot(first.id);
  assert.equal(closed, 2, 'a tunnel whose carrier is gone is not a tunnel');
  assert.equal((await P.route({ engagementId: e, target: '10.0.6.12', scope: SCOPE })).reachable, false);

  await assert.rejects(() => P.openPivot({ userId: U, engagementId: e, host: '10.0.5.7', scope: SCOPE, via: first.id }), /is closed/);
});

test('the shortest allowed route wins, and a proven one beats a claimed one', async () => {
  const e = eng();
  const direct = await P.openPivot({ userId: U, engagementId: e, host: 'dmz.example.com', scope: SCOPE });
  await P.pivotUp(direct.id, { socksPort: 1110, reaches: ['10.0.6.0/24'] });
  const hop1 = await P.openPivot({ userId: U, engagementId: e, host: '10.0.5.7', scope: SCOPE });
  await P.pivotUp(hop1.id, { socksPort: 1111, reaches: ['10.0.5.0/24'] });
  const hop2 = await P.openPivot({ userId: U, engagementId: e, host: '10.0.5.8', scope: SCOPE, via: hop1.id });
  await P.pivotUp(hop2.id, { socksPort: 1112, reaches: ['10.0.6.0/24'] });

  const r = await P.route({ engagementId: e, target: '10.0.6.12', scope: SCOPE });
  assert.equal(r.hops.length, 1, 'one hop beats two');
  assert.equal(r.hops[0].host, 'dmz.example.com');
});

test('a target in scope with no tunnel says which of the two it is', async () => {
  const e = eng();
  const none = await P.route({ engagementId: e, target: '10.0.5.7', scope: SCOPE });
  assert.equal(none.reachable, false);
  assert.match(none.why, /no tunnel to reach it through/);

  const p = await P.openPivot({ userId: U, engagementId: e, host: 'dmz.example.com', scope: SCOPE });
  await P.pivotUp(p.id, { socksPort: 1120, reaches: ['10.0.6.0/24'] });
  const wrong = await P.route({ engagementId: e, target: '10.0.5.7', scope: SCOPE });
  assert.match(wrong.why, /no open tunnel reaches it/);
});

test('what the agent is told names the proxy and marks a claim as a claim', async () => {
  const e = eng();
  const p = await P.openPivot({ userId: U, engagementId: e, host: 'dmz.example.com', scope: SCOPE });
  await P.pivotUp(p.id, { socksPort: 1130, reaches: ['10.0.5.0/24'] });
  const block = await P.pivotBlock(e);
  assert.match(block, /socks5:\/\/127\.0\.0\.1:1130/);
  assert.match(block, /not yet proved/);
  assert.match(block, /still touching that host/, 'the agent is told the rule, not only the route');

  await P.provedThrough((await P.route({ engagementId: e, target: '10.0.5.7', scope: SCOPE })).hops);
  assert.ok(!(await P.pivotBlock(e)).includes('not yet proved'));
});

test('nothing is said about tunnels when there are none', async () => {
  assert.equal(await P.pivotBlock(eng()), '');
});
