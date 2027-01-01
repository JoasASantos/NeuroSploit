import './helpers.ts';
import assert from 'node:assert/strict';
import { test } from 'node:test';

const { actorHashOf, append, auditPublicKey, chainOf, checkHead, GENESIS, head, redactActor, signHead, verify } = await import('../src/offensive/audit.ts');
const { all, run: q } = await import('../src/db.ts');

const act = (o: Partial<Parameters<typeof append>[0]> = {}) =>
  append({ actionId: `a_${Math.random().toString(36).slice(2, 8)}`, userId: 'u_a', runId: 'r1', engagementId: 'eng_1', kind: 'intrusive', tool: 'nuclei', target: 'app.example.com', decision: 'approved', outcome: 'running', full: { args: { secret: 'hunter2' } }, ...o });

test('the first link follows the genesis hash, and each one covers the last', () => {
  const a = act();
  assert.equal(a.prevHash, GENESIS);
  const b = act();
  assert.equal(b.prevHash, a.hash);
  assert.equal(head()!.hash, b.hash);
  assert.equal(verify().ok, true);
});

test('the arguments are proved, not stored', () => {
  const a = act({ full: { args: { password: 'swordfish' } } });
  const row = all('SELECT * FROM audit_chain WHERE seq=?', a.seq)[0];
  assert.equal(JSON.stringify(row).includes('swordfish'), false, 'nothing of the arguments reaches the chain');
  assert.match(a.digest, /^[0-9a-f]{64}$/, 'but their hash does, so a copy can be checked against it');
});

test('editing a link is caught, and the break is named', () => {
  const v0 = verify();
  assert.equal(v0.ok, true);
  const target = all('SELECT seq FROM audit_chain ORDER BY seq ASC LIMIT 1')[0].seq;

  q('UPDATE audit_chain SET target=? WHERE seq=?', 'payments.example.com', target);
  const v = verify();
  assert.equal(v.ok, false);
  assert.equal((v as any).brokeAt, target);
  assert.match((v as any).why, /changed after it was written/);

  q('UPDATE audit_chain SET target=? WHERE seq=?', 'app.example.com', target);
  assert.equal(verify().ok, true, 'and it holds again once the value is put back');
});

test('removing a link breaks every link after it', () => {
  const keep = head()!.hash;
  const mid = all('SELECT seq FROM audit_chain ORDER BY seq ASC')[1].seq;
  const row = all('SELECT * FROM audit_chain WHERE seq=?', mid)[0];

  q('DELETE FROM audit_chain WHERE seq=?', mid);
  const v = verify();
  assert.equal(v.ok, false);
  assert.match((v as any).why, /removed or reordered/);

  q(
    'INSERT INTO audit_chain (seq, action_id, actor_hash, user_id, run_id, engagement_id, step, kind, tool, target, decision, outcome, detail, digest, prev_hash, hash, created_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)',
    row.seq, row.action_id, row.actor_hash, row.user_id, row.run_id, row.engagement_id, row.step, row.kind, row.tool,
    row.target, row.decision, row.outcome, row.detail, row.digest, row.prev_hash, row.hash, row.created_at,
  );
  assert.equal(verify().ok, true);
  assert.equal(head()!.hash, keep);
});

test('a signed head verifies, and anything but the head that was signed does not', () => {
  const signed = signHead()!;
  assert.equal(checkHead(signed).ok, true);
  assert.match(auditPublicKey().publicKey, /^[A-Za-z0-9+/=]+$/);

  // seq and hash are both inside what was signed, so changing either breaks the signature before the chain
  // is even consulted. That is the order we want: a forged claim is rejected on its own terms.
  assert.match(checkHead({ ...signed, hash: 'f'.repeat(64) }).why!, /not signed by that key/);
  assert.match(checkHead({ ...signed, seq: signed.seq + 1000 }).why!, /not signed by that key/);
  assert.match(checkHead({ ...signed, signature: Buffer.from('x'.repeat(64)).toString('base64url') }).why!, /not signed by that key/);
});

test('the two mechanisms catch different things: a changed field, and a replaced hash', () => {
  const signed = signHead()!;

  // A field edited in place leaves the stored hash alone, so only the walk notices.
  q('UPDATE audit_chain SET detail=? WHERE seq=?', 'tampered', signed.seq);
  assert.equal(checkHead(signed).ok, true, 'the head is still the head that was signed');
  const v = verify();
  assert.equal(v.ok, false, 'but the link no longer hashes to what it says');
  assert.equal((v as any).brokeAt, signed.seq);
  q('UPDATE audit_chain SET detail=? WHERE seq=?', '', signed.seq);
  assert.equal(verify().ok, true);

  // Replacing the hash to make the walk agree is what the signed head is for.
  const row = all('SELECT * FROM audit_chain WHERE seq=?', signed.seq)[0];
  q('UPDATE audit_chain SET hash=? WHERE seq=?', 'a'.repeat(64), signed.seq);
  const r = checkHead(signed);
  assert.equal(r.ok, false);
  assert.match(r.why!, /was rewritten/);
  q('UPDATE audit_chain SET hash=? WHERE seq=?', row.hash, signed.seq);
  assert.equal(checkHead(signed).ok, true);
});

test('redacting a person keeps every hash, so the chain and its signed heads still hold', () => {
  const before = verify();
  assert.equal(before.ok, true);
  const signed = signHead()!;

  const r = redactActor('u_a', 'account removed');
  assert.ok(r.links > 0);

  const after = verify();
  assert.equal(after.ok, true, 'a redaction must never look like an attack');
  assert.equal(checkHead(signed).ok, true, 'a head signed before it still verifies');

  const rows = all('SELECT user_id, actor_hash FROM audit_chain WHERE actor_hash=?', actorHashOf('u_a'));
  assert.ok(rows.length > 0);
  assert.ok(rows.every((x: any) => x.user_id === null), 'the name is gone');
  assert.ok(rows.every((x: any) => x.actor_hash === actorHashOf('u_a')), 'and the actions are still provably one actor');
});

test('the redaction is itself on the record', () => {
  const last = all("SELECT * FROM audit_chain WHERE tool='redactActor' ORDER BY seq DESC LIMIT 1")[0];
  assert.ok(last, 'it was appended, not inferred from a gap');
  assert.match(last.detail, /lost their actor name/);
  assert.match(last.detail, /account removed/);
});

test('an engagement can be handed over with its own links only', () => {
  act({ engagementId: 'eng_2', tool: 'ffuf' });
  const one = chainOf('eng_2');
  assert.equal(one.length, 1);
  assert.equal(one[0].tool, 'ffuf');
  assert.ok(chainOf('eng_1').length > 1);
  assert.equal(chainOf('eng_nope').length, 0);
});
