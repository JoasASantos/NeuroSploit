import './helpers.ts';
import assert from 'node:assert/strict';
import { test } from 'node:test';

const { authorize, authorizationInForce, authorizationsOf, closeEngagement, createEngagement, engagementBlocked, getEngagement, mayTouch, revoke, ScopeError, setScope } =
  await import('../src/offensive/engagement.ts');
const { run: q } = await import('../src/db.ts');

q("INSERT INTO users (id, email, name, password_hash, created_at) VALUES ('u_eng','eng@example.com','Eng','x',0)");

const DAY = 86400_000;
const grant = { inScope: ['*.example.com'], outOfScope: ['payments.example.com'] };
const open = (proposal?: { inScope: string[]; outOfScope: string[] }) =>
  createEngagement({ userId: 'u_eng', name: 'Checkout review', objective: 'unauthorized order access', grant, proposal });
const authorized = (id: string, until = Date.now() + 7 * DAY) =>
  authorize({ engagementId: id, ref: 'SOW-2026-114', authorizedBy: 'Ana Pereira, CISO', untilAt: until, actorId: 'u_eng', actor: 'eng@example.com' });

test('an engagement is born in draft and may touch nothing at all', () => {
  const e = open();
  assert.equal(e.state, 'draft');

  const why = engagementBlocked(e.id);
  assert.match(why!, /no authorization on record/);

  const d = mayTouch(e.id, 'app.example.com');
  assert.equal(d.allowed, false, 'a host inside the scope is still refused while nobody authorized the work');
});

test('a proposal that widens the grant is refused when the engagement is opened', () => {
  assert.throws(() => open({ inScope: ['*.example.com', 'other.test'], outOfScope: [] }), (e: any) => e instanceof ScopeError && /other\.test/.test(e.message));
  assert.throws(() => open({ inScope: ['*'], outOfScope: [] }), ScopeError);
});

test('the grant exclusion is inherited even when the proposal never mentions it', () => {
  const e = open({ inScope: ['*.example.com'], outOfScope: [] });
  assert.deepEqual(getEngagement(e.id)!.scope.outOfScope, ['payments.example.com']);
  authorized(e.id);
  assert.equal(mayTouch(e.id, 'payments.example.com').allowed, false);
});

test('recording who authorized it, and until when, is what opens an engagement', () => {
  const e = open();
  const a = authorized(e.id);
  assert.equal(getEngagement(e.id)!.state, 'active');
  assert.equal(authorizationInForce(e.id)!.id, a.id);
  assert.equal(engagementBlocked(e.id), null);
  assert.equal(mayTouch(e.id, 'https://app.example.com/orders').allowed, true);
});

test('an authorization with no document, nobody named, or a window in the past is refused', () => {
  const e = open();
  const base = { engagementId: e.id, ref: 'SOW-1', authorizedBy: 'Ana', untilAt: Date.now() + DAY, actorId: 'u_eng', actor: 'eng@example.com' };
  assert.throws(() => authorize({ ...base, ref: '  ' }), (x: any) => /Name the document/.test(x.message));
  assert.throws(() => authorize({ ...base, authorizedBy: '' }), (x: any) => /Name who authorized/.test(x.message));
  assert.throws(() => authorize({ ...base, untilAt: Date.now() - DAY }), (x: any) => /already ended/.test(x.message));
  assert.throws(() => authorize({ ...base, fromAt: Date.now() + 2 * DAY, untilAt: Date.now() + DAY }), (x: any) => /ends before it starts/.test(x.message));
  assert.equal(getEngagement(e.id)!.state, 'draft', 'none of those opened it');
});

test('when the window closes the work stops and the evidence stays readable', () => {
  const e = open();
  const a = authorized(e.id, Date.now() + DAY);
  const later = Date.now() + 2 * DAY;

  assert.equal(authorizationInForce(e.id, later), null);
  const why = engagementBlocked(e.id, later);
  assert.match(why!, /ended on/);
  assert.match(why!, /findings stay readable/);
  assert.equal(mayTouch(e.id, 'app.example.com', later).allowed, false);
  assert.equal(authorizationsOf(e.id)[0].id, a.id, 'the record itself is still there');
});

test('withdrawing the authorization stops the engagement at once', () => {
  const e = open();
  const a = authorized(e.id);
  assert.equal(mayTouch(e.id, 'app.example.com').allowed, true);

  revoke(a.id, 'eng@example.com');
  assert.equal(getEngagement(e.id)!.state, 'draft');
  assert.match(engagementBlocked(e.id)!, /was withdrawn by eng@example\.com/);
  assert.equal(mayTouch(e.id, 'app.example.com').allowed, false);
});

test('scope can be narrowed while it is a draft, and not after it is authorized', () => {
  const e = open();
  const narrowed = setScope(e.id, { inScope: ['app.example.com'], outOfScope: [] });
  assert.deepEqual(narrowed.scope.inScope, ['app.example.com']);
  assert.throws(() => setScope(e.id, { inScope: ['*.example.com', 'other.test'], outOfScope: [] }), ScopeError);

  authorized(e.id);
  assert.throws(() => setScope(e.id, { inScope: ['beta.example.com'], outOfScope: [] }), (x: any) => /already been authorized/.test(x.message));
  assert.equal(mayTouch(e.id, 'beta.example.com').allowed, false, 'the narrowing still holds');
});

test('a closed engagement touches nothing, and a run naming no engagement touches nothing', () => {
  const e = open();
  authorized(e.id);
  closeEngagement(e.id);
  assert.match(engagementBlocked(e.id)!, /is closed/);
  assert.equal(mayTouch(e.id, 'app.example.com').allowed, false);

  assert.match(engagementBlocked('eng_nope')!, /names no engagement that exists/);
  assert.equal(mayTouch('eng_nope', 'app.example.com').allowed, false);
});
