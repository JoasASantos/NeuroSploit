import assert from 'node:assert/strict';
import { test } from 'node:test';

const { check, contains, covers, fits, hostOf, narrow, scopeProblem } = await import('../src/offensive/scope.ts');

const scope = (inScope: string[], outOfScope: string[] = []) => ({ inScope, outOfScope });

test('a target is reduced to the host it names, however it is written', () => {
  for (const [given, want] of [
    ['https://app.example.com/orders?id=1', 'app.example.com'],
    ['app.example.com:8443', 'app.example.com'],
    ['APP.Example.Com.', 'app.example.com'],
    ['http://10.0.0.5:3000/x', '10.0.0.5'],
    ['[2001:db8::1]:443', '2001:db8::1'],
    ['', ''],
  ] as const) assert.equal(hostOf(given), want, given);
});

test('a rule covers the host it names, a wildcard covers the apex too, and a dot is never a wildcard', () => {
  assert.ok(covers('example.com', 'https://example.com/x'));
  assert.ok(!covers('example.com', 'app.example.com'), 'a bare domain does not reach below itself');
  assert.ok(covers('*.example.com', 'app.example.com'));
  assert.ok(covers('*.example.com', 'deep.app.example.com'));
  assert.ok(covers('*.example.com', 'example.com'), 'the apex is covered, because authorizing the subdomains and not the domain surprises everyone');
  assert.ok(!covers('*.example.com', 'notexample.com'));
  assert.ok(!covers('a.example.com', 'aXexample.com'), 'the dot is a dot');
});

test('a network rule covers the addresses in it and nothing else', () => {
  assert.ok(covers('10.0.0.0/8', '10.1.2.3'));
  assert.ok(!covers('10.0.0.0/8', '11.1.2.3'));
  assert.ok(covers('192.168.1.0/24', '192.168.1.255'));
  assert.ok(!covers('192.168.1.0/24', '192.168.2.1'));
  assert.ok(!covers('10.0.0.0/8', 'example.com'), 'a name is not an address');
  assert.ok(!covers('10.0.0.999/8', '10.0.0.1'), 'a malformed rule covers nothing');
});

test('an exclusion refuses before an allowance is looked for', () => {
  const s = scope(['*.example.com'], ['payments.example.com']);
  assert.equal(check(s, 'app.example.com').allowed, true);

  const out = check(s, 'https://payments.example.com/charge');
  assert.equal(out.allowed, false);
  assert.match((out as any).why, /out of scope/);
  assert.match((out as any).why, /nobody can approve past it/, 'the refusal says it cannot be approved away');
});

test('a host nobody allowed is refused, and the reason says what is in scope', () => {
  const d = check(scope(['app.example.com']), 'other.example.com');
  assert.equal(d.allowed, false);
  assert.match((d as any).why, /app\.example\.com/);
});

test('containment is between rules: a wildcard holds its subdomains, a host holds only itself', () => {
  assert.ok(contains('*.example.com', 'app.example.com'));
  assert.ok(contains('*.example.com', '*.app.example.com'));
  assert.ok(contains('*.example.com', 'example.com'));
  assert.ok(contains('example.com', 'example.com'));
  assert.ok(!contains('example.com', '*.example.com'), 'one host never contains a whole wildcard');
  assert.ok(!contains('app.example.com', 'other.example.com'));
  assert.ok(contains('10.0.0.0/8', '10.1.0.0/16'));
  assert.ok(!contains('10.1.0.0/16', '10.0.0.0/8'), 'a smaller network never contains a larger one');
  assert.ok(contains('10.0.0.0/8', '10.1.2.3'));
  assert.ok(!contains('10.0.0.0/8', '*.example.com'));
  assert.ok(!contains('example.com', '10.0.0.0/8'), 'a host rule never contains a network');
  assert.ok(contains('*', 'anything.at.all'));
  assert.ok(!contains('example.com', '*'));
});

test('a proposal may narrow the grant and may never widen it', () => {
  const grant = scope(['*.example.com'], ['payments.example.com']);

  assert.equal(fits(grant, scope(['app.example.com'])).allowed, true);
  assert.equal(fits(grant, scope(['*.example.com'])).allowed, true);

  const wider = fits(grant, scope(['*.example.com', 'other.test']));
  assert.equal(wider.allowed, false);
  assert.match((wider as any).why, /other\.test/);
  assert.match((wider as any).why, /never widen/);

  const excluded = fits(grant, scope(['payments.example.com']));
  assert.equal(excluded.allowed, false);
  assert.match((excluded as any).why, /excluded by your own scope/);
});

test('a boundary that names nothing, or names everything, is not a boundary', () => {
  assert.match(scopeProblem(scope([]))!, /nothing that is in scope/);
  assert.match(scopeProblem(scope(['*']))!, /every address/);
  assert.match(scopeProblem(scope(['0.0.0.0/0']))!, /every address/);
  assert.equal(scopeProblem(scope(['app.example.com'])), null);

  const d = fits(scope(['*.example.com']), scope(['*']));
  assert.equal(d.allowed, false, 'a proposal cannot ask for everything even under a narrower grant');
});

test('the enforced boundary keeps both sides exclusions, even one the proposal left out', () => {
  const s = narrow(scope(['*.example.com'], ['payments.example.com']), scope(['app.example.com'], ['beta.example.com']));
  assert.deepEqual(s.inScope, ['app.example.com']);
  assert.deepEqual([...s.outOfScope].sort(), ['beta.example.com', 'payments.example.com']);
  assert.equal(check(s, 'payments.example.com').allowed, false, 'the grant exclusion still bites after narrowing');
});
