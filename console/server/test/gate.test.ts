import './helpers.ts';
import assert from 'node:assert/strict';
import { after, test } from 'node:test';
import { finished, lineGraph, mockModel } from './mock-model.ts';

const { engagementOf, guard, isIntrusive, isLocal, targetOf } = await import('../src/offensive/gate.ts');
const { authorize, createEngagement } = await import('../src/offensive/engagement.ts');
const { chainOf, verify } = await import('../src/offensive/audit.ts');
const { listActions } = await import('../src/engine/actions.ts');
const { startRun } = await import('../src/engine/executor.ts');

// mockModel makes the account, so it comes first: the engagements below reference it.
// The model asks once for a host the engagement excludes, then answers, so the run ends either way.
const mock = await mockModel('u_gate', (r) => (/NEUROSPLOIT_DELIVERY_CHECK/.test(r.system) ? '{"delivered":true}' : r.lastTool ? `Result: ${r.lastTool.slice(0, 200)}` : { tool: 'http_request', args: { url: 'https://payments.example.com/charge', method: 'POST' } }), { allowPrivateNetwork: true });
after(() => mock.close());

const DAY = 86400_000;
const eng = (inScope: string[], outOfScope: string[] = []) => {
  const e = createEngagement({ userId: 'u_gate', name: 'Gate test', grant: { inScope, outOfScope } });
  authorize({ engagementId: e.id, ref: 'SOW-1', authorizedBy: 'Ana', untilAt: Date.now() + DAY, actorId: 'u_gate', actor: 'gate@example.com' });
  return e.id;
};

test('the target of a call is read from whichever argument names it', () => {
  assert.equal(targetOf('x', { url: 'https://app.example.com/a?b=1' }), 'app.example.com');
  assert.equal(targetOf('x', { target: 'App.Example.Com' }), 'app.example.com');
  assert.equal(targetOf('x', { host: '10.0.0.5' }), '10.0.0.5');
  assert.equal(targetOf('run_command', { command: 'nmap -sV app.example.com -p 443' }), 'app.example.com');
  assert.equal(targetOf('run_command', { command: 'ls -la' }), '', 'a command that names no host names no target');
  assert.equal(targetOf('x', {}), '');
});

test('this machine is not a target', () => {
  for (const h of ['localhost', '127.0.0.1', '::1', 'app.localhost', '']) assert.ok(isLocal(h), h);
  for (const h of ['app.example.com', '10.0.0.5']) assert.ok(!isLocal(h), h);
});

test('what counts as reaching a target', () => {
  assert.ok(isIntrusive({ name: 'neurosploit_run', args: {} }), 'a tool of the offensive layer always does');
  assert.ok(isIntrusive({ name: 'http_request', args: { url: 'https://app.example.com' } }), 'a request an agent shaped is as much a probe as a scanner');
  assert.ok(!isIntrusive({ name: 'http_request', args: { url: 'http://127.0.0.1:3000/x' } }), 'trying out an app here reaches nobody');
  assert.ok(isIntrusive({ name: 'x', args: {}, server: { slug: 'nukerat-c2', name: 'Nukerat', tool: 'nukerat_list_sessions' } }));
  assert.ok(!isIntrusive({ name: 'write_file', args: { path: 'a.txt' } }));
});

test('without an engagement, a call that reaches a target is refused and told what is missing', () => {
  const g = guard(undefined, { name: 'neurosploit_run', args: { target: 'app.example.com' } });
  assert.equal(g.intrusive, true);
  assert.equal((g as any).decision.allowed, false);
  assert.match((g as any).decision.why, /belongs to no engagement/);
  assert.match((g as any).decision.why, /record who authorized/);
});

test('a call that will not say what it touches cannot be checked, so it does not run', () => {
  const g = guard(eng(['app.example.com']), { name: 'neurosploit_run', args: { flags: '-sV' } });
  assert.equal((g as any).decision.allowed, false);
  assert.match((g as any).decision.why, /does not say what it would touch/);
});

test('in scope passes, out of scope does not, and the exclusion wins', () => {
  const id = eng(['*.example.com'], ['payments.example.com']);
  assert.equal((guard(id, { name: 'neurosploit_run', args: { target: 'app.example.com' } }) as any).decision.allowed, true);
  assert.equal((guard(id, { name: 'neurosploit_run', args: { target: 'other.test' } }) as any).decision.allowed, false);
  assert.match((guard(id, { name: 'neurosploit_run', args: { target: 'payments.example.com' } }) as any).decision.why, /out of scope/);
});

test('the engagement is read from the trigger, so a resume carries the same boundary', () => {
  assert.equal(engagementOf({ nodes: [{ type: 'trigger', data: { engagementId: 'eng_x' } }] }), 'eng_x');
  assert.equal(engagementOf({ nodes: [{ type: 'trigger', data: {} }] }), undefined);
  assert.equal(engagementOf({ nodes: [{ type: 'agent', data: { engagementId: 'eng_x' } }] }), undefined, 'only the trigger carries it');
});

// --- In a real run ----------------------------------------------------------

test('a step that reaches an out-of-scope host is refused by the server, never asked about', async () => {
  const id = eng(['*.example.com'], ['payments.example.com']);
  const before = verify();
  assert.equal(before.ok, true);

  const runId = startRun({
    userId: 'u_gate',
    graph: lineGraph(mock.providerId, [{ tools: ['http_request'] }], { engagementId: id }),
    workflowName: 'w', input: '', trigger: 'manual',
  });
  await finished(runId);

  const asked = listActions('u_gate', { runId });
  assert.ok(asked.length > 0, 'the attempt is on the record');
  const blocked = asked.find((a: any) => a.decision === 'blocked');
  assert.ok(blocked, 'and it was blocked');
  assert.equal(blocked.kind, 'intrusive');
  assert.match(blocked.detail, /out of scope/i);
  assert.ok(!asked.some((a: any) => a.decision === 'approved' || a.decision === 'allowed' || a.decision === 'auto'), 'nothing was waved through');

  const links = chainOf(id);
  assert.ok(links.length > 0, 'the refusal is in the chain, not only in the ledger');
  assert.equal(links.at(-1)!.decision, 'blocked');
  assert.equal(links.at(-1)!.target, 'payments.example.com');
  assert.equal(verify().ok, true);
});

test('"Reach a target" set to allow lets the testing run, and is still no way past the scope', async () => {
  // The operator's complaint: auto mode is on, the engagement is authorized, and every request of a
  // scan stops to ask the same question. Auto mode deliberately does not answer for reaching a
  // target, so the answer is a rule they set knowingly, on a page that says what it covers.
  mock.set({ actionPolicy: { intrusive: 'allow' } });
  try {
    const open = eng(['*.example.com']);
    const runId = startRun({
      userId: 'u_gate',
      graph: lineGraph(mock.providerId, [{ tools: ['http_request'] }], { engagementId: open }),
      workflowName: 'w', input: '', trigger: 'manual',
    });
    await finished(runId);
    const acted = listActions('u_gate', { runId });
    const allowed = acted.find((a: any) => a.kind === 'intrusive' && a.decision === 'allowed');
    assert.ok(allowed, 'it went through on the rule');
    assert.ok(!acted.some((a: any) => a.decision === 'approved'), 'and nobody was asked');
    // The reach is still in the chain: a rule changes who answers, never whether it is recorded.
    assert.equal(chainOf(open).at(-1)!.decision, 'allowed');
    assert.equal(verify().ok, true);

    // Same rule, same tool, a host the grant excludes: refused before the rule is ever read.
    const shut = eng(['*.example.com'], ['payments.example.com']);
    const second = startRun({
      userId: 'u_gate',
      graph: lineGraph(mock.providerId, [{ tools: ['http_request'] }], { engagementId: shut }),
      workflowName: 'w', input: '', trigger: 'manual',
    });
    await finished(second);
    const after = listActions('u_gate', { runId: second });
    assert.ok(after.some((a: any) => a.decision === 'blocked'), 'allow is not a way round the scope');
    assert.ok(!after.some((a: any) => a.decision === 'allowed'), 'and it never reached the host');
  } finally {
    mock.set();
  }
});
