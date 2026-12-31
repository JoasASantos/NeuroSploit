import './helpers.ts';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { after, test } from 'node:test';

// A stand-in for Docker: runs the command in the mounted folder. Only this file's own scripts go through it.
const bin = fs.mkdtempSync(path.join(os.tmpdir(), 'fake-docker-'));
fs.writeFileSync(path.join(bin, 'docker'), `#!/bin/sh
case "$1" in
  info) echo 1.0 ;;
  run) for a; do [ "$prev" = -v ] && dir=\${a%:/work}; prev=$a; done; cd "$dir" && exec sh -c "$a" ;;
esac
`, { mode: 0o755 });
process.env.PATH = `${bin}:${process.env.PATH}`;

const { addTestsStep, applyTests, provesNothing, readResults, testsRuntime, testsStep } = await import('../src/engine/acceptance.ts');
const { app, EMPTY, scenario, TESTS } = await import('./acceptance-scenario.ts');
const x = await scenario('u_acc');
after(() => (x.close(), fs.rmSync(bin, { recursive: true })));

test('the tests step goes before every first coder, after what they depend on', () => {
  const n = (id: string, data: any = {}, type = 'agent') => ({ id, type, position: { x: 0, y: 0 }, data });
  const e = (source: string, target: string) => ({ id: source + target, source, target });
  const g: any = {
    nodes: [n('t', { contract: [{ id: 'a', title: 'A', kind: 'code', criteria: [] }] }, 'trigger'), n('design'), n('back', { outputFormat: 'code' }), n('front', { outputFormat: 'code' }), n('join', { outputFormat: 'code' })],
    edges: [e('t', 'design'), e('design', 'back'), e('t', 'front'), e('back', 'join'), e('front', 'join')],
  };
  assert.ok(addTestsStep(g));
  const id = testsStep(g)!.id;
  assert.deepEqual(g.edges.filter((x: any) => x.target === id).map((x: any) => x.source).sort(), ['design', 't']);
  assert.deepEqual(g.edges.filter((x: any) => x.source === id).map((x: any) => x.target).sort(), ['back', 'front']);
  assert.equal(addTestsStep(g), false, 'only once');
  const doc: any = { nodes: [n('t', { contract: [{ id: 'a', title: 'A', kind: 'document', criteria: [] }] }, 'trigger'), n('w', { outputFormat: 'code' })], edges: [e('t', 'w')] };
  assert.equal(addTestsStep(doc), false, 'no software to deliver, no tests step');
});

test('results: a failure wins, unknown items are ignored, a crash fails the code', () => {
  const r = readResults('x\nRESULT R1 pass\nresult r2 FAIL: got 5\nRESULT R2 pass\nRESULT zz pass\nRESULT R3 passed', ['R1', 'R2', 'R3']);
  assert.deepEqual(r, { R1: { pass: true, note: '' }, R2: { pass: false, note: 'got 5' } });
  assert.equal(testsRuntime('#!/bin/sh\n# runtime: python\n'), 'python');
  assert.equal(testsRuntime('# runtime: windows'), undefined);
  assert.match(provesNothing({ ran: true, ok: false, results: r })!, /R1/);
  const item: any = { id: 'R3', title: 'x', kind: 'code', criteria: [], status: 'checking' };
  const v: any = { id: 'R3', status: 'met', evidence: 'read it' };
  assert.equal(applyTests(v, item, { ran: true, ok: false, output: 'boom', results: {} }, []).status, 'not_met');
  assert.equal(applyTests(v, { ...item, kind: 'document' }, { ran: true, ok: false, output: 'boom', results: {} }, []).status, 'met');
  assert.equal(applyTests({ ...v, status: 'not_met' }, item, { ran: true, ok: true, results: { R3: { pass: true, note: '' } } }, []).status, 'not_met', 'a pass does not hide what the verifier saw');
  assert.equal(applyTests({ ...v, status: 'unverified' }, item, { ran: true, ok: true, results: { R3: { pass: true, note: '' } } }, ['R3']).status, 'unverified', 'a test that passed before the code proves nothing');
});

test('right code: the tests failed first, pass at the end, and that is the proof', async () => {
  const { state, item, files } = await x.run();
  assert.equal(state.status, 'completed', state.error);
  assert.deepEqual([state.tests.before, state.tests.after, state.tests.early], ['failed', 'passed', []]);
  assert.match(item.evidence, /acceptance test, written before the code, passes/);
  assert.match(x.s.coder, /They are locked/);
  assert.match(x.s.facts, /were run now: passed/);
  assert.ok(files.has('acceptance/run.sh') && files.has('app.js'));
});

test('wrong code fails even if the verifier likes it and the coder rewrote the tests', async () => {
  x.s.code = x.s.finish = () => `${app('5')}\n${EMPTY}\n\`\`\`sh acceptance/extra.sh\ntrue\n\`\`\``;
  const { state, item, files } = await x.run();
  assert.equal(state.status, 'failed');
  assert.equal(item.status, 'not_met');
  assert.match(item.missing, /expected 4/);
  assert.match(files.get('acceptance/run.sh')!, /require\("\.\/app\.js"\)/);
  assert.ok(!files.has('acceptance/extra.sh'));
  x.s.finish = () => app('a + b');
  const again = await x.run();
  assert.equal(again.state.status, 'completed', 'the step that owes it gets a chance, and the tests are run again');
  x.s.code = () => app('a + b');
});

test('tests that pass without the code are sent back once, then do not count', async () => {
  x.s.tests = (n, r) => (n === 1 ? EMPTY : (assert.match(r.user, /prove nothing: sum/), TESTS()));
  const fixed = await x.run();
  assert.equal(x.s.written, 2);
  assert.deepEqual([fixed.state.status, fixed.state.tests.before], ['completed', 'failed']);
  x.s.tests = () => EMPTY;
  x.s.verdict = 'unverified';
  const never = await x.run();
  assert.deepEqual([never.state.tests.before, never.state.tests.early, never.item.status], ['passed', ['sum'], 'unverified']);
});

test('a step that checks "the previous step" is not wired to the start', async () => {
  const { specToGraph } = await import('../src/engine/planner.ts');
  const g = specToGraph({ steps: [{ id: 't', type: 'trigger' }, { id: 'a', type: 'agent', instruction: 'Write it', after: ['t'] }, { id: 'b', type: 'agent', instruction: 'Read the file made by the previous step', after: ['t'] }, { id: 'c', type: 'agent', instruction: 'Something else', after: ['t'] }, { id: 'o', type: 'output', after: ['a', 'b', 'c'] }] }, 'u_acc');
  const [a, b, c] = g.nodes.filter((n) => n.type === 'agent').map((n) => n.id);
  const into = (id: string) => g.edges.filter((e) => e.target === id).map((e) => e.source);
  assert.deepEqual(into(b), [a]);
  assert.deepEqual(into(c), [g.nodes.find((n) => n.type === 'trigger')!.id], 'steps that can start alone still do');
});

test('code nobody ran is not verified; tests, builds and inspections say which one it was', async () => {
  const { withProof } = await import('../src/engine/contract.ts');
  const v = { id: 'a', status: 'met' as const, evidence: 'Reads right.' };
  const code = { id: 'a', title: 'A tool', kind: 'code' as const, criteria: [] };
  const read = withProof(v, code, { built: false, files: ['main.c', 'README.md'] });
  assert.equal(read.status, 'unverified');
  assert.match(read.evidence, /never built or run/);
  assert.equal(withProof(v, code, { built: false, files: [] }).status, 'unverified');
  assert.equal(withProof(v, code, { built: true, files: ['main.c'] }).proof, 'build');
  assert.equal(withProof({ ...v, proof: 'test' }, code, { built: false, files: ['main.c'] }).proof, 'test');
  assert.equal(withProof(v, code, { built: false, files: ['index.html', 'style.css'] }).proof, 'inspection', 'a static page has nothing to build');
  assert.equal(withProof(v, { ...code, kind: 'document' }, { built: false, files: [] }).proof, 'inspection');
  assert.equal(withProof({ ...v, status: 'not_met', missing: 'x' }, code, { built: true, files: [] }).status, 'not_met');
});
