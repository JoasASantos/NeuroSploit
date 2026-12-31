import './helpers.ts';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { after, test } from 'node:test';

const { scenario, app } = await import('./acceptance-scenario.ts');
let docker = false;
try {
  // The image is fetched here, outside the time limits of a run.
  execFileSync('docker', ['info'], { stdio: 'ignore', timeout: 8000, killSignal: 'SIGKILL' });
  execFileSync('docker', ['pull', '-q', 'node:22-bookworm-slim'], { stdio: 'ignore', timeout: 240_000 });
  docker = true;
} catch { /* the run below then has nowhere to run them */ }
const x = await scenario('u_accd');
after(x.close);

test('with real containers: right code passes, wrong code fails', { skip: !docker && 'no Docker here' }, async () => {
  const good = await x.run();
  assert.deepEqual([good.state.status, good.state.tests.before, good.state.tests.after], ['completed', 'failed', 'passed']);
  x.s.code = x.s.finish = () => app('5');
  const bad = await x.run();
  assert.deepEqual([bad.state.status, bad.item.status], ['failed', 'not_met']);
});

test('without Docker the tests are written, not run, and nobody claims they passed', { skip: docker && 'Docker is here' }, async () => {
  x.s.verdict = 'unverified';
  const { state, item } = await x.run();
  assert.equal(state.status, 'completed');
  assert.deepEqual([state.tests.before, state.tests.after, item.status], ['not_run', 'not_run', 'unverified']);
  assert.match(x.s.facts, /not run: Docker is not running/);
});
