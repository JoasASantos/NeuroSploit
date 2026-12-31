import './helpers.ts';
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { all, get, run as q } from '../src/db.ts';
import { finished, lineGraph, mockModel } from './mock-model.ts';

const { startRun, resumeRunById } = (await import('../src/engine/executor.ts')) as any;
const { budgetsOf, budgetStop, periodOf, recordSpending, removeBudget, saveBudget, setBudgetNotifier } = await import('../src/engine/budget.ts');

const user = (id: string) => q("INSERT INTO users (id,email,name,password_hash,created_at) VALUES (?,?,?,'x',0)", id, `${id}@t`, id);
const project = (id: string, u: string) => q('INSERT INTO projects (id,user_id,name,created_at,updated_at) VALUES (?,?,?,0,0)', id, u, id);
const spend = (userId: string, input: number, more: any = {}) => recordSpending({ userId, providerId: 'p', keyId: 'main', model: 'claude-opus-5-6', billed: true, usage: { input, output: 0 }, ...more });

test('a budget counts its own project and period, warns once at 80% and once at 100%', async () => {
  user('b1'); project('pa', 'b1'); project('pb', 'b1');
  const notices: string[] = [];
  setBudgetNotifier(async (_u, n) => void notices.push(n.title));
  saveBudget('b1', { projectId: 'pa', period: 'month', usd: 4, tokens: null, subscriptions: false });
  spend('b1', 900_000, { projectId: 'pb' });
  assert.equal(budgetsOf('b1')[0].spentUsd, 0, 'another project');
  spend('b1', 800_000, { projectId: 'pa' }); // $3.20
  spend('b1', 10_000, { projectId: 'pa' });
  assert.equal(budgetStop('b1', 'pa'), null);
  spend('b1', 200_000, { projectId: 'pa' });
  spend('b1', 1_000, { projectId: 'pa' });
  assert.deepEqual(notices, ['Monthly budget of the project "pa": 80% used', 'Monthly budget of the project "pa": used up']);
  assert.match(budgetStop('b1', 'pa')!, /used up: \$4\.0\d of \$4\.00/);
  assert.equal(budgetStop('b1', 'pb'), null);
  assert.equal(budgetStop('b1', null), null);
  q('UPDATE spending SET created_at=? WHERE user_id=?', periodOf('month').since - 1, 'b1');
  assert.equal(budgetStop('b1', 'pa'), null, 'a new month starts at zero');
  setBudgetNotifier(undefined);
});

test('subscriptions count only when asked, and nobody touches another person\'s budget', () => {
  user('b2'); user('b3'); project('pc', 'b3');
  const id = saveBudget('b2', { projectId: null, period: 'day', usd: null, tokens: 1000, subscriptions: false });
  spend('b2', 5000, { billed: false });
  assert.equal(budgetStop('b2'), null);
  saveBudget('b2', { projectId: null, period: 'day', usd: null, tokens: 1000, subscriptions: true }, id);
  assert.match(budgetStop('b2', null, false)!, /tokens/);
  assert.throws(() => saveBudget('b2', { projectId: null, period: 'day', usd: 1, tokens: null, subscriptions: false }), /already a daily/);
  assert.throws(() => saveBudget('b2', { projectId: 'pc', period: 'day', usd: 1, tokens: null, subscriptions: false }), /Project not found/);
  assert.throws(() => saveBudget('b3', { projectId: null, period: 'day', usd: 1, tokens: null, subscriptions: false }, id), /not found/);
  assert.equal(removeBudget('b3', id), false);
});

test('a run stops when the budget is used up, keeps its finished step, and goes on after the budget is raised', async () => {
  const m = await mockModel('b4', () => 'done');
  const id = saveBudget('b4', { projectId: null, period: 'month', usd: null, tokens: 105, subscriptions: false });
  const runId = startRun({ userId: 'b4', graph: lineGraph(m.providerId, [{}, {}]), workflowName: 'B', input: 'go', trigger: 'manual' });
  const st = await finished(runId);
  assert.equal(st.status, 'failed');
  assert.match(st.error, /Monthly budget is used up.*Raise it in Usage/);
  assert.equal(st.nodes.s1.status, 'done', 'the finished step is kept');
  assert.equal(m.requests.length, 1);
  // Starting again does not reach the model at all.
  const again = startRun({ userId: 'b4', graph: lineGraph(m.providerId, [{}]), workflowName: 'B', input: 'go', trigger: 'manual' });
  assert.match((await finished(again)).error, /used up/);
  assert.equal(m.requests.length, 1);
  saveBudget('b4', { projectId: null, period: 'month', usd: null, tokens: 1_000_000, subscriptions: false }, id);
  await new Promise((r) => setTimeout(r, 100));
  resumeRunById(runId, 'b4');
  const end = await finished(runId);
  assert.equal(end.status, 'completed', end.error);
  const steps = m.requests.map((r) => r.system.match(/^You are (Step \d)/)?.[1]).filter(Boolean);
  assert.deepEqual(steps, ['Step 1', 'Step 2'], 'only the missing step ran');
  assert.deepEqual(all('SELECT DISTINCT run_id FROM spending WHERE user_id=?', 'b4').map((r) => r.run_id), [runId]);
  assert.equal(get('SELECT COUNT(*) AS n FROM spending WHERE user_id=?', 'b4')!.n, m.requests.length, 'every call is written down');
  m.close();
});
