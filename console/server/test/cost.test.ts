import './helpers.ts';
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { run as q } from '../src/db.ts';

const { backfillCost, costOf, priceFor, normalizeModel } = await import('../src/engine/pricing.ts');

test('model prices: Claude ids and aliases, dated ids, the user rules first, unknown models', () => {
  assert.deepEqual(priceFor('claude-opus-5-6'), { input: 4, output: 20, cached: 0.2 });
  assert.deepEqual(priceFor('opus'), priceFor('claude-opus-5-6'), 'Claude Code alias');
  assert.deepEqual(priceFor('anthropic/claude-sonnet-4.6'), { input: 3, output: 15, cached: 0.3 }, 'OpenRouter-style id');
  assert.deepEqual(priceFor('claude-opus-4-20250514'), { input: 15, output: 75, cached: 1.5 });
  assert.deepEqual(priceFor('claude-opus-4-6'), { input: 5, output: 25, cached: 0.5 });
  assert.equal(priceFor('claude-haiku-5-5', [], 150_000)!.input, 0.5, 'long Haiku 5.5 prompts cost more');
  assert.deepEqual(priceFor('gpt-6.2-sol'), { input: 2, output: 10, cached: 0.1 });
  assert.deepEqual(priceFor('openai/gpt-6.3-astra', [], 300_000), { input: 16, output: 60, cached: 0.8 }, 'long OpenAI prompts cost more');
  assert.equal(priceFor('gemini-3.5-flash'), null);
  assert.deepEqual(priceFor('gpt-6.3-astra', [{ match: 'gpt-6*', input: 1.25, output: 10 }]), { input: 1.25, output: 10, cached: undefined });
  assert.equal(priceFor('claude-opus-5-6', [{ match: 'claude-opus-5-6', input: 1, output: 1 }])!.input, 1, 'your price wins');
  assert.equal(normalizeModel('Claude-Sonnet-5.6'), 'claude-sonnet-5-6');
  // 1M fresh input + 1M cached + 1M output on Opus 5.6 = 4 + 0.2 + 20
  assert.equal(+costOf({ input: 2_000_000, cached: 1_000_000, output: 1_000_000 }, priceFor('opus')!).toFixed(4), 24.2);
});

test('runs saved before costs existed are priced from their steps; steps kept from an earlier run are not in the total', () => {
  const usage = { input: 1_000_000, output: 0 };
  const st = (): any => ({ startedAt: 100, nodes: {
    kept: { model: 'opus', usage, finishedAt: 50 }, own: { model: 'gpt-6.2-sol', usage, finishedAt: 200 },
    odd: { model: 'mystery-1', usage, finishedAt: 200 }, none: { usage: { input: 0, output: 0 } } } });
  const s = backfillCost(st());
  assert.equal(s.costUsd, 2);
  assert.equal(s.nodes.kept.costUsd, 4);
  assert.deepEqual(s.unpriced, ['mystery-1']);
  assert.equal(backfillCost(s).costUsd, 2, 'doing it again adds nothing');
  // A price added later counts the step that had none.
  const later = backfillCost(s, [{ match: 'mystery-*', input: 1, output: 1 }]);
  assert.equal(later.costUsd, 3);
  assert.equal(later.unpriced, undefined);
});

test('a run stops when its estimated cost passes the dollar budget, and the cost is in the run state', { timeout: 60_000 }, async () => {
  const { getLiveRun, startRun } = await import('../src/engine/executor.ts');
  q("INSERT OR IGNORE INTO users (id,email,name,password_hash,created_at,settings_json) VALUES ('u_cost','cost@t','C','x',0,'{}')");
  // The simulated model, priced high enough that its first answer goes over a 1-cent budget.
  q("UPDATE users SET settings_json=? WHERE id='u_cost'", JSON.stringify({ limits: { maxUsdPerRun: 0.01, prices: [{ match: 'sim-*', input: 1000, output: 1000 }] } }));
  const agent = (id: string) => ({ id, type: 'agent', position: { x: 0, y: 0 }, data: { label: id, agentName: id, instruction: 'Write a paragraph.', providerId: 'sandbox', model: 'sim-swift', outputFormat: 'markdown' } });
  const graph: any = {
    nodes: [{ id: 'tri', type: 'trigger', position: { x: 0, y: 0 }, data: { label: 'T', mode: 'manual' } }, agent('a'), agent('b')],
    edges: [{ id: 'e1', source: 'tri', target: 'a' }, { id: 'e2', source: 'a', target: 'b' }],
  };
  const id = startRun({ userId: 'u_cost', graph, workflowName: 'cost', input: '', trigger: 'manual' });
  let st: any;
  for (let i = 0; i < 400; i++) {
    st = getLiveRun(id)?.state;
    if (st && !['running', 'waiting'].includes(st.status)) break;
    await new Promise((r) => setTimeout(r, 100));
  }
  assert.ok(st.costUsd > 0.01, `cost was ${st.costUsd}`);
  assert.equal(st.status, 'failed');
  assert.match(st.error || '', /estimated cost passed its budget of \$0\.01/);
  assert.notEqual(st.nodes.b?.status, 'done', 'the next step does not run');
});
