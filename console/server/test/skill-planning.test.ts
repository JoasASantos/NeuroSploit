import './helpers.ts';
import assert from 'node:assert/strict';
import { test } from 'node:test';

const { skillsForPlanner } = await import('../src/routes/library.ts');
const skill = (o: any): any => ({ name: 'ep', title: 'Episode', description: 'Makes episodes', instructions: '', overrides: '', replacements: [], tools: [], ...o });

test('the planner reads a skill to its end, so deliverables named only there get a step', () => {
  const k = skill({ instructions: `${'step. '.repeat(3000)}\n### 11. Publication (always deliver)\npublicacao.md and 3 thumbnails`, overrides: 'Channel is NAME', replacements: [{ from: 'NAME', to: 'Papo' }] });
  const text = skillsForPlanner([k]);
  assert.match(text, /publicacao\.md and 3 thumbnails/);
  assert.match(text, /Channel is Papo/, "the user's adjustments and replacements apply");
  assert.match(text, /add steps for the ones no step makes/);
});

test('follow-ups keep the skills of the current workflow, once each; no skills, no block', () => {
  const a = skill({ name: 'a', instructions: 'AAA' });
  const b = skill({ name: 'b', instructions: 'BBB' });
  const text = skillsForPlanner([a], [a, b]);
  assert.equal(text.split('AAA').length, 2);
  assert.match(text, /name="b"[^>]*in-use/);
  assert.equal(skillsForPlanner([]), '');
  assert.match(skillsForPlanner([skill({ instructions: 'x'.repeat(50_000) })]), /skill text cut here/);
});
