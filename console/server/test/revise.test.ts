import './helpers.ts';
import assert from 'node:assert/strict';
import { after, test } from 'node:test';
import { mockModel } from './mock-model.ts';

const { parseReplacement, reviseText } = await import('../src/engine/revise.ts');
let answer = '';
const mock = await mockModel('u_rev', () => answer);
after(mock.close);

test('only the selection is replaced, and its line ends stay', async () => {
  const content = 'title\n\nold line\n\nend\n';
  const start = content.indexOf('old'), end = start + 'old line\n'.length;
  answer = 'Sure:\n<replacement>\nnew line\nsecond\n</replacement>\nDone';
  const r = await reviseText({ userId: 'u_rev', name: 'a.md', content, start, end, instruction: 'rewrite', rules: '- no emojis' });
  assert.equal(content.slice(0, start) + r.replacement + content.slice(end), 'title\n\nnew line\nsecond\n\nend\n');
  const q = mock.requests.at(-1)!;
  assert.match(q.user, /<selection>\nold line\n\n<\/selection>/);
  assert.match(q.system, /no emojis/);
  assert.equal(parseReplacement('<replacement></replacement>', 'x'), '', 'a deletion is a valid change');
});

test('no usable answer, nothing selected, or too much: a clear error', async () => {
  answer = 'I would rather not';
  await assert.rejects(reviseText({ userId: 'u_rev', name: 'a', content: 'abc', start: 0, end: 3, instruction: 'x' }), /did not return a new version/);
  await assert.rejects(reviseText({ userId: 'u_rev', name: 'a', content: 'a  b', start: 1, end: 3, instruction: 'x' }), /Select the part/);
  await assert.rejects(reviseText({ userId: 'u_rev', name: 'a', content: 'a'.repeat(70_000), start: 0, end: 70_000, instruction: 'x' }), /too long/);
});
