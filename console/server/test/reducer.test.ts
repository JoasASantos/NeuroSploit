import assert from 'node:assert/strict';
import { test } from 'node:test';
import { applyEvent, bundleHtml, extractFiles, initialRunState, runFiles } from '../src/engine/reducer.ts';

test('fenced blocks with a path in the info string become files', () => {
  const f = extractFiles('```js src/app.js\nconsole.log(1)\n```\n```css styles/main.css\nbody{}\n```');
  assert.deepEqual(f.map((x) => x.path), ['src/app.js', 'styles/main.css']);
  assert.equal(f[0].content, 'console.log(1)');
});

test('numbered headings and prose are not mistaken for file names', () => {
  const md = '## 2.3 Database schema\n```sql\nCREATE TABLE t();\n```\nThe value of state.filters.status changes.\n```js\nx()\n```';
  const named = extractFiles(md, { namedOnly: true });
  assert.equal(named.length, 0, `got ${named.map((x) => x.path)}`);
});

test('a heading that names a real file is used as its path', () => {
  const f = extractFiles('### db/migrations/001_init.sql\n```sql\nCREATE TABLE t();\n```', { namedOnly: true });
  assert.deepEqual(f.map((x) => x.path), ['db/migrations/001_init.sql']);
});

test('patch runs: unnamed snippets never replace project files, tool edits do', () => {
  const s = initialRunState('r');
  applyEvent(s, { type: 'run:start', runId: 'r', input: '', ts: 0, nodeIds: ['a'] });
  applyEvent(s, { type: 'node:delta', nodeId: 'a', text: 'Here is a snippet:\n```html\n<div>x</div>\n```' });
  applyEvent(s, { type: 'node:file', nodeId: 'a', path: 'index.html', content: '<html>full</html>' });
  const loose = runFiles(s, [{ id: 'a', outputFormat: 'code' }]);
  const patch = runFiles(s, [{ id: 'a', outputFormat: 'code' }], { namedOnly: true });
  assert.equal(patch.find((f) => f.path === 'index.html')?.content, '<html>full</html>');
  assert.equal(patch.length, 1);
  assert.ok(loose.length >= 1);
});

test('reset_text clears a failed attempt, including its files', () => {
  const s = initialRunState('r');
  applyEvent(s, { type: 'node:file', nodeId: 'a', path: 'x.js', content: '1' });
  applyEvent(s, { type: 'node:delta', nodeId: 'a', text: 'partial' });
  applyEvent(s, { type: 'node:reset_text', nodeId: 'a' });
  assert.equal(s.nodes.a.text, '');
  assert.equal(s.nodes.a.files, undefined);
});

test('cached tokens are tracked separately', () => {
  const s = initialRunState('r');
  applyEvent(s, { type: 'node:usage', nodeId: 'a', usage: { input: 1000, output: 50, cached: 800 } });
  applyEvent(s, { type: 'node:usage', nodeId: 'a', usage: { input: 100, output: 5 } });
  assert.deepEqual(s.usage, { input: 1100, output: 55, cached: 800 });
});

test('bundleHtml inlines local CSS and JS', () => {
  const html = bundleHtml([
    { path: 'index.html', content: '<link rel="stylesheet" href="style.css"><script src="./app.js"></script>' },
    { path: 'style.css', content: 'body{color:red}' },
    { path: 'app.js', content: 'console.log(1)' },
  ])!;
  assert.match(html, /body\{color:red\}/);
  assert.match(html, /console\.log\(1\)/);
});
