import assert from 'node:assert/strict';
import fs from 'node:fs';
import { builtinModules } from 'node:module';
import path from 'node:path';
import { test } from 'node:test';

const root = path.join(import.meta.dirname, '../..');

test('the server declares every package it imports (the Docker image installs only those)', () => {
  const declared = new Set(Object.keys(JSON.parse(fs.readFileSync(path.join(root, 'server/package.json'), 'utf8')).dependencies));
  const missing = new Set<string>();
  for (const f of fs.readdirSync(path.join(root, 'server/src'), { recursive: true }).map(String).filter((x) => x.endsWith('.ts'))) {
    const code = fs.readFileSync(path.join(root, 'server/src', f), 'utf8');
    for (const m of code.matchAll(/(?:^(?:import|export)\s(?!type\b)[^'"]*?from\s|^import\s|\bimport\()['"]([^'".][^'"]*)['"]/gm)) {
      const name = m[1].startsWith('@') ? m[1].split('/').slice(0, 2).join('/') : m[1].split('/')[0];
      if (!m[1].startsWith('node:') && !builtinModules.includes(name) && !declared.has(name)) missing.add(`${name} (${f})`);
    }
  }
  assert.deepEqual([...missing], []);
});

test('the image build gets the docs the app shows', () => {
  const ignored = fs.readFileSync(path.join(root, '.dockerignore'), 'utf8').split('\n').map((l) => l.trim());
  assert.ok(!ignored.includes('docs') && !ignored.includes('docs/'));
});
