import './helpers.ts';
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { run } from '../src/db.ts';
import { applyWorkspaceChange, commitRun, latestProject, saveBaseFiles, workspaceFiles } from '../src/engine/project.ts';
import { checkWrites, dependencies } from '../src/engine/validation.ts';

const graph = { nodes: ['a','b'].map(id => ({ id, type: 'agent', position: { x: 0, y: 0 }, data: {} })), edges: [] };
const edge = { id: 'e', source: 'a', target: 'b' };
test('invalid edges and cycles are rejected before execution', () => {
  assert.throws(() => dependencies({ ...graph, edges: [{ ...edge, target: 'missing' }] }), /Unknown/);
  assert.throws(() => dependencies({ ...graph, edges: [edge, { id: 'f', source: 'b', target: 'a' }] }), /Circular/);
});
test('only divergent parallel writes conflict', () => {
  const state: any = { nodes: { a: { files: { x: '1' } }, b: { files: { x: '2' } } } };
  assert.throws(() => checkWrites(graph, state, dependencies(graph), true), /Conflicting/);
  checkWrites(graph, state, dependencies({ ...graph, edges: [edge] }), true);
  state.nodes.b.files.x = '1';
  checkWrites(graph, state, dependencies(graph), true);
});

test('failed runs stay private, retries replace their own results and respect later edits', () => {
  run("INSERT INTO users(id,email,name,password_hash,created_at) VALUES('u','test','test','x',0)");
  run("INSERT INTO projects(id,user_id,name,created_at,updated_at) VALUES('p','u','project',0,0)");
  run("INSERT INTO sessions(id,user_id,title,created_at,updated_at,project_id) VALUES('s','u','chat',0,0,'p')");
  const state = (x: string | null) => JSON.stringify({ nodes: { a: { files: { x } } } });
  run("INSERT INTO runs(id,user_id,session_id,workflow_name,trigger,status,graph_json,state_json,started_at) VALUES('r','u','s','test','manual','failed',?,?,0)",JSON.stringify(graph),state('partial'));
  assert.deepEqual(commitRun('r'), []);
  assert.equal(latestProject('s'), null);
  run("UPDATE runs SET status='completed',state_json=? WHERE id='r'", state('first'));
  assert.equal(commitRun('r').length, 1);
  assert.deepEqual(commitRun('r'), []);
  run("UPDATE runs SET state_json=? WHERE id='r'", state('second'));
  assert.equal(commitRun('r')[0].after, 'second');
  applyWorkspaceChange('p', { source: 'edit', summary: 'manual', files: [{ path: 'x', after: 'mine' }] });
  run("UPDATE runs SET state_json=? WHERE id='r'", state('third'));
  assert.throws(() => commitRun('r'), /conflict/);
  assert.equal(workspaceFiles('p')[0].content, 'mine');
  run("INSERT INTO runs(id,user_id,session_id,workflow_name,trigger,status,graph_json,state_json,started_at) VALUES('del','u','s','test','manual','completed',?,?,1)",JSON.stringify(graph),state(null));
  saveBaseFiles('del', [{ path: 'x', content: 'mine' }]);
  assert.equal(commitRun('del')[0].kind, 'D');
  assert.equal(latestProject('s'), null);
});

test('file references select only project paths and bound context', async () => {
  const { fileReferences } = await import('../src/engine/project.ts');
  const files = [{ path: 'src/a.ts', content: 'a'.repeat(7000) }, { path: 'b', content: 'private' }];
  const result = fileReferences(files, 'Read @src/a.ts, @src/a.ts and @../b');
  assert.match(result, /truncated/);
  assert.doesNotMatch(result, /private/);
  assert.ok(result.length < 6100);
});

test('check discovery uses fixed commands, ordered from typecheck to build', async () => {
  const { projectChecks } = await import('../src/engine/validation.ts');
  const pkg = JSON.stringify({ scripts: { build: 'vite', test: 'node --test', typecheck: 'tsc', unknown: 'ignored' } });
  assert.deepEqual(projectChecks(new Map([['package.json',pkg],['package-lock.json','']])), ['npm ci','npm run typecheck','npm run test','npm run build']);
  assert.equal(projectChecks(new Map([['index.html','']])).length, 1);
  assert.deepEqual(projectChecks(new Map([['notes.txt','']])), []);
  assert.deepEqual(projectChecks(new Map([['go.mod','']])), ['go vet ./...', 'go build ./...', 'go test ./...']);
  assert.deepEqual(projectChecks(new Map([['Cargo.toml','']])), ['cargo build --all-targets', 'cargo test']);
  assert.ok(projectChecks(new Map([['tests/test_api.py','']])).includes('python -m pytest'));
});

test('delivery summary reports added packages and example keys without exposing values', async () => {
  const { setupChanges } = await import('../src/engine/reducer.ts');
  assert.deepEqual(setupChanges([
    { path: 'web/package.json', content: '{"dependencies":{"a":"1","b":"2"}}', base: '{"dependencies":{"a":"1"}}' },
    { path: '.env.example', content: 'KEEP=1\nexport NEW=hidden', base: 'KEEP=0' },
    { path: '.env', content: 'PRIVATE=hidden' },
  ]), { packages: ['b'], variables: ['NEW'] });
});
