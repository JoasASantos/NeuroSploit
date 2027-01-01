import './helpers.ts';
import assert from 'node:assert/strict';
import { after, test } from 'node:test';
import { finished, lineGraph, mockModel, type MockRequest } from './mock-model.ts';

const { contractOf } = await import('../src/engine/contract.ts');
const { isRequirementsFile, parseRequirements, setRequirements } = await import('../src/engine/requirements.ts');
const { applyEdit } = await import('../src/engine/workflow-edit.ts');
const { planWorkflow } = await import('../src/engine/planner.ts');
const { createWorkflow, workflowDefinition } = await import('../src/public-api.ts');
const { saveImport } = await import('../src/engine/workflow-file.ts');
const { get } = await import('../src/db.ts');
const { hasWorkspace, startRun } = await import('../src/engine/executor.ts');

const DOC = `# Invoices

Some context.
- [ ] not a requirement: it is outside the section

## Requirements

### Import
- [ ] R1: Reads PDF invoices
      in Portuguese and English
  - the total equals the sum of the lines
  - [ ] a broken PDF gives a clear message

    and does not stop the others
- [x] **NFR-2** - Answers in under 2 seconds (optional)

### Export
1. Exports a CSV
   - file: \`exports/*.csv\`
   - kind: data
2. UTF-8: names keep their accents

\`\`\`md
- [ ] an example, not a requirement
\`\`\`
<!-- - [ ] commented out -->

## Out of scope
- mobile app
`;

test('every item of the section is read, with its checks, file, kind and number', () => {
  const r = parseRequirements(DOC);
  assert.deepEqual(r.map((d) => [d.id, d.title, d.kind, !!d.optional]), [
    ['R1', 'Reads PDF invoices in Portuguese and English', 'other', false],
    ['NFR-2', 'Answers in under 2 seconds', 'other', true],
    ['R2', 'Exports a CSV', 'data', false],
    ['R3', 'UTF-8: names keep their accents', 'other', false],
  ]);
  assert.deepEqual(r[0].criteria, ['the total equals the sum of the lines', 'a broken PDF gives a clear message and does not stop the others']);
  assert.equal(r[2].path, 'exports/*.csv');
  assert.deepEqual(parseRequirements('# T\n- a\n- [ ] one\n* [X] two\r\n').map((d) => d.title), ['one', 'two'], 'without a section: the checkboxes');
  assert.deepEqual(parseRequirements('just text\n- a list'), []);
});

test('nothing is cut in silence: what does not fit is an error with its line', () => {
  assert.throws(() => parseRequirements(`- [ ] ok\n- [ ] ${'x'.repeat(501)}`), /Line 2 .*501 characters/);
  assert.throws(() => parseRequirements('- [ ] R1: a\n- [ ] r1: b'), /Line 2 .*already used on line 1/);
  assert.throws(() => parseRequirements('- [ ] a\n  - kind: nope'), /Line 2 .*unknown kind/);
  assert.throws(() => parseRequirements('- [ ] a\n'.repeat(201)), /201 items/);
  assert.equal(parseRequirements('- [ ] a\n'.repeat(200)).length, 200);
  assert.ok(isRequirementsFile('docs/REQUIREMENTS.md') && isRequirementsFile('product-requirements.markdown'));
  assert.ok(!isRequirementsFile('requirements.txt') && !isRequirementsFile('requirements/readme.md'));
});

let plan: any;
let verifier: (ids: string[]) => string = () => '{}';
const seen: string[] = [];
const batches: string[][] = [];
const mock = await mockModel('u_req', (r: MockRequest) => {
  if (/NEUROSPLOIT_PLANNER/.test(r.system)) return seen.push(r.user), JSON.stringify(plan);
  if (/NEUROSPLOIT_DELIVERY_CHECK/.test(r.system)) return '{"delivered":true}';
  if (/NEUROSPLOIT_CONTRACT_CHECK/.test(r.system)) {
    if (!r.lastTool) return { tool: 'list_outputs', args: {} };
    const ids = [...r.user.matchAll(/"id": "([\w-]+)"/g)].map((m) => m[1]);
    batches.push(ids);
    return verifier(ids);
  }
  return 'done';
});
after(mock.close);
const ref = { providerId: mock.providerId, model: 'm' };

test('a planner that forgets, rewords or invents cannot lose a requirement; edits neither', async () => {
  const requirements = parseRequirements(DOC);
  plan = { reply: 'ok', workflow: { name: 'W', input: 'x', steps: [{ id: 'a', type: 'agent', instruction: 'x', after: [] }, { id: 'b', type: 'agent', instruction: 'y', after: ['a'] }], deliverables: [{ id: 'r1', step: 'a', kind: 'code' }, { id: 'R2', title: 'Reworded', criteria: [], step: 'a' }, { id: 'extra', title: 'A summary', step: 'b' }] } };
  const p = await planWorkflow({ userId: 'u_req', message: 'build it', history: [], current: null, ref, requirements });
  const g = p.workflow!.graph;
  const [a, b] = g.nodes.filter((n) => n.type === 'agent').map((n) => n.id);
  assert.match(seen.at(-1)!, /NFR-2: Answers in under 2 seconds \(optional\)/);
  assert.deepEqual(contractOf(g).map((d) => [d.id, d.title, d.step, d.kind]), [
    ['R1', requirements[0].title, a, 'code'], ['NFR-2', 'Answers in under 2 seconds', b, 'other'],
    ['R2', 'Exports a CSV', a, 'data'], ['R3', 'UTF-8: names keep their accents', b, 'other'], ['extra', 'A summary', b, 'other'],
  ]);
  assert.deepEqual(contractOf(g)[0].criteria, requirements[0].criteria);

  const e = applyEdit(g, { deliverables: [{ id: 'R1', title: 'weaker', criteria: [], step: b }] } as any, 'u_req');
  assert.deepEqual(contractOf(e).map((d) => d.id), ['R1', 'NFR-2', 'R2', 'R3'], 'only the item that was not a requirement could go');
  assert.equal(contractOf(e)[0].title, requirements[0].title);
  assert.equal(contractOf(e)[0].step, b, 'who does it can change');
  const gone = applyEdit(g, { remove: [a] } as any, 'u_req');
  assert.ok(contractOf(gone).every((d) => d.step === b), 'a removed step hands its requirements over');
  const v2 = applyEdit(g, { requirements: parseRequirements('- [ ] R1: New text') } as any, 'u_req');
  assert.deepEqual(contractOf(v2).map((d) => [d.id, d.title, d.step]), [['R1', 'New text', a], ['extra', 'A summary', b]], 'a new version of the file replaces the old items');
});

test('a long list is checked in parts, and one the check skipped is not proved', async () => {
  const items = parseRequirements(Array.from({ length: 30 }, (_, i) => `- [ ] item ${i + 1}`).join('\n'));
  const graph = lineGraph(mock.providerId, [{}]) as any;
  setRequirements(graph, items);
  verifier = (ids) => JSON.stringify({ items: ids.filter((id) => id !== 'R30').map((id) => ({ id, status: 'met', evidence: 'seen' })) });
  const state: any = await finished(startRun({ userId: 'u_req', graph, workflowName: 'r', input: 'go', trigger: 'manual' }));
  assert.deepEqual(batches.map((b) => b.length), [12, 12, 6]);
  assert.equal(state.contract.filter((i: any) => i.status === 'met').length, 29, 'one agent answering in text is checked too');
  assert.equal(state.contract.at(-1).status, 'unverified');
});

test('from the API: the file is enough, travels with the exported workflow, and errors say the line', async () => {
  const k: any = { id: 'k', userId: 'u_req', name: 'k', scopes: ['write', 'run', 'read'], workflows: null, expiresAt: null };
  plan = { reply: 'ok', workflow: { name: 'W', input: 'x', steps: [{ id: 'a', type: 'agent', instruction: 'x', after: [] }], deliverables: [] } };
  const w = await createWorkflow(k, { requirements: DOC });
  assert.equal(w.deliverables.length, 4);
  const g = JSON.parse(get('SELECT graph_json FROM workflows WHERE id=?', w.id)!.graph_json);
  assert.match(g.nodes.find((n: any) => n.type === 'trigger').data.input, /mobile app/, 'agents get the whole file');
  const copy = saveImport('u_req', JSON.parse(JSON.stringify(workflowDefinition(k, w.id))), { canFull: false });
  assert.deepEqual(contractOf(JSON.parse(get('SELECT graph_json FROM workflows WHERE id=?', copy.workflowId)!.graph_json)).map((d) => d.requirement), ['R1', 'NFR-2', 'R2', 'R3']);
  await assert.rejects(createWorkflow(k, { requirements: '- [ ] a\n  - kind: nope' }), /requirements: Line 2/);
  await assert.rejects(createWorkflow(k, { requirements: 'nothing here' }), /no items found/);
});

test('a step that promised a text file by name can save it, whatever its output format', () => {
  const can = (path: string, step: any = { outputFormat: 'html' }) => {
    const graph = lineGraph('p', [step]);
    setRequirements(graph, parseRequirements(`- [ ] a page\n  - file: ${path}`));
    return hasWorkspace({ graph } as any, graph.nodes[1].id);
  };
  assert.ok(can('converter.html') && can('data/*.csv', {}));
  assert.ok(!can('~/Videos/notes.md') && !can('video.mp4') && !can('notes.md', { tools: ['run_media_pipeline'] }));
});
