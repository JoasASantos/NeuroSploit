/** One workflow with tests first, run by a pretend model. Used with a stand-in for Docker and, where there is one, with the real thing. */
import { finished, lineGraph, mockModel, type MockRequest } from './mock-model.ts';

const { addTestsStep } = await import('../src/engine/acceptance.ts');
const { startRun } = await import('../src/engine/executor.ts');
const { projectFiles } = await import('../src/engine/project.ts');

export const TESTS = (id = 'sum') => `\`\`\`sh acceptance/run.sh
# runtime: node
if node -e 'process.exit(require("./app.js").sum(2, 2) === 4 ? 0 : 1)' 2>/dev/null; then echo "RESULT ${id} pass"; else echo "RESULT ${id} fail expected 4"; exit 1; fi
\`\`\``;
export const EMPTY = '```sh acceptance/run.sh\n# runtime: node\necho "RESULT sum pass"\n```';
export const app = (body: string) => `\`\`\`js app.js\nexports.sum = (a, b) => ${body};\n\`\`\``;

export async function scenario(userId: string) {
  const s = { tests: (_n: number, _r: MockRequest) => TESTS(), code: (_r: MockRequest) => app('a + b'), finish: () => app('a + b'), verdict: 'met', written: 0, coder: '', facts: '' };
  const mock = await mockModel(userId, (r) => {
    if (/NEUROSPLOIT_DELIVERY_CHECK/.test(r.system)) return '{"delivered":true}';
    if (/NEUROSPLOIT_CONTRACT_CHECK/.test(r.system)) {
      if (!r.lastTool) return { tool: 'list_outputs', args: {} };
      s.facts = r.user;
      return JSON.stringify({ items: [...r.user.matchAll(/"id": "([\w-]+)"/g)].map((m) => ({ id: m[1], status: s.verdict, evidence: 'looked fine' })) });
    }
    if (/Still to deliver/.test(r.user)) return s.finish();
    if (/You write the acceptance tests/.test(r.user)) return s.tests(++s.written, r);
    s.coder = r.user;
    return s.code(r);
  });
  const contract = [{ id: 'sum', title: 'Adds two numbers', kind: 'code', criteria: ['2 and 2 give 4'], step: 's1' }];
  const run = async () => {
    s.written = 0;
    const graph = lineGraph(mock.providerId, [{ outputFormat: 'code' }], { contract });
    addTestsStep(graph);
    const id = startRun({ userId, graph, workflowName: 't', input: 'Write sum', trigger: 'manual' });
    const state = await finished(id, 90_000);
    return { id, state, item: state.contract[0], files: new Map(projectFiles(id).map((f) => [f.path, f.content])) };
  };
  return { s, run, close: mock.close };
}
