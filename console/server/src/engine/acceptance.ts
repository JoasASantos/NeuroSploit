/**
 * Tests before the code. When a workflow must hand over software, one step writes the acceptance tests from the
 * delivery contract before any step writes code. The tests live in acceptance/, no other step can change them, they
 * are run once before the code exists (they must fail) and again at the end, and what they say decides the verdict.
 */
import { id as newId } from '../db.ts';
import type { Graph, GraphNode } from '../types.ts';
import { contractOf, type ContractItem, type Verdict } from './contract.ts';
import { runFiles, type RunState } from './reducer.ts';
import { IMAGES } from './stacks.ts';

export const TESTS_DIR = 'acceptance/';
export const TESTS_ENTRY = 'acceptance/run.sh';
export const inTests = (p: string) => p.replace(/^(?:\.?\/)+/, '').toLowerCase().startsWith(TESTS_DIR);

export const testsStep = (g: { nodes: GraphNode[] }) => g.nodes.find((n) => n.type === 'agent' && n.data?.acceptance === true);

/** Put the tests step before the first steps that write code. Workflows without software to deliver stay as they are. */
export function addTestsStep(g: Graph): boolean {
  if (testsStep(g) || !contractOf(g).some((d) => d.kind === 'code')) return false;
  const coders = g.nodes.filter((n) => n.type === 'agent' && n.data?.outputFormat === 'code');
  const above = (id: string, seen = new Set<string>()): Set<string> => {
    for (const e of g.edges) if (e.target === id && !seen.has(e.source)) above(e.source, seen.add(e.source));
    return seen;
  };
  const first = coders.filter((n) => { const up = above(n.id); return !coders.some((c) => up.has(c.id)); });
  if (!first.length) return false;
  const node: GraphNode = {
    id: newId('age_'), type: 'agent', position: { x: 0, y: 0 },
    data: { label: 'Acceptance tests', agentName: 'Test author', acceptance: true, outputFormat: 'code', effort: 'medium', tools: [], workers: [], instruction: 'Write the acceptance tests for the delivery contract, before the code exists.' },
  };
  const inputs = new Map<string, Graph['edges'][number]>();
  for (const e of g.edges) if (first.some((n) => n.id === e.target)) inputs.set(`${e.source}:${e.sourceHandle || ''}`, e);
  // An input that itself comes after one of these steps would close a circle.
  const after = [...inputs.values()].filter((e) => !first.some((n) => n.id === e.source || above(e.source).has(n.id)));
  g.edges.push(...after.map((e) => ({ id: newId('e_'), source: e.source, target: node.id, sourceHandle: e.sourceHandle ?? null, targetHandle: null })));
  g.edges.push(...first.map((n) => ({ id: newId('e_'), source: node.id, target: n.id, sourceHandle: null, targetHandle: null })));
  g.nodes.splice(g.nodes.findIndex((n) => n.id === first[0].id), 0, node);
  return true;
}

/** What the tests step is told, with the contract as it is now. */
export const testsBrief = (g: Graph, existing: boolean) => `# You write the acceptance tests, before the code
${existing ? 'The project exists, but what is asked for is not done yet.' : 'The code does not exist yet: that is expected.'} Do not write the product, only its tests, all of them under ${TESTS_DIR}. Nobody can change them afterwards, so they must be right and fair: test what the contract says, through the interface a user of the program has (command line, HTTP, public functions, files), and nothing it does not say.
- ${TESTS_ENTRY} is required. Its first lines hold a comment "# runtime: NAME" with one of: ${Object.keys(IMAGES).join(', ')}. It is started from the project folder with sh; it installs and builds what is needed, runs every test, and exits with a code other than 0 when any fails.
- For every item it can test it prints one line: "RESULT <item id> pass" or "RESULT <item id> fail <what was expected and what happened>". An item is "pass" only if all its criteria hold.
- Before the code exists every test must fail, not pass and not hang: give every wait a time limit, and stop servers it starts.
- Print no RESULT line for an item a program cannot judge (looks, wording): someone else checks it.
- You do not need to run them: that is done for you as soon as you finish.
- In your answer, tell the people who write the code the exact interface the tests use: file names, commands, routes, ports, function names and formats. Keep to what the design before you decided.
# The contract
${contractOf(g).map((d) => `- ${d.id} (${d.kind}): ${d.title}${d.path ? ` [file: ${d.path}]` : ''}${d.criteria.map((c) => `\n  - ${c}`).join('')}`).join('\n')}`;

export const CODERS_BRIEF = `# Acceptance tests
The tests in ${TESTS_DIR} were written before the code and decide whether the work is accepted. They are locked: changes to them are ignored. Read them first, follow the interface they use, and make them pass honestly, never by recognising the test. If you can run commands, run "sh ${TESTS_ENTRY}". If a test contradicts the contract, say so in your answer instead of working around it.`;

/** The tests as their author left them, whatever another step wrote over them or next to them. */
export function lockTests(files: Map<string, string>, base: { has(path: string): boolean } | undefined, state: RunState, g: { nodes: GraphNode[] }) {
  const author = testsStep(g);
  if (!author) return;
  const theirs = new Map(runFiles(state, [{ id: author.id, outputFormat: 'code' }], { namedOnly: true }).filter((f) => inTests(f.path) && !f.partial && !f.deleted).map((f) => [f.path, f.content]));
  if (!theirs.size) return;
  for (const p of [...files.keys()]) if (inTests(p) && !theirs.has(p) && !base?.has(p)) files.delete(p);
  for (const [p, c] of theirs) files.set(p, c);
}

export const testsRuntime = (script: string) => {
  const r = script.split('\n').slice(0, 6).join('\n').match(/^#\s*runtime:\s*([\w-]+)/im)?.[1].toLowerCase();
  return r && r in IMAGES ? r : undefined;
};

export interface TestsRun {
  ran: boolean;
  /** Why they were not run. */
  why?: string;
  ok?: boolean;
  output?: string;
  results?: Record<string, { pass: boolean; note: string }>;
}

/** Item by item. A failure wins over a pass for the same item. */
export function readResults(output: string, ids: string[]): NonNullable<TestsRun['results']> {
  const out: NonNullable<TestsRun['results']> = {};
  const known = new Map(ids.map((id) => [id.toLowerCase(), id]));
  for (const m of output.matchAll(/^\s*RESULT\s+([\w-]+)\s+(pass|fail)\b[ \t:–-]*(.*)$/gim)) {
    const id = known.get(m[1].toLowerCase());
    if (!id || out[id]?.pass === false) continue;
    out[id] = { pass: m[2].toLowerCase() === 'pass', note: m[3].trim().slice(0, 400) };
  }
  return out;
}

/** Before the code: what is wrong with tests that do not fail. Null when they can be trusted. */
export function provesNothing(r: TestsRun): string | null {
  if (!r.ran) return null;
  const early = Object.entries(r.results || {}).filter(([, v]) => v.pass).map(([id]) => id);
  if (early.length) return `These tests already pass although the code does not exist, so they prove nothing: ${early.join(', ')}.`;
  return r.ok ? `${TESTS_ENTRY} succeeds although the code does not exist, so it proves nothing.` : null;
}

/**
 * What the tests say goes over what the verifier thought: a failed test is never "delivered". A pass counts when the
 * same test failed before the code existed (`early`: the ones that did not).
 */
export function applyTests(v: Verdict, d: ContractItem, r: TestsRun | null, early: string[]): Verdict {
  if (!r?.ran) return v;
  const t = r.results?.[d.id];
  const tail = (r.output || '').trim().slice(-300);
  const crashed = !r.ok && !Object.values(r.results || {}).some((x) => !x.pass);
  if (t?.pass === false || (crashed && d.kind === 'code')) {
    const missing = t ? `Its acceptance test failed: ${t.note || tail}` : `The acceptance tests did not finish: ${tail}`;
    return { ...v, status: 'not_met', evidence: 'The acceptance tests written before the code were run', missing };
  }
  if (!t || early.includes(d.id)) return v;
  if (v.status === 'not_met') return v;
  return { ...v, status: 'met', proof: 'test', evidence: `Its acceptance test, written before the code, passes. ${v.status === 'met' ? v.evidence : ''}`.trim() };
}
