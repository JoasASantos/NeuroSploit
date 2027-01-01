import { detectStacks, runtimeOf, type Runtime } from './stacks.ts';
import type { Graph } from '../types.ts';
import { runFiles, writeOrder, type RunState } from './reducer.ts';

/** Reject invalid wiring before any tools run. Keep the ancestry for checking parallel writes. */
export function dependencies(graph: Graph) {
  const parents = new Map(graph.nodes.map(n => [n.id, [] as string[]]));
  if (!parents.size || parents.size !== graph.nodes.length) throw new Error('Workflow needs steps with unique IDs');
  for (const { source, target } of graph.edges) {
    if (!parents.has(source) || !parents.has(target)) throw new Error(`Unknown step in connection ${source} → ${target}`);
    parents.get(target)!.push(source);
  }
  const ancestors = new Map<string, Set<string>>();
  const visiting = new Set<string>();
  function visit(id: string): Set<string> {
    if (visiting.has(id)) throw new Error(`Circular dependency at step ${id}`);
    if (ancestors.has(id)) return ancestors.get(id)!;
    visiting.add(id);
    const result = new Set(parents.get(id));
    for (const parent of parents.get(id)!) for (const prev of visit(parent)) result.add(prev);
    visiting.delete(id);
    ancestors.set(id, result);
    return result;
  }
  for (const id of parents.keys()) visit(id);
  return ancestors;
}

export function checkWrites(graph: Graph, state: RunState, ancestors: ReturnType<typeof dependencies>, patch: boolean) {
  const writers = new Map<string, { id: string; content: string | null }[]>();
  for (const { id, type, data } of graph.nodes) {
    if (type !== 'agent') continue;
    const files = runFiles(state, [{ id, outputFormat: data?.outputFormat }], { namedOnly: patch });
    for (const f of files) {
      // Two parallel steps that each hand back a page or an unnamed snippet are not editing the same file:
      // only files a step names itself can conflict.
      if (f.partial || f.implicit) continue;
      const path = f.path.replace(/^\.?\//, '');
      const content = f.deleted ? null : f.content;
      const previous = writers.get(path) || [];
      for (const writer of previous) {
        const later = writeOrder(state.nodes[id]) >= writeOrder(state.nodes[writer.id]) ? id : writer.id;
        // The later one already holds both: they were merged, or it started from the other's work.
        if (state.nodes[later]?.merged?.includes(path) || state.nodes[later]?.tree?.includes(later === id ? writer.id : id)) continue;
        if (writer.content === content || ancestors.get(id)?.has(writer.id) || ancestors.get(writer.id)?.has(id)) continue;
        throw new Error(`Conflicting edits to ${path} by ${writer.id} and ${id}. Assign one writer or connect the steps in order.`);
      }
      previous.push({ id, content });
      writers.set(path, previous);
    }
  }
}

export interface CheckPlan {
  /** Stack label, e.g. "Rust (Cargo)". */
  label: string;
  /** Folder the commands run in ('' = project root). */
  dir: string;
  /** Toolchain image key for the sandbox. */
  runtime: Runtime;
  commands: string[];
  /** Static pages are checked offline. */
  network: boolean;
}

const SAFE_DIR = /^[A-Za-z0-9_.-]+(\/[A-Za-z0-9_.-]+)*$/;

/**
 * How to check a project: per stack (a React frontend and a Rust backend are checked separately, each with its
 * own toolchain). Commands are fixed strings from the stack table; folder names must pass a strict pattern.
 */
export function checkPlans(files: Map<string, string>): CheckPlan[] {
  const plans: CheckPlan[] = [];
  for (const s of detectStacks(files)) {
    if (!s.checks.length || (s.dir && !SAFE_DIR.test(s.dir))) continue;
    plans.push({ label: s.label + (s.dir ? ` in ${s.dir}/` : ''), dir: s.dir, runtime: runtimeOf(s.id), commands: s.checks, network: true });
  }
  if (!plans.length && files.has('index.html')) plans.push({ label: 'Static page', dir: '', runtime: 'node', commands: [staticPageCheck], network: false });
  return plans;
}

/** The commands of every plan, in order (a folder's commands run inside that folder). */
export function projectChecks(files: Map<string, string>) {
  return checkPlans(files).flatMap((p) => (p.dir ? [`cd ${p.dir} && ${p.commands.join(' && ')}`] : p.commands));
}

// Static HTML projects have no build script. Check local includes and JS syntax
// without evaluating any page code. This constant is executed inside Docker.
export const staticPageCheck = String.raw`node -e '
const fs = require("node:fs"), path = require("node:path");
const html = fs.readFileSync("index.html", "utf8").replace(/<!--[\s\S]*?-->/g, "");
if (!/<[a-z][^>]*>/i.test(html)) throw Error("No markup in index.html");
function local(url) {
  if (!url || /^(?:[a-z]+:|\/\/|#)/i.test(url)) return;
  const file = path.resolve("/work", url.replace(/^\//, "").split(/[?#]/)[0]);
  if (!file.startsWith("/work/") || !fs.existsSync(file)) throw Error("Missing local asset: " + url);
  return fs.readFileSync(file, "utf8");
}
const attr = (tag, name) => tag.match(new RegExp("\\s"+name+"\\s*=\\s*[\\x22\\x27]([^\\x22\\x27]*)", "i"))?.[1];
for (const [tag] of html.matchAll(/<link\b[^>]*>/gi)) if (attr(tag,"rel") === "stylesheet") local(attr(tag,"href"));
for (const [,attrs,body] of html.matchAll(/<script\b([^>]*)>([\s\S]*?)<\/script\s*>/gi)) {
  const type = attr(attrs,"type") || "text/javascript";
  if (!/^(?:module|(?:text|application)\/javascript)$/i.test(type)) continue;
  const src = attr(attrs,"src");
  const code = src ? local(src) : body;
  if (code !== undefined) require("node:child_process").execFileSync(process.execPath, ["--check","--input-type="+(type === "module" ? "module" : "commonjs")], {input:code});
}
console.log("HTML includes and script syntax passed");
'`;
