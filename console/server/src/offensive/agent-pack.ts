/**
 * The agent library: the reviewed playbooks in `agents_md/`, read as they are, without copying them here.
 *
 * There are over five hundred of them. That number is the whole design problem: the planner is given the
 * user's skills in full, and five hundred titles would crowd out everything else in its prompt, so the pack
 * is never flattened into five hundred skills. The planner sees the categories and a handful of examples —
 * the same shape it already uses for an MCP server with a hundred tools — and a step that names an agent gets
 * that agent's playbook in full, at the moment it is needed.
 *
 * The files stay in the MIT part of the repository and are read from there. Nothing in this directory owns
 * them, edits them, or needs them to be present: an install without the library simply has no pack.
 */
import fs from 'node:fs';
import path from 'node:path';

/** Where the library lives. Overridable so a packaged console can keep it elsewhere. */
export const agentsDir = () => process.env.NEUROSPLOIT_AGENTS_DIR || path.resolve(import.meta.dirname, '../../../../agents_md');

export interface Agent {
  /** The name a step uses: the file name with hyphens, which is what the planner and `/name` accept. */
  name: string;
  /** The file's own id, as REGISTRY.md lists it. */
  id: string;
  category: string;
  title: string;
  /** What it looks for, from the frontmatter: the recon signals that make it worth running. */
  triggers: string[];
  /** Agents this one hands off to. */
  chains: string[];
  priority: number;
  /** The methodology and the anti-false-positive rules, as the file holds them. */
  instructions: string;
}

const FRONT = /^---\r?\n([\s\S]*?)\r?\n---\r?\n/;

/**
 * A value from the frontmatter as a list: `a, b, c` or a single word.
 *
 * Values are kept exactly as written. A trigger is often a path fragment (`/api`), and trimming its slash
 * would stop it matching the recon text it was written for.
 */
const listOf = (front: string, key: string): string[] => {
  const m = front.match(new RegExp(`^${key}:\\s*(.+)$`, 'm'));
  return m ? m[1].split(',').map((s) => s.trim()).filter(Boolean) : [];
};

/** The name a step writes. Underscores become hyphens because that is what `/name` and the planner accept. */
export const agentName = (id: string) => id.replace(/_/g, '-').toLowerCase().slice(0, 48);

export function parseAgent(id: string, category: string, text: string): Agent {
  const fm = text.match(FRONT);
  const front = fm?.[1] ?? '';
  const body = fm ? text.slice(fm[0].length) : text;
  const heading = body.match(/^#\s+(.+)$/m)?.[1]?.trim();
  const priority = Number(front.match(/^priority:\s*(\d+)/m)?.[1] ?? 0);
  return {
    name: agentName(id),
    id,
    category,
    title: (heading || id.replace(/_/g, ' ')).replace(/\s+Agent$/i, ''),
    triggers: listOf(front, 'triggers'),
    chains: listOf(front, 'chains').map(agentName),
    priority: Number.isFinite(priority) ? priority : 0,
    instructions: body.trim(),
  };
}

let cache: { dir: string; mark: string; agents: Map<string, Agent> } | null = null;

/** Every agent in the library, by name. Read once and re-read when the folder changes. */
export function agents(): Map<string, Agent> {
  const dir = agentsDir();
  let mark = 'missing';
  try {
    const s = fs.statSync(dir);
    mark = `${s.mtimeMs}:${s.size}`;
  } catch {
    return new Map();
  }
  if (cache?.dir === dir && cache.mark === mark) return cache.agents;

  const found = new Map<string, Agent>();
  for (const category of fs.readdirSync(dir)) {
    const sub = path.join(dir, category);
    let entries: string[];
    try {
      if (!fs.statSync(sub).isDirectory()) continue;
      entries = fs.readdirSync(sub);
    } catch {
      continue;
    }
    for (const file of entries) {
      if (!file.endsWith('.md')) continue;
      const id = file.slice(0, -3);
      try {
        const a = parseAgent(id, category, fs.readFileSync(path.join(sub, file), 'utf8'));
        // A name collision between two categories keeps the one with the higher priority, then the first read.
        const had = found.get(a.name);
        if (!had || a.priority > had.priority) found.set(a.name, a);
      } catch {
        // A file that cannot be read is simply not an agent. One bad file must not cost the other five hundred.
      }
    }
  }
  cache = { dir, mark, agents: found };
  return found;
}

export const agentByName = (name: string): Agent | undefined => agents().get(agentName(name));

/** The agents a step named, in full, skipping any that does not exist. */
export const agentsByName = (names: string[]): Agent[] => names.map((n) => agentByName(n)).filter((a): a is Agent => !!a);

export interface Category {
  name: string;
  count: number;
  /** A few of its agents, highest priority first, as examples of what the category holds. */
  sample: Agent[];
}

export function categories(): Category[] {
  const by = new Map<string, Agent[]>();
  for (const a of agents().values()) (by.get(a.category) ?? by.set(a.category, []).get(a.category)!).push(a);
  return [...by]
    .map(([name, list]) => ({ name, count: list.length, sample: [...list].sort((x, y) => y.priority - x.priority || x.name.localeCompare(y.name)).slice(0, 8) }))
    .sort((a, b) => b.count - a.count);
}

/**
 * What the planner is told about the library: the categories, their size, and a few names from each.
 *
 * It is deliberately short. The planner's job is to pick a category and a handful of names; the playbook
 * itself reaches the agent that runs, not the one that plans.
 */
export function packForPlanner(): string {
  const cats = categories();
  if (!cats.length) return '';
  const lines = cats.map((c) => `- ${c.name} (${c.count}): ${c.sample.map((a) => a.name).join(', ')}${c.count > c.sample.length ? ', …' : ''}`);
  return `NeuroSploit agent library — reviewed playbooks, each with its own methodology and its own rules against reporting what it cannot prove. Put their names in a step's "agents" to give that step their playbooks in full:\n${lines.join('\n')}`;
}

/**
 * The agents worth running against what recon found.
 *
 * A trigger matches when the recon text contains it; the ones that match sort highest, and the rest follow by
 * their own priority, so a caller that takes the first N gets the relevant ones first rather than the
 * alphabetical ones.
 */
export function suggest(recon: string, category?: string, limit = 12): Agent[] {
  const hay = recon.toLowerCase();
  const pool = [...agents().values()].filter((a) => !category || a.category === category);
  const score = (a: Agent) => a.triggers.reduce((n, t) => n + (t && hay.includes(t.toLowerCase()) ? 1 : 0), 0);
  return pool
    .map((a) => ({ a, hits: score(a) }))
    .filter((x) => x.hits > 0 || !recon.trim())
    .sort((x, y) => y.hits - x.hits || y.a.priority - x.a.priority || x.a.name.localeCompare(y.a.name))
    .slice(0, limit)
    .map((x) => x.a);
}
