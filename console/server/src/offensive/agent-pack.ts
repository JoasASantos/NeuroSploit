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
  /** The file's own id: its path under agents_md/, without the extension. */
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

// ---------------------------------------------------------------------------
// Choosing playbooks for a run
// ---------------------------------------------------------------------------

/** How much of a named playbook the planner is shown. The agent that runs gets all of it. */
const EXTRACT_CHARS = 2_600;
/** Above this many named playbooks, the rest are listed rather than extracted. */
const EXTRACT_MAX = 12;

export interface Invocation {
  /** Playbooks named outright: `/bola`. */
  named: Agent[];
  /** Categories named: `/vulns` — every playbook in them, as a list. */
  categories: { name: string; agents: Agent[] }[];
  /** Playbooks the named ones hand off to, which were not named themselves. */
  complements: Agent[];
  /** Tokens that matched nothing, so the caller can say so instead of silently ignoring them. */
  unknown: string[];
}

/**
 * What `/skill …` in a message asks for.
 *
 * The command is explicit — `/skill bola`, `/skill vulns`, `/skill bola, sqli` — rather than a bare
 * `/bola`, so that choosing a playbook never competes with a chat command or with a skill the operator
 * wrote. Inside it a token is read as a playbook first and a category second, because the library really
 * holds both a `recon` category and a `recon` playbook and someone who typed it means the one they can
 * point at; `group:recon` says the other one.
 *
 * A list ends where the request begins. Tokens are taken while they resolve, so `/skill bola sqli on
 * staging` takes two playbooks and leaves the sentence alone — but a token written after a comma was
 * meant as a playbook, so when it resolves to nothing it is returned as unknown instead of being dropped.
 */
export function invokedAgents(text: string, knownSkills: Set<string> = new Set()): Invocation {
  const pack = agents();
  const cats = new Map<string, Agent[]>();
  for (const a of pack.values()) (cats.get(a.category) ?? cats.set(a.category, []).get(a.category)!).push(a);

  const named: Agent[] = [];
  const picked: { name: string; agents: Agent[] }[] = [];
  const unknown: string[] = [];
  const seen = new Set<string>();

  const take = (token: string, deliberate: boolean): boolean => {
    const forced = /^(?:group|cat|category):(.+)$/.exec(token);
    const raw = (forced ? forced[1] : token).toLowerCase();
    if (!raw || seen.has(raw)) return true;
    const inCat = cats.get(raw);
    if (forced) {
      if (!inCat) {
        if (deliberate) unknown.push(token);
        return !!deliberate;
      }
      seen.add(raw);
      picked.push({ name: raw, agents: [...inCat].sort((x, y) => y.priority - x.priority || x.name.localeCompare(y.name)) });
      return true;
    }
    // A skill the operator wrote by that name belongs to the skills path, not here.
    if (knownSkills.has(raw)) {
      seen.add(raw);
      return true;
    }
    const agent = pack.get(agentName(raw));
    if (agent) {
      seen.add(raw);
      named.push(agent);
      return true;
    }
    if (inCat) {
      seen.add(raw);
      picked.push({ name: raw, agents: [...inCat].sort((x, y) => y.priority - x.priority || x.name.localeCompare(y.name)) });
      return true;
    }
    if (deliberate) unknown.push(raw);
    return !!deliberate;
  };

  // The run stops before the next `/skill`, so two commands in one message are two lists, not one.
  for (const m of text.matchAll(/(?:^|\s)\/skills?\b((?:(?!\s\/skills?\b)[^\n])*)/gi)) {
    let rest = m[1];
    let afterComma = false;
    for (;;) {
      const t = /^[,\s]*((?:group:|cat:|category:)?[a-z0-9][a-z0-9_-]*)/i.exec(rest);
      if (!t) break;
      const sep = rest.slice(0, t[0].length - t[1].length);
      if (sep.includes(',')) afterComma = true;
      if (!take(t[1], afterComma)) break;
      rest = rest.slice(t[0].length);
      // A comma right after this token means the next one was meant as a playbook too.
      afterComma = /^\s*,/.test(rest);
    }
  }

  // A playbook that hands off to another is only half a method without it, so the partners are offered —
  // listed, never forced: the planner decides whether the handoff is part of this engagement.
  const have = new Set(named.map((a) => a.name));
  const complements: Agent[] = [];
  for (const a of named)
    for (const c of a.chains) {
      const partner = pack.get(c);
      if (partner && !have.has(partner.name) && !complements.some((x) => x.name === partner.name)) complements.push(partner);
    }

  return { named, categories: picked, complements, unknown };
}

const line = (a: Agent) => `- ${a.name} — ${a.title}${a.triggers.length ? ` (looks for: ${a.triggers.slice(0, 6).join(', ')})` : ''}`;

/**
 * The planner's view of what was asked for.
 *
 * Named playbooks get an extract, not the whole text: a single playbook in this library runs to 240 KB, and
 * the planner's job is to decide which step carries it, not to carry it itself. The step that names it is
 * handed the methodology in full at run time, which is said here so the planner does not try to copy rules
 * it has only seen the start of.
 */
export function arsenalForPlanner(inv: Invocation): string {
  if (!inv.named.length && !inv.categories.length) return '';
  const out: string[] = [
    'The operator chose playbooks for this work with `/skill`. Put each one on the step that does that kind of testing, in its "agents". Do not copy a methodology into an instruction: the step is handed the whole playbook when it runs, and what you see below is only an extract of the start.',
  ];

  if (inv.named.length) {
    const each = Math.floor(Math.min(EXTRACT_CHARS * EXTRACT_MAX, EXTRACT_CHARS * Math.max(inv.named.length, 1)) / Math.max(inv.named.length, 1));
    out.push(
      '# Named outright — every one of these must be on a step',
      ...inv.named.slice(0, EXTRACT_MAX).map((a) => {
        const body = a.instructions.length <= each ? a.instructions : `${a.instructions.slice(0, each)}\n… (extract ends here; the step that runs it gets the rest)`;
        return `## ${a.name} — ${a.title}\n${a.chains.length ? `Hands off to: ${a.chains.join(', ')}\n` : ''}${body}`;
      }),
    );
    if (inv.named.length > EXTRACT_MAX) out.push(`Also named, without an extract here: ${inv.named.slice(EXTRACT_MAX).map((a) => a.name).join(', ')}. Put them on steps too.`);
  }

  for (const c of inv.categories)
    out.push(
      `# Category /${c.name} (${c.agents.length} playbooks)`,
      'The operator asked for this class of testing, not for all of these. Pick the ones that what recon actually found justifies — a handful, chosen for the surface, not for coverage — and put them on steps.',
      ...c.agents.slice(0, 60).map(line),
      c.agents.length > 60 ? `… and ${c.agents.length - 60} more in this category.` : '',
    );

  if (inv.complements.length)
    out.push(
      '# Hand-offs of the playbooks above',
      'Each of these is where a chosen playbook passes its work on. Add the ones this engagement justifies; leave out the ones it does not.',
      ...inv.complements.slice(0, 24).map(line),
    );

  return out.filter(Boolean).join('\n\n');
}
