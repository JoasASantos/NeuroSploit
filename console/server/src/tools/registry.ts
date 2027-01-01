/** The tools one user's agents can use: built-ins, the media pipeline (if on) and their MCP servers' tools. */
import { TOOLS, type ToolImpl } from './index.ts';
import { browserToolImpl } from './browser.ts';
import { mediaToolImpl } from './media.ts';
import { mcpToolImpls } from './mcp.ts';
import { imageToolImpl } from './image.ts';
import { downloadToolImpl } from './download.ts';
import { OFFENSIVE_TOOLS } from './offensive.ts';

export interface Toolset {
  list: ToolImpl[];
  byName: Map<string, ToolImpl>;
  /** Resolve an agent's tool list (names, or mcp__<server>__* for a whole server) to concrete tools. */
  expand: (names: unknown) => ToolImpl[];
  /** Tools named in a step's instructions, for a step that was given none. */
  named: (text: string) => ToolImpl[];
}

export function userToolset(userId: string): Toolset {
  const browser = browserToolImpl();
  const media = mediaToolImpl(userId);
  const image = imageToolImpl(userId);
  const list = [...TOOLS, ...OFFENSIVE_TOOLS, downloadToolImpl(userId), ...(browser ? [browser] : []), ...(image ? [image] : []), ...(media ? [media] : []), ...mcpToolImpls(userId)];
  const byName = new Map(list.map((t) => [t.def.name, t]));
  const expand = (names: unknown): ToolImpl[] => {
    const out = new Map<string, ToolImpl>();
    for (const raw of Array.isArray(names) ? names : []) {
      const n = String(raw);
      const wild = n.match(/^mcp__([a-z0-9_]+)__\*$/);
      if (wild) {
        for (const t of list) if (t.server?.slug === wild[1]) out.set(t.def.name, t);
      } else {
        const t = byName.get(n);
        if (t) out.set(n, t);
      }
    }
    return [...out.values()];
  };
  /**
   * Tools a step's own instructions tell an agent to use.
   *
   * A step whose text says "call dns_lookup" and whose tool list is empty is the worst case there is:
   * the agent tries the name it was given, the environment answers "unavailable tool", and it reports
   * — correctly, from where it sits — that this environment has no network tools. A whole engagement
   * stopped on exactly that. It is not the agent's mistake and no prompt wording fixes it.
   *
   * So when a step was given nothing, the names in its instructions are taken as the list. Only when it
   * was given nothing: a step with a deliberate list keeps it, because narrowing a step's reach is a
   * real choice and a passing mention must not widen it.
   *
   * Nothing here grants anything. These are tools the user already has, and every call still goes
   * through the same gate, scope check and ledger.
   */
  const named = (text: string): ToolImpl[] => {
    const out = new Map<string, ToolImpl>();
    // Underscored names only: a tool called `download` would match the English word.
    for (const m of text.matchAll(/(?<![\w-])([a-z][a-z0-9]*(?:_[a-z0-9]+)+)(?![\w-])/g)) {
      const t = byName.get(m[1]);
      if (t) out.set(m[1], t);
    }
    return [...out.values()];
  };
  return { list, byName, expand, named };
}

/** A tool name worth keeping in a saved agent/skill (it may refer to a server that is offline right now). */
export const isToolName = (userId: string, n: string) => /^mcp__[a-z0-9_]+__([A-Za-z0-9_-]+|\*)$/.test(n) || userToolset(userId).byName.has(n);
