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
  return { list, byName, expand };
}

/** A tool name worth keeping in a saved agent/skill (it may refer to a server that is offline right now). */
export const isToolName = (userId: string, n: string) => /^mcp__[a-z0-9_]+__([A-Za-z0-9_-]+|\*)$/.test(n) || userToolset(userId).byName.has(n);
