/**
 * What an agent reads, kept within a budget: a map of the project instead of its files, long results of earlier
 * steps and old tool results shortened, and one tool (recall) to read any of it again in full.
 */
import type { ChatMessage, ToolDef } from '../types.ts';

/** Rough, on purpose: enough to decide what to shorten. Code and JSON run at about 3.5 characters a token. */
export const roughTokens = (chars: number) => Math.ceil(chars / 3.5);

// ---------------------------------------------------------------- a map of the project

const CODE: [RegExp, RegExp[]][] = [
  [/\.(m|c)?(t|j)sx?$|\.vue$|\.svelte$/, [/^export\s+(?:default\s+)?(?:declare\s+)?(?:abstract\s+)?(?:async\s+)?(?:function\*?|class|interface|type|enum|const|let|var)\s+(\w+)/, /^(?:async\s+)?(?:function\*?|class)\s+(\w+)/, /^(?:module\.)?exports\.(\w+)\s*=/]],
  [/\.py$/, [/^(?:async\s+)?def\s+(\w+)/, /^class\s+(\w+)/, /^    (?:async\s+)?def\s+([a-z]\w*)/]],
  [/\.go$/, [/^func\s+(?:\([^)]*\)\s*)?(\w+)/, /^type\s+(\w+)/]],
  [/\.rs$/, [/^\s*pub(?:\([^)]*\))?\s+(?:async\s+|unsafe\s+|const\s+)*(?:fn|struct|enum|trait|type|mod)\s+(\w+)/, /^fn\s+(\w+)/]],
  [/\.(java|kt|cs|scala|swift|dart)$/, [/^\s*(?:@\w+\s+)*(?:public |internal |open |abstract |final |sealed |static |data |partial )*(?:class|interface|enum|record|struct|object|protocol|trait)\s+(\w+)/, /^\s*(?:public |open |override |static |final |async |suspend )+(?:func?|[\w<>[\],.? ]+?)\s+(\w+)\s*\(/, /^\s*(?:suspend\s+)?(?:fun|func|def)\s+(\w+)/]],
  [/\.(c|cc|cpp|cxx|h|hpp|hh|m)$/, [/^(?:class|struct|enum(?: class)?|namespace)\s+(\w+)/, /^(?!return|else|if|for|while|switch)[A-Za-z_][\w:<>,*& ]*[ *&]([A-Za-z_][\w:~]*)\s*\([^;]*$/]],
  [/\.rb$/, [/^\s*(?:class|module)\s+([\w:]+)/, /^\s*def\s+([\w.?!]+)/]],
  [/\.php$/, [/^\s*(?:abstract |final )*(?:class|interface|trait)\s+(\w+)/, /^\s*(?:public |static |protected )*function\s+(\w+)/]],
  [/\.(sh|bash|zsh)$/, [/^(?:function\s+)?([\w-]+)\s*\(\)/]],
  [/\.sql$/i, [/^\s*create\s+(?:or replace\s+)?(?:table|view|function|index)\s+(?:if not exists\s+)?([\w."]+)/i]],
  [/\.mdx?$/, [/^#{1,2}\s+(.{1,60})/]],
];

/** The names a file defines, in order, with their line numbers. */
export function symbolsOf(path: string, content: string, max = 60): { name: string; line: number }[] {
  const rules = CODE.find(([re]) => re.test(path))?.[1];
  if (!rules || content.length > 1_500_000) return [];
  const out: { name: string; line: number }[] = [];
  const seen = new Set<string>();
  content.split('\n').some((l, i) => {
    if (l.length > 400) return false;
    const name = rules.map((r) => l.match(r)?.[1]).find(Boolean)?.trim();
    if (name && !seen.has(name)) {
      seen.add(name);
      out.push({ name, line: i + 1 });
    }
    return out.length >= max;
  });
  return out;
}

/** The first sentence of the comment a file starts with: what its author says it is for. */
export function headline(path: string, content: string): string {
  if (/\.(json|md|mdx|txt|lock|csv|svg|ya?ml)$/.test(path)) return '';
  const m = content.slice(0, 1500).match(/^(?:#!.*\n)?\s*(?:\/\*\*?([\s\S]*?)\*\/|"""([\s\S]*?)"""|((?:(?:\/\/|#)(?!!).*\n)+))/);
  const text = (m?.[1] || m?.[2] || m?.[3] || '').replace(/^\s*(?:\*|\/\/+|#+)\s?/gm, '').replace(/\s+/g, ' ').trim();
  if (!text || /copyright|licen[sc]e|eslint|@ts-|generated/i.test(text.slice(0, 200))) return '';
  return (text.match(/^.{15,}?[.!?](?=\s|$)/)?.[0] || text).slice(0, 140);
}

/** How many other files import each file (by name): the ones a newcomer should know first. */
function importance(files: Map<string, string>): Map<string, number> {
  const stem = (p: string) => p.replace(/^.*\//, '').replace(/\.[^.]+$/, '');
  const count = new Map<string, number>();
  for (const [p, c] of files) {
    if (c.length > 1_500_000 || !CODE.some(([re]) => re.test(p))) continue;
    const used = new Set([...c.slice(0, 20_000).matchAll(/(?:\bfrom|\bimport|\brequire\(|#include|\buse)\s*['"<(]?\s*([\w@./:-]+)/g)].map((m) => stem(m[1].replace(/::/g, '/').replace(/(\w)\.(\w+)$/, (s, a, b) => (/^(ts|js|tsx|jsx|mjs|h|hpp|py|css)$/.test(b) ? s : `${a}/${b}`)))));
    used.delete(stem(p));
    for (const u of used) count.set(u, (count.get(u) || 0) + 1);
  }
  return new Map([...files.keys()].map((p) => [p, count.get(/\/?index\.\w+$/.test(p) ? p.split('/').at(-2) || 'index' : stem(p)) || 0]));
}

const lines = (s: string) => (s ? s.split('\n').length : 0);

/**
 * The project in one page: every folder, the files that matter most with what they are for and define, then as
 * many other names as fit. An agent goes straight to the right file instead of reading several to find it.
 */
export function projectMap(files: Map<string, string>, budget = 9000): string {
  const used = importance(files);
  const score = (p: string) => (used.get(p) || 0) * 2 + (/(^|\/)(AGENTS|README)\.md$/i.test(p) ? 50 : 0) + (/(^|\/)(package\.json|pyproject\.toml|Cargo\.toml|go\.mod|requirements\.txt|tsconfig\.json)$/.test(p) ? 40 : 0) + (/(^|\/)(main|index|app|server|cli)\.\w+$/i.test(p) ? 6 : 0) + (CODE.some(([re]) => re.test(p)) && !/\.md$/.test(p) ? 3 : 0) - (/(^|\/)(tests?|__tests__|spec|fixtures|vendor|dist)\/|\.(test|spec)\./.test(p) ? 8 : 0);
  const ranked = [...files.keys()].sort((a, b) => score(b) - score(a) || a.localeCompare(b));
  const row = new Map<string, string>();
  let size = 0;
  for (const p of ranked) {
    const c = files.get(p)!;
    const plain = `${p}  (${lines(c)} lines)`;
    let r = plain;
    if (size < budget * 0.65) {
      const about = headline(p, c);
      const names = symbolsOf(p, c, 40).map((s) => s.name);
      let defs = names.slice(0, 14).join(', ');
      if (names.length > 14) defs += `, … ${names.length - 14}${names.length === 40 ? '+' : ''} more`;
      if (/(^|\/)package\.json$/.test(p)) {
        try {
          const j = JSON.parse(c);
          defs = `scripts: ${Object.keys(j.scripts || {}).slice(0, 14).join(', ') || 'none'}; packages: ${Object.entries({ ...j.dependencies, ...j.devDependencies }).slice(0, 24).map(([n, v]) => (/^([~^]?\d[\d.]*|latest)$/.test(String(v)) ? `${n}@${v}` : n)).join(', ') || 'none'}`;
        } catch { /* not valid JSON: its name is enough */ }
      }
      r = `${plain}${about ? ` — ${about}` : ''}${defs ? `\n    ${defs}` : ''}`.slice(0, 700);
    }
    if (size + r.length + 1 > budget) break;
    size += r.length + 1;
    row.set(p, r);
  }
  const rest = new Map<string, number>();
  for (const p of files.keys()) if (!row.has(p)) rest.set(p.split('/').slice(0, -1).slice(0, 3).join('/') || '.', (rest.get(p.split('/').slice(0, -1).slice(0, 3).join('/') || '.') || 0) + 1);
  const more = [...rest].sort((a, b) => b[1] - a[1]);
  return [
    ...[...row.keys()].sort((a, b) => a.localeCompare(b)).map((p) => row.get(p)!),
    ...(more.length ? [`Not listed one by one (list_files shows them): ${more.slice(0, 25).map(([d, n]) => `${d}/ ${n} file${n === 1 ? '' : 's'}`).join(' · ')}${more.length > 25 ? ` · and ${more.length - 25} more folders` : ''}`] : []),
  ].join('\n');
}

// ---------------------------------------------------------------- shortened text, and reading it again

export const RECALL_TOOL = 'recall';
export const RECALL_DEF: ToolDef = {
  name: RECALL_TOOL,
  description: 'Read again, in full, a text that was shortened to save space (an earlier step\'s result, or an old tool result). Use the id written where it was shortened. Long texts come in pages: pass "start".',
  parameters: { type: 'object', properties: { id: { type: 'string' }, start: { type: 'number', description: 'Character to start from (default 0)' } }, required: ['id'] },
};
const PAGE = 30_000;
export function recallPage(text: string | undefined, args: Record<string, any>): string {
  if (text === undefined) throw new Error(`Nothing is saved under "${String(args.id || '').slice(0, 80)}". Use the exact id written where the text was shortened.`);
  const start = Math.max(0, Math.min(text.length, Number(args.start) || 0));
  const end = Math.min(text.length, start + PAGE);
  return `${text.slice(start, end)}${end < text.length ? `\n[… ${text.length - end} more characters: call recall again with start=${end}]` : ''}`;
}

const MARK = /\[… (\d+) characters left out to save space\. To read it all: recall id="([^"]+)"\]/g;
const shorten = (text: string, id: string, keep: number) => {
  const head = Math.floor(keep * 0.75);
  const tail = keep - head;
  return `${text.slice(0, head).trimEnd()}\n[… ${text.length - keep} characters left out to save space. To read it all: recall id="${id}"]\n${text.slice(-tail).trimStart()}`;
};
/** Characters a text leaves out, by its own marks. */
export const leftOut = (text: string) => [...text.matchAll(MARK)].reduce((n, m) => n + Number(m[1]), 0);
export const needsRecall = (text: string) => leftOut(text) > 0;

/** Results of earlier steps within a budget: short ones whole, the longest ones shortened to an equal share. */
export function fitResults(parts: { id: string; title: string; text: string }[], budget: number): string[] {
  let share = budget;
  let left = budget;
  const sizes = parts.map((p) => p.text.length).sort((a, b) => a - b);
  sizes.some((s, i) => {
    share = left / (sizes.length - i);
    if (s > share) return true;
    left -= s;
    return false;
  });
  const keep = Math.max(2000, Math.floor(share));
  // Shortening by a little would only cost a call to read it again.
  return parts.map((p) => `${p.title}\n${p.text.length > keep * 1.15 ? shorten(p.text, p.id, keep) : p.text}`);
}

const KEEP_LAST = 6;
const STUB = 700;
/**
 * A conversation over its budget: its oldest tool results are shortened, down to 60% of the budget. In one go,
 * because every change to old messages makes the provider read the conversation from there again at full price.
 * Decisions, the task and the latest results are never touched.
 */
export function fitConversation(messages: ChatMessage[], budgetTokens: number): { messages: ChatMessage[]; saved: number } {
  const size = (m: ChatMessage) => roughTokens(m.content.length + (m.toolCalls?.length ? JSON.stringify(m.toolCalls).length : 0));
  let total = messages.reduce((n, m) => n + size(m), 0);
  if (total <= budgetTokens) return { messages, saved: 0 };
  const target = budgetTokens * 0.6;
  let saved = 0;
  const out = messages.map((m, i) => {
    if (total <= target || m.role !== 'tool' || !m.trace || i >= messages.length - KEEP_LAST || m.content.length < STUB * 2 || needsRecall(m.content)) return m;
    const next = { ...m, content: shorten(m.content, m.trace, STUB) };
    const won = size(m) - size(next);
    total -= won;
    saved += won;
    return next;
  });
  return { messages: out, saved };
}

export const CONTEXT_TOKENS = { min: 20_000, normal: 120_000, max: 900_000 };
/** The step's own budget, else the person's, else the normal one; never more than most of what the model can read. */
export function contextBudget(step: unknown, person: unknown, window?: number): number {
  const n = [step, person].map(Number).find((x) => Number.isFinite(x) && x > 0) || CONTEXT_TOKENS.normal;
  return Math.max(CONTEXT_TOKENS.min, Math.min(n, CONTEXT_TOKENS.max, window ? Math.floor(window * 0.7) : Infinity));
}
