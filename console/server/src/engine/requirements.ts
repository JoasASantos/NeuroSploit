/**
 * Requirements kept in a Markdown file (REQUIREMENTS.md by convention) become the delivery contract, item by item.
 * The file is read by this code, not by a model, so none is lost or reworded: the planner only says which step
 * answers for each one. Something that would not fit is an error with its line, never a silent cut.
 */
import { CONTRACT_LIMITS as MAX, contractOf, DELIVERABLE_KINDS, setContract, type Deliverable, type DeliverableKind } from './contract.ts';

export class RequirementsError extends Error {}

const HEADING = /^ {0,3}(#{1,6})\s+(.*?)\s*#*\s*$/;
const ITEM = /^(\s*)(?:[-*+]|\d{1,4}[.)])\s+(?:(\[[ xX]\])\s+)?(.*)$/;
const SECTION = /^(?:\d+[.)]?\s+)?(?:(?:functional |non-functional |product |project )?requirements|acceptance criteria|deliverables)\s*:?$/i;
const width = (s: string) => [...s].reduce((n, c) => n + (c === '\t' ? 4 - (n % 4) : 1), 0);

interface Line { line: number; text: string }
interface Raw extends Line { indent: number; box: boolean; listed: boolean; subs: Line[] }

/**
 * What counts: every top-level list item under a "Requirements" heading or, in a file without one, every checkbox.
 * Items nested below one are its criteria. The rest of the file is context.
 */
export function parseRequirements(md: string): Deliverable[] {
  const raws: Raw[] = [];
  let fence = '';
  let level = 0; // depth of the Requirements heading we are under; 0 = outside
  let anySection = false;
  let cur: Raw | null = null;
  let last: Line | null = null;
  let blank = false;
  md.replace(/^\uFEFF/, '').replace(/<!--[\s\S]*?-->/g, (c) => c.replace(/[^\n]/g, '')).split(/\r?\n/).forEach((l, i) => {
    const f = l.match(/^\s*(`{3,}|~{3,})/)?.[1];
    if (fence) {
      if (f && f[0] === fence[0] && f.length >= fence.length) fence = '';
      return;
    }
    if (f) return void (fence = f);
    if (!l.trim()) return void (blank = true);
    const h = l.match(HEADING);
    if (h) {
      if (level && h[1].length <= level) level = 0;
      if (!level && SECTION.test(h[2].replace(/[*_`]/g, ''))) (level = h[1].length), (anySection = true);
      cur = last = null;
      return;
    }
    const m = l.match(ITEM);
    if (m) {
      const indent = width(m[1]);
      if (cur && indent > cur.indent + 1) cur.subs.push((last = { line: i + 1, text: m[3].trim() }));
      else {
        cur = { line: i + 1, indent, box: !!m[2], listed: !!level, text: m[3].trim(), subs: [] };
        last = cur;
        raws.push(cur);
      }
    } else if (last && (!blank || width(l.match(/^\s*/)![0]) > cur!.indent)) last.text += ` ${l.trim()}`; // a wrapped line
    else cur = last = null;
    blank = false;
  });

  const wanted = raws.filter((r) => (anySection ? r.listed : r.box) && r.text);
  const fail = (line: number, why: string): never => { throw new RequirementsError(`Line ${line} of the requirements: ${why}`); };
  if (wanted.length > MAX.items) throw new RequirementsError(`The requirements have ${wanted.length} items; the most one workflow can check is ${MAX.items}. Split the file.`);
  const used = new Map<string, number>(); // ids in upper case
  const parts = wanted.map((r) => {
    const m = r.text.match(/^[*_`[]*((?:R|REQ|FR|NFR|RF|RNF|US|AC|UC|BR)[-_ ]?\d{1,5}(?:[._-]\d{1,4})*)[*_`\]]*\s*(?:[:.)]|[-–—](?=\s))[*_`]*\s*(.+)$/i);
    const id = m?.[1].replace(/[. ]/g, '-');
    if (id) {
      if (used.has(id.toUpperCase())) fail(r.line, `${m![1]} is already used on line ${used.get(id.toUpperCase())}`);
      used.set(id.toUpperCase(), r.line);
    }
    return { r, id, text: m ? m[2] : r.text };
  });
  let next = 1;
  return parts.map(({ r, id, text }) => {
    while (!id && used.has(`R${next}`)) next++;
    const optional = /\s*\((?:optional|nice to have)\)\s*\.?\s*$/i;
    const title = text.replace(optional, '').trim();
    const d: Deliverable = { id: id || `R${next}`, title, kind: 'other', criteria: [], requirement: id || `R${next}` };
    used.set(d.id.toUpperCase(), r.line);
    if (!title) fail(r.line, 'it has no text');
    if (title.length > MAX.title) fail(r.line, `it has ${title.length} characters; keep it under ${MAX.title} and put the details in items nested below it`);
    if (optional.test(text)) d.optional = true;
    let kind: DeliverableKind | undefined;
    for (const s of r.subs) {
      const p = s.text.match(/^(file|kind)\s*:\s*`?(.+?)`?$/i);
      if (p && p[1].toLowerCase() === 'file') {
        if (p[2].length > MAX.path) fail(s.line, 'the file path is too long');
        d.path = p[2];
      } else if (p) {
        kind = p[2].toLowerCase() as DeliverableKind;
        if (!DELIVERABLE_KINDS.includes(kind)) fail(s.line, `unknown kind "${p[2]}"; use one of ${DELIVERABLE_KINDS.join(', ')}`);
      } else if (s.text) {
        if (s.text.length > MAX.criterion) fail(s.line, `it has ${s.text.length} characters; keep each check under ${MAX.criterion}`);
        d.criteria.push(s.text);
      }
    }
    if (d.criteria.length > MAX.criteria) fail(r.line, `it has ${d.criteria.length} checks; the most is ${MAX.criteria}. Split it into two requirements`);
    d.kind = kind || (d.path ? 'file' : 'other');
    return d;
  });
}

/** Is this file meant as requirements, by its name? */
export const isRequirementsFile = (name: string) => /(^|\/)[^/]*requirements[^/]*\.(md|markdown)$/i.test(name);

/** What the planner is told: the items as they are, and that it only assigns them. */
export const requirementsForPlanner = (items: Deliverable[]) => `REQUIREMENTS: this work must meet every item below. They become the delivery contract exactly as written; you cannot drop, merge or reword them.
In "deliverables" return one entry per item with only {"id":"<its id>","step":"<id of the step that does it>","kind":"<how it is proved>"}, plus normal entries for anything else the message asks for. Design steps that together cover all of them, and name the ids each agent answers for in its instruction.
${items.map((d) => `- ${d.id}: ${d.title}${d.optional ? ' (optional)' : ''}${d.path ? ` [file: ${d.path}]` : ''}${d.criteria.map((c) => `\n  - ${c}`).join('')}`).join('\n')}`;

/** The planner names a requirement by its id alone: give those entries a title so they are not dropped as empty. */
export const nameRequirements = (raw: unknown, items: Deliverable[]) => Array.isArray(raw)
  ? raw.map((r) => (r && typeof r === 'object' && !(r as any).title && items.some((d) => d.id.toLowerCase() === String((r as any).id).toLowerCase()) ? { ...r, title: String((r as any).id) } : r))
  : raw;

type AnyGraph = Parameters<typeof setContract>[0];

/**
 * Put the requirements in the contract. `assigned` (what the planner returned) only says who does each one and how
 * it is proved; one it forgot goes to the last agent, so someone always answers for it.
 */
export function setRequirements(g: AnyGraph, items: Deliverable[], assigned: Deliverable[] = contractOf(g)) {
  const agents = g.nodes.filter((n) => n.type === 'agent');
  const has = (id?: string) => !!id && g.nodes.some((n) => n.id === id);
  const plan = new Map(assigned.map((d) => [d.id.toLowerCase(), d]));
  const ids = new Set(items.map((d) => d.id.toLowerCase()));
  setContract(g, [
    ...items.map((d) => {
      const p = plan.get(d.id.toLowerCase());
      const step = [p?.step, d.step].find(has) ?? agents.at(-1)?.id;
      return { ...d, kind: d.kind === 'other' && p ? p.kind : d.kind, ...(step ? { step } : { step: undefined }) };
    }),
    ...assigned.filter((d) => !d.requirement && !ids.has(d.id.toLowerCase())),
  ]);
}
