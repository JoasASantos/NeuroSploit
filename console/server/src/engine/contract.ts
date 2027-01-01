/**
 * The delivery contract: what a workflow must hand over, and how each item is proved. It is written when the
 * workflow is planned, shown before the work starts, can be edited, and is checked item by item before a run counts
 * as completed. It lives on the workflow's trigger, so it travels with versions, schedules and exported files.
 *
 * Shared with the web app (no Node imports).
 */
export const DELIVERABLE_KINDS = ['file', 'code', 'research', 'data', 'document', 'action', 'other'] as const;
export type DeliverableKind = (typeof DELIVERABLE_KINDS)[number];

export interface Deliverable {
  id: string;
  /** What the person receives, in their words. */
  title: string;
  kind: DeliverableKind;
  /** Where it is, when it is a file: a path or a pattern with *. */
  path?: string;
  /** What makes it right: checks someone else could run. */
  criteria: string[];
  /** The step that makes it (node id). */
  step?: string;
  /** Nice to have: missing it does not fail the run. */
  optional?: boolean;
  /** Its number in the requirements file it came from. The planner cannot drop or reword it. */
  requirement?: string;
}

/** Generous enough for a requirements file; the reader of that file refuses what does not fit instead of cutting it. */
export const CONTRACT_LIMITS = { items: 200, title: 500, criteria: 40, criterion: 600, path: 400 };

export type ContractStatus = 'pending' | 'checking' | 'met' | 'not_met' | 'unverified';

export interface ContractItem extends Deliverable {
  status: ContractStatus;
  /** What was looked at and what it showed. */
  evidence?: string;
  /** What is missing or wrong, when it is not met. */
  missing?: string;
  /** Files that are this deliverable (artifact names or project paths). */
  files?: string[];
  /** How a delivered item was proved: its own test, using the app in a browser, the project's build and checks, or an independent look at it. */
  proof?: 'test' | 'browser' | 'build' | 'inspection';
  /** Pictures taken while the app was tried (artifact ids). */
  shots?: string[];
}

/** How each kind is proved. Told to the verifier, and to the agent that makes it. */
export const PROOF: Record<DeliverableKind, string> = {
  file: 'the file exists, was made or updated by this run, opens, and has the length, size or format asked for',
  code: 'it builds, its tests pass and it starts; what has a screen works when it is used in a browser, at desktop and phone size; without a toolchain, read the code for errors and say it was not built',
  research: 'every important claim has a source, and the source page says it (open the sources; a dead link or a page that does not support the claim fails)',
  data: 'recompute the totals, counts and joins from the source data with a program and compare; check for empty, duplicated or invalid rows',
  document: 'it covers every point that was asked for, in the format, length and language asked for, with no placeholders',
  action: 'read the target system back and see that the change is there (the message was sent, the record exists); an agent saying it did it is not proof',
  other: 'the result answers what was asked, completely',
};

const text = (v: unknown, max: number) => String(v ?? '').replace(/\s+/g, ' ').trim().slice(0, max);

/** Accept what a planner, a person or an imported file wrote. `stepOf` maps the step's id in that text to a node id. */
export function parseContract(raw: unknown, stepOf: (id: string) => string | undefined = (x) => x, newId: () => string = () => `d_${Math.random().toString(36).slice(2, 10)}`): Deliverable[] {
  const out: Deliverable[] = [];
  for (const r of Array.isArray(raw) ? raw.slice(0, CONTRACT_LIMITS.items) : []) {
    if (!r || typeof r !== 'object') continue;
    const title = text((r as any).title, CONTRACT_LIMITS.title);
    if (!title) continue;
    const id = text((r as any).id, 40).replace(/[^\w-]/g, '');
    const path = text((r as any).path, CONTRACT_LIMITS.path);
    const criteria = (Array.isArray((r as any).criteria) ? (r as any).criteria : typeof (r as any).criteria === 'string' ? [(r as any).criteria] : []).map((c: unknown) => text(c, CONTRACT_LIMITS.criterion)).filter(Boolean).slice(0, CONTRACT_LIMITS.criteria);
    const requirement = text((r as any).requirement, 40);
    const step = (r as any).step ? stepOf(String((r as any).step)) : undefined;
    out.push({
      id: id && !out.some((d) => d.id === id) ? id : newId(),
      title,
      kind: DELIVERABLE_KINDS.includes((r as any).kind) ? (r as any).kind : path ? 'file' : 'other',
      ...(path ? { path } : {}),
      criteria,
      ...(step ? { step } : {}),
      ...((r as any).optional === true ? { optional: true } : {}),
      ...(requirement ? { requirement } : {}),
    });
  }
  return out;
}

type AnyGraph = { nodes: { id: string; type: string; data?: Record<string, any> }[] };

export const contractOf = (g?: AnyGraph | null): Deliverable[] => {
  const t = g?.nodes.find((n) => n.type === 'trigger');
  return Array.isArray(t?.data?.contract) ? (t!.data!.contract as Deliverable[]) : [];
};

export function setContract(g: AnyGraph, items: Deliverable[]) {
  const t = g.nodes.find((n) => n.type === 'trigger');
  if (!t) return;
  t.data ||= {};
  if (items.length) t.data.contract = items;
  else delete t.data.contract;
}

/** The part of the contract one step is responsible for, for its instructions. */
export function stepContract(g: AnyGraph, nodeId: string): string {
  const mine = contractOf(g).filter((d) => d.step === nodeId);
  if (!mine.length) return '';
  return [
    'DELIVERY CONTRACT — this step must hand over the following. Someone else checks each item afterwards, against these criteria:',
    ...mine.map((d) => `- ${d.requirement ? `${d.requirement}: ` : ''}${d.title}${d.path ? ` (file: ${d.path})` : ''}${d.optional ? ' [optional]' : ''}${d.criteria.length ? `\n${d.criteria.map((c) => `  - ${c}`).join('\n')}` : ''}\n  Proof: ${PROOF[d.kind] || PROOF.other}.`),
    'Check them yourself before finishing. Say in your answer where each one is.',
  ].join('\n');
}

export interface Verdict {
  id: string;
  status: 'met' | 'not_met' | 'unverified';
  evidence: string;
  missing?: string;
  files?: string[];
  proof?: ContractItem['proof'];
  /** The verifier says it tried this item in the app, and which pictures show it. */
  used?: boolean;
  screenshots?: string[];
  shots?: string[];
}

/** Pages and texts are proved by looking at them; there is nothing to build. */
const STATIC = /\.(html?|css|svg|md|txt|json|ya?ml|csv|xml)$/i;
/**
 * What an approval rests on. Code that nobody built or ran is not proved, however right it reads: "not verified".
 * `files`: the project's paths, to tell a static page from a program.
 */
export function withProof(verdict: Verdict, d: Deliverable, o: { built: boolean; files: string[]; app?: { used: boolean; shots: { id: string; name: string }[] } }): Verdict {
  // What the verifier says about the app counts only if the app was really used, and only pictures that exist are shown.
  const { used, screenshots, ...rest } = verdict;
  const shots = (screenshots || []).flatMap((n) => o.app?.shots.find((s) => s.name === n)?.id || []);
  const v: Verdict = { ...rest, ...(shots.length ? { shots } : {}) };
  if (v.status !== 'met' || v.proof) return v;
  if (used && o.app?.used) return { ...v, proof: 'browser' };
  if (d.kind !== 'code') return { ...v, proof: 'inspection' };
  if (o.built) return { ...v, proof: 'build' };
  const own = v.files?.length ? v.files : d.path && !d.path.includes('*') ? [d.path] : o.files;
  if (own.length && own.every((f) => STATIC.test(f))) return { ...v, proof: 'inspection' };
  return { ...v, status: 'unverified', evidence: `The code was read, but never built or run. ${v.evidence}`.trim() };
}

/** The verifier's answer. An item it did not judge clearly is "unverified", never "met". */
export function parseVerdicts(answer: string, items: Deliverable[]): Verdict[] {
  let list: any[] = [];
  // The last {"items": …} object, whatever is written around it.
  for (const start of [...answer.matchAll(/\{\s*"items"/g)].map((m) => m.index!).reverse()) {
    for (let end = answer.lastIndexOf('}'); end > start && !list.length; end = answer.lastIndexOf('}', end - 1)) {
      try {
        const j = JSON.parse(answer.slice(start, end + 1));
        if (Array.isArray(j.items)) list = j.items;
        break;
      } catch {
        /* cut a little shorter */
      }
    }
    if (list.length) break;
  }
  return items.map((d) => {
    const v = list.find((x) => String(x?.id) === d.id);
    const status = ['met', 'not_met', 'unverified'].includes(v?.status) ? v.status : 'unverified';
    return {
      id: d.id,
      status,
      evidence: text(v?.evidence, 700) || (v ? '' : 'The check did not reach a clear answer for this item'),
      ...(status === 'not_met' ? { missing: text(v?.missing, 500) || text(v?.evidence, 500) || 'not found' } : {}),
      ...(Array.isArray(v?.files) && v.files.length ? { files: v.files.map((f: unknown) => text(f, 400)).filter(Boolean).slice(0, 20) } : {}),
      ...(v?.used === true ? { used: true } : {}),
      ...(Array.isArray(v?.screenshots) && v.screenshots.length ? { screenshots: v.screenshots.map((s: unknown) => text(s, 60)).filter(Boolean).slice(0, 8) } : {}),
    };
  });
}

export const contractSummary = (items: ContractItem[]) => {
  const required = items.filter((i) => !i.optional);
  return { met: items.filter((i) => i.status === 'met').length, total: items.length, failed: required.filter((i) => i.status === 'not_met'), unverified: items.filter((i) => i.status === 'unverified').length };
};
