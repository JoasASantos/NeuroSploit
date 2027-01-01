/**
 * The offensive steps: what each one is, and what it is made of.
 *
 * Only one of them is a new primitive. `engagement` is structural — it binds a run to an authorization and
 * puts the boundary in front of a person before anything active happens — and the executor handles it
 * itself. The rest are agent and output steps with the right playbooks, tools and defaults already on them,
 * because `recon`, `exploit-chain` and `retest` differ from an ordinary agent step in what they are *given*,
 * not in how they run. Writing three more engines to say that would be three more engines to keep correct.
 *
 * So this file is mostly presets. That is deliberate: a step the planner can emit, the canvas can draw and
 * the operator can edit, without a second execution path that the gate and the ledger would have to learn.
 */
import type { GraphNode } from '../types.ts';

export const OFFENSIVE_TYPES = ['engagement', 'recon', 'exploit-chain', 'retest', 'report'] as const;
export type OffensiveType = (typeof OFFENSIVE_TYPES)[number];

export const isOffensiveType = (t: string): t is OffensiveType => (OFFENSIVE_TYPES as readonly string[]).includes(t);

/** Steps that reach a target. One of these may only follow an `engagement`, and `activeAfter` enforces it. */
export const ACTIVE_TYPES: OffensiveType[] = ['recon', 'exploit-chain', 'retest'];
export const isActiveType = (t: string) => (ACTIVE_TYPES as string[]).includes(t);

/**
 * What each offensive step becomes when it runs.
 *
 * `as` is the step type that actually executes it, and `data` is merged *under* the node's own data, so an
 * operator who changes an instruction, a tool or a playbook keeps their change.
 */
const PRESETS: Record<Exclude<OffensiveType, 'engagement'>, { as: 'agent' | 'output'; data: Record<string, unknown> }> = {
  recon: {
    as: 'agent',
    data: {
      agentName: 'Recon',
      outputFormat: 'json',
      instruction:
        'Map the attack surface of the targets this engagement covers, and nothing outside it. Report hosts, open services and versions, endpoints and APIs, authentication surfaces, technologies and anything that tells a later step where to look. Output the recon JSON the later steps read: hosts, ports, endpoints, apis, technologies, notes. Record what you could not reach and why, rather than leaving a gap that reads as nothing being there.',
      agents: ['recon'],
      tools: ['run_tool', 'neurosploit_recon', 'http_request', 'web_fetch', 'dns_lookup', 'tls_inspect', 'security_headers', 'record_attack_step'],
      effort: 'medium',
      maxSteps: 20,
    },
  },
  'exploit-chain': {
    as: 'agent',
    data: {
      agentName: 'Exploit chain',
      outputFormat: 'markdown',
      instruction:
        'Work the candidates from recon in order of what the evidence supports, not in order of severity. For each one: attempt it, then prove it independently before calling it a finding — a second request, a second identity, a marker you placed yourself. Stop on the first thing you can prove and report it with the exchange that proves it. A candidate you cannot demonstrate is reported as not demonstrated, never as probable.',
      agents: ['exploit-validator', 'false-positive-filter'],
      tools: ['run_tool', 'neurosploit_run', 'neurosploit_validate', 'http_request', 'browser_control', 'list_findings', 'report_finding', 'record_attack_step'],
      effort: 'high',
      maxSteps: 30,
    },
  },
  retest: {
    as: 'agent',
    data: {
      agentName: 'Retest',
      outputFormat: 'markdown',
      instruction:
        'Re-run the exact steps recorded for each finding given to you and say, per finding, whether it still reproduces. Use the original evidence as the script: same request, same identity, same marker. Report fixed, still open, or could not tell — and for "could not tell" say what stopped you. Never infer that something was fixed because it now behaves differently; show the exchange.',
      agents: ['exploit-validator'],
      tools: ['run_tool', 'neurosploit_retest', 'http_request', 'list_findings', 'attack_path', 'report_finding', 'confirm_finding', 'drop_finding', 'record_attack_step'],
      effort: 'medium',
      maxSteps: 20,
    },
  },
  report: {
    as: 'output',
    data: { kind: 'report', title: 'Engagement report' },
  },
};

/** The node as the executor should run it: its real type, and its data with the preset underneath. */
export function resolveNode(n: GraphNode): GraphNode {
  if (n.type === 'engagement' || !isOffensiveType(n.type)) return n;
  const p = PRESETS[n.type as Exclude<OffensiveType, 'engagement'>];
  return { ...n, type: p.as, data: { ...p.data, ...n.data } };
}

/** What a fresh step of this type holds, for the canvas and for a workflow the planner writes. */
export const defaultDataFor = (t: OffensiveType): Record<string, unknown> =>
  t === 'engagement'
    ? { label: 'Engagement', engagementId: '', question: '' }
    : { label: PRESETS[t as Exclude<OffensiveType, 'engagement'>].data.agentName ?? 'Report', ...PRESETS[t as Exclude<OffensiveType, 'engagement'>].data };

/**
 * Why this graph may not run, or null.
 *
 * One rule, and it is the reason the `engagement` step exists at all: nothing that reaches a target may run
 * before a person has seen the boundary and said yes. The planner is told this, but being told is not the
 * same as being unable to, so it is checked here too — on the graph, before the first step.
 */
export function graphProblem(graph: { nodes: GraphNode[]; edges: { source: string; target: string }[] }, requireEngagement = true): string | null {
  if (!requireEngagement) return null;
  const active = graph.nodes.filter((n) => isActiveType(n.type));
  if (!active.length) return null;

  const gates = new Set(graph.nodes.filter((n) => n.type === 'engagement').map((n) => n.id));
  if (!gates.size) return 'This workflow tests a target but has no engagement step. Add one: it is where the scope is shown and authorized, and nothing active runs before it.';

  // Walk back from each active step: an engagement anywhere upstream is enough.
  const parents = new Map<string, string[]>();
  for (const e of graph.edges) (parents.get(e.target) ?? parents.set(e.target, []).get(e.target)!).push(e.source);
  const gated = (id: string, seen = new Set<string>()): boolean => {
    if (seen.has(id)) return false;
    seen.add(id);
    return (parents.get(id) ?? []).some((p) => gates.has(p) || gated(p, seen));
  };
  const loose = active.find((n) => !gated(n.id));
  if (loose) return `"${loose.data?.label || loose.id}" reaches a target but nothing upstream of it authorizes the engagement. Put it after the engagement step.`;
  return null;
}

/**
 * What the person is asked to approve at the engagement step: the boundary, in full, in their own words.
 *
 * It names what is in scope and what is excluded, who authorized it and until when, because approving a
 * boundary you cannot see is not approving anything.
 */
export function engagementQuestion(e: {
  name: string;
  objective: string;
  scope: { inScope: string[]; outOfScope: string[] };
}, a: { ref: string; authorizedBy: string; untilAt: number } | null): string {
  const until = a ? new Date(a.untilAt).toISOString().slice(0, 10) : '—';
  return [
    `Start testing under "${e.name}"?`,
    e.objective ? `Objective: ${e.objective}` : '',
    `In scope: ${e.scope.inScope.join(', ') || '(nothing)'}`,
    e.scope.outOfScope.length ? `Out of scope: ${e.scope.outOfScope.join(', ')}` : 'Out of scope: (nothing excluded)',
    a ? `Authorized by ${a.authorizedBy}, under ${a.ref}, until ${until}.` : 'No authorization is on record.',
    'Everything after this step stays inside that boundary. Anything outside it is refused, by this server, whatever anyone approves later.',
  ].filter(Boolean).join('\n');
}
