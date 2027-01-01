/**
 * The tools that make a run produce a report.
 *
 * Findings, the attack path and the memory graph all existed before these did, with stores, rules and
 * pages — and nothing an agent could call to put anything in them. A run would test a target, write its
 * conclusions into prose, and end with an empty Findings tab and an empty Attack path, because the only
 * way in was over HTTP from the operator's browser. These are the way in for the agent that did the work.
 *
 * Two rules they enforce, which are the reason they are tools and not a parser over the agent's prose:
 *
 *   - **Everything arrives as a candidate.** `report_finding` cannot create a confirmed finding, whatever
 *     it is told. Confirming is a separate call, subject to the instance's evidence rule and its
 *     reproduction quorum, and an agent that has proved something once cannot vote twice for it.
 *   - **Nothing is filed without an engagement.** A finding belongs to an authorization; one that does
 *     not is a claim about somebody's system with nothing saying we were allowed to look.
 */
import type { ToolImpl } from './index.ts';
import { confirm as confirmFinding, drop as dropFinding, report as reportFinding } from '../offensive/findings.ts';
import { record as recordStep, SEVERITIES, type Severity } from '../offensive/attack-path.ts';
import { offensiveSettings } from '../offensive/settings.ts';
import { getEngagement } from '../offensive/engagement.ts';
import { check as inScope, hostOf } from '../offensive/scope.ts';
import { runOnHost } from '../engine/sandbox.ts';
import { hostExecAllowed } from '../security.ts';
import { terminalFolder } from '../terminal/terminal.ts';

/** The engagement this run belongs to, or a refusal that says what is missing. */
function engagementOf(opts: { userId?: string; engagementId?: string } | undefined): { id: string; userId: string } {
  if (!opts?.userId) throw new Error('This tool can only be used inside a run.');
  if (!opts.engagementId)
    throw new Error(
      'This run has no engagement, so there is nothing to file a finding against. Add an engagement step to the workflow and authorize it, then run again.',
    );
  const e = getEngagement(opts.engagementId);
  if (!e) throw new Error('The engagement on this run no longer exists.');
  return { id: e.id, userId: opts.userId };
}

/** A target that is in the engagement's scope, or a refusal naming it. */
function targetIn(engagementId: string, target: string): string {
  const e = getEngagement(engagementId)!;
  const verdict = inScope(e.scope, target);
  if (!verdict.allowed) throw new Error(`${target} is outside this engagement: ${verdict.why}. A finding about it cannot be filed here.`);
  return target;
}

/**
 * The hosts a command line names.
 *
 * Every one of them, not the first: `nmap 10.0.5.7 10.0.9.9` reaches two machines and the second is as
 * much a target as the first. A flag value that happens to look like a hostname is checked too, which
 * errs towards refusing — the right way round for something that puts packets on a wire.
 */
export function targetsIn(command: string): string[] {
  const out = new Set<string>();
  for (const m of command.matchAll(/\bhttps?:\/\/[^\s'"`]+|\b(?:\d{1,3}\.){3}\d{1,3}(?:\/\d{1,2})?\b|\b[a-z0-9-]+(?:\.[a-z0-9-]+)+\b/gi)) {
    const h = hostOf(m[0]);
    // A file name is not a host. `report.md` and `setup.py` match the same shape as `example.com`.
    if (!h || /\.(md|txt|json|ya?ml|py|sh|js|ts|conf|cfg|log|xml|csv|html?|pdf|png|jpe?g|zip|tar|gz)$/i.test(h)) continue;
    out.add(h);
  }
  return [...out];
}

const LOCAL = /^(localhost|127\.\d+\.\d+\.\d+|0\.0\.0\.0|::1|\[::1\])$/i;

export const RUN_LOCAL_TOOL: ToolImpl = {
  label: 'Run a tool',
  category: 'host',
  def: {
    name: 'run_tool',
    description:
      'Run a command-line tool on this machine: nmap, ffuf, sqlmap, nuclei, impacket, anything installed. This is the terminal, not a sandbox — use it when a real tool does the job better than a built-in, which is most of the time. ' +
      'Every host the command names is checked against the engagement before it runs, and a host outside it refuses the whole command rather than running part of it. ' +
      'Write the command as you would type it. One command per call; chain with && if you must.',
    parameters: {
      type: 'object',
      properties: {
        command: { type: 'string', description: 'The command line, exactly as you would type it.' },
        why: { type: 'string', description: 'What you expect to learn. Recorded with the command.' },
        timeout_seconds: { type: 'number', description: 'Default 180, at most 900. A scan that needs longer should be split.' },
      },
      required: ['command'],
    },
  },
  run: async (a, signal, opts) => {
    const command = String(a.command ?? '').trim();
    if (!command) throw new Error('No command.');
    if (!opts?.userId) throw new Error('This tool can only be used inside a run.');
    if (!hostExecAllowed(opts.userId))
      throw new Error('Running tools on this machine is off for this instance. Turn on Local Toolbox in Settings, or set NEUROSPLOIT_HOST_EXEC.');

    /*
     * The boundary, on every host the command names.
     *
     * This is the check that makes a terminal safe to hand an agent: not what the command is, which
     * cannot be decided from its text, but where it goes. A command naming a host nobody authorized is
     * refused whole — running the authorized half of it would put packets on the wire for the other.
     */
    const named = targetsIn(command).filter((h) => !LOCAL.test(h));
    if (named.length) {
      const { id } = engagementOf(opts);
      const e = getEngagement(id)!;
      const refused = named.map((h) => ({ h, v: inScope(e.scope, h) })).filter((x) => !x.v.allowed);
      if (refused.length)
        throw new Error(
          `Refused: ${refused.map((r) => `${r.h} (${'why' in r.v ? r.v.why : 'not in scope'})`).join('; ')}. ` +
            'Nothing was run. Every host a command names has to be in the engagement, including one you only meant to pass through.',
        );
    }

    const seconds = Math.min(Math.max(Number(a.timeout_seconds) || 180, 5), 900);
    const dir = terminalFolder(opts.userId, opts.runId || 'adhoc').dir;
    opts.onLog?.(`run_tool: ${command.slice(0, 160)}`);
    const r = await runOnHost({ dir, command, timeoutMs: seconds * 1000, signal });
    return {
      exit: r.exitCode,
      timedOut: r.timedOut,
      seconds: Math.round(r.durationMs / 100) / 10,
      output: r.output,
      dir,
      note: r.timedOut ? `It did not finish within ${seconds}s. Narrow it and run again rather than raising the timeout.` : undefined,
    };
  },
};

export const OFFENSIVE_TOOLS: ToolImpl[] = [
  RUN_LOCAL_TOOL,
  {
    label: 'Report a finding',
    category: 'security',
    def: {
      name: 'report_finding',
      description:
        'File a finding for this engagement. It is stored as a CANDIDATE: reporting is not confirming, and this call cannot mark anything confirmed. ' +
        'Reporting the same target, technique and title again counts as another agent having reproduced it, which is how a finding reaches the quorum to be confirmed. ' +
        'Evidence is the exchange that demonstrates it — the request you sent and the response you got — not a description of one.',
      parameters: {
        type: 'object',
        properties: {
          target: { type: 'string', description: 'The host, URL or endpoint it is on. Must be in this engagement.' },
          technique: { type: 'string', description: 'What class it is, in a word or two: bola, sqli, ssrf, open-redirect.' },
          title: { type: 'string', description: 'What an attacker can do, not which function is wrong. "Any user can read another tenant\'s orders".' },
          severity: { type: 'string', enum: SEVERITIES as unknown as string[], description: 'Argued from exposure and privilege, not asserted.' },
          evidence: { type: 'string', description: 'The request and the response, trimmed but not edited.' },
          impact: { type: 'string', description: 'What it costs the client, in their terms.' },
          remediation: { type: 'string', description: 'A change someone can make this sprint.' },
        },
        required: ['target', 'technique', 'title', 'severity'],
      },
    },
    run: async (a, _signal, opts) => {
      const { id, userId } = engagementOf(opts);
      const f = await reportFinding({
        userId,
        engagementId: id,
        runId: opts?.runId,
        target: targetIn(id, String(a.target)),
        technique: String(a.technique),
        title: String(a.title),
        severity: (SEVERITIES as string[]).includes(String(a.severity)) ? (a.severity as Severity) : 'info',
        evidence: a.evidence ? String(a.evidence) : '',
        impact: a.impact ? String(a.impact) : '',
        remediation: a.remediation ? String(a.remediation) : '',
      });
      const need = offensiveSettings(userId).votingQuorum;
      return {
        id: f.id,
        status: f.status,
        reproductions: f.votes,
        needed: need,
        note:
          f.votes >= need
            ? 'Enough agents have reproduced this. It can be confirmed with confirm_finding, if you have the evidence.'
            : `Filed as a candidate. ${need - f.votes} more agent(s) must reproduce it before it can be confirmed.`,
      };
    },
  },

  {
    label: 'Confirm a finding',
    category: 'security',
    def: {
      name: 'confirm_finding',
      description:
        'Mark a candidate as confirmed. Only call this for something YOU demonstrated, from a fresh state — not because it looks right or because another agent said so. ' +
        'The instance may require evidence and may require that several agents each reproduced it; if either is unmet the call is refused and says which.',
      parameters: {
        type: 'object',
        properties: {
          id: { type: 'string', description: 'The finding id that report_finding returned.' },
          evidence: { type: 'string', description: 'Your own exchange, if you have better than what is stored.' },
        },
        required: ['id'],
      },
    },
    run: async (a, _signal, opts) => {
      const { userId } = engagementOf(opts);
      const s = offensiveSettings(userId);
      const f = await confirmFinding({
        id: String(a.id),
        userId,
        evidence: a.evidence ? String(a.evidence) : undefined,
        needsEvidence: s.requireEvidence,
        quorum: s.votingQuorum,
        validated: true,
      });
      return { id: f.id, status: f.status, severity: f.severity, title: f.title };
    },
  },

  {
    label: 'Drop a finding',
    category: 'security',
    def: {
      name: 'drop_finding',
      description:
        'Drop a candidate you could not reproduce, with the reason. The record is kept: a later run should not spend its budget re-finding it, and a reviewer should be able to see what was considered and rejected. A confirmed finding cannot be dropped — losing access is a retest, not a deletion.',
      parameters: {
        type: 'object',
        properties: {
          id: { type: 'string' },
          why: { type: 'string', description: 'What you tried and what happened instead.' },
        },
        required: ['id', 'why'],
      },
    },
    run: async (a, _signal, opts) => {
      const { userId } = engagementOf(opts);
      const f = await dropFinding({ id: String(a.id), userId, why: String(a.why) });
      return { id: f.id, status: f.status, why: f.droppedWhy };
    },
  },

  {
    label: 'Record a move',
    category: 'security',
    def: {
      name: 'record_attack_step',
      description:
        'Record that you reached one thing from another: "from anonymous we reached the admin panel", "from this credential we reached the database". These build the attack path, which is the part a client acts on — one finding is a paragraph, the chain through it is the report. ' +
        'Set proven only when you demonstrated the move yourself; a step you believe possible is still worth recording, as a candidate.',
      parameters: {
        type: 'object',
        properties: {
          from: { type: 'string', description: 'What you had: a host, an identity, a credential, "anonymous".' },
          to: { type: 'string', description: 'What it got you.' },
          technique: { type: 'string', description: 'How, in a few words.' },
          title: { type: 'string', description: 'The move in one line.' },
          severity: { type: 'string', enum: SEVERITIES as unknown as string[] },
          proven: { type: 'boolean', description: 'True only if you did it and can show it.' },
          evidence: { type: 'string' },
          finding_id: { type: 'string', description: 'The finding this move proved, if it proved one.' },
        },
        required: ['from', 'to', 'technique'],
      },
    },
    run: async (a, _signal, opts) => {
      const { id } = engagementOf(opts);
      const step = await recordStep({
        engagementId: id,
        runId: opts?.runId,
        src: String(a.from),
        dst: String(a.to),
        technique: String(a.technique),
        title: a.title ? String(a.title) : '',
        severity: (SEVERITIES as string[]).includes(String(a.severity)) ? (a.severity as Severity) : 'info',
        proven: a.proven === true,
        evidence: a.evidence ? String(a.evidence) : '',
        findingId: a.finding_id ? String(a.finding_id) : undefined,
      });
      return { id: step.id, proven: step.proven, from: a.from, to: a.to };
    },
  },
];
