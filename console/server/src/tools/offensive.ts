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
import path from 'node:path';
import type { ToolImpl } from './index.ts';
import { confirm as confirmFinding, drop as dropFinding, findingsOfEngagement, report as reportFinding } from '../offensive/findings.ts';
import { artefactByName, cleanName } from '../offensive/arsenal.ts';
import { lower as lowerTunnel, raise as raiseTunnel, tunnel as currentTunnel } from '../offensive/tunnel.ts';
import { paths as attackPaths, record as recordStep, SEVERITIES, stepsOf, type Severity } from '../offensive/attack-path.ts';
import { NODE_KINDS, recall, relate, remember, type EdgeKind, type NodeKind, remember as rememberThing, guessKind } from '../offensive/memory.ts';
import { offensiveSettings } from '../offensive/settings.ts';
import { getEngagement, implicitFor } from '../offensive/engagement.ts';
import { check as inScope, hostOf } from '../offensive/scope.ts';
import { registerArtifact, snapshotFiles } from '../engine/artifacts.ts';
import { runOnHost } from '../engine/sandbox.ts';
import { hostExecAllowed } from '../security.ts';
import { terminalFolder } from '../terminal/terminal.ts';

/** The engagement this run belongs to, or a refusal that says what is missing. */
function engagementOf(opts: { userId?: string; engagementId?: string; runId?: string } | undefined): { id: string; userId: string } {
  if (!opts?.userId) throw new Error('This tool can only be used inside a run.');
  if (!opts.engagementId) {
    /*
     * No engagement on the run.
     *
     * With the requirement on, that is a real refusal and the message says what to do. With it off,
     * the run was allowed to start and must be allowed to record: throwing here is how four hours of
     * testing ended with an empty Findings tab and "This run has no engagement" under Attack path.
     * Turning off the requirement says "I take responsibility", not "record nothing".
     */
    if (offensiveSettings(opts.userId).requireEngagement || !opts.runId)
      throw new Error(
        'This run has no engagement, so there is nothing to file a finding against. Add an engagement step to the workflow and authorize it, then run again.',
      );
    const e = implicitFor(opts.userId, opts.runId);
    return { id: e.id, userId: opts.userId };
  }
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
    /*
     * A file name is not a host. `report.md` and `setup.py` match the same shape as `example.com`.
     *
     * The list is hand-picked and not taken from the artifact table, although that table now knows
     * every extension here and more. Half of what it knows are also country domains — .so, .pl, .cs,
     * .sh — and skipping those would stop a real host from being checked, which is the one mistake
     * this function must not make. An extension that could be somebody's country stays off the list
     * and gets checked; the cost is a refusal the operator can read and rename their way out of.
     */
    if (!h || /\.(md|txt|json|jsonl|ya?ml|py|sh|js|ts|map|conf|cfg|log|xml|har|csv|html?|pdf|png|jpe?g|zip|tar|gz|sql|bak|env|pem|crt|key|exe|dll|jar|war|apk|pcapn?g?|nmap|gnmap|nessus|dump)$/i.test(h)) continue;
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
      'Anything the command writes in its working folder is kept with the run and shown to the operator, so write output to a file rather than only to the screen: -oX scan.xml, -o results.json, curl -O, | tee. ' +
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
    const before = snapshotFiles(dir);
    const r = await runOnHost({ dir, command, timeoutMs: seconds * 1000, signal });
    const kept = keepWhatItLeft(before, dir, opts);
    return {
      exit: r.exitCode,
      timedOut: r.timedOut,
      seconds: Math.round(r.durationMs / 100) / 10,
      output: r.output,
      dir,
      ...(kept.length ? { files: kept } : {}),
      note: r.timedOut ? `It did not finish within ${seconds}s. Narrow it and run again rather than raising the timeout.` : undefined,
    };
  },
};

/**
 * Files on disk at the end of a command that were not there (or not the same) at the start.
 *
 * This is how an engagement's loot reaches the operator. `nmap -oX scan.xml`, `curl -O app.js.map`,
 * `sqlmap --dump`, `unzip backup.zip` — each leaves its real output in the folder and says almost
 * nothing about it on stdout, which the agent then summarizes into prose and the file is lost to
 * everyone but whoever has a shell on this machine. Registering it costs nothing (the row holds a path,
 * the file is not copied) and it is the difference between a run that reports and a run that proves.
 *
 * Capped, because `git clone` and `pip install` also leave files behind and a run is not improved by
 * ten thousand of them. Newest first, so a cap that bites drops the scaffolding and not the dump.
 */
const MOST_FILES = 200;

function keepWhatItLeft(before: Map<string, number>, dir: string, opts: { userId?: string; runId?: string; onLog?: (l: string) => void }): string[] {
  if (!opts.userId) return [];
  const fresh = [...snapshotFiles(dir)].filter(([file, at]) => before.get(file) !== at).sort(([, a], [, b]) => b - a);
  const kept: string[] = [];
  for (const [file] of fresh.slice(0, MOST_FILES)) {
    if (registerArtifact({ userId: opts.userId, runId: opts.runId, file, name: path.relative(dir, file), source: 'loot', keep: true })) kept.push(path.relative(dir, file));
  }
  if (fresh.length > MOST_FILES) opts.onLog?.(`The command left ${fresh.length} files; the newest ${MOST_FILES} are in this run's Files, the rest are in ${dir}`);
  return kept;
}

const EDGE_KINDS = ['hosts', 'serves', 'runs', 'authenticates', 'belongs_to', 'same_as', 'seen_with'];

export const MEMORY_TOOLS: ToolImpl[] = [
  {
    label: 'Remember',
    category: 'security',
    def: {
      name: 'remember',
      description:
        'Write something you learned into the shared memory, so later steps and later runs start from it instead of finding it again. ' +
        'Hosts, services, endpoints, identities, credentials (by name, never a value), technologies, and notes. ' +
        'Everything written here is shared across this account\'s runs: the next engagement against the same estate opens knowing what this one found.',
      parameters: {
        type: 'object',
        properties: {
          kind: { type: 'string', enum: NODE_KINDS as unknown as string[] },
          value: { type: 'string', description: 'The thing itself: a hostname, host:port, a URL path, a username, a product and version.' },
          label: { type: 'string', description: 'How to show it, if the raw value is unreadable.' },
          note: { type: 'string', description: 'What is worth knowing about it next time.' },
          related_to: { type: 'string', description: 'Something already remembered that this one belongs with.' },
          relation: { type: 'string', enum: EDGE_KINDS, description: 'How the two are related. Default: seen_with.' },
        },
        required: ['kind', 'value'],
      },
    },
    run: async (a, _signal, opts) => {
      if (!opts?.userId) throw new Error('This tool can only be used inside a run.');
      const kind = (NODE_KINDS as string[]).includes(String(a.kind)) ? (a.kind as NodeKind) : 'note';
      const node = await remember({
        userId: opts.userId,
        runId: opts.runId,
        kind,
        value: String(a.value),
        label: a.label ? String(a.label) : undefined,
        props: a.note ? { note: String(a.note).slice(0, 600) } : undefined,
      });
      let edge: string | undefined;
      if (a.related_to) {
        // The other end has to exist already. Inventing it here would let a typo create a second node
        // for something memory already knows, which is how a graph stops being one.
        const other = await recall(opts.userId, [String(a.related_to)], 2);
        const dst = other.nodes.find((n) => n.id !== node.id);
        if (dst) {
          await relate({
            userId: opts.userId,
            src: node.id,
            dst: dst.id,
            kind: (EDGE_KINDS.includes(String(a.relation)) ? a.relation : 'seen_with') as EdgeKind,
          });
          edge = dst.key;
        }
      }
      return { remembered: node.key, kind: node.kind, firstSeen: node.firstSeen, relatedTo: edge ?? (a.related_to ? `not found: ${a.related_to}` : undefined) };
    },
  },

  {
    label: 'Recall',
    category: 'security',
    def: {
      name: 'recall',
      description:
        'What is already known about these targets, from earlier steps and earlier runs. Ask before you start looking: a port scan that repeats last week\'s is time the engagement does not have, and something that used to be there and is not any more is itself a finding.',
      parameters: {
        type: 'object',
        properties: { targets: { type: 'array', items: { type: 'string' }, description: 'Hosts, domains or addresses.' } },
        required: ['targets'],
      },
    },
    run: async (a, _signal, opts) => {
      if (!opts?.userId) throw new Error('This tool can only be used inside a run.');
      const targets = (Array.isArray(a.targets) ? a.targets : [a.targets]).map(String).filter(Boolean);
      const r = await recall(opts.userId, targets);
      return {
        known: r.nodes.map((n) => ({ kind: n.kind, what: n.key, label: n.label, firstSeen: n.firstSeen, lastSeen: n.lastSeen, ...n.props })),
        links: r.edges.map((e) => ({ from: e.src, to: e.dst, how: e.kind })),
        note: r.nodes.length ? 'Dates matter: something last seen long ago may be gone, and that is worth checking rather than assuming.' : 'Nothing known about these yet.',
      };
    },
  },
];

export const OFFENSIVE_TOOLS: ToolImpl[] = [
  RUN_LOCAL_TOOL,
  ...MEMORY_TOOLS,
  {
    label: 'Report a finding',
    category: 'security',
    def: {
      name: 'report_finding',
      description:
        'File a finding for this engagement. It is stored as a CANDIDATE: reporting is not confirming, and this call cannot mark anything confirmed. A person validates it afterwards. ' +
        'Reporting the same target, technique and title again counts as another agent having reproduced it. ' +
        'Fill every field you can. The reader is an engineer on the client\'s side who was not here, has no reason to trust you, and has to fix this today: ' +
        'they need to know what is wrong (summary), see that it is real (evidence), reproduce it themselves (reproduction), understand what it is worth (poc, impact), and know what to change (remediation). ' +
        'A finding with a title and nothing else costs them more time than it saves.',
      parameters: {
        type: 'object',
        properties: {
          target: { type: 'string', description: 'The host, URL or endpoint it is on. Must be in this engagement.' },
          technique: { type: 'string', description: 'What class it is, in a word or two: bola, sqli, ssrf, open-redirect.' },
          title: { type: 'string', description: 'What an attacker can do, not which function is wrong. "Any user can read another tenant\'s orders".' },
          severity: { type: 'string', enum: SEVERITIES as unknown as string[], description: 'Argued from exposure and privilege, not asserted.' },
          summary: {
            type: 'string',
            description:
              'Two or three sentences: what is wrong, where, and why it is wrong. Written for somebody who has not read the rest — the precondition for reaching it, and what the application does instead of what it should.',
          },
          evidence: {
            type: 'string',
            description:
              'The exchange that proves it: the request you sent and the response you got, trimmed but not edited. Keep the status line and the headers or body fields that matter. Never a description of a request — the request.',
          },
          reproduction: {
            type: 'string',
            description:
              'One command the reader can paste to see it themselves, usually a curl. Include the method, the full URL, the headers that matter, and the body. Say what a clean system returns instead, so they know what they are looking at.',
          },
          poc: {
            type: 'string',
            description:
              'What you actually did with it: the payload, the request that exploited it, and what came back. Evidence shows the flaw exists; this shows what it is worth. Leave it out rather than invent one — a PoC you did not run is the fastest way to lose a client\'s trust.',
          },
          cwe: { type: 'string', description: 'The CWE id, e.g. CWE-639. Leave it out if you are unsure rather than guessing.' },
          impact: { type: 'string', description: 'What it costs the client, in their terms: whose data, how much, what an attacker ends up holding. Not "could lead to compromise".' },
          remediation: { type: 'string', description: 'A change someone can make this sprint: the specific control, at the specific place. Name the header, the check, the parameter.' },
        },
        required: ['target', 'technique', 'title', 'severity', 'summary', 'evidence', 'impact', 'remediation'],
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
        summary: a.summary ? String(a.summary) : '',
        evidence: a.evidence ? String(a.evidence) : '',
        reproduction: a.reproduction ? String(a.reproduction) : '',
        poc: a.poc ? String(a.poc) : '',
        cwe: a.cwe ? String(a.cwe) : '',
        impact: a.impact ? String(a.impact) : '',
        remediation: a.remediation ? String(a.remediation) : '',
      });
      // What is still blank, said while the agent still has the context to fill it. Coming back for
      // a reproduction command an hour later means re-deriving it, or inventing one.
      const blank = (['summary', 'evidence', 'reproduction', 'poc', 'impact', 'remediation', 'cwe'] as const).filter((k) => !String(f[k] ?? '').trim());
      const { proof, votingQuorum: need } = offensiveSettings(userId);
      return {
        id: f.id,
        status: f.status,
        reproductions: f.votes,
        needed: need,
        ...(blank.length
          ? { missing: blank, fix: `Report it again with the same target, technique and title to fill in: ${blank.join(', ')}. That is an update, not a duplicate.` }
          : {}),
        note: !proof
          ? 'Recorded. The proof rules are off on this instance, so nothing has to re-prove it and it goes in the report as reported rather than as proved — a person reviews it and decides. Fill in what you actually observed and say in the summary when something is a guess.'
          : f.votes >= need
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
      const { id, userId } = engagementOf(opts);
      /*
       * Both ends become things in the memory graph, and the step is recorded between their ids.
       *
       * It used to store whatever text the agent wrote. The steps then listed fine — the list falls
       * back to the raw string — while the graph drew nothing at all, because it resolves those
       * strings as node ids and found none. Five proven steps, zero things on the canvas.
       *
       * Putting them in memory is also what the two-graph design already says: memory is what exists,
       * the attack path is what was proven possible between things that exist. A step that names
       * something the instance has never heard of is telling us about a thing, so we write it down.
       */
      const end = async (value: string) =>
        (await rememberThing({ userId, kind: guessKind(value), value, runId: opts?.runId, engagementId: id })).id;
      const [src, dst] = await Promise.all([end(String(a.from)), end(String(a.to))]);
      const step = await recordStep({
        engagementId: id,
        runId: opts?.runId,
        src,
        dst,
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
  /*
   * Reading back what was written.
   *
   * Without these, a finding goes into the store and is never seen again by any agent. The step that
   * writes the report looked for `results/findings.json`, found an empty workspace, and reported —
   * correctly — that it had nothing validated to write about. Findings live in the database, not in
   * files, so there has to be a way to ask for them.
   *
   * Both are read-only and scoped to the engagement the run belongs to.
   */
  {
    label: 'List the findings',
    category: 'security',
    def: {
      name: 'list_findings',
      description:
        'The findings of this engagement, as they stand. Use this before writing a report or deciding what to retest — findings are stored, not written to files, and this is the only way to see them. ' +
        'Each carries its status: candidate (filed, not yet reproduced enough), confirmed (proved), dropped (ruled out, with the reason). Report only what is confirmed unless you are explicitly asked for candidates — except where this instance has the proof rules off, which the reply says, and then a candidate is simply a finding nobody has re-proved.',
      parameters: {
        type: 'object',
        properties: {
          status: {
            type: 'string',
            enum: ['confirmed', 'candidate', 'dropped', 'all'],
            description: 'Which to return. Defaults to confirmed, which is what a report may contain — or, where the proof rules are off, to everything that was not dropped, because then nothing confirms anything.',
          },
        },
      },
    },
    run: async (a, _signal, opts) => {
      const { id, userId } = engagementOf(opts);
      const all = await findingsOfEngagement(userId, id);
      const { proof } = offensiveSettings(userId);
      // Proof off, 'confirmed' would answer nothing for ever: no validator runs and no quorum closes,
      // so every finding stays a candidate. The default follows the setting rather than leaving the
      // agent to discover the emptiness and conclude the engagement found nothing.
      const want = String(a.status || (proof ? 'confirmed' : 'reported'));
      const list = want === 'all' ? all : want === 'reported' ? all.filter((f) => f.status !== 'dropped') : all.filter((f) => f.status === want);
      return {
        engagement: id,
        asked: want,
        proofRules: proof,
        counts: { confirmed: all.filter((f) => f.status === 'confirmed').length, candidate: all.filter((f) => f.status === 'candidate').length, dropped: all.filter((f) => f.status === 'dropped').length },
        findings: list.map((f) => ({
          id: f.id,
          status: f.status,
          reproductions: f.votes,
          target: f.target,
          technique: f.technique,
          title: f.title,
          summary: f.summary,
          severity: f.severity,
          cwe: f.cwe,
          evidence: f.evidence,
          reproduction: f.reproduction,
          poc: f.poc,
          impact: f.impact,
          remediation: f.remediation,
          ...(f.status === 'dropped' ? { droppedBecause: f.droppedWhy } : {}),
        })),
        note: list.length
          ? proof
            ? 'Write about these and nothing else. A finding that is not here was not proved.'
            : 'Write about these and nothing else. The proof rules are off here, so none of them was re-proved: report each as it stands, with what was observed, and do not describe it as confirmed.'
          : want === 'confirmed' && all.length
            ? 'Nothing is confirmed yet. There are candidates — say so plainly rather than reporting them as findings.'
            : 'No findings in this engagement. Say so; do not fill the gap.',
      };
    },
  },

  {
    label: 'Read the attack path',
    category: 'security',
    def: {
      name: 'attack_path',
      description:
        'The routes recorded for this engagement: which step led to which, and which of them were proved. Use it to write the path section of a report, or to see what a new foothold now reaches. ' +
        'A route with one unproven link is a hypothesis, and is returned as one.',
      parameters: {
        type: 'object',
        properties: {
          provenOnly: { type: 'boolean', description: 'Only routes where every link was proved. Defaults to true.' },
        },
      },
    },
    run: async (a, _signal, opts) => {
      const { id, userId } = engagementOf(opts);
      const provenOnly = a.provenOnly === undefined ? true : !!a.provenOnly;
      const [steps, routes] = await Promise.all([stepsOf(id), attackPaths(id, { provenOnly })]);
      void userId;
      return {
        engagement: id,
        steps: steps.map((st) => ({ from: st.src, to: st.dst, technique: st.technique, proven: st.proven, severity: st.severity, findingId: st.findingId })),
        paths: routes.map((r) => ({ hops: r.steps.length, proven: r.proven, severity: r.severity, route: r.steps.map((st) => `${st.src} --${st.technique}--> ${st.dst}`) })),
        note: routes.length
          ? provenOnly
            ? 'Every route here was proved end to end.'
            : 'Some of these contain links that were not proved. Label those as hypotheses.'
          : 'No route recorded. Record one with record_attack_step as you prove each hop.',
      };
    },
  },

  /*
   * The tunnel.
   *
   * Unlike everything else here, this changes the machine rather than a target: it alters what
   * every process on this host can reach, for as long as it is up. Three things guard it, and the
   * tool itself enforces only the first — the gate asks every time (vpn_connect is classified
   * intrusive and cannot be auto-approved), and the ledger keeps what was raised.
   */
  {
    label: 'Bring a VPN tunnel up',
    category: 'host',
    def: {
      name: 'vpn_connect',
      description:
        'Raise a VPN tunnel from a profile in the arsenal, so the internal scope becomes reachable. Use it when the engagement is inside a network this machine cannot reach yet and the operator has given you a profile. ' +
        'It changes what this whole machine reaches, so a person is asked every time and sees the gateway and the routes before answering. It comes down when this run ends. ' +
        'Name the artefact without the @, exactly as it appears in the arsenal.',
      parameters: {
        type: 'object',
        properties: {
          profile: { type: 'string', description: 'The arsenal artefact holding the profile: an OpenVPN .ovpn or a WireGuard config.' },
          why: { type: 'string', description: 'What you need to reach that this machine cannot reach now. The person reads this before deciding.' },
        },
        required: ['profile', 'why'],
      },
    },
    run: async (a, _signal, opts) => {
      const userId = opts?.userId;
      if (!userId) throw new Error('This tool can only be used inside a run.');
      if (!offensiveSettings(userId).allowVpn)
        throw new Error(
          'This instance does not let agents raise a tunnel. A VPN changes what the whole machine reaches, so it is its own switch: Settings → Network Access. Until it is on, ask the person to bring the tunnel up and tell you when it is up.',
        );
      if (!hostExecAllowed(userId))
        throw new Error('Raising a tunnel runs a program on this machine, and this account may not. Turn on Local Toolbox, or set NEUROSPLOIT_HOST_EXEC on the server.');

      const art = artefactByName(userId, cleanName(String(a.profile)));
      if (!art) throw new Error(`No artefact called ${a.profile} is in the arsenal. list the arsenal first, or ask the person to upload the profile.`);
      if (art.kind !== 'vpn-profile') throw new Error(`@${art.name} is filed as ${art.kind}, not a vpn-profile. Raising it would be guessing at what the file is.`);

      const up = await raiseTunnel({
        userId,
        runId: opts?.runId || 'adhoc',
        profile: { name: art.name, path: art.path, sha256: art.sha256 },
      });
      return {
        up: true,
        profile: `@${up.profile}`,
        kind: up.kind,
        interface: up.iface || '(not named yet)',
        note: 'The tunnel is up and comes down when this run ends. Everything on this machine now routes through it where the profile says so — including anything outside the engagement, so keep to the scope as before.',
      };
    },
  },

  {
    label: 'Take the VPN tunnel down',
    category: 'host',
    def: {
      name: 'vpn_disconnect',
      description: 'Take down the tunnel this run raised. Do it as soon as you no longer need the network: a tunnel left up keeps this machine inside somebody else\'s network.',
      parameters: { type: 'object', properties: {} },
    },
    run: async (_a, _signal, opts) => {
      const was = currentTunnel();
      if (!was) return { up: false, note: 'No tunnel is up.' };
      await lowerTunnel();
      return { up: false, wasProfile: `@${was.profile}`, note: 'Down. This machine reaches what it reached before.' };
    },
  },

  {
    label: 'Is a tunnel up',
    category: 'host',
    def: {
      name: 'vpn_status',
      description: 'Whether a tunnel is up, raised from what, by which run. Read it before concluding that a host is unreachable — the answer is often that the network was never joined.',
      parameters: { type: 'object', properties: {} },
    },
    run: async () => {
      const t = currentTunnel();
      return t
        ? { up: true, profile: `@${t.profile}`, kind: t.kind, interface: t.iface || '(not named)', raisedByRun: t.runId, since: new Date(t.at).toISOString() }
        : { up: false, note: 'No tunnel. If the engagement is on an internal network, you are not on it.' };
    },
  },

];
