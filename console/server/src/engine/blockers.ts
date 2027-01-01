/**
 * Why a run stopped, said in a way someone can act on.
 *
 * A step that answers BLOCKED has already been through auto-repair, which re-runs it and sometimes does
 * the work itself. What auto-repair cannot do is notice that the cause is a switch that is off — and
 * that was the commonest way a run died with nothing to show: an agent reported "the environment has no
 * network tools", which was true, because a provider could not reach them; the run stopped; and nothing
 * anywhere said which setting to change.
 *
 * So this reads the reason the step gave, against what this instance is actually configured to do, and
 * names the thing to change. It never changes one itself. Every switch it can recognise is a decision
 * about what this instance may do to somebody's systems — whether a target needs an authorization on
 * record, whether agents may run programs on this machine, whether a finding needs evidence. A program
 * that quietly turns those on to get a greener result is a program nobody should run against a client.
 *
 * What it does instead is make the difference visible between three things that look identical in a log:
 * the work cannot be done, the work was not allowed, and the work was not possible *here*.
 */
import { hostExecAllowed } from '../security.ts';
import { offensiveSettings } from '../offensive/settings.ts';
import { userSettings } from '../providers/registry.ts';
import { dockerStatus } from './sandbox.ts';

export interface Blocker {
  /** One line naming the cause. */
  title: string;
  /** What to change, in the operator's own console. */
  fix: string;
  /** Where the switch is, if it is a switch. */
  where?: string;
  /**
   * Whether this is the operator's decision rather than a fault.
   *
   * A decision is not a bug and is not re-tried: it is reported, with where to change it, and the run
   * stops cleanly rather than looking broken.
   */
  deliberate: boolean;
}

/** What the step said, normalised for matching. */
const has = (why: string, ...needles: (string | RegExp)[]) =>
  needles.some((n) => (typeof n === 'string' ? why.toLowerCase().includes(n.toLowerCase()) : n.test(why)));

/**
 * The switch behind this blockage, if there is one.
 *
 * Order matters: the specific causes come first, because "no tools" is true of several of them and the
 * unhelpful general answer must not win over the helpful specific one.
 */
export async function diagnose(o: {
  userId: string;
  why: string;
  hadEngagement: boolean;
  providerKind?: string;
  /** How many tools the step actually had. Zero is its own diagnosis, and not the one below. */
  toolCount?: number;
}): Promise<Blocker | null> {
  const why = o.why || '';
  const settings = offensiveSettings(o.userId);

  /*
   * 0. The step had no tools at all.
   *
   * This reads exactly like a tool that failed, and it is not: the instructions named tools the step
   * was never given, the agent tried them, and the environment answered "unavailable tool" for each.
   * It then reported that this environment has no network tools — true of what it could see. Saying
   * "check your MCP servers" here sends somebody to look at a page where nothing is wrong.
   *
   * The executor now takes the names from the instructions, so this should be rare. When it is not,
   * the step asked for names no tool has.
   */
  if (o.toolCount === 0 && has(why, 'unavailable tool', 'tool is unavailable', 'tools are unavailable', 'no network tools', 'tool not available'))
    return {
      title: 'The step had no tools, and the names in its instructions match none that exist.',
      fix: 'Open the step and give it its tools, or fix the names: a planner can write a name no tool has (run_script, for one — the tool is run_tool). The agent was right that it could reach nothing; it was reading a list of names that go nowhere.',
      where: 'the step, in the workflow canvas',
      deliberate: false,
    };

  // 1. A tool the step had on paper and could not call. The cause is almost never the tool.
  if (has(why, 'unavailable tool', 'tool is unavailable', 'tools are unavailable', 'no network tools', 'tool not available', /unknown or unavailable tool/i)) {
    if (o.providerKind && /^cli-/.test(o.providerKind) && !['cli-claude', 'cli-codex', 'cli-opencode'].includes(o.providerKind))
      return {
        title: `The model could not reach NeuroSploit's tools through ${o.providerKind.replace(/^cli-/, '')}.`,
        fix: "That CLI has no MCP client, so tools are offered to it as a text protocol and its model ignored them. Run this step on Claude Code, Codex or opencode, or on a provider with an API key — all three get the tools as real tools.",
        where: 'the model picker, or Settings → Models',
        deliberate: false,
      };
    return {
      title: 'A tool the step was given could not be called.',
      fix: 'Check that the step\'s tools exist: an MCP server that is off or failing to start takes its tools with it, and the media pipeline and the local toolbox each have their own switch. The MCP servers page shows which are connected.',
      where: 'MCP servers',
      deliberate: false,
    };
  }

  // 2. Running things on this machine.
  if (has(why, 'host execution', 'run_tool', 'local toolbox', 'not installed on this machine', /cannot run commands/i)) {
    if (!hostExecAllowed(o.userId))
      return {
        title: 'Agents may not run programs on this machine.',
        fix: 'Turn on Local Toolbox for this account, or set NEUROSPLOIT_HOST_EXEC on the server. Until then the agents have only the built-in tools, which cannot drive nmap, ffuf or anything else installed here.',
        where: 'Settings → Local Toolbox',
        deliberate: true,
      };
    if (!settings.localTools)
      return {
        title: 'The local toolbox is switched off for this account.',
        fix: 'Turn on Local Toolbox. The instance allows it; this account has opted out.',
        where: 'Settings → Local Toolbox',
        deliberate: true,
      };
  }

  // 3. The boundary. Never presented as something to "fix" — it is the thing the product is for.
  if (has(why, 'no engagement', 'belongs to no engagement', 'not in this engagement', 'outside this engagement', 'out of scope')) {
    if (!o.hadEngagement)
      return {
        title: 'This run is not under an engagement, so it may not touch a target.',
        fix: 'Open an engagement, record who authorized the work and against which document, and start the run from there. If this instance is for a lab and you want that requirement off, it is one switch — and with it off nothing on the server checks that a target was ever authorized.',
        where: 'Engagements, or Settings → Engagements',
        deliberate: true,
      };
    return {
      title: 'The target is outside the engagement this run belongs to.',
      fix: 'Either it should not be tested, or the engagement is narrower than the work. An engagement cannot be widened after it is authorized: close it and open one that covers what was actually authorized.',
      where: 'Engagements',
      deliberate: true,
    };
  }

  // 4. What this instance will call a finding.
  if (has(why, 'exchange that proves it', 'reproduced it', 'no validated finding', 'nenhum achado validado', 'no findings to report', 'nothing validated')) {
    const rules = [
      settings.requireEvidence && 'every finding needs the request and response that prove it',
      settings.votingQuorum > 1 && `${settings.votingQuorum} agents must each reproduce a finding before it is confirmed`,
      settings.requireValidation && 'a candidate must be proved a second time, independently',
    ].filter(Boolean);
    return {
      title: 'Nothing reached the bar this instance sets for a finding.',
      fix: rules.length
        ? `These rules are on: ${rules.join('; ')}. That is usually right — it is why the report holds up. If the run could not meet them because it could not reach the target at all, fix that first; the rules are not the cause then.`
        : 'No proof rules are on, so this is not a settings problem: the run genuinely found nothing it could demonstrate.',
      where: 'Settings → Proof',
      deliberate: true,
    };
  }

  // 5. Reaching a private address.
  if (has(why, 'private network', 'loopback', 'is not allowed to reach', /private (ip|address|range)/i)) {
    if (!(userSettings(o.userId) as any).allowPrivateNetwork)
      return {
        title: 'Tools may not reach private or loopback addresses.',
        fix: 'Turn on private network access for this account. It is off by default so that a target named by a model cannot become a scan of your own network.',
        where: 'Settings → Network Access',
        deliberate: true,
      };
  }

  // 6. A container that is not there.
  if (has(why, 'docker', 'podman', 'container runtime', 'sandbox')) {
    if (!(await dockerStatus()).ok)
      return {
        title: 'No container runtime is running, and this step wanted one.',
        fix: 'Start Docker or Podman, or run the step on the host with the local toolbox. A sandbox check that cannot run is not the same as the tool being missing, and it is reported separately for that reason.',
        where: 'Docker Desktop, or Settings → Local Toolbox',
        deliberate: false,
      };
  }

  // 7. No model at all.
  if (has(why, 'no provider', 'no model', 'api key', 'not signed in', 'sign in')) {
    return {
      title: 'No usable model for this step.',
      fix: 'Connect a provider, or sign in to a CLI. A run on the simulated Sandbox provider answers but does nothing real.',
      where: 'Providers',
      deliberate: false,
    };
  }

  return null;
}

/** The blockage, as the run log and the chat reply put it. */
export function blockerNote(b: Blocker): string {
  return [`${b.title}`, b.fix, b.where ? `Where: ${b.where}` : ''].filter(Boolean).join(' ');
}
