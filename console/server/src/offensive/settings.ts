/**
 * The operator's own rules for offensive work: how strict the engagement gate is, and what a finding has to
 * survive before it is reported.
 *
 * Two kinds of setting live here and they are not alike. `requireEngagement` decides whether this instance
 * will touch a target without an authorization on record — the one switch that can make the product less
 * safe, so it defaults on and the page says what turning it off costs. The rest are about quality: how many
 * agents must agree, whether something must be re-proved independently, whether the skeptic runs. Those cost
 * time and tokens, not safety, and an operator may reasonably dial them either way.
 *
 * Defaults are the strict reading of both. An instance nobody has configured behaves like one that was
 * configured carefully.
 */
import { userSettings } from '../providers/registry.ts';

export interface OffensiveSettings {
  /**
   * A run that reaches a target must belong to an authorized engagement.
   *
   * Off, the scope gate still classifies those calls as intrusive and still asks, and an engagement is still
   * honoured when a run names one — what goes away is the requirement to name one at all. That is the right
   * switch for a lab, a CTF or a machine of your own, and the wrong one for client work.
   */
  requireEngagement: boolean;
  /** How many independent agents must agree before a finding is reported. 1 turns voting off. */
  votingQuorum: number;
  /** A candidate must be re-proved by a validator that did not find it. */
  requireValidation: boolean;
  /** Run the adversarial skeptic that drops anything it cannot see demonstrated. */
  falsePositiveFilter: boolean;
  /** A finding must carry the exchange that proves it, or it is not reported. */
  requireEvidence: boolean;
  /** Most requests one run may send to a target. Null: no cap beyond the run's own limits. */
  maxRequestsPerRun: number | null;
  /**
   * Offensive steps run the toolbox through this machine's shell.
   *
   * On by default, because a scanner that cannot run is not a scanner. It is an opt-out for the operator,
   * never a way around the instance's own rule: where NEUROSPLOIT_HOST_EXEC does not allow this account to
   * run commands, this setting changes nothing.
   */
  localTools: boolean;
}

/** Named once, because it is both the default and the fallback for a value out of range. */
const REQUESTS_DEFAULT = 20_000;

export const OFFENSIVE_DEFAULTS: OffensiveSettings = {
  requireEngagement: true,
  votingQuorum: 2,
  requireValidation: true,
  falsePositiveFilter: true,
  requireEvidence: true,
  maxRequestsPerRun: REQUESTS_DEFAULT,
  localTools: true,
};

const int = (v: unknown, lo: number, hi: number, fallback: number) =>
  typeof v === 'number' && Number.isInteger(v) && v >= lo && v <= hi ? v : fallback;

/** The rules in force for this space, with anything unset or out of range falling back to the strict default. */
export function offensiveSettings(userId: string): OffensiveSettings {
  const s = (userSettings(userId) as any).offensive || {};
  return {
    requireEngagement: s.requireEngagement !== false,
    votingQuorum: int(s.votingQuorum, 1, 5, OFFENSIVE_DEFAULTS.votingQuorum),
    requireValidation: s.requireValidation !== false,
    falsePositiveFilter: s.falsePositiveFilter !== false,
    requireEvidence: s.requireEvidence !== false,
    localTools: s.localTools !== false,
    maxRequestsPerRun: s.maxRequestsPerRun === null ? null : int(s.maxRequestsPerRun, 1, 10_000_000, REQUESTS_DEFAULT),
  };
}

/** Only the keys this module owns, validated. Anything else a caller sends is dropped rather than stored. */
export function cleanOffensiveSettings(body: unknown): Partial<OffensiveSettings> {
  const b = (body ?? {}) as Record<string, unknown>;
  const out: Partial<OffensiveSettings> = {};
  for (const k of ['requireEngagement', 'requireValidation', 'falsePositiveFilter', 'requireEvidence', 'localTools'] as const)
    if (typeof b[k] === 'boolean') out[k] = b[k] as boolean;
  if (b.votingQuorum !== undefined) out.votingQuorum = int(b.votingQuorum, 1, 5, OFFENSIVE_DEFAULTS.votingQuorum);
  if (b.maxRequestsPerRun !== undefined) out.maxRequestsPerRun = b.maxRequestsPerRun === null ? null : int(b.maxRequestsPerRun, 1, 10_000_000, REQUESTS_DEFAULT);
  return out;
}

/**
 * What the agents are told about proof, from these settings.
 *
 * It is written as rules the step must follow rather than as configuration, because that is what it is: an
 * operator who asks for two agreeing agents is saying what counts as a finding in their report.
 */
export function evidenceRules(s: OffensiveSettings): string {
  const rules = [
    s.requireEvidence && 'Every finding carries the exchange that proves it — the request, the response, the marker you placed. A claim without one is not a finding and is reported as not demonstrated.',
    s.requireValidation && 'A candidate is re-proved independently before it counts: a second attempt, by different means, that does not reuse the first one\'s state.',
    s.votingQuorum > 1 &&
      `A finding is confirmed when ${s.votingQuorum} agents have each reproduced it — not when they agree about it. Run the step again, from a fresh state, and report the same finding again only if you obtained it yourself. An agent that cannot reproduce it says so; it does not vote against it.`,
    s.falsePositiveFilter && 'A skeptic reviews every candidate and drops whatever it cannot see demonstrated. Err towards dropping: a missed finding costs less than one that is not real.',
  ].filter(Boolean) as string[];
  return rules.length ? `PROOF — the operator's rules for what counts as a finding:\n${rules.map((r) => `- ${r}`).join('\n')}` : '';
}
