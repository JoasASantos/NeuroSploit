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
  /**
   * The proof model as a whole.
   *
   * Off, everything below it is ignored: no evidence requirement, no quorum, no independent re-prove,
   * no skeptic. An agent reports what it found and it lands, and you are the one who decides what is
   * real — by hand in the Findings tab, or by feeding the lot into a workflow of your own.
   *
   * It exists because the rules below are a single position on what "a finding" means, and that
   * position is right for client work and wrong for a triage pass where you want everything in front
   * of you, false positives included. Forcing somebody to switch off four things one at a time to get
   * there teaches them nothing; one switch says plainly what it does.
   *
   * What it does NOT touch: the scope check, the gate, the ledger. Those are about what this instance
   * may reach, not about what it is willing to call a finding, and nothing here loosens them.
   */
  proof: boolean;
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
  /**
   * Agents may bring a VPN tunnel up from a profile in the arsenal.
   *
   * Separate from Local Toolbox, and off by default, because they are different decisions. Running
   * nmap affects a target; raising a tunnel affects this machine — every other run on it, every
   * other person signed in, and whatever else is running, for as long as it is up. An operator who
   * said yes to the first has not said yes to the second.
   *
   * On, it still asks every time: the gate cannot auto-approve it, and the request shows the
   * gateway and the routes the profile carries before anybody answers.
   */
  allowVpn: boolean;
}

/** Named once, because it is both the default and the fallback for a value out of range. */
const REQUESTS_DEFAULT = 20_000;

export const OFFENSIVE_DEFAULTS: OffensiveSettings = {
  requireEngagement: true,
  proof: true,
  votingQuorum: 2,
  requireValidation: true,
  falsePositiveFilter: true,
  requireEvidence: true,
  maxRequestsPerRun: REQUESTS_DEFAULT,
  localTools: true,
  allowVpn: false,
};

const int = (v: unknown, lo: number, hi: number, fallback: number) =>
  typeof v === 'number' && Number.isInteger(v) && v >= lo && v <= hi ? v : fallback;

/** The rules in force for this space, with anything unset or out of range falling back to the strict default. */
export function offensiveSettings(userId: string): OffensiveSettings {
  const s = (userSettings(userId) as any).offensive || {};
  // Off, the rules below are not read at all: a caller asking "must this carry evidence?" gets no,
  // and never has to know the master switch exists. One place decides, so none of them can disagree.
  const proof = s.proof !== false;
  return {
    requireEngagement: s.requireEngagement !== false,
    proof,
    votingQuorum: proof ? int(s.votingQuorum, 1, 5, OFFENSIVE_DEFAULTS.votingQuorum) : 1,
    requireValidation: proof && s.requireValidation !== false,
    falsePositiveFilter: proof && s.falsePositiveFilter !== false,
    requireEvidence: proof && s.requireEvidence !== false,
    localTools: s.localTools !== false,
    // The only one here that defaults to off: see the note on the field.
    allowVpn: s.allowVpn === true,
    maxRequestsPerRun: s.maxRequestsPerRun === null ? null : int(s.maxRequestsPerRun, 1, 10_000_000, REQUESTS_DEFAULT),
  };
}

/** Only the keys this module owns, validated. Anything else a caller sends is dropped rather than stored. */
export function cleanOffensiveSettings(body: unknown): Partial<OffensiveSettings> {
  const b = (body ?? {}) as Record<string, unknown>;
  const out: Partial<OffensiveSettings> = {};
  for (const k of ['requireEngagement', 'proof', 'requireValidation', 'falsePositiveFilter', 'requireEvidence', 'localTools', 'allowVpn'] as const)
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
  if (rules.length) return `PROOF — the operator's rules for what counts as a finding:\n${rules.map((r) => `- ${r}`).join('\n')}`;
  /*
   * Proof is off. Saying nothing would leave the agent to guess, and a model with no instruction about
   * evidence tends to either withhold anything it is unsure of or assert things it did not see. Both
   * are worse than the truth, which is: report it, mark how sure you are, a person decides.
   */
  return s.proof
    ? ''
    : 'PROOF — the operator has turned the proof rules off for this instance. Report what you find, including things you are not sure about: a person reviews every finding by hand and decides what is real. Still attach whatever you actually observed, and say plainly in the summary when something is a guess. Do not invent an exchange you did not make — an unsure finding is useful, a fabricated one is not.';
}
