/**
 * What the work found, and how sure anyone is of it.
 *
 * A finding is the unit a report is made of, so the one thing this module will not do is let a claim and a
 * demonstration look alike. Everything arrives as a **candidate**. It becomes **confirmed** only when
 * something proves it — and where the operator asked for evidence, a confirmation without the exchange that
 * shows it is refused rather than quietly accepted. The skeptic can **drop** one, and dropping keeps the
 * record: a finding that was dropped is still there, with the reason, because "we looked and it was not
 * real" is worth more to the next run than silence.
 *
 * Severity belongs to the finding, but what a report is about is the chain (see attack-path.ts). A finding
 * can name the attack step it proves, and that is the join between "this endpoint leaks another tenant's
 * order" and "from anonymous we reached the admin".
 */
import { id as newId, now } from '../db.ts';
import { all, bool, column, json, one, props as readProps, run as sqlRun, schema } from './store.ts';
import type { Severity } from './attack-path.ts';

schema(`
CREATE TABLE IF NOT EXISTS findings (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL,
  engagement_id TEXT NOT NULL DEFAULT '',
  run_id TEXT NOT NULL DEFAULT '',
  title TEXT NOT NULL,
  severity TEXT NOT NULL DEFAULT 'info',
  -- candidate: found, not proved. confirmed: proved. dropped: looked at and not real.
  status TEXT NOT NULL DEFAULT 'candidate',
  target TEXT NOT NULL DEFAULT '',
  technique TEXT NOT NULL DEFAULT '',
  summary TEXT NOT NULL DEFAULT '',
  -- The exchange that proves it: the request, the response, the marker that was placed.
  evidence TEXT NOT NULL DEFAULT '',
  -- One command somebody can paste to see it for themselves. A report whose reader cannot reproduce
  -- the finding is asking to be believed, and a client's engineer is right not to.
  reproduction TEXT NOT NULL DEFAULT '',
  -- What was actually done with it: the payload, the request that exploited it, what came back.
  -- Distinct from evidence, which shows the flaw exists; this shows what it is worth.
  poc TEXT NOT NULL DEFAULT '',
  impact TEXT NOT NULL DEFAULT '',
  remediation TEXT NOT NULL DEFAULT '',
  cwe TEXT NOT NULL DEFAULT '',
  -- How many independent agents reported it, and whether a validator re-proved it.
  votes INTEGER NOT NULL DEFAULT 1,
  validated BOOLEAN NOT NULL DEFAULT FALSE,
  -- Why the skeptic dropped it, when it did.
  dropped_why TEXT NOT NULL DEFAULT '',
  -- The attack step this finding proves, when it proves one.
  step_id TEXT,
  props_json JSONB NOT NULL DEFAULT '{}',
  created_at BIGINT NOT NULL,
  updated_at BIGINT NOT NULL,
  UNIQUE (engagement_id, target, technique, title)
);
CREATE INDEX IF NOT EXISTS idx_findings_eng ON findings(engagement_id, severity, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_findings_run ON findings(run_id);
CREATE INDEX IF NOT EXISTS idx_findings_user ON findings(user_id, created_at DESC);
`);

export type FindingStatus = 'candidate' | 'confirmed' | 'dropped';
export const STATUSES: FindingStatus[] = ['candidate', 'confirmed', 'dropped'];

export interface Finding {
  id: string;
  engagementId: string;
  runId: string;
  title: string;
  severity: Severity;
  status: FindingStatus;
  target: string;
  technique: string;
  summary: string;
  evidence: string;
  /** A command that reproduces it, ready to paste. */
  reproduction: string;
  /** The exploitation itself: payload, request, result. */
  poc: string;
  impact: string;
  remediation: string;
  cwe: string;
  votes: number;
  validated: boolean;
  droppedWhy: string;
  stepId: string | null;
  props: Record<string, unknown>;
  createdAt: number;
  updatedAt: number;
}

const toFinding = (r: Record<string, any>): Finding => ({
  id: r.id, engagementId: r.engagement_id, runId: r.run_id, title: r.title,
  severity: r.severity, status: r.status, target: r.target, technique: r.technique,
  summary: r.summary, evidence: r.evidence, reproduction: r.reproduction ?? '', poc: r.poc ?? '',
  impact: r.impact, remediation: r.remediation,
  cwe: r.cwe, votes: Number(r.votes), validated: bool(r.validated), droppedWhy: r.dropped_why,
  stepId: r.step_id ?? null, props: readProps(r.props_json, {}),
  createdAt: Number(r.created_at), updatedAt: Number(r.updated_at),
});

// Added after the first release: a store that already exists gets them as columns.
column('findings', "reproduction TEXT NOT NULL DEFAULT ''");
column('findings', "poc TEXT NOT NULL DEFAULT ''");

/** An error the routes turn into a 400: the caller asked for something the record will not hold. */
export class ProofError extends Error {
  status = 400;
}

/**
 * Report a finding, or add to the one already reported for the same thing.
 *
 * Reporting the same finding twice is not a duplicate — it is a second agent agreeing, which is exactly what
 * a quorum counts. So the vote goes up, the severity can rise but never fall, and evidence is kept when the
 * second report carries some and the first did not.
 */
export async function report(o: {
  userId: string; title: string; engagementId?: string; runId?: string;
  severity?: Severity; target?: string; technique?: string; summary?: string;
  evidence?: string; reproduction?: string; poc?: string; impact?: string; remediation?: string; cwe?: string;
  stepId?: string; props?: Record<string, unknown>;
}): Promise<Finding> {
  const title = o.title.trim();
  if (!title) throw new ProofError('A finding needs a title.');
  const at = now();
  const eng = o.engagementId ?? '';
  const target = o.target ?? '';
  const technique = o.technique ?? '';

  const existing = await one(
    'SELECT * FROM findings WHERE engagement_id=$1 AND target=$2 AND technique=$3 AND title=$4',
    eng, target, technique, title,
  );
  if (existing) {
    const was = toFinding(existing);
    const SEV: Severity[] = ['info', 'low', 'medium', 'high', 'critical'];
    const severity = o.severity && SEV.indexOf(o.severity) > SEV.indexOf(was.severity) ? o.severity : was.severity;
    const row = await one(
      `UPDATE findings SET votes=$1, severity=$2, summary=$3, evidence=$4, reproduction=$5, poc=$6,
         impact=$7, remediation=$8, cwe=$9, step_id=$10, props_json=$11, updated_at=$12 WHERE id=$13 RETURNING *`,
      // A dropped finding that is reported again is a disagreement, not a vote: it keeps its count.
      was.status === 'dropped' ? was.votes : was.votes + 1,
      severity, o.summary || was.summary, o.evidence || was.evidence,
      o.reproduction || was.reproduction, o.poc || was.poc,
      o.impact || was.impact, o.remediation || was.remediation, o.cwe || was.cwe,
      o.stepId ?? was.stepId, json({ ...was.props, ...(o.props ?? {}) }), at, was.id,
    );
    return toFinding(row!);
  }

  const id = newId('fnd_');
  const row = await one(
    `INSERT INTO findings (id, user_id, engagement_id, run_id, title, severity, status, target, technique,
       summary, evidence, reproduction, poc, impact, remediation, cwe, votes, validated, dropped_why, step_id, props_json, created_at, updated_at)
     VALUES ($1,$2,$3,$4,$5,$6,'candidate',$7,$8,$9,$10,$11,$12,$13,$14,$15,1,FALSE,'',$16,$17,$18,$18) RETURNING *`,
    id, o.userId, eng, o.runId ?? '', title, o.severity ?? 'info', target, technique,
    o.summary ?? '', o.evidence ?? '', o.reproduction ?? '', o.poc ?? '', o.impact ?? '', o.remediation ?? '', o.cwe ?? '',
    o.stepId ?? null, json(o.props ?? {}), at,
  );
  return toFinding(row!);
}

/**
 * Promote a candidate to confirmed.
 *
 * `needsEvidence` comes from the operator's rules, and when it is on a confirmation with nothing to show is
 * refused. That refusal is the whole value of the setting: an instance configured to require proof must not
 * be able to produce a confirmed finding that has none, whatever an agent asserts.
 */
export async function confirm(o: {
  id: string;
  userId: string;
  evidence?: string;
  validated?: boolean;
  needsEvidence?: boolean;
  /**
   * How many agents must each have reproduced it before it is a finding.
   *
   * This is reproduction, not opinion. A vote is counted when an agent reports the same finding again,
   * which it can only do by having run the thing itself — so a quorum of two means a second agent walked
   * the same step and got the same result, and nobody is asked what they think.
   */
  quorum?: number;
}): Promise<Finding> {
  const f = await byId(o.userId, o.id);
  if (!f) throw new ProofError('No such finding.');
  const evidence = o.evidence || f.evidence;
  if (o.needsEvidence !== false && !evidence.trim())
    throw new ProofError('This instance reports a finding only with the exchange that proves it. Add the request and response, or leave it a candidate.');
  const quorum = Math.max(1, Math.floor(o.quorum ?? 1));
  if (f.votes < quorum)
    throw new ProofError(
      `This instance confirms a finding when ${quorum} agents have each reproduced it; ${f.votes} ${f.votes === 1 ? 'has' : 'have'} so far. Have another agent run the same step, or lower the quorum in Settings.`,
    );
  const row = await one(
    `UPDATE findings SET status='confirmed', evidence=$1, validated=$2, dropped_why='', updated_at=$3
     WHERE id=$4 AND user_id=$5 RETURNING *`,
    evidence, o.validated ?? f.validated, now(), o.id, o.userId,
  );
  return toFinding(row!);
}

/**
 * Drop a candidate, with the reason.
 *
 * The row stays. A dropped finding is a thing this instance looked at and did not believe, and that is worth
 * keeping: the next run should not spend its budget re-finding it, and a report reviewer should be able to
 * see what was considered and rejected.
 */
export async function drop(o: { id: string; userId: string; why: string }): Promise<Finding> {
  const why = o.why.trim();
  if (!why) throw new ProofError('Dropping a finding needs a reason.');
  const f = await byId(o.userId, o.id);
  if (!f) throw new ProofError('No such finding.');
  if (f.status === 'confirmed')
    throw new ProofError('A confirmed finding is not dropped: losing it is a retest, and it belongs in the retest\u2019s report.');
  const row = await one(
    `UPDATE findings SET status='dropped', dropped_why=$1, updated_at=$2 WHERE id=$3 AND user_id=$4 RETURNING *`,
    why, now(), o.id, o.userId,
  );
  return toFinding(row!);
}

export async function byId(userId: string, id: string): Promise<Finding | null> {
  const r = await one('SELECT * FROM findings WHERE id=$1 AND user_id=$2', id, userId);
  return r ? toFinding(r) : null;
}

/** Worst first, then newest: the order a report is written in. */
const ORDER = `ORDER BY CASE severity WHEN 'critical' THEN 5 WHEN 'high' THEN 4 WHEN 'medium' THEN 3 WHEN 'low' THEN 2 ELSE 1 END DESC, created_at DESC`;

export async function findingsOfRun(userId: string, runId: string): Promise<Finding[]> {
  return (await all(`SELECT * FROM findings WHERE user_id=$1 AND run_id=$2 ${ORDER}`, userId, runId)).map(toFinding);
}

export async function findingsOfEngagement(userId: string, engagementId: string): Promise<Finding[]> {
  return (await all(`SELECT * FROM findings WHERE user_id=$1 AND engagement_id=$2 ${ORDER}`, userId, engagementId)).map(toFinding);
}

/**
 * Everything this account has found, across every engagement and every run.
 *
 * The page that groups findings needs them all at once: you cannot group by technique, by target or
 * by when they turned up while looking at one run at a time, and that cross-cutting view is most of
 * why somebody opens it. A cap, because a long-running instance accumulates these forever and a page
 * that takes a second to arrive gets opened less than one that is slightly incomplete.
 */
export async function allFindings(userId: string, limit = 2000): Promise<Finding[]> {
  return (await all(`SELECT * FROM findings WHERE user_id=$1 ${ORDER} LIMIT $2`, userId, limit)).map(toFinding);
}

export interface Tally {
  total: number;
  confirmed: number;
  candidates: number;
  dropped: number;
  /** Confirmed findings by severity. Candidates are not counted: they are not findings yet — unless the proof rules are off, when nothing confirms anything and everything not dropped counts. */
  bySeverity: Record<Severity, number>;
}

/**
 * The one-line state of a run or an engagement, counting only what has been proved as proved.
 *
 * `proof: false` is the operator having switched the proof rules off, and then "proved" has nothing
 * behind it: no validator re-proves a candidate and no quorum ever closes, so the severity table counts
 * everything that was not dropped. The confirmed/candidate/dropped counts are untouched — they say what
 * each finding's status literally is, which is still true however the rules were set.
 */
export function tally(list: Finding[], opts?: { proof?: boolean }): Tally {
  const counts = opts?.proof === false ? (f: Finding) => f.status !== 'dropped' : (f: Finding) => f.status === 'confirmed';
  const bySeverity: Record<Severity, number> = { info: 0, low: 0, medium: 0, high: 0, critical: 0 };
  for (const f of list) if (counts(f)) bySeverity[f.severity]++;
  return {
    total: list.length,
    confirmed: list.filter((f) => f.status === 'confirmed').length,
    candidates: list.filter((f) => f.status === 'candidate').length,
    dropped: list.filter((f) => f.status === 'dropped').length,
    bySeverity,
  };
}
