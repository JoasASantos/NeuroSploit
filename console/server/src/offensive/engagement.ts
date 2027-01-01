/**
 * An engagement: the authorized piece of work a run belongs to, and the only thing that can let a step touch
 * a target.
 *
 * The discipline is the one the Rust engine already holds for Playbooks, and it is worth saying plainly,
 * because everything here follows from it: a plan is a proposal and carries no authority. Whatever produced
 * it — a model, a chat, a document somebody pasted — cannot authorize anything. The grant comes from the
 * operator, through `authorize()`, naming a document and a window. The engagement's own boundary is then
 * checked *against* that grant and can only narrow it.
 *
 * So an engagement is born in draft with no power at all. It gains power when a person records who
 * authorized it and until when, and it loses that power when the window closes, with its evidence still
 * readable. There is no path in this module that gives an engagement a boundary wider than the operator's.
 */
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { all, DATA_DIR, db, get, id as newId, now, parse, run as sqlRun } from '../db.ts';
import { check, fits, narrow, scopeProblem, type Decision, type Scope } from './scope.ts';

db.exec(`
CREATE TABLE IF NOT EXISTS engagements (
  id TEXT PRIMARY KEY, user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  name TEXT NOT NULL, objective TEXT NOT NULL DEFAULT '',
  grant_json TEXT NOT NULL, scope_json TEXT NOT NULL,
  state TEXT NOT NULL DEFAULT 'draft', created_at INTEGER NOT NULL, closed_at INTEGER
);
CREATE INDEX IF NOT EXISTS idx_engagements_user ON engagements(user_id, created_at DESC);
CREATE TABLE IF NOT EXISTS authorizations (
  id TEXT PRIMARY KEY, engagement_id TEXT NOT NULL REFERENCES engagements(id) ON DELETE CASCADE,
  ref TEXT NOT NULL, authorized_by TEXT NOT NULL, evidence TEXT NOT NULL DEFAULT '',
  from_at INTEGER NOT NULL, until_at INTEGER NOT NULL,
  actor_id TEXT NOT NULL, actor TEXT NOT NULL, created_at INTEGER NOT NULL,
  revoked_at INTEGER, revoked_by TEXT
);
CREATE INDEX IF NOT EXISTS idx_authorizations_eng ON authorizations(engagement_id, created_at DESC);
`);

// The letter: the document itself, not a reference to one. Added after the first release, so it arrives as
// columns rather than a rewrite of the table.
for (const col of ['letter_name TEXT', 'letter_path TEXT', 'letter_sha256 TEXT', 'letter_size INTEGER', 'letter_at INTEGER'])
  try {
    db.exec(`ALTER TABLE engagements ADD COLUMN ${col}`);
  } catch {
    // It is already there. SQLite has no ADD COLUMN IF NOT EXISTS, and reading the schema back to find out
    // costs more than letting the failure say so.
  }

/** Where the letters live: beside the data directory, never inside a run's artefacts. */
export const LETTER_DIR = path.join(DATA_DIR, 'engagement-letters');
/** A letter is a document, not a disk image. */
export const MAX_LETTER = 25 * 1024 * 1024;

export type State = 'draft' | 'active' | 'closed';

export interface Engagement {
  id: string;
  userId: string;
  name: string;
  objective: string;
  /** What the operator authorized. The ceiling. */
  grant: Scope;
  /** What this engagement actually works within: the grant, narrowed. */
  scope: Scope;
  state: State;
  /** The authorization letter held on this machine, if one was attached. Never its contents. */
  letter: { name: string; sha256: string; size: number; at: number } | null;
  createdAt: number;
  closedAt: number | null;
}

export interface Authorization {
  id: string;
  engagementId: string;
  /** The document that says this is authorized: a statement of work, a ticket, a programme's own page. */
  ref: string;
  /** Who at the client authorized it, in their own words. */
  authorizedBy: string;
  evidence: string;
  fromAt: number;
  untilAt: number;
  actorId: string;
  actor: string;
  createdAt: number;
  revokedAt: number | null;
  revokedBy: string | null;
}

export class ScopeError extends Error {
  status = 403;
}

const toEngagement = (r: Record<string, any>): Engagement => ({
  id: r.id,
  userId: r.user_id,
  name: r.name,
  objective: r.objective,
  grant: parse<Scope>(r.grant_json, { inScope: [], outOfScope: [] }),
  scope: parse<Scope>(r.scope_json, { inScope: [], outOfScope: [] }),
  state: r.state,
  letter: r.letter_sha256 ? { name: r.letter_name, sha256: r.letter_sha256, size: Number(r.letter_size ?? 0), at: Number(r.letter_at ?? 0) } : null,
  createdAt: r.created_at,
  closedAt: r.closed_at ?? null,
});

const toAuthorization = (r: Record<string, any>): Authorization => ({
  id: r.id,
  engagementId: r.engagement_id,
  ref: r.ref,
  authorizedBy: r.authorized_by,
  evidence: r.evidence,
  fromAt: r.from_at,
  untilAt: r.until_at,
  actorId: r.actor_id,
  actor: r.actor,
  createdAt: r.created_at,
  revokedAt: r.revoked_at ?? null,
  revokedBy: r.revoked_by ?? null,
});

export const getEngagement = (id: string): Engagement | null => {
  const r = get('SELECT * FROM engagements WHERE id=?', id);
  return r ? toEngagement(r) : null;
};

export const listEngagements = (userId: string): Engagement[] => all('SELECT * FROM engagements WHERE user_id=? ORDER BY created_at DESC', userId).map(toEngagement);

export const authorizationsOf = (engagementId: string): Authorization[] =>
  all('SELECT * FROM authorizations WHERE engagement_id=? ORDER BY created_at DESC', engagementId).map(toAuthorization);

/** The authorization in force right now, or null. A revoked or out-of-window record is not in force. */
export function authorizationInForce(engagementId: string, at = now()): Authorization | null {
  const r = get('SELECT * FROM authorizations WHERE engagement_id=? AND revoked_at IS NULL AND from_at<=? AND until_at>? ORDER BY created_at DESC', engagementId, at, at);
  return r ? toAuthorization(r) : null;
}

/**
 * Open an engagement, in draft. `grant` is the operator's own boundary and `proposal` is what this engagement
 * asks to work within; the proposal is checked against the grant here and refused if it widens it.
 */
/**
 * The engagement a run gets when the operator has turned the requirement off.
 *
 * Turning off "a run must belong to an authorized engagement" says: I take responsibility for what
 * this instance reaches. It does not say: record nothing. Before this, a run without an engagement
 * could still work, and then every report_finding and every record_attack_step threw, so four hours
 * of testing produced an empty Findings tab and "This run has no engagement" under Attack path. The
 * work was done and thrown away.
 *
 * So the run gets one of its own, on demand. It is marked `unauthorized` in its name and is never
 * `active`: nothing here grants anything, and with the requirement back on it is the graph's
 * engagement step that decides, as before. Its scope is open because the operator has already said
 * so by turning the requirement off — narrowing it here would only make findings vanish again, for
 * a different reason and with a worse message.
 */
export function implicitFor(userId: string, runId: string): Engagement {
  const id = `eng_run_${runId}`;
  const existing = getEngagement(id);
  if (existing) return existing;

  const scope: Scope = { inScope: ['*'], outOfScope: [] };
  const e: Engagement = {
    id,
    userId,
    name: `Run ${runId} (no authorization on file)`,
    objective: 'Opened automatically because this instance does not require an engagement. Nothing here records anyone\u2019s authorization.',
    letter: null,
    grant: scope,
    scope,
    state: 'draft',
    createdAt: now(),
    closedAt: null,
  };
  sqlRun(
    'INSERT INTO engagements (id, user_id, name, objective, grant_json, scope_json, state, created_at) VALUES (?,?,?,?,?,?,?,?)',
    e.id, e.userId, e.name, e.objective, JSON.stringify(e.grant), JSON.stringify(e.scope), e.state, e.createdAt,
  );
  return e;
}

export function createEngagement(o: { userId: string; name: string; objective?: string; grant: Scope; proposal?: Scope }): Engagement {
  const problem = scopeProblem(o.grant);
  if (problem) throw new ScopeError(problem);
  const proposal = o.proposal ?? o.grant;
  const ok = fits(o.grant, proposal);
  if (!ok.allowed) throw new ScopeError(ok.why);

  const e: Engagement = {
    id: newId('eng_'),
    userId: o.userId,
    name: o.name.trim() || 'Engagement',
    objective: (o.objective ?? '').trim(),
    letter: null,
    grant: o.grant,
    scope: narrow(o.grant, proposal),
    state: 'draft',
    createdAt: now(),
    closedAt: null,
  };
  sqlRun(
    'INSERT INTO engagements (id, user_id, name, objective, grant_json, scope_json, state, created_at) VALUES (?,?,?,?,?,?,?,?)',
    e.id, e.userId, e.name, e.objective, JSON.stringify(e.grant), JSON.stringify(e.scope), e.state, e.createdAt,
  );
  return e;
}

/** Narrow an engagement that has not started. Widening is refused, and so is touching one that is already active. */
export function setScope(engagementId: string, proposal: Scope): Engagement {
  const e = getEngagement(engagementId);
  if (!e) throw new ScopeError('No such engagement.');
  if (e.state !== 'draft') throw new ScopeError('This engagement has already been authorized. Close it and open another to change what it covers.');
  const ok = fits(e.grant, proposal);
  if (!ok.allowed) throw new ScopeError(ok.why);
  const scope = narrow(e.grant, proposal);
  sqlRun('UPDATE engagements SET scope_json=? WHERE id=?', JSON.stringify(scope), engagementId);
  return { ...e, scope };
}

/**
 * Record who authorized this engagement, and open it.
 *
 * This is the only way an engagement becomes active. The window is the client's, not ours: `untilAt` in the
 * past is refused outright, because an authorization that was never in force is a mistake, not a record.
 */
export function authorize(o: {
  engagementId: string;
  ref: string;
  authorizedBy: string;
  evidence?: string;
  fromAt?: number;
  untilAt: number;
  actorId: string;
  actor: string;
}): Authorization {
  const e = getEngagement(o.engagementId);
  if (!e) throw new ScopeError('No such engagement.');
  if (e.state === 'closed') throw new ScopeError('This engagement is closed.');
  const ref = o.ref.trim();
  const by = o.authorizedBy.trim();
  if (!ref) throw new ScopeError('Name the document that authorizes this work: a statement of work, a ticket, or the programme page it comes from.');
  if (!by) throw new ScopeError('Name who authorized it.');
  const fromAt = o.fromAt ?? now();
  // Order matters only for which message is the clearer one: a window wholly in the past has ended, whatever
  // its start says, so say that rather than complaining about the order of two dates.
  if (o.untilAt <= now()) throw new ScopeError('That authorization has already ended, so it cannot open an engagement.');
  if (o.untilAt <= fromAt) throw new ScopeError('The authorization ends before it starts.');

  const a: Authorization = {
    id: newId('auth_'), engagementId: o.engagementId, ref, authorizedBy: by, evidence: (o.evidence ?? '').trim(),
    fromAt, untilAt: o.untilAt, actorId: o.actorId, actor: o.actor, createdAt: now(), revokedAt: null, revokedBy: null,
  };
  sqlRun(
    'INSERT INTO authorizations (id, engagement_id, ref, authorized_by, evidence, from_at, until_at, actor_id, actor, created_at) VALUES (?,?,?,?,?,?,?,?,?,?)',
    a.id, a.engagementId, a.ref, a.authorizedBy, a.evidence, a.fromAt, a.untilAt, a.actorId, a.actor, a.createdAt,
  );
  sqlRun("UPDATE engagements SET state='active' WHERE id=?", o.engagementId);
  return a;
}

/** Withdraw an authorization. The engagement stops at once; its evidence stays readable. */
export function revoke(authorizationId: string, by: string) {
  const a = get('SELECT * FROM authorizations WHERE id=?', authorizationId);
  if (!a) throw new ScopeError('No such authorization.');
  sqlRun('UPDATE authorizations SET revoked_at=?, revoked_by=? WHERE id=? AND revoked_at IS NULL', now(), by, authorizationId);
  if (!authorizationInForce(a.engagement_id)) sqlRun("UPDATE engagements SET state='draft' WHERE id=? AND state='active'", a.engagement_id);
}

export function closeEngagement(engagementId: string) {
  sqlRun("UPDATE engagements SET state='closed', closed_at=? WHERE id=?", now(), engagementId);
}

/**
 * Why this engagement may not put a packet on the wire right now, or null.
 *
 * Read it as the list of everything that has to be true at once: the engagement exists, it is open, and a
 * person's authorization is in force. A run holds no power of its own.
 */
export function engagementBlocked(engagementId: string, at = now()): string | null {
  const e = getEngagement(engagementId);
  if (!e) return 'This run names no engagement that exists, so it may not touch anything.';
  if (e.state === 'closed') return `"${e.name}" is closed.`;
  const a = authorizationInForce(engagementId, at);
  if (!a) {
    const last = authorizationsOf(engagementId)[0];
    if (!last) return `"${e.name}" has no authorization on record. Record who authorized this work, and until when, before it runs.`;
    if (last.revokedAt) return `The authorization for "${e.name}" was withdrawn${last.revokedBy ? ` by ${last.revokedBy}` : ''}.`;
    if (last.untilAt <= at) return `The authorization for "${e.name}" ended on ${new Date(last.untilAt).toISOString().slice(0, 10)}. Its findings stay readable; nothing new runs.`;
    return `The authorization for "${e.name}" starts on ${new Date(last.fromAt).toISOString().slice(0, 10)}.`;
  }
  return null;
}

/**
 * The one call the executor makes before any step reaches a target: may this engagement touch this host?
 *
 * It answers with the same `Decision` the scope module uses, and it folds in the state of the engagement, so
 * a caller cannot forget to check one of the two.
 */
export function mayTouch(engagementId: string, target: string, at = now()): Decision {
  const why = engagementBlocked(engagementId, at);
  if (why) return { allowed: false, why };
  return check(getEngagement(engagementId)!.scope, target);
}

// ---------------------------------------------------------------- the letter

/**
 * Attach the document that authorizes the work.
 *
 * It is optional: plenty of engagements are authorized by a ticket or a programme page that has no file,
 * and `authorize()` already records that reference. What a file adds is the thing itself, kept on this
 * machine with its hash, so that months later the record does not merely say a statement of work existed.
 *
 * It cannot be replaced. A letter that can be swapped is not evidence of anything — the one on file at the
 * time the work was authorized has to be the one that is still on file. A new letter means a new
 * engagement, which is the same rule the boundary already follows.
 */
export function attachLetter(o: { engagementId: string; name: string; bytes: Buffer }): Engagement {
  const e = getEngagement(o.engagementId);
  if (!e) throw new ScopeError('No engagement by that id.');
  if (e.letter) throw new ScopeError('This engagement already has a letter. A letter on file cannot be swapped: close this engagement and open another.');
  if (e.state === 'closed') throw new ScopeError('This engagement is closed.');
  if (!o.bytes.length) throw new ScopeError('The file is empty.');
  if (o.bytes.length > MAX_LETTER) throw new ScopeError('That file is larger than 25 MB.');

  const clean = (o.name || 'letter').replace(/[^a-zA-Z0-9._-]+/g, '-').replace(/^[-.]+/, '').slice(0, 120) || 'letter';
  const sha256 = crypto.createHash('sha256').update(o.bytes).digest('hex');
  fs.mkdirSync(LETTER_DIR, { recursive: true });
  const file = path.join(LETTER_DIR, `${o.engagementId}-${clean}`);
  fs.writeFileSync(file, o.bytes, { mode: 0o600 });

  sqlRun(
    'UPDATE engagements SET letter_name=?, letter_path=?, letter_sha256=?, letter_size=?, letter_at=? WHERE id=?',
    clean, file, sha256, o.bytes.length, now(), o.engagementId,
  );
  return getEngagement(o.engagementId)!;
}

/** The letter itself, for the one place that hands it back: the operator downloading their own document. */
export function readLetter(engagementId: string): { name: string; bytes: Buffer } | null {
  const r = get('SELECT letter_name, letter_path FROM engagements WHERE id=?', engagementId);
  if (!r?.letter_path) return null;
  try {
    return { name: String(r.letter_name), bytes: fs.readFileSync(String(r.letter_path)) };
  } catch {
    // The row says there is a letter and the disk disagrees. Saying "no letter" would quietly turn a
    // missing document into one that was never attached; the caller reports it as missing instead.
    return null;
  }
}
