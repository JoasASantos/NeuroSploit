/**
 * The audit chain: proof of what this instance did, which nobody here can quietly rewrite.
 *
 * The `actions` ledger is the working record — it is read by the Activity page and it is removed with the
 * account it belongs to, as a working record should be. That makes it useless as evidence: anything that can
 * be deleted or edited proves nothing. So every action is also written here, hashed into a chain, in a table
 * with no foreign key to anything.
 *
 * Each link covers the one before it, so changing or dropping a link breaks every link after it, and
 * `verify()` names the first break instead of just saying something is wrong. Heads are signed with a key
 * this instance makes once, so a whole-chain rewrite has to forge a signature as well.
 *
 * Who did it is in the chain as a salted hash, never as the account id. That is what lets an account be
 * deleted, or a person be taken out of an export, without touching a single hash: the identity lives in a
 * column outside the preimage, and removing it leaves the chain verifying exactly as before. A redaction
 * that broke the chain would be indistinguishable from an attack, which would make both useless.
 *
 * What this does not claim: it cannot stop someone with the database file and the key from building a new
 * chain. It makes a *quiet* edit impossible, which is the threat that matters — an operator who disputes a
 * finding, or an instance that is asked what it touched and when.
 */
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { all, db, DATA_DIR, get, now, run as sqlRun } from '../db.ts';

db.exec(`
CREATE TABLE IF NOT EXISTS audit_chain (
  seq INTEGER PRIMARY KEY AUTOINCREMENT,
  action_id TEXT NOT NULL,
  -- In the chain: who, as a salted hash. Outside it: who, in plain, which a redaction removes.
  actor_hash TEXT NOT NULL, user_id TEXT,
  run_id TEXT NOT NULL, engagement_id TEXT NOT NULL DEFAULT '', step TEXT NOT NULL DEFAULT '',
  kind TEXT NOT NULL, tool TEXT NOT NULL, target TEXT NOT NULL DEFAULT '',
  decision TEXT NOT NULL, outcome TEXT NOT NULL, detail TEXT NOT NULL DEFAULT '',
  digest TEXT NOT NULL, prev_hash TEXT NOT NULL, hash TEXT NOT NULL, created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_audit_chain_action ON audit_chain(action_id);
CREATE INDEX IF NOT EXISTS idx_audit_chain_eng ON audit_chain(engagement_id, seq);
CREATE INDEX IF NOT EXISTS idx_audit_chain_actor ON audit_chain(actor_hash, seq);
CREATE TABLE IF NOT EXISTS audit_heads (
  seq INTEGER NOT NULL, hash TEXT NOT NULL, signature TEXT NOT NULL, key_id TEXT NOT NULL, created_at INTEGER NOT NULL
);
`);

/** The first link's predecessor. A chain that starts anywhere else did not start here. */
export const GENESIS = '0'.repeat(64);

export interface Link {
  seq: number;
  actionId: string;
  /** Who did it, as a salted hash: the same actor always hashes the same, and the hash names nobody. */
  actorHash: string;
  /** Who did it, in plain. Null once redacted; the chain does not notice either way. */
  userId: string | null;
  runId: string;
  engagementId: string;
  step: string;
  kind: string;
  tool: string;
  target: string;
  decision: string;
  outcome: string;
  detail: string;
  /** Hash of the full action, arguments included, so a deleted ledger row can still be proved against a copy. */
  digest: string;
  prevHash: string;
  hash: string;
  createdAt: number;
}

const sha = (s: string) => crypto.createHash('sha256').update(s).digest('hex');

/**
 * The bytes a link's hash is taken over.
 *
 * Fixed order, fixed separator, every field as text, and each field's length with it — so no JSON key
 * ordering to depend on, and no value that changes meaning by containing the separator. `userId` is
 * deliberately absent: see the note at the top.
 */
const canonical = (l: Omit<Link, 'seq' | 'hash' | 'userId'>) =>
  ['neurosploit-audit-v1', l.prevHash, l.actionId, l.actorHash, l.runId, l.engagementId, l.step, l.kind, l.tool, l.target, l.decision, l.outcome, l.detail, l.digest, String(l.createdAt)]
    .map((f) => `${f.length}:${f}`)
    .join('|');

const toLink = (r: Record<string, any>): Link => ({
  seq: r.seq, actionId: r.action_id, actorHash: r.actor_hash, userId: r.user_id ?? null, runId: r.run_id,
  engagementId: r.engagement_id, step: r.step, kind: r.kind, tool: r.tool, target: r.target,
  decision: r.decision, outcome: r.outcome, detail: r.detail, digest: r.digest, prevHash: r.prev_hash,
  hash: r.hash, createdAt: r.created_at,
});

export const head = (): Link | null => {
  const r = get('SELECT * FROM audit_chain ORDER BY seq DESC LIMIT 1');
  return r ? toLink(r) : null;
};

// --- The instance key and salt ----------------------------------------------
// Made once, kept owner-only. The key signs nothing but audit heads, so losing it costs this and nothing
// else. The salt is what stops an actor hash from being looked up from a list of account ids.

const KEY_FILE = path.join(DATA_DIR, 'audit-key.json');

function instanceKey(): { id: string; privateKey: crypto.KeyObject; publicKey: string; salt: string } {
  if (!fs.existsSync(KEY_FILE)) {
    const { privateKey, publicKey } = crypto.generateKeyPairSync('ed25519');
    const pub = publicKey.export({ format: 'der', type: 'spki' }).toString('base64');
    const saved = {
      id: sha(pub).slice(0, 16),
      privateKey: privateKey.export({ format: 'pem', type: 'pkcs8' }).toString(),
      publicKey: pub,
      salt: crypto.randomBytes(32).toString('base64'),
    };
    fs.mkdirSync(DATA_DIR, { recursive: true });
    fs.writeFileSync(`${KEY_FILE}.part`, JSON.stringify(saved, null, 2), { mode: 0o600 });
    fs.renameSync(`${KEY_FILE}.part`, KEY_FILE);
  }
  const k = JSON.parse(fs.readFileSync(KEY_FILE, 'utf8'));
  return { id: k.id, privateKey: crypto.createPrivateKey(k.privateKey), publicKey: k.publicKey, salt: k.salt };
}

/** The public half and the chain's own id, to hand to whoever checks an export. */
export const auditPublicKey = () => {
  const k = instanceKey();
  return { id: k.id, publicKey: k.publicKey };
};

export const actorHashOf = (userId: string) => sha(`${instanceKey().salt}\n${userId}`);

/**
 * Add one action to the chain. Returns the link, whose `hash` is the new head.
 *
 * `full` is the whole action as it happened, arguments included. It is hashed, never stored: the chain
 * proves a record without becoming a second copy of everything the arguments hold, which for this product
 * means credentials and payloads.
 */
export function append(a: {
  actionId: string; userId: string; runId: string; engagementId?: string; step?: string;
  kind: string; tool: string; target?: string; decision: string; outcome: string; detail?: string;
  full: unknown;
}): Link {
  const base: Omit<Link, 'seq' | 'hash' | 'userId'> = {
    actionId: a.actionId, actorHash: actorHashOf(a.userId), runId: a.runId, engagementId: a.engagementId ?? '',
    step: a.step ?? '', kind: a.kind, tool: a.tool, target: a.target ?? '', decision: a.decision,
    outcome: a.outcome, detail: a.detail ?? '',
    digest: sha(JSON.stringify(a.full ?? null)),
    prevHash: head()?.hash ?? GENESIS,
    createdAt: now(),
  };
  const hash = sha(canonical(base));
  sqlRun(
    'INSERT INTO audit_chain (action_id, actor_hash, user_id, run_id, engagement_id, step, kind, tool, target, decision, outcome, detail, digest, prev_hash, hash, created_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)',
    base.actionId, base.actorHash, a.userId, base.runId, base.engagementId, base.step, base.kind, base.tool,
    base.target, base.decision, base.outcome, base.detail, base.digest, base.prevHash, hash, base.createdAt,
  );
  return { ...base, userId: a.userId, seq: Number(get('SELECT last_insert_rowid() AS n')!.n), hash };
}

export type Verdict = { ok: true; length: number; head: string } | { ok: false; length: number; brokeAt: number; why: string };

/** Walk the chain and report the first link that does not hold. */
export function verify(): Verdict {
  const rows = all('SELECT * FROM audit_chain ORDER BY seq ASC').map(toLink);
  let prev = GENESIS;
  for (const l of rows) {
    if (l.prevHash !== prev)
      return { ok: false, length: rows.length, brokeAt: l.seq, why: `Link ${l.seq} follows ${l.prevHash.slice(0, 12)}…, but the chain is at ${prev.slice(0, 12)}…. A link was removed or reordered.` };
    const { seq, hash, userId, ...base } = l;
    if (sha(canonical(base)) !== hash)
      return { ok: false, length: rows.length, brokeAt: seq, why: `Link ${seq} was changed after it was written: it no longer hashes to ${hash.slice(0, 12)}….` };
    prev = hash;
  }
  return { ok: true, length: rows.length, head: prev };
}

/** Sign the current head, so a rewrite has to forge a signature too. Does nothing on an empty chain. */
export function signHead(): { seq: number; hash: string; signature: string; keyId: string } | null {
  const h = head();
  if (!h) return null;
  const k = instanceKey();
  const signature = crypto.sign(null, Buffer.from(`neurosploit-audit-head-v1\n${h.seq}\n${h.hash}`), k.privateKey).toString('base64url');
  sqlRun('INSERT INTO audit_heads (seq, hash, signature, key_id, created_at) VALUES (?,?,?,?,?)', h.seq, h.hash, signature, k.id, now());
  return { seq: h.seq, hash: h.hash, signature, keyId: k.id };
}

/** Does a signed head still match the chain, and was it signed by this instance? */
export function checkHead(o: { seq: number; hash: string; signature: string }, publicKey = instanceKey().publicKey): { ok: boolean; why?: string } {
  const pub = crypto.createPublicKey({ key: Buffer.from(publicKey, 'base64'), format: 'der', type: 'spki' });
  if (!crypto.verify(null, Buffer.from(`neurosploit-audit-head-v1\n${o.seq}\n${o.hash}`), pub, Buffer.from(o.signature, 'base64url')))
    return { ok: false, why: 'This head was not signed by that key.' };
  const l = get('SELECT hash FROM audit_chain WHERE seq=?', o.seq);
  if (!l) return { ok: false, why: `The chain has no link ${o.seq}.` };
  if (l.hash !== o.hash) return { ok: false, why: `Link ${o.seq} is now ${String(l.hash).slice(0, 12)}…, but was signed as ${o.hash.slice(0, 12)}…. The chain was rewritten.` };
  return { ok: true };
}

/**
 * Take a person's name out of the chain.
 *
 * Deleting an account must not erase what was done under it, and keeping their name must not be the price of
 * keeping it. Only the plain `user_id` goes; `actor_hash` stays, so the actions are still provably one
 * actor's, and every hash in the chain is untouched — `verify()` and every signed head still hold. The
 * redaction is itself appended, so it is on the record rather than inferred from a gap.
 */
export function redactActor(userId: string, reason = 'account removed'): { links: number; head: string } {
  const actorHash = actorHashOf(userId);
  const links = all('SELECT seq FROM audit_chain WHERE actor_hash=? AND user_id IS NOT NULL', actorHash).length;
  if (!links) return { links: 0, head: head()?.hash ?? GENESIS };

  sqlRun('UPDATE audit_chain SET user_id=NULL WHERE actor_hash=?', actorHash);
  append({
    actionId: `redact_${actorHash.slice(0, 16)}`, userId: 'system', runId: '', kind: 'audit', tool: 'redactActor',
    decision: 'recorded', outcome: 'done', detail: `${links} links lost their actor name (${actorHash.slice(0, 12)}…): ${reason}`,
    full: { actorHash, reason, links },
  });
  signHead();
  return { links, head: head()!.hash };
}

/** The chain for one engagement, for a report or a handover. */
export const chainOf = (engagementId: string): Link[] => all('SELECT * FROM audit_chain WHERE engagement_id=? ORDER BY seq ASC', engagementId).map(toLink);
