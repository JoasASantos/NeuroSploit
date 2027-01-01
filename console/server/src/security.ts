import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import type { Request, Response, NextFunction } from 'express';
import { actingAs, type Role } from './actor.ts';
import { DATA_DIR, get, run as sqlRun } from './db.ts';

const keyFile = path.join(DATA_DIR, 'secret.key');
function loadSecret(): Buffer {
  if (process.env.NEUROSPLOIT_SECRET) return crypto.createHash('sha256').update(process.env.NEUROSPLOIT_SECRET).digest();
  if (!fs.existsSync(keyFile)) fs.writeFileSync(keyFile, crypto.randomBytes(32).toString('hex'), { mode: 0o600 });
  return Buffer.from(fs.readFileSync(keyFile, 'utf8').trim(), 'hex');
}
const SECRET = loadSecret();
const ENC_KEY = crypto.createHash('sha256').update(Buffer.concat([SECRET, Buffer.from('enc')])).digest();
const SIG_KEY = crypto.createHash('sha256').update(Buffer.concat([SECRET, Buffer.from('sig')])).digest();

/** AES-256-GCM for provider API keys at rest. */
export function encrypt(plain: string): string {
  const iv = crypto.randomBytes(12);
  const c = crypto.createCipheriv('aes-256-gcm', ENC_KEY, iv);
  const enc = Buffer.concat([c.update(plain, 'utf8'), c.final()]);
  return [iv, c.getAuthTag(), enc].map((b) => b.toString('base64url')).join('.');
}
export function decrypt(blob: string | null | undefined): string {
  if (!blob) return '';
  const [iv, tag, enc] = blob.split('.').map((s) => Buffer.from(s, 'base64url'));
  const d = crypto.createDecipheriv('aes-256-gcm', ENC_KEY, iv);
  d.setAuthTag(tag);
  return Buffer.concat([d.update(enc), d.final()]).toString('utf8');
}

export function hashPassword(pw: string): string {
  const salt = crypto.randomBytes(16);
  const hash = crypto.scryptSync(pw, salt, 64);
  return `scrypt$${salt.toString('base64url')}$${hash.toString('base64url')}`;
}
export function verifyPassword(pw: string, stored: string): boolean {
  const [, salt, hash] = stored.split('$');
  if (!salt || !hash) return false;
  const expected = Buffer.from(hash, 'base64url');
  const got = crypto.scryptSync(pw, Buffer.from(salt, 'base64url'), expected.length);
  return crypto.timingSafeEqual(expected, got);
}

const TOKEN_TTL = 1000 * 60 * 60 * 24 * 7;
/** A sign-in token. With `org`, the person works in that organization; `exp` keeps the end of the sign-in it comes from. */
export function signToken(userId: string, org?: string | null, exp = Date.now() + TOKEN_TTL): string {
  const v = get('SELECT token_version FROM users WHERE id=?', userId)?.token_version ?? 0;
  const body = Buffer.from(JSON.stringify({ sub: userId, exp, v, ...(org ? { org } : {}) })).toString('base64url');
  const sig = crypto.createHmac('sha256', SIG_KEY).update(body).digest('base64url');
  return `${body}.${sig}`;
}

export interface SignIn {
  /** The person. */
  actor: { id: string; name: string };
  /** Whose things they work with: their own account, or the organization. This is what user_id holds. */
  userId: string;
  org: string | null;
  role: Role | null;
  exp: number;
}
/**
 * Who a sign-in token belongs to and the space they work in, read fresh each time: a removed member or a changed
 * role counts from the next request. 'left' when the person is still signed in but no longer in that organization.
 */
export function readToken(token: string): SignIn | { left: true; userId: string; exp: number } | null {
  const [body, sig] = token.split('.');
  if (!body || !sig) return null;
  const expected = crypto.createHmac('sha256', SIG_KEY).update(body).digest();
  const given = Buffer.from(sig, 'base64url');
  if (given.length !== expected.length || !crypto.timingSafeEqual(given, expected)) return null;
  try {
    const p = JSON.parse(Buffer.from(body, 'base64url').toString());
    if (!(p.exp > Date.now())) return null;
    const u = get("SELECT id, name, token_version FROM users WHERE id=? AND kind='user'", p.sub);
    // Tokens from before versions existed carry none: they count as 0.
    if (!u || u.token_version !== (p.v ?? 0)) return null;
    const actor = { id: String(u.id), name: String(u.name) };
    if (!p.org) return { actor, userId: actor.id, org: null, role: null, exp: p.exp };
    const role = memberRole(p.org, actor.id);
    return role ? { actor, userId: String(p.org), org: String(p.org), role, exp: p.exp } : { left: true, userId: actor.id, exp: p.exp };
  } catch {
    return null;
  }
}
export const memberRole = (org: string, userId: string): Role | null => (get('SELECT role FROM org_members WHERE org_id=? AND user_id=?', org, userId)?.role as Role) ?? null;

/** The account of a personal sign-in; null for anything else, a sign-in working in an organization included. */
export function verifyToken(token: string): string | null {
  const s = readToken(token);
  return s && !('left' in s) && !s.org ? s.userId : null;
}

const revoked = new Set<(userId: string, org?: string) => void>();
/** Called when an account's sign-ins end, to close what they left open (terminals). With `org`: only what was open in it. */
export const onSignOut = (fn: (userId: string, org?: string) => void) => void revoked.add(fn);

/** Answers still being sent, like a run followed live: they were allowed when they began, so they are cut when access ends. */
const sending = new Map<Response, { actor: string; org: string }>();
/** A person lost access to an organization, or has a smaller role in it: close what they have open there. */
export function endAccess(userId: string, org: string, except?: Response) {
  for (const [res, s] of sending) if (res !== except && s.org === org && s.actor === userId) res.destroy();
  for (const fn of revoked) fn(userId, org);
}

/** Ends every sign-in of an account. API keys and the browser extension's pairing key are separate and stay. */
export function revokeSignIns(userId: string) {
  sqlRun('UPDATE users SET token_version=token_version+1 WHERE id=?', userId);
  for (const fn of revoked) fn(userId);
}

/**
 * Whether anyone who reaches the sign-in page may create an account. Closed once the first account exists, unless
 * the owner opens it (Settings → Profile & Password) or NEUROSPLOIT_ALLOW_SIGNUP=1. NEUROSPLOIT_DISABLE_SIGNUP=1 always wins.
 */
export function signupAllowed(): boolean {
  const owner = get("SELECT settings_json FROM users WHERE kind='user' ORDER BY created_at LIMIT 1");
  if (!owner) return true;
  if (process.env.NEUROSPLOIT_DISABLE_SIGNUP === '1') return false;
  if (process.env.NEUROSPLOIT_ALLOW_SIGNUP === '1') return true;
  try {
    return JSON.parse(owner.settings_json || '{}').allowSignup === true;
  } catch {
    return false;
  }
}

/** Short-lived signature for URLs that can't carry the Authorization header (<video src>, <img src>). */
export function signUrl(value: string, ttlMs = 6 * 3600_000): { exp: number; sig: string } {
  const exp = Date.now() + ttlMs;
  return { exp, sig: crypto.createHmac('sha256', SIG_KEY).update(`url:${value}:${exp}`).digest('base64url') };
}
export function verifyUrl(value: string, exp: unknown, sig: unknown): boolean {
  const e = Number(exp);
  if (!Number.isFinite(e) || e < Date.now() || typeof sig !== 'string') return false;
  const expected = crypto.createHmac('sha256', SIG_KEY).update(`url:${value}:${e}`).digest();
  const given = Buffer.from(sig, 'base64url');
  return given.length === expected.length && crypto.timingSafeEqual(given, expected);
}

/**
 * Features that run programs on the host (stdio MCP servers, the media pipeline). Self-hosted instances are
 * usually single-user, but sign-up may be open: by default only the instance owner (first account) may use them.
 * NEUROSPLOIT_HOST_EXEC=all lets every account use them; =off disables them.
 */
export function hostExecAllowed(userId: string): boolean {
  const mode = (process.env.NEUROSPLOIT_HOST_EXEC || 'owner').toLowerCase();
  if (mode === 'off' || mode === '0' || mode === 'false') return false;
  if (mode === 'all') return true;
  const owner = get("SELECT id, settings_json FROM users WHERE kind='user' ORDER BY created_at LIMIT 1");
  if (!owner) return false;
  if (owner.id === userId) return true;
  // The owner can grant other accounts (Settings → Host access).
  try {
    return (JSON.parse(owner.settings_json || '{}').hostExecUsers || []).includes(userId);
  } catch {
    return false;
  }
}

export type Access = 'project' | 'full';

/**
 * Whether a run's agents get the whole machine: shell with no sandbox, any folder, network. Set per chat
 * (/permissions) or per workflow, read fresh every time a run starts or resumes, and only for accounts that may
 * run programs on the host — revoking host access turns it off for runs already set to full.
 */
export function runAccess(userId: string, sessionId?: string | null, workflowId?: string | null): Access {
  if (!hostExecAllowed(userId)) return 'project';
  const s = sessionId ? get('SELECT access FROM sessions WHERE id=? AND user_id=?', sessionId, userId) : undefined;
  if (s?.access === 'full') return 'full';
  const w = workflowId ? get('SELECT access FROM workflows WHERE id=? AND user_id=?', workflowId, userId) : undefined;
  return w?.access === 'full' ? 'full' : 'project';
}

/** /mode auto: approval steps approve themselves (read each time a run reaches one). */
export function autoApprove(userId: string, sessionId?: string | null, workflowId?: string | null): boolean {
  if (sessionId && get('SELECT mode FROM sessions WHERE id=? AND user_id=?', sessionId, userId)?.mode === 'auto') return true;
  return !!workflowId && get('SELECT mode FROM workflows WHERE id=? AND user_id=?', workflowId, userId)?.mode === 'auto';
}

export const isOwner = (userId: string) => get("SELECT id FROM users WHERE kind='user' ORDER BY created_at LIMIT 1")?.id === userId;

/** Whose things this request works with: the signed-in account, or the organization it is working in. */
export function userIdOf(req: Request): string {
  return signInOf(req).userId;
}
export const signInOf = (req: Request) => (req as any).signIn as SignIn;
/** The person who asked, whatever space they are in. */
export const actorIdOf = (req: Request) => signInOf(req).actor.id;

export function requireAuth(req: Request, res: Response, next: NextFunction) {
  const h = req.headers.authorization;
  const s = h?.startsWith('Bearer ') ? readToken(h.slice(7)) : null;
  if (!s || 'left' in s) {
    // Still signed in, but no longer in that organization: the app goes back to their personal space.
    res.status(401).json(s ? { error: 'You are no longer in this organization.', personal: signToken(s.userId, null, s.exp) } : { error: 'Unauthorized' });
    return;
  }
  (req as any).signIn = s;
  if (s.org) {
    sending.set(res, { actor: s.actor.id, org: s.org });
    res.on('close', () => sending.delete(res));
  }
  actingAs({ ...s.actor, role: s.role }, next);
}
