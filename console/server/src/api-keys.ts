/**
 * API keys for programs that use NeuroSploit from outside. A key works only under /api/v1, never on the routes the web
 * app uses, so what it can reach is exactly what /v1 offers. The secret is shown once; only its hash is kept.
 */
import crypto from 'node:crypto';
import type { NextFunction, Request, Response } from 'express';
import { all, get, now, parse, run as sqlRun, type Row } from './db.ts';

/** read = see workflows and runs; run = also start, stop and resume; write = also create workflows. */
export const SCOPES = ['read', 'run', 'write'] as const;
export type Scope = (typeof SCOPES)[number];

export interface ApiKey {
  id: string;
  userId: string;
  name: string;
  scopes: Scope[];
  /** Only these workflows and their runs; null = all of the account's. */
  workflows: string[] | null;
  createdAt: number;
  expiresAt: number | null;
  lastUsedAt: number | null;
}

export const MAX_KEYS = 50;
export const KEY_SHAPE = /^ak_[a-f0-9]{12}_[\w-]{43}$/;
const digest = (v: string) => crypto.createHash('sha256').update(v).digest();

const fromRow = (r: Row): ApiKey => ({
  id: r.id, userId: r.user_id, name: r.name, scopes: parse<Scope[]>(r.scopes_json, []), workflows: parse<string[] | null>(r.workflows_json, null),
  createdAt: r.created_at, expiresAt: r.expires_at ?? null, lastUsedAt: r.last_used_at ?? null,
});
/** What the person sees: never the secret nor its hash. */
export const publicKey = ({ userId: _, ...k }: ApiKey) => ({ ...k, hint: `ak_${k.id}_…`, expired: !!k.expiresAt && k.expiresAt <= now() });

export const listKeys = (userId: string) => all('SELECT * FROM api_keys WHERE user_id=? ORDER BY created_at DESC', userId).map(fromRow);

export function createKey(userId: string, o: { name: string; scopes: Scope[]; workflows?: string[] | null; expiresAt?: number | null }): { key: ApiKey; secret: string } {
  const id = crypto.randomBytes(6).toString('hex');
  const secret = crypto.randomBytes(32).toString('base64url');
  // Starting a workflow is no use without seeing how it went.
  const scopes = SCOPES.filter((s) => s === 'read' || o.scopes.includes(s));
  sqlRun('INSERT INTO api_keys (id,user_id,name,hash,scopes_json,workflows_json,created_at,expires_at) VALUES (?,?,?,?,?,?,?,?)',
    id, userId, o.name, digest(secret).toString('hex'), JSON.stringify(scopes), o.workflows ? JSON.stringify(o.workflows) : null, now(), o.expiresAt ?? null);
  return { key: fromRow(get('SELECT * FROM api_keys WHERE id=?', id)!), secret: `ak_${id}_${secret}` };
}

export const revokeKey = (userId: string, id: string) => Number(sqlRun('DELETE FROM api_keys WHERE id=? AND user_id=?', id, userId).changes) > 0;

/** Read from the database on every request: a revoked or expired key stops working at once. */
export function findKey(token: string): ApiKey | null {
  const m = token.match(/^ak_([a-f0-9]{12})_([\w-]{43})$/);
  const r = m && get('SELECT * FROM api_keys WHERE id=?', m[1]);
  if (!m || !r || !crypto.timingSafeEqual(digest(m[2]), Buffer.from(r.hash, 'hex'))) return null;
  if (r.expires_at && r.expires_at <= now()) return null;
  return fromRow(r);
}

/** Still there and in date: for connections that stay open. */
export const keyWorks = (id: string) => !!get('SELECT 1 AS ok FROM api_keys WHERE id=? AND (expires_at IS NULL OR expires_at > ?)', id, now());

export class ApiError extends Error {
  status: number;
  code: string;
  constructor(status: number, code: string, message: string) {
    super(message);
    this.status = status;
    this.code = code;
  }
}
export const sendError = (res: Response, e: ApiError) => void res.status(e.status).json({ error: { code: e.code, message: e.message } });

export function requireKey(req: Request, res: Response, next: NextFunction) {
  const token = req.headers.authorization?.match(/^Bearer (\S+)$/i)?.[1];
  const key = token ? findKey(token) : null;
  if (!key) return sendError(res, new ApiError(401, 'unauthorized', 'Missing, wrong, revoked or expired API key. Send it as "Authorization: Bearer <key>".'));
  if (!key.lastUsedAt || now() - key.lastUsedAt > 60_000) sqlRun('UPDATE api_keys SET last_used_at=? WHERE id=?', now(), key.id);
  (req as any).apiKey = key;
  next();
}
export const keyOf = (req: Request) => (req as any).apiKey as ApiKey;

export const requireScope = (scope: Scope) => (req: Request, res: Response, next: NextFunction) =>
  keyOf(req).scopes.includes(scope) ? next() : sendError(res, new ApiError(403, 'missing_scope', `This key does not have the "${scope}" permission.`));

/** A key limited to some workflows does not learn that the others exist. */
export const keySees = (k: ApiKey, workflowId: string | null | undefined) => !k.workflows || (!!workflowId && k.workflows.includes(workflowId));
