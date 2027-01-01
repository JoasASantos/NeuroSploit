/**
 * The operator's own things: the files they bring to an engagement, and the secrets they test with.
 *
 * Two stores, because they are not the same kind of thing and must not be handled the same way.
 *
 * The **arsenal** is files — a payload, a shellcode blob, an implant, a Python script, a wordlist. They are
 * written once and referenced by name with `@name` wherever an agent can read. An agent is given the path,
 * never the bytes: a 2 MB implant in a prompt is a wasted context window, and a tool that needs the file
 * wants a path anyway.
 *
 * The **vault** is secrets — a test account's password, an API key, a token for the target's own staging.
 * Those are encrypted at rest, and what an agent sees is a reference (`$name`), never the value. The value
 * is put in by the tool layer at the moment of the call, so it is in the prompt of no model and in the
 * transcript of no run. Secrets leak through logs and context far more often than through storage, which is
 * why the interesting work here is in what is *not* returned.
 */
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { all, db, DATA_DIR, get, id as newId, now, run as sqlRun } from '../db.ts';
import { decrypt, encrypt } from '../security.ts';

export const ARSENAL_DIR = path.join(DATA_DIR, 'arsenal');
fs.mkdirSync(ARSENAL_DIR, { recursive: true });

/** Big enough for an implant or a wordlist, small enough that a mistake is not a disk. */
export const MAX_ARTEFACT = 64 * 1024 * 1024;

db.exec(`
CREATE TABLE IF NOT EXISTS arsenal (
  id TEXT PRIMARY KEY, user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  name TEXT NOT NULL, kind TEXT NOT NULL, note TEXT NOT NULL DEFAULT '',
  path TEXT NOT NULL, mime TEXT NOT NULL DEFAULT 'application/octet-stream',
  size INTEGER NOT NULL DEFAULT 0, sha256 TEXT NOT NULL DEFAULT '',
  created_at INTEGER NOT NULL, used_at INTEGER,
  UNIQUE (user_id, name)
);
CREATE TABLE IF NOT EXISTS vault (
  id TEXT PRIMARY KEY, user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  name TEXT NOT NULL, kind TEXT NOT NULL DEFAULT 'password', note TEXT NOT NULL DEFAULT '',
  username TEXT NOT NULL DEFAULT '', secret_enc TEXT NOT NULL,
  /** Where it may be used. Empty: anywhere this space may reach. */
  scope TEXT NOT NULL DEFAULT '',
  created_at INTEGER NOT NULL, used_at INTEGER,
  UNIQUE (user_id, name)
);
`);

/** What an artefact is for. The kind decides how a step is told to use it, not how it is stored. */
export type ArtefactKind = 'payload' | 'shellcode' | 'binary' | 'script' | 'wordlist' | 'certificate' | 'other';
export const ARTEFACT_KINDS: ArtefactKind[] = ['payload', 'shellcode', 'binary', 'script', 'wordlist', 'certificate', 'other'];

export interface Artefact {
  id: string;
  name: string;
  kind: ArtefactKind;
  note: string;
  mime: string;
  size: number;
  sha256: string;
  createdAt: number;
  usedAt: number | null;
  /** Where it is on this machine. Given to tools and to agents that run them; never its contents. */
  path: string;
}

/**
 * The name an artefact is referenced by.
 *
 * Kept to what can sit after an `@` without ambiguity, and never empty — a reference that needs quoting is a
 * reference nobody uses.
 */
export const cleanName = (s: string) => s.trim().toLowerCase().replace(/[^a-z0-9._-]+/g, '-').replace(/^-+|-+$/g, '').slice(0, 48);

const toArtefact = (r: Record<string, any>): Artefact => ({
  id: r.id, name: r.name, kind: r.kind, note: r.note, mime: r.mime, size: r.size,
  sha256: r.sha256, createdAt: r.created_at, usedAt: r.used_at ?? null, path: r.path,
});

export const listArsenal = (userId: string): Artefact[] =>
  all('SELECT * FROM arsenal WHERE user_id=? ORDER BY kind, name', userId).map(toArtefact);

export const artefactByName = (userId: string, name: string): Artefact | null => {
  const r = get('SELECT * FROM arsenal WHERE user_id=? AND name=?', userId, cleanName(name));
  return r ? toArtefact(r) : null;
};

/** Store a file under a name. An existing name is replaced, so re-uploading a rebuilt implant keeps the name. */
export function addArtefact(o: { userId: string; name: string; kind: ArtefactKind; bytes: Buffer; mime?: string; note?: string }): Artefact {
  const name = cleanName(o.name);
  if (!name) throw new Error('Give the artefact a name: letters, digits, dots, dashes.');
  if (o.bytes.length > MAX_ARTEFACT) throw new Error(`That file is ${Math.round(o.bytes.length / 1048576)} MB; the limit is ${MAX_ARTEFACT / 1048576} MB.`);

  const existing = artefactByName(o.userId, name);
  const id = existing?.id ?? newId('art_');
  const file = path.join(ARSENAL_DIR, `${id}${path.extname(name).slice(0, 12)}`);
  fs.writeFileSync(file, o.bytes, { mode: 0o600 });
  const sha256 = crypto.createHash('sha256').update(o.bytes).digest('hex');

  if (existing) {
    if (existing.path !== file) fs.rmSync(existing.path, { force: true });
    sqlRun('UPDATE arsenal SET kind=?, note=?, path=?, mime=?, size=?, sha256=? WHERE id=?', o.kind, o.note ?? existing.note, file, o.mime ?? 'application/octet-stream', o.bytes.length, sha256, id);
  } else {
    sqlRun(
      'INSERT INTO arsenal (id, user_id, name, kind, note, path, mime, size, sha256, created_at) VALUES (?,?,?,?,?,?,?,?,?,?)',
      id, o.userId, name, o.kind, o.note ?? '', file, o.mime ?? 'application/octet-stream', o.bytes.length, sha256, now(),
    );
  }
  return artefactByName(o.userId, name)!;
}

export function removeArtefact(userId: string, id: string): boolean {
  const r = get('SELECT * FROM arsenal WHERE id=? AND user_id=?', id, userId);
  if (!r) return false;
  fs.rmSync(r.path, { force: true });
  sqlRun('DELETE FROM arsenal WHERE id=?', id);
  return true;
}

// ---------------------------------------------------------------- the vault

export type SecretKind = 'password' | 'api-key' | 'token' | 'ssh-key' | 'hash' | 'other';
export const SECRET_KINDS: SecretKind[] = ['password', 'api-key', 'token', 'ssh-key', 'hash', 'other'];

/** A secret, as everything but the tool layer sees it: everything about it except the secret. */
export interface SecretRef {
  id: string;
  name: string;
  kind: SecretKind;
  note: string;
  username: string;
  /** A host or rule it is for, or '' for anywhere this space may reach. */
  scope: string;
  createdAt: number;
  usedAt: number | null;
}

const toSecret = (r: Record<string, any>): SecretRef => ({
  id: r.id, name: r.name, kind: r.kind, note: r.note, username: r.username,
  scope: r.scope, createdAt: r.created_at, usedAt: r.used_at ?? null,
});

export const listVault = (userId: string): SecretRef[] =>
  all('SELECT * FROM vault WHERE user_id=? ORDER BY name', userId).map(toSecret);

export function addSecret(o: { userId: string; name: string; kind?: SecretKind; username?: string; secret: string; note?: string; scope?: string }): SecretRef {
  const name = cleanName(o.name);
  if (!name) throw new Error('Give the secret a name: letters, digits, dots, dashes.');
  if (!o.secret) throw new Error('There is no secret to store.');
  const existing = get('SELECT id FROM vault WHERE user_id=? AND name=?', o.userId, name);
  const id = existing?.id ?? newId('sec_');
  if (existing) {
    sqlRun('UPDATE vault SET kind=?, username=?, secret_enc=?, note=?, scope=? WHERE id=?', o.kind ?? 'password', o.username ?? '', encrypt(o.secret), o.note ?? '', o.scope ?? '', id);
  } else {
    sqlRun(
      'INSERT INTO vault (id, user_id, name, kind, note, username, secret_enc, scope, created_at) VALUES (?,?,?,?,?,?,?,?,?)',
      id, o.userId, name, o.kind ?? 'password', o.note ?? '', o.username ?? '', encrypt(o.secret), o.scope ?? '', now(),
    );
  }
  return toSecret(get('SELECT * FROM vault WHERE id=?', id)!);
}

export const removeSecret = (userId: string, id: string): boolean => {
  const existed = !!get('SELECT 1 AS ok FROM vault WHERE id=? AND user_id=?', id, userId);
  if (existed) sqlRun('DELETE FROM vault WHERE id=?', id);
  return existed;
};

/**
 * The value of a secret.
 *
 * The one function in this file that returns one, so there is one place to look when asking who can read the
 * vault. Everything that renders, logs or prompts uses `listVault`, which cannot return a value at all.
 */
export function revealSecret(userId: string, name: string): string | null {
  const r = get('SELECT * FROM vault WHERE user_id=? AND name=?', userId, cleanName(name));
  if (!r) return null;
  sqlRun('UPDATE vault SET used_at=? WHERE id=?', now(), r.id);
  return decrypt(r.secret_enc);
}

/**
 * `@name` for a file, `$name` for a secret.
 *
 * Two sigils because the two are substituted at different moments and by different things: a file's path
 * is written into the prompt by the console, and a secret's value is written into the command by the tool
 * layer. `$name` is also what a shell already looks like, so an operator typing a command reaches for it
 * without being taught — and a `$` that is not a secret in the vault is left exactly as it was, so an
 * ordinary `$HOME` or `$1` in a command is untouched.
 */
const ARTEFACT_REF = /(?<![@\w])@([a-z0-9][a-z0-9._-]{0,47})/gi;
const SECRET_REF = /(?<![\w$])\$\{?([a-z0-9][a-z0-9._-]{0,47})\}?/gi;

export interface Referenced {
  artefacts: Artefact[];
  secrets: SecretRef[];
}

/** What a message refers to. Unknown names are simply not references, and stay as the person typed them. */
export function referenced(userId: string, text: string): Referenced {
  const secretNames = [...text.matchAll(SECRET_REF)].map((m) => cleanName(m[1]));
  const artefactNames = [...text.matchAll(ARTEFACT_REF)].map((m) => cleanName(m[1]));
  const vault = listVault(userId);
  return {
    artefacts: [...new Set(artefactNames)].map((n) => artefactByName(userId, n)).filter((a): a is Artefact => !!a),
    secrets: [...new Set(secretNames)].map((n) => vault.find((s) => s.name === n)).filter((s): s is SecretRef => !!s),
  };
}

/**
 * What the agent is told about what the person referenced.
 *
 * Artefacts get their path, their size and their hash — enough to use one and to say in a report exactly
 * which build was used. Secrets get their name and what they are for, and no value: the agent asks for
 * `$name` in a command, and the tool layer puts the value in when the command runs. An agent that never
 * holds a secret cannot log one.
 */
export function referenceBlock(r: Referenced): string {
  const parts: string[] = [];
  if (r.artefacts.length)
    parts.push(
      `ARTEFACTS the person referenced — files already on this machine. Use them by path; do not read a binary into your answer.\n${r.artefacts
        .map((a) => `- @${a.name} (${a.kind}${a.note ? `, ${a.note}` : ''}): ${a.path}  [${a.size} bytes, sha256 ${a.sha256.slice(0, 16)}…]`)
        .join('\n')}`,
    );
  if (r.secrets.length)
    parts.push(
      `SECRETS the person referenced. You do not have their values and must not ask for them. Write $name where the value belongs in a command or request, exactly as below, and it is put in when the command runs. Never copy a value into your answer, a file or a log.\n${r.secrets
        .map((s) => `- $${s.name} (${s.kind}${s.username ? `, user ${s.username}` : ''}${s.scope ? `, for ${s.scope}` : ''})${s.note ? ` — ${s.note}` : ''}`)
        .join('\n')}`,
    );
  return parts.join('\n\n');
}

/**
 * Put secret values into a command, at the moment it runs.
 *
 * Returns the filled command and the names used, so the caller can record that a secret was used without
 * recording which value. A name the vault does not hold is left exactly as it was: substituting nothing
 * would silently run the command without a password and look like a failed login rather than a mistake.
 */
export function fill(userId: string, text: string): { text: string; used: string[]; missing: string[] } {
  const used: string[] = [];
  const missing: string[] = [];
  const filled = text.replace(SECRET_REF, (whole, name: string) => {
    const value = revealSecret(userId, name);
    if (value === null) {
      missing.push(cleanName(name));
      return whole;
    }
    used.push(cleanName(name));
    return value;
  });
  return { text: filled, used: [...new Set(used)], missing: [...new Set(missing)] };
}

/** Hide any secret value that reached a string on its way to a log, a report or a model. */
export function mask(userId: string, text: string): string {
  let out = text;
  for (const s of listVault(userId)) {
    const value = get('SELECT secret_enc FROM vault WHERE id=?', s.id)?.secret_enc;
    const plain = decrypt(value);
    // Very short secrets are not masked: replacing every "a" in a transcript helps nobody.
    if (plain && plain.length >= 6) out = out.split(plain).join(`$${s.name}`);
  }
  return out;
}
