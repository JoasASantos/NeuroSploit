/**
 * The operator's own files and credentials, over HTTP.
 *
 * Two things that look alike and are not. An artefact is a file this machine holds: the routes hand out its
 * path, its size and its hash, and never its bytes — a 64 MB implant has no business travelling through a
 * JSON response, and a payload read into an answer is a payload in a transcript.
 *
 * A secret has no route that returns it at all. Not a redacted one, not an owner-only one: the value leaves
 * the database in exactly one place, the tool layer, at the moment a command runs. That is why there is no
 * `GET /vault/:id/reveal` below and no query string that produces one.
 */
import { Router } from 'express';
import express from 'express';
import {
  addArtefact,
  addSecret,
  ARTEFACT_KINDS,
  type ArtefactKind,
  cleanName,
  listArsenal,
  listVault,
  MAX_ARTEFACT,
  removeArtefact,
  removeSecret,
  SECRET_KINDS,
  type SecretKind,
  editArtefact,
} from '../offensive/arsenal.ts';

export const arsenal = Router();

/** Who they belong to: the space, which in an organization is the org's account, not the person's. */
const spaceOf = (req: any): string => req.signIn?.userId || req.userId;

arsenal.get('/arsenal', (req, res) => res.json({ artefacts: listArsenal(spaceOf(req)), kinds: ARTEFACT_KINDS, maxBytes: MAX_ARTEFACT }));

/**
 * Upload one artefact. The body is the file itself, and everything about it comes in the query string,
 * so a 64 MB binary is never base64 in a JSON envelope.
 */
arsenal.post('/arsenal', express.raw({ type: () => true, limit: MAX_ARTEFACT }), (req, res) => {
  const q = req.query as Record<string, string | undefined>;
  const bytes = Buffer.isBuffer(req.body) ? req.body : Buffer.alloc(0);
  /*
   * Every attempt leaves a line, and that is not only for debugging.
   *
   * A file arriving on the machine an engagement runs from is worth a record: which name, how big,
   * and which hash, so "where did this payload come from" has an answer later. It also makes the
   * failures visible — an upload that never arrives and one that arrives empty look identical from
   * a browser, and without this the only thing either leaves behind is a person saying it did not
   * work.
   */
  const label = `${String(q.name ?? '(no name)')} ${bytes.length} bytes, kind=${String(q.kind ?? '?')}`;
  if (!bytes.length) {
    console.warn(`[arsenal] refused ${label}: the body was empty — the browser sent no bytes`);
    return res.status(400).json({ error: 'The file is empty. The browser sent no bytes — on macOS this is usually the app not being allowed to read that folder; try the file from somewhere outside Downloads, Desktop or Documents.' });
  }
  const kind = (ARTEFACT_KINDS as string[]).includes(String(q.kind)) ? (q.kind as ArtefactKind) : 'other';
  try {
    const a = addArtefact({
      userId: spaceOf(req),
      name: String(q.name ?? ''),
      kind,
      bytes,
      mime: q.mime ? String(q.mime) : undefined,
      note: q.note ? String(q.note).slice(0, 300) : undefined,
    });
    console.log(`[arsenal] @${a.name} ${a.size} bytes, ${a.kind}, sha256 ${a.sha256.slice(0, 16)}…`);
    res.json(a);
  } catch (e: any) {
    console.warn(`[arsenal] refused ${label}: ${String(e?.message || e)}`);
    res.status(400).json({ error: String(e?.message || e) });
  }
});

arsenal.patch('/arsenal/:id', express.json(), (req, res) => {
  const b = (req.body ?? {}) as Record<string, unknown>;
  res.json(
    editArtefact({
      userId: spaceOf(req),
      id: req.params.id,
      ...(typeof b.name === 'string' ? { name: b.name } : {}),
      ...(typeof b.kind === 'string' ? { kind: b.kind as any } : {}),
      ...(typeof b.note === 'string' ? { note: b.note } : {}),
    }),
  );
});

arsenal.delete('/arsenal/:id', (req, res) => {
  if (!removeArtefact(spaceOf(req), req.params.id)) return res.status(404).json({ error: 'No artefact by that id.' });
  res.json({ ok: true });
});

/** Every secret the space holds, as everything about it except the secret. */
arsenal.get('/vault', (req, res) => res.json({ secrets: listVault(spaceOf(req)), kinds: SECRET_KINDS }));

arsenal.post('/vault', (req, res) => {
  const b = req.body ?? {};
  const kind = (SECRET_KINDS as string[]).includes(String(b.kind)) ? (b.kind as SecretKind) : 'password';
  try {
    const ref = addSecret({
      userId: spaceOf(req),
      name: String(b.name ?? ''),
      kind,
      username: b.username ? String(b.username).slice(0, 200) : undefined,
      secret: String(b.secret ?? ''),
      note: b.note ? String(b.note).slice(0, 300) : undefined,
      scope: b.scope ? String(b.scope).slice(0, 200) : undefined,
    });
    // The answer is the reference, which has no field for a value: there is nothing here to leak back.
    res.json(ref);
  } catch (e: any) {
    res.status(400).json({ error: String(e?.message || e) });
  }
});

arsenal.delete('/vault/:id', (req, res) => {
  if (!removeSecret(spaceOf(req), req.params.id)) return res.status(404).json({ error: 'No secret by that id.' });
  res.json({ ok: true });
});

/** What a name would become once cleaned, so the page can show the reference before it is saved. */
arsenal.get('/arsenal/name', (req, res) => res.json({ name: cleanName(String((req.query as any).of ?? '')) }));
