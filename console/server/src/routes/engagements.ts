/**
 * Engagements over HTTP: open one, narrow it, record who authorized it, withdraw that, close it, and read
 * the chain of what was done under it.
 *
 * Every route here works on one space's engagements, and the checks that matter are not in this file — they
 * are in offensive/engagement.ts, so the same refusals happen whether a person clicks, the API is called, or
 * a run reaches a target. What this file adds is the ownership check: an engagement belongs to the space it
 * was opened in, and a request from another one simply does not find it.
 */
import express, { Router, type NextFunction, type Request, type Response } from 'express';
import { z } from 'zod';
import { userIdOf, actorIdOf, signInOf } from '../security.ts';
import {
  attachLetter, authorize, authorizationsOf, authorizationInForce, closeEngagement, createEngagement,
  engagementBlocked, getEngagement, listEngagements, MAX_LETTER, readLetter, revoke, ScopeError, setScope,
} from '../offensive/engagement.ts';
import { chainOf, auditPublicKey, signHead, verify } from '../offensive/audit.ts';

export const engagements = Router();

const Scope = z.strictObject({
  inScope: z.array(z.string().trim().min(1)).max(200),
  outOfScope: z.array(z.string().trim().min(1)).max(200).default([]),
});
const NewEngagement = z.strictObject({
  name: z.string().trim().min(1).max(120),
  objective: z.string().trim().max(2000).default(''),
  grant: Scope,
  proposal: Scope.optional(),
});
const NewAuthorization = z.strictObject({
  ref: z.string().trim().min(1).max(200),
  authorizedBy: z.string().trim().min(1).max(200),
  evidence: z.string().trim().max(4000).default(''),
  fromAt: z.number().int().optional(),
  untilAt: z.number().int(),
});

/** The engagement, or a 404 that says nothing about whether it exists elsewhere. */
function mine(req: any) {
  const e = getEngagement(String(req.params.id));
  if (!e || e.userId !== userIdOf(req)) throw new ScopeError('No such engagement.');
  return e;
}

/** What a list row shows: enough to see, at a glance, whether this one can run. */
const summary = (e: ReturnType<typeof getEngagement>) => {
  const a = authorizationInForce(e!.id);
  return {
    ...e,
    authorization: a && { id: a.id, ref: a.ref, authorizedBy: a.authorizedBy, fromAt: a.fromAt, untilAt: a.untilAt },
    blocked: engagementBlocked(e!.id),
  };
};

engagements.get('/engagements', (req, res) => {
  res.json(listEngagements(userIdOf(req)).map((e) => summary(e)));
});

engagements.post('/engagements', (req, res) => {
  const b = NewEngagement.parse(req.body);
  res.status(201).json(summary(createEngagement({ userId: userIdOf(req), ...b })));
});

engagements.get('/engagements/:id', (req, res) => {
  const e = mine(req);
  res.json({ ...summary(e), authorizations: authorizationsOf(e.id) });
});

engagements.patch('/engagements/:id/scope', (req, res) => {
  mine(req);
  res.json(summary(setScope(String(req.params.id), Scope.parse(req.body))));
});

/**
 * Attach the authorization letter.
 *
 * The body is the document itself, so a signed PDF is not base64 inside a JSON envelope. There is no route
 * that replaces one: a letter that can be swapped is not evidence that the work was authorized.
 */
engagements.post('/engagements/:id/letter', express.raw({ type: () => true, limit: MAX_LETTER }), (req, res) => {
  const e = mine(req);
  const bytes = Buffer.isBuffer(req.body) ? req.body : Buffer.alloc(0);
  res.json(attachLetter({ engagementId: e.id, name: String((req.query as any).name ?? 'letter'), bytes }));
});

/** The letter back, to the operator whose engagement it is. */
engagements.get('/engagements/:id/letter', (req, res) => {
  const e = mine(req);
  const doc = readLetter(e.id);
  if (!doc) return res.status(404).json({ error: e.letter ? 'The letter is recorded but missing from this machine.' : 'No letter on this engagement.' });
  res.setHeader('content-type', 'application/octet-stream');
  res.setHeader('content-disposition', `attachment; filename="${doc.name.replace(/"/g, '')}"`);
  res.send(doc.bytes);
});

engagements.post('/engagements/:id/authorize', (req, res) => {
  const e = mine(req);
  const b = NewAuthorization.parse(req.body);
  const s = signInOf(req);
  const a = authorize({ ...b, engagementId: e.id, actorId: actorIdOf(req), actor: s.actor.name || s.actor.id });
  // A head is signed here because this is the moment the instance took on an authorization: if the chain is
  // ever disputed, what matters is that this point was fixed before anything ran, not after.
  signHead();
  res.status(201).json({ ...summary(getEngagement(e.id)), authorization: a });
});

engagements.post('/engagements/:id/revoke', (req, res) => {
  const e = mine(req);
  const a = authorizationInForce(e.id);
  if (!a) throw new ScopeError('There is no authorization in force to withdraw.');
  const s = signInOf(req);
  revoke(a.id, s.actor.name || s.actor.id);
  res.json(summary(getEngagement(e.id)));
});

engagements.post('/engagements/:id/close', (req, res) => {
  const e = mine(req);
  closeEngagement(e.id);
  res.json(summary(getEngagement(e.id)));
});

/**
 * What was done under this engagement, and whether the record still holds.
 *
 * The verdict is over the whole chain, not this engagement's slice: a break anywhere makes every link after
 * it untrustworthy, and reporting "this engagement is fine" while the chain is broken would be the one
 * misleading answer this endpoint could give.
 */
engagements.get('/engagements/:id/audit', (req, res) => {
  const e = mine(req);
  res.json({ links: chainOf(e.id), chain: verify(), key: auditPublicKey() });
});

/**
 * The refusals of this module, as answers rather than crashes.
 *
 * It is registered after the routes, so it catches what they throw. Without it a refused boundary would
 * reach Express's default handler and come back as a 500 with a stack — which reads as "the server broke"
 * when what actually happened is "you were told no", and those must never look the same here.
 */
engagements.use((e: any, _req: Request, res: Response, next: NextFunction) => {
  if (res.headersSent) return next(e);
  if (e instanceof z.ZodError) return res.status(400).json({ error: e.issues.map((i) => `${i.path.join('.')}: ${i.message}`).join('; ') });
  if (e instanceof ScopeError) return res.status(e.status).json({ error: e.message });
  next(e);
});
