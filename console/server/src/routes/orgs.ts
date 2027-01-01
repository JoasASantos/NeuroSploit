/** Organizations: members, roles, invitations, the record of changes, and moving between spaces. Each function checks the role itself. */
import { Router, type Request, type Response } from 'express';
import { z } from 'zod';
import { ROLES } from '../actor.ts';
import * as orgs from '../orgs.ts';
import { actorIdOf, memberRole, signInOf, signToken } from '../security.ts';

const handle = (fn: (req: Request, res: Response) => unknown) => (req: Request, res: Response) => {
  try {
    const out = fn(req, res);
    if (!res.headersSent) res.json(out ?? { ok: true });
  } catch (e: any) {
    if (e instanceof z.ZodError) return void res.status(400).json({ error: e.issues.map((i) => `${i.path.join('.')}: ${i.message}`).join('; ') });
    if (!(e instanceof orgs.OrgError)) console.error(e);
    res.status(e.status || 500).json({ error: String(e?.message || e) });
  }
};
const Name = z.string().trim().min(1).max(80);
const Token = z.object({ token: z.string().min(20).max(100) });
const p = (req: Request, k: string) => String(req.params[k]);

export const orgRoutes = Router();
orgRoutes.get('/orgs', handle((req) => ({ orgs: orgs.orgsOf(actorIdOf(req)), current: signInOf(req).org, canCreate: orgs.canCreateOrgs(actorIdOf(req)) })));
orgRoutes.post('/orgs', handle((req) => ({ id: orgs.createOrg(actorIdOf(req), z.object({ name: Name }).parse(req.body).name) })));
/** A token for another space (null: the personal one). It ends when the current sign-in would. */
orgRoutes.post('/orgs/switch', handle((req) => {
  const { orgId } = z.object({ orgId: z.string().nullable() }).parse(req.body);
  const s = signInOf(req);
  if (orgId && !memberRole(orgId, s.actor.id)) throw new orgs.OrgError(404, 'Organization not found');
  return { token: signToken(s.actor.id, orgId, s.exp) };
}));
orgRoutes.post('/orgs/accept', handle((req) => {
  const s = signInOf(req);
  return { token: signToken(s.actor.id, orgs.acceptInvite(s.actor.id, Token.parse(req.body).token), s.exp) };
}));
/** Copies something of the current space to another one. */
orgRoutes.post('/orgs/copy', handle((req) => {
  const b = z.object({ kind: z.enum(['workflow', 'project']), id: z.string(), orgId: z.string().nullable() }).parse(req.body);
  const s = signInOf(req);
  return orgs.copyTo(s.actor.id, s.userId, b.orgId ?? s.actor.id, b.kind, b.id);
}));
orgRoutes.get('/orgs/:id', handle((req) => orgs.readOrg(actorIdOf(req), p(req, 'id'))));
orgRoutes.patch('/orgs/:id', handle((req) => orgs.renameOrg(actorIdOf(req), p(req, 'id'), z.object({ name: Name }).parse(req.body).name)));
orgRoutes.post('/orgs/:id/delete', handle((req) => orgs.deleteOrg(actorIdOf(req), p(req, 'id'), z.object({ name: z.string() }).parse(req.body).name)));
orgRoutes.patch('/orgs/:id/members/:uid', handle((req) => orgs.setRole(actorIdOf(req), p(req, 'id'), p(req, 'uid'), z.object({ role: z.enum(ROLES) }).parse(req.body).role)));
orgRoutes.delete('/orgs/:id/members/:uid', handle((req, res) => orgs.removeMember(actorIdOf(req), p(req, 'id'), p(req, 'uid'), res)));
orgRoutes.post('/orgs/:id/invites', handle((req, res) => {
  const b = z.object({ email: z.string().trim().toLowerCase().email().max(200), role: z.enum(ROLES) }).parse(req.body);
  res.setHeader('Cache-Control', 'no-store');
  return orgs.invite(actorIdOf(req), p(req, 'id'), b.email, b.role);
}));
orgRoutes.delete('/orgs/:id/invites/:iid', handle((req) => orgs.cancelInvite(actorIdOf(req), p(req, 'id'), p(req, 'iid'))));
orgRoutes.get('/orgs/:id/audit', handle((req) => {
  const q = z.object({ before: z.coerce.number().optional(), limit: z.coerce.number().int().min(1).max(500).default(100) }).parse(req.query);
  return orgs.readAudit(actorIdOf(req), p(req, 'id'), q);
}));
orgRoutes.get('/orgs/:id/audit.csv', handle((req, res) => {
  const csv = orgs.auditCsv(actorIdOf(req), p(req, 'id'));
  res.setHeader('Content-Disposition', 'attachment; filename="organization-activity.csv"');
  res.type('text/csv').send(csv);
}));
