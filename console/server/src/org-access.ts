/**
 * What each role may do in an organization, for every route of the app in one place. Reading is for everyone,
 * changing anything needs "member" unless a rule here says otherwise, so a new route is never open to viewers by accident.
 */
import type { NextFunction, Request, Response } from 'express';
import { atLeast, type Role } from './actor.ts';
import { get } from './db.ts';
import { audit, describeRequest } from './orgs.ts';
import { signInOf } from './security.ts';

// Express matches paths ignoring case and a last slash, so these must too.
const reads = (m: string) => m === 'GET' || m === 'HEAD';
const RULES: { when: (method: string) => boolean; path: RegExp; needs: Role | 'personal' }[] = [
  // One person's own things, or the whole instance's: never from inside an organization.
  { when: () => true, path: /^\/browser\/extension-key(\/|$)/i, needs: 'personal' },
  { when: () => true, path: /^\/remote(\/|$)/i, needs: 'personal' },
  { when: (m) => !reads(m), path: /^\/(browser|update|cli|host)(\/|$)/i, needs: 'personal' },
  // Organizations check their own roles (they are managed from any space); the profile is the person's own.
  { when: () => true, path: /^\/(orgs|me)(\/|$)/i, needs: 'viewer' },
  // Credentials, money and connections to the outside.
  { when: () => true, path: /^\/(keys|telemetry)(\/|$)/i, needs: 'admin' },
  { when: (m) => !reads(m), path: /^\/(providers|budgets|mcp|notifications)(\/|$)/i, needs: 'admin' },
  // An engagement says who may touch what, and its authorization record says who agreed to it. A member must
  // not open one or move a boundary, and a viewer must not read who authorized the work: both need an admin.
  { when: () => true, path: /^\/engagements(\/|$)/i, needs: 'admin' },
  // The instance's own rules for offensive work: an admin decision, like the rest of the settings. Reading
  // them is admin too, because `requireEngagement` tells a reader how much this instance will do unasked.
  { when: () => true, path: /^\/offensive\/settings(\/|$)/i, needs: 'admin' },
  // The playbook library is a catalogue, not work: asking which playbooks a piece of recon text justifies
  // reads the library and changes nothing, so it is a viewer's read even though it arrives as a POST.
  { when: () => true, path: /^\/offensive\/playbooks(\/|$)/i, needs: 'viewer' },
  // Everything else under /offensive is the work itself: findings and the attack graph. A viewer may read
  // them (that is what a report reviewer does) and changing one needs the member role, as everywhere else.
  { when: (m) => !reads(m), path: /^\/(sessions|workflows)\/[^/]+\/access\/?$/i, needs: 'admin' },
  { when: (m) => m === 'PUT', path: /^\/projects\/[^/]+\/git\/?$/i, needs: 'admin' },
  { when: (m) => m === 'DELETE', path: /^\/projects\/[^/]+\/?$/i, needs: 'admin' },
];

export function roleNeeded(method: string, path: string): Role | 'personal' {
  return RULES.find((r) => r.when(method) && r.path.test(path))?.needs ?? (reads(method) ? 'viewer' : 'member');
}

/** After requireAuth: checks the role, then records what was changed. Nothing to do in a personal space. */
export function orgAccess(req: Request, res: Response, next: NextFunction) {
  const s = signInOf(req);
  if (!s.org) return next();
  const needs = roleNeeded(req.method, req.path);
  if (needs === 'personal') return void res.status(403).json({ error: 'This is only available in your personal space. Switch to it from the menu at the top left.' });
  if (!atLeast(s.role!, needs))
    return void res.status(403).json({ error: needs === 'admin' ? 'Only admins of this organization can do this.' : 'You can view this organization, but not change it. Ask an admin for the member role.' });
  if (!reads(req.method) && !/^\/orgs(\/|$)/i.test(req.path)) {
    const org = s.org, what = describeRequest(req.method, req.path, org, req.body);
    // 'close', not 'finish': a chat message goes on after the person leaves the page. The organization may be gone by then.
    res.on('close', () => {
      if (what && res.statusCode < 400 && get('SELECT 1 AS ok FROM users WHERE id=?', org)) audit(org, s.actor, what.action, what.target);
    });
  }
  next();
}
