/**
 * Organizations: a shared space with its own projects, chats, workflows, providers, keys and budgets.
 * An organization is a row in `users` (kind 'org') that owns those things and cannot sign in; people act in it
 * with a role. Moving between spaces changes the sign-in token, so everything a request touches belongs to one space.
 */
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { atLeast, type Role } from './actor.ts';
import { all, DATA_DIR, db, get, id as newId, now, run as sqlRun } from './db.ts';
import { ARTIFACT_DIR } from './engine/artifacts.ts';
import { exportWorkflow, saveImport } from './engine/workflow-file.ts';
import { applyWorkspaceChange, projectNotes, workspaceFiles } from './engine/project.ts';
import { endAccess, isOwner, memberRole } from './security.ts';
import { UPLOAD_DIR } from './uploads.ts';

export class OrgError extends Error {
  status: number;
  constructor(status: number, message: string) {
    super(message);
    this.status = status;
  }
}
const INVITE_DAYS = 7;
const MAX_MEMBERS = 500;
const digest = (token: string) => crypto.createHash('sha256').update(token).digest('hex');
const person = (uid: string) => get("SELECT id, name, email FROM users WHERE id=? AND kind='user'", uid);
const atomically = <T>(fn: () => T): T => {
  db.exec('SAVEPOINT orgs');
  try {
    const r = fn();
    db.exec('RELEASE orgs');
    return r;
  } catch (e) {
    db.exec('ROLLBACK TO orgs; RELEASE orgs');
    throw e;
  }
};

/** The person's role, or an error: 404 for someone outside, so nobody learns which organizations exist. */
function must(uid: string, org: string, needed: Role): Role {
  const role = memberRole(org, uid);
  if (!role) throw new OrgError(404, 'Organization not found');
  if (!atLeast(role, needed)) throw new OrgError(403, needed === 'owner' ? 'Only owners can do this.' : needed === 'admin' ? 'Only admins of this organization can do this.' : 'You can view this organization, but not change it.');
  return role;
}

// ---- organizations
export const orgsOf = (uid: string) =>
  all(`SELECT u.id, u.name, m.role, (SELECT COUNT(*) FROM org_members x WHERE x.org_id=u.id) AS members
       FROM org_members m JOIN users u ON u.id=m.org_id WHERE m.user_id=? ORDER BY u.name COLLATE NOCASE`, uid)
    .map((o) => ({ id: String(o.id), name: String(o.name), role: o.role as Role, members: Number(o.members) }));

/** The instance owner makes them: their admins can invite people, which creates accounts even while sign-ups are closed. */
export const canCreateOrgs = (uid: string) => isOwner(uid);

export function createOrg(uid: string, name: string): string {
  if (!canCreateOrgs(uid)) throw new OrgError(403, 'Only the owner of this NeuroSploit can create organizations.');
  const org = newId('org_');
  atomically(() => {
    // Not an email and not a password hash: nobody can sign in as an organization.
    sqlRun("INSERT INTO users (id,email,name,password_hash,settings_json,created_at,kind) VALUES (?,?,?,'!',?,?,'org')", org, `org:${org}`, name, JSON.stringify({ defaultModel: { providerId: 'sandbox', model: 'sim-pro' } }), now());
    sqlRun("INSERT INTO org_members (org_id,user_id,role,created_at) VALUES (?,?,'owner',?)", org, uid, now());
  });
  audit(org, person(uid) as any, 'Created the organization', name);
  return org;
}

export function readOrg(uid: string, org: string) {
  const role = must(uid, org, 'viewer');
  const o = get('SELECT name, created_at FROM users WHERE id=?', org)!;
  return {
    id: org, name: o.name, role, createdAt: o.created_at,
    members: all('SELECT u.id, u.name, u.email, m.role, m.created_at FROM org_members m JOIN users u ON u.id=m.user_id WHERE m.org_id=? ORDER BY m.created_at, u.name', org)
      .map((m) => ({ id: m.id, name: m.name, email: m.email, role: m.role, joinedAt: m.created_at, you: m.id === uid })),
    invites: atLeast(role, 'admin')
      ? all('SELECT id, email, role, created_at, expires_at FROM org_invites WHERE org_id=? ORDER BY created_at DESC', org)
        .map((i) => ({ id: i.id, email: i.email, role: i.role, createdAt: i.created_at, expiresAt: i.expires_at, expired: i.expires_at <= now() }))
      : [],
  };
}

export function renameOrg(uid: string, org: string, name: string) {
  must(uid, org, 'admin');
  sqlRun('UPDATE users SET name=? WHERE id=?', name, org);
  audit(org, person(uid) as any, 'Renamed the organization', name);
}

export function deleteOrg(uid: string, org: string, confirm: string) {
  must(uid, org, 'owner');
  if (confirm !== get('SELECT name FROM users WHERE id=?', org)!.name) throw new OrgError(400, 'Type the exact name of the organization to delete it.');
  if (get("SELECT 1 AS ok FROM runs WHERE user_id=? AND status IN ('running','waiting')", org)) throw new OrgError(409, 'Runs are in progress. Stop them first.');
  const people = all('SELECT user_id FROM org_members WHERE org_id=?', org).map((m) => String(m.user_id));
  const uploads = all('SELECT id FROM uploads WHERE user_id=?', org).map((u) => String(u.id));
  const projects = all('SELECT id FROM projects WHERE user_id=?', org).map((p) => String(p.id));
  const runs = all('SELECT id FROM runs WHERE user_id=?', org).map((r) => String(r.id));
  sqlRun("DELETE FROM users WHERE id=? AND kind='org'", org); // the rest goes with it (ON DELETE CASCADE)
  for (const p of people) if (p !== uid) endAccess(p, org);
  // NeuroSploit's own copies. Folders on this machine that a project was linked to are not touched.
  // The rows are already gone, so a directory that refuses to go is orphaned bytes, not data anyone
  // can still reach: retry it (a checkout being flushed underneath raises ENOTEMPTY on macOS), and
  // if it still refuses, say so in the log rather than failing a deletion that has already happened.
  for (const f of [path.join(DATA_DIR, 'skills', org), ...uploads.map((u) => path.join(UPLOAD_DIR, u)), ...projects.map((p) => path.join(DATA_DIR, 'repos', p)), ...runs.map((r) => path.join(ARTIFACT_DIR, r))]) {
    try {
      fs.rmSync(f, { recursive: true, force: true, maxRetries: 5, retryDelay: 60 });
    } catch (e: any) {
      console.error(`[orgs] left behind ${f}:`, e.message);
    }
  }
}

// ---- members
const owners = (org: string) => Number(get("SELECT COUNT(*) AS n FROM org_members WHERE org_id=? AND role='owner'", org)!.n);
const LAST_OWNER = 'This is the only owner. Make someone else an owner first.';

export function setRole(uid: string, org: string, target: string, role: Role) {
  const mine = must(uid, org, 'admin');
  const cur = memberRole(org, target);
  if (!cur) throw new OrgError(404, 'This person is not in the organization');
  if (cur === role) return;
  if ((cur === 'owner' || role === 'owner') && mine !== 'owner') throw new OrgError(403, 'Only owners can choose or change owners.');
  if (cur === 'owner' && owners(org) < 2) throw new OrgError(409, LAST_OWNER);
  sqlRun('UPDATE org_members SET role=? WHERE org_id=? AND user_id=?', role, org, target);
  if (!atLeast(role, cur) && target !== uid) endAccess(target, org);
  audit(org, person(uid) as any, `Changed a role from ${cur} to ${role}`, person(target)!.email);
}

/** Removes a member; anyone may remove themselves (leave). What they made stays: it belongs to the organization. */
export function removeMember(uid: string, org: string, target: string, except?: Parameters<typeof endAccess>[2]) {
  const mine = must(uid, org, target === uid ? 'viewer' : 'admin');
  const cur = memberRole(org, target);
  if (!cur) throw new OrgError(404, 'This person is not in the organization');
  if (cur === 'owner' && mine !== 'owner') throw new OrgError(403, 'Only owners can remove an owner.');
  if (cur === 'owner' && owners(org) < 2) throw new OrgError(409, LAST_OWNER);
  sqlRun('DELETE FROM org_members WHERE org_id=? AND user_id=?', org, target);
  endAccess(target, org, except);
  audit(org, person(uid) as any, target === uid ? 'Left the organization' : 'Removed a member', person(target)!.email);
}

// ---- invitations: a link that works once, for one email address
export function invite(uid: string, org: string, email: string, role: Role) {
  must(uid, org, 'admin');
  if (role === 'owner') throw new OrgError(400, 'Invite them as an admin, then make them an owner.');
  if (get('SELECT 1 AS ok FROM org_members m JOIN users u ON u.id=m.user_id WHERE m.org_id=? AND u.email=?', org, email)) throw new OrgError(409, 'This person is already in the organization');
  if (Number(get('SELECT (SELECT COUNT(*) FROM org_members WHERE org_id=?1) + (SELECT COUNT(*) FROM org_invites WHERE org_id=?1) AS n', org)!.n) >= MAX_MEMBERS) throw new OrgError(400, `At most ${MAX_MEMBERS} members and invitations`);
  const token = crypto.randomBytes(32).toString('base64url');
  // Inviting someone again replaces the earlier link.
  sqlRun('DELETE FROM org_invites WHERE org_id=? AND email=?', org, email);
  sqlRun('INSERT INTO org_invites (id,org_id,email,role,hash,invited_by,created_at,expires_at) VALUES (?,?,?,?,?,?,?,?)', newId('inv_'), org, email, role, digest(token), uid, now(), now() + INVITE_DAYS * 86_400_000);
  audit(org, person(uid) as any, `Invited a person as ${role}`, email);
  return { token, email, role };
}
export function cancelInvite(uid: string, org: string, inviteId: string) {
  must(uid, org, 'admin');
  const i = get('SELECT email FROM org_invites WHERE id=? AND org_id=?', inviteId, org);
  if (!i) throw new OrgError(404, 'Invitation not found');
  sqlRun('DELETE FROM org_invites WHERE id=?', inviteId);
  audit(org, person(uid) as any, 'Cancelled an invitation', i.email);
}
export function readInvite(token: string) {
  const i = get('SELECT i.*, o.name AS org_name FROM org_invites i JOIN users o ON o.id=i.org_id WHERE i.hash=? AND i.expires_at>?', digest(token), now());
  // An invitation is only as good as the person who sent it: it ends when they are no longer an admin.
  if (!i || !atLeast(memberRole(i.org_id, i.invited_by) ?? 'viewer', 'admin')) throw new OrgError(404, 'This invitation has expired, was cancelled, or was already used. Ask for a new one.');
  return { org: String(i.org_id), orgName: String(i.org_name), email: String(i.email), role: i.role as Role, hasAccount: !!get('SELECT 1 AS ok FROM users WHERE email=?', i.email) };
}
export function acceptInvite(uid: string, token: string): string {
  const i = readInvite(token);
  const p = person(uid)!;
  if (p.email !== i.email) throw new OrgError(403, `This invitation is for ${i.email}. Sign in with that account to accept it.`);
  atomically(() => {
    sqlRun('DELETE FROM org_invites WHERE hash=?', digest(token));
    sqlRun('INSERT OR IGNORE INTO org_members (org_id,user_id,role,created_at) VALUES (?,?,?,?)', i.org, uid, i.role, now());
  });
  audit(i.org, p as any, `Joined as ${i.role}`, p.email);
  return i.org;
}

// ---- copies between spaces
/** Copies a workflow or a project to another space of the same person. Credentials, chats and runs are never copied. */
export function copyTo(uid: string, from: string, to: string, kind: 'workflow' | 'project', itemId: string): { id: string; notes: string[] } {
  if (from === to) throw new OrgError(400, 'It is already in this space');
  for (const space of [from, to]) if (space !== uid) must(uid, space, 'member');
  if (kind === 'workflow') {
    if (!get('SELECT 1 AS ok FROM workflows WHERE id=? AND user_id=?', itemId, from)) throw new OrgError(404, 'Workflow not found');
    const { workflowId, report } = saveImport(to, exportWorkflow(from, itemId, 'NeuroSploit'), { canFull: false });
    logCopy(uid, from, to, 'workflow', report.name);
    return { id: workflowId, notes: report.warnings };
  }
  const p = get('SELECT * FROM projects WHERE id=? AND user_id=?', itemId, from);
  if (!p) throw new OrgError(404, 'Project not found');
  const pid = newId('prj_');
  atomically(() => {
    sqlRun('INSERT INTO projects (id,user_id,name,color,instructions,created_at,updated_at) VALUES (?,?,?,?,?,?,?)', pid, to, p.name, p.color, p.instructions, now(), now());
    applyWorkspaceChange(pid, { source: 'import', summary: 'Copied from another space', files: workspaceFiles(p.id).map((f) => ({ path: f.path, after: f.content })) });
    for (const n of projectNotes(p.id, 5000).reverse())
      sqlRun('INSERT INTO project_notes (id,project_id,title,content,kind,pinned,archived,created_at,updated_at) VALUES (?,?,?,?,?,?,?,?,?)', newId('note_'), pid, n.title, n.content, n.kind, n.pinned ? 1 : 0, n.archived ? 1 : 0, n.createdAt, n.updatedAt);
  });
  logCopy(uid, from, to, 'project', p.name);
  return { id: pid, notes: [] };
}
function logCopy(uid: string, from: string, to: string, kind: string, name: string) {
  if (from !== uid) audit(from, person(uid) as any, `Copied a ${kind} out of the organization`, name);
  if (to !== uid) audit(to, person(uid) as any, `Copied a ${kind} into the organization`, name);
}

// ---- the record of who changed what
/** Never holds what was typed or a secret: only who, what kind of change, and the name of the thing. */
export function audit(org: string, actor: { id: string; name: string }, action: string, target = '') {
  sqlRun('INSERT INTO org_audit (id,org_id,actor_id,actor,action,target,created_at) VALUES (?,?,?,?,?,?,?)', newId('aud_'), org, actor.id, actor.name, action, String(target).slice(0, 200), now());
}
export function readAudit(uid: string, org: string, o: { before?: number; limit: number }) {
  must(uid, org, 'admin');
  return all('SELECT * FROM org_audit WHERE org_id=? AND created_at<? ORDER BY created_at DESC, rowid DESC LIMIT ?', org, o.before ?? Number.MAX_SAFE_INTEGER, o.limit)
    .map((a) => ({ id: a.id, actorId: a.actor_id, actor: a.actor, action: a.action, target: a.target, createdAt: a.created_at }));
}
export function auditCsv(uid: string, org: string): string {
  // A cell that starts like a formula would run when a spreadsheet opens the file.
  const cell = (v: unknown) => `"${String(v).replace(/^[=+\-@\t\r]/, "'$&").replace(/"/g, '""')}"`;
  const rows = readAudit(uid, org, { limit: 1_000_000 });
  return ['time,person,person_id,action,target', ...rows.map((a) => [new Date(a.createdAt).toISOString(), a.actor, a.actorId, a.action, a.target].map(cell).join(','))].join('\r\n') + '\r\n';
}

const THINGS: Record<string, { word: string; name: string }> = {
  projects: { word: 'project', name: 'name' }, workflows: { word: 'workflow', name: 'name' }, sessions: { word: 'chat', name: 'title' }, runs: { word: 'run', name: 'workflow_name' },
  providers: { word: 'provider', name: 'name' }, skills: { word: 'skill', name: 'name' }, keys: { word: 'API key', name: 'name' }, mcp_servers: { word: 'MCP server', name: 'name' },
  artifacts: { word: 'file', name: 'name' }, uploads: { word: 'attachment', name: 'name' }, lessons: { word: 'lesson', name: '' }, budgets: { word: 'budget', name: '' },
};
// Tries and previews change nothing.
const QUIET = /^\/(btw|revise|image\/test|providers\/test|workflows\/import\/preview|telemetry\/test|mcp\/generate\/(read|[^/]+\/try)|artifacts\/[^/]+\/reveal|choose-folder)\/?$/i;

/** The line a change leaves in the record. Reads the thing's name now: after a delete it is gone. */
export function describeRequest(method: string, urlPath: string, org: string, body: any): { action: string; target: string } | null {
  if (QUIET.test(urlPath)) return null;
  const seg = urlPath.replace(/^\/mcp\/servers/i, '/mcp_servers').split('/').filter(Boolean);
  const kind = (seg[0] === 'schedules' ? 'workflows' : seg[0] || '').toLowerCase();
  const t = THINGS[kind];
  const table = kind === 'keys' ? 'api_keys' : kind;
  const itemId = seg[1];
  const sub = seg.slice(2).filter((s) => !/^[a-z]+_[\w-]{8,}$|^\d+$/i.test(s)).join(' ').toLowerCase();
  const row = t?.name && itemId ? get(`SELECT ${t.name} AS name FROM ${table} WHERE id=? AND user_id=?`, itemId, org) : undefined;
  const typed = body && typeof body === 'object' ? body.name ?? body.title ?? body.label : undefined;
  const target = String(row?.name ?? (typeof typed === 'string' ? typed : ''));
  if (seg[0] === 'me') return body?.settings ? { action: 'Changed settings', target: Object.keys(body.settings).join(', ') } : null;
  if (!t) return { action: `${method === 'DELETE' ? 'Deleted' : 'Changed'} ${seg.filter((s) => !/_[\w-]{8,}$/.test(s)).join(' ')}`, target };
  if (sub) return { action: `${method === 'DELETE' ? 'Removed' : 'Used'} "${sub}" on a ${t.word}`.replace('Used "messages" on a chat', 'Sent a message in a chat').replace(/Used "(run)" on a (\w+)/, 'Started a run of a $2').replace(/Used "approve" on a run/, body?.approved === false ? 'Rejected a step of a run' : 'Approved a step of a run'), target };
  const verb = method === 'DELETE' ? 'Deleted' : row ? 'Changed' : 'Added';
  return { action: `${verb} ${/^[AEIOaeio]/.test(t.word) ? 'an' : /^MCP/.test(t.word) ? 'an' : 'a'} ${t.word}`, target };
}
