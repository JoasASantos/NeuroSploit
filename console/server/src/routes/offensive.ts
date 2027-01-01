/**
 * The operator's own rules, over HTTP.
 *
 * These are settings, not preferences: one of them decides whether this instance will touch a target with no
 * authorization on record, and the rest decide what the instance is willing to call a finding. So they do
 * not ride along with the rest of `PATCH /me`, where a typo in an unrelated key would be stored verbatim.
 * Everything that arrives here is put through `cleanOffensiveSettings` first, and whatever that does not
 * recognise is dropped rather than kept.
 */
import { Router } from 'express';
import { get, parse, run as sqlRun } from '../db.ts';
import { hostExecAllowed } from '../security.ts';
import { cleanOffensiveSettings, offensiveSettings } from '../offensive/settings.ts';
import { confirm, drop, findingsOfEngagement, findingsOfRun, ProofError, report, tally } from '../offensive/findings.ts';
import { graph as attackGraph, paths, summary } from '../offensive/attack-path.ts';
import { agentByName, agents, categories, suggest } from '../offensive/agent-pack.ts';

export const offensive = Router();

/** Who the settings belong to: the space, which in an organization is the org's account, not the person's. */
const spaceOf = (req: any): string => req.signIn?.userId || req.userId;

offensive.get('/offensive/settings', (req, res) => {
  const uid = spaceOf(req);
  res.json({
    settings: offensiveSettings(uid),
    /*
     * Whether the toolbox can run at all on this machine, for this account. The page needs it because
     * `localTools` is an operator's preference and this is the instance's rule: with host execution off,
     * turning the preference on changes nothing, and a toggle that silently does nothing is worse than one
     * that explains itself.
     */
    hostExec: hostExecAllowed(uid),
  });
});

offensive.patch('/offensive/settings', (req, res) => {
  const uid = spaceOf(req);
  const patch = cleanOffensiveSettings(req.body);
  const row = get('SELECT settings_json FROM users WHERE id=?', uid);
  if (!row) return res.status(404).json({ error: 'No such account.' });
  const all = parse<Record<string, unknown>>(row.settings_json, {});
  all.offensive = { ...((all.offensive as Record<string, unknown>) ?? {}), ...patch };
  sqlRun('UPDATE users SET settings_json=? WHERE id=?', JSON.stringify(all), uid);
  res.json({ settings: offensiveSettings(uid), hostExec: hostExecAllowed(uid) });
});

// ---------------------------------------------------------------- findings

/**
 * The work itself: what was found, and the routes those findings prove.
 *
 * Reading is open to whoever may read the space, because reviewing a report is reading. Reporting,
 * confirming and dropping go through the store's own rules, which is where the operator's proof settings
 * actually bite: a confirmation with no evidence is refused there, not here.
 */

offensive.get('/offensive/runs/:runId/findings', async (req, res) => {
  const list = await findingsOfRun(spaceOf(req), req.params.runId);
  res.json({ findings: list, tally: tally(list) });
});

offensive.get('/offensive/engagements/:id/findings', async (req, res) => {
  const list = await findingsOfEngagement(spaceOf(req), req.params.id);
  res.json({ findings: list, tally: tally(list) });
});

/**
 * The attack path of one engagement: its steps, the things at either end, and the routes through them.
 *
 * `proven` and every route are sent apart on purpose. A page that shows one list cannot help but read as
 * "here is what we got", and half of it may be a hypothesis.
 */
offensive.get('/offensive/engagements/:id/attack-graph', async (req, res) => {
  const uid = spaceOf(req);
  const id = req.params.id;
  const [g, every, provenOnly, prose] = await Promise.all([
    attackGraph(uid, id),
    paths(id),
    paths(id, { provenOnly: true }),
    summary(uid, id),
  ]);
  res.json({ ...g, paths: every, proven: provenOnly, summary: prose });
});

offensive.post('/offensive/findings', async (req, res) => {
  const b = req.body ?? {};
  res.json(await report({ ...b, userId: spaceOf(req) }));
});

offensive.post('/offensive/findings/:id/confirm', async (req, res) => {
  const uid = spaceOf(req);
  res.json(await confirm({
    id: req.params.id,
    userId: uid,
    evidence: req.body?.evidence,
    validated: req.body?.validated,
    // The operator's own rule decides whether a confirmation may arrive with nothing to show.
    needsEvidence: offensiveSettings(uid).requireEvidence,
  }));
});

offensive.post('/offensive/findings/:id/drop', async (req, res) => {
  res.json(await drop({ id: req.params.id, userId: spaceOf(req), why: String(req.body?.why ?? '') }));
});

/**
 * The playbook library, for the page that lists it.
 *
 * The methodology itself is left out of the list. There are over five hundred of them and the largest is a
 * quarter of a megabyte, so sending them all to draw a list would cost more than the page it draws; one
 * playbook at a time is fetched when the operator opens it.
 */
offensive.get('/offensive/playbooks', (_req, res) => {
  const all = [...agents().values()].map((a) => ({
    name: a.name,
    title: a.title,
    category: a.category,
    triggers: a.triggers,
    chains: a.chains,
    priority: a.priority,
    size: a.instructions.length,
  }));
  res.json({
    playbooks: all.sort((x, y) => x.category.localeCompare(y.category) || y.priority - x.priority || x.name.localeCompare(y.name)),
    categories: categories().map((c) => ({ name: c.name, count: c.count })),
  });
});

offensive.get('/offensive/playbooks/:name', (req, res) => {
  const a = agentByName(req.params.name);
  if (!a) return res.status(404).json({ error: 'No playbook by that name.' });
  res.json(a);
});

/**
 * Which playbooks the recon text justifies.
 *
 * This is the suggestion an operator can check, not a selection: it returns what matched and why, and
 * nothing here puts a playbook on a step.
 */
offensive.post('/offensive/playbooks/suggest', (req, res) => {
  const recon = String(req.body?.recon ?? '').slice(0, 20_000);
  const category = req.body?.category ? String(req.body.category) : undefined;
  const limit = Math.min(Math.max(Number(req.body?.limit ?? 12) || 12, 1), 40);
  res.json({
    playbooks: suggest(recon, category, limit).map((a) => ({ name: a.name, title: a.title, category: a.category, triggers: a.triggers, chains: a.chains })),
  });
});

/**
 * This router's own errors.
 *
 * Without it a refused proof rule would reach the person as a 500 with a stack, which reads as a bug in the
 * console rather than as the instance doing what it was configured to do.
 */
offensive.use((err: any, _req: any, res: any, next: any) => {
  if (res.headersSent) return next(err);
  if (err instanceof ProofError) return res.status(err.status).json({ error: err.message });
  if (err?.name === 'ZodError') return res.status(400).json({ error: 'That is not a shape this route accepts.' });
  return next(err);
});
