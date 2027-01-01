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
import { hostExecAllowed, userIdOf } from '../security.ts';
import { cleanOffensiveSettings, offensiveSettings } from '../offensive/settings.ts';
import { allFindings, confirm, drop, findingsOfEngagement, findingsOfRun, ProofError, report, tally } from '../offensive/findings.ts';
import { graph as attackGraph, paths, summary } from '../offensive/attack-path.ts';
import {
  filename as reportFilename,
  gather as gatherReport,
  ReportError,
  toHtml as reportHtml,
  toJson as reportJson,
  toMarkdown as reportMarkdown,
  toPdf as reportPdf,
  toTypst as reportTypst,
} from '../offensive/report.ts';
import { agentByName, agents, categories } from '../offensive/agent-pack.ts';
import { closePivot, openPivot, pivotFailed, pivotUp, pivotsOf, PivotError, route } from '../offensive/pivot.ts';
import { getEngagement, listEngagements } from '../offensive/engagement.ts';
import { catalogue, check as checkTools, enginePath, forgetCatalogue, ToolboxError } from '../offensive/toolbox.ts';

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

/**
 * Every finding this account has, with enough around it to group them.
 *
 * The run and engagement tabs answer "what did this piece of work turn up". This answers the other
 * question — "what do we know about this target" — which cuts across runs and is most of why somebody
 * opens a findings page at all. Names are sent alongside rather than joined in, because a finding
 * whose run was deleted is still a finding and must not vanish from the list.
 *
 * `proof` rides along because the page's whole shape depends on it. With the rules off nothing will
 * ever move a finding out of "waiting on you" by itself — there is no validator and no quorum — so a
 * page that did not say so would look like a queue that is simply behind.
 */
offensive.get('/offensive/findings', async (req, res) => {
  const uid = spaceOf(req);
  const { proof } = offensiveSettings(uid);
  const list = await allFindings(uid);
  const runIds = [...new Set(list.map((f) => f.runId).filter(Boolean))];
  const runs: Record<string, string> = {};
  for (const id of runIds) {
    const r = get('SELECT workflow_name, started_at FROM runs WHERE id=? AND user_id=?', id, uid);
    if (r) runs[id] = String(r.workflow_name || 'Run');
  }
  const engagements: Record<string, string> = {};
  for (const e of listEngagements(uid)) engagements[e.id] = e.name;
  res.json({ findings: list, tally: tally(list, { proof }), proof, runs, engagements });
});

offensive.get('/offensive/runs/:runId/findings', async (req, res) => {
  const uid = spaceOf(req);
  const { proof } = offensiveSettings(uid);
  const list = await findingsOfRun(uid, req.params.runId);
  res.json({ findings: list, tally: tally(list, { proof }), proof });
});

offensive.get('/offensive/engagements/:id/findings', async (req, res) => {
  const uid = spaceOf(req);
  const { proof } = offensiveSettings(uid);
  const list = await findingsOfEngagement(uid, req.params.id);
  res.json({ findings: list, tally: tally(list, { proof }), proof });
});

/**
 * The attack path of one engagement: its steps, the things at either end, and the routes through them.
 *
 * `proven` and every route are sent apart on purpose. A page that shows one list cannot help but read as
 * "here is what we got", and half of it may be a hypothesis.
 */
/**
 * The engagement as a document, in whatever format the reader needs.
 *
 * Four formats off one gather, so the JSON a pipeline consumes and the PDF a client reads can never
 * disagree about what was found. It is a download rather than a page: a report is a thing you send
 * somebody, and a page you have to screenshot is not one.
 */
offensive.get('/offensive/engagements/:id/report.:format', async (req, res) => {
  const uid = spaceOf(req);
  const fmt = String(req.params.format || '').toLowerCase();
  const r = await gatherReport(uid, req.params.id);
  const send = (body: string | Buffer, type: string, ext: string) => {
    res.setHeader('Content-Type', type);
    res.setHeader('Content-Disposition', `attachment; filename="${reportFilename(r, ext)}"`);
    res.send(body);
  };
  if (fmt === 'json') return send(reportJson(r), 'application/json; charset=utf-8', 'json');
  if (fmt === 'md') return send(reportMarkdown(r), 'text/markdown; charset=utf-8', 'md');
  if (fmt === 'html') return send(reportHtml(r), 'text/html; charset=utf-8', 'html');
  if (fmt === 'typ') return send(reportTypst(r), 'text/plain; charset=utf-8', 'typ');
  if (fmt === 'pdf') return send(await reportPdf(r), 'application/pdf', 'pdf');
  throw new ReportError(`No such format: ${fmt}. The report is written as json, md, html, typ or pdf.`);
});

offensive.get('/offensive/engagements/:id/attack-graph', async (req, res) => {
  const uid = spaceOf(req);
  const id = req.params.id;
  const [g, every, provenOnly, prose, found] = await Promise.all([
    attackGraph(uid, id),
    paths(id),
    paths(id, { provenOnly: true }),
    summary(uid, id),
    findingsOfEngagement(uid, id),
  ]);
  res.json({
    ...g,
    paths: every,
    proven: provenOnly,
    summary: prose,
    // The findings the steps belong to, so a path can be shown under the finding it proved instead of
    // making the reader match ids by eye. Only what a heading needs: no evidence, no remediation.
    findings: found.map((f) => ({ id: f.id, title: f.title, severity: f.severity, status: f.status, target: f.target, technique: f.technique })),
  });
});

offensive.post('/offensive/findings', async (req, res) => {
  const b = req.body ?? {};
  res.json(await report({ ...b, userId: spaceOf(req) }));
});

/*
 * A person validating a finding.
 *
 * The quorum is not applied here, and that is the point of it existing. It asks how many agents must
 * each have reproduced something before an agent may call it proved — it is a guard against a model
 * confirming its own work. A person clicking Validate is not a vote to be counted: they are the one
 * the quorum was protecting, and making them wait for a second agent would be asking the guard for
 * permission to be the guard.
 *
 * The evidence rule does still apply. It is not about who is confirming; it is about whether there is
 * anything to show a client, and that is as true when a person signs it off as when an agent does.
 */
offensive.post('/offensive/findings/:id/confirm', async (req, res) => {
  const uid = spaceOf(req);
  res.json(await confirm({
    id: req.params.id,
    userId: uid,
    evidence: req.body?.evidence,
    validated: req.body?.validated,
    needsEvidence: offensiveSettings(uid).requireEvidence,
    quorum: 1,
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
 * Pivots.
 *
 * Every one of these needs the engagement, not because of where the tunnel is but because of what the
 * tunnel reaches: the boundary is checked on the far end, and the engagement is where the boundary lives.
 */
const engagementFor = (req: any, id: string) => {
  const e = getEngagement(id);
  if (!e || e.userId !== spaceOf(req)) throw new PivotError('No such engagement.', 404);
  return e;
};

offensive.get('/offensive/engagements/:id/pivots', async (req, res) => {
  engagementFor(req, req.params.id);
  res.json({ pivots: await pivotsOf(req.params.id) });
});

offensive.post('/offensive/engagements/:id/pivots', async (req, res) => {
  const e = engagementFor(req, req.params.id);
  const b = req.body ?? {};
  res.json(
    await openPivot({
      userId: spaceOf(req),
      engagementId: e.id,
      runId: b.runId ? String(b.runId) : null,
      host: String(b.host ?? ''),
      scope: e.scope,
      via: b.via ? String(b.via) : null,
      kind: b.kind,
      socksPort: b.socksPort == null ? null : Number(b.socksPort),
      reaches: Array.isArray(b.reaches) ? b.reaches.map(String) : [],
      note: b.note ? String(b.note) : '',
    }),
  );
});

offensive.post('/offensive/pivots/:id/up', async (req, res) => {
  const b = req.body ?? {};
  res.json(await pivotUp(req.params.id, { socksPort: b.socksPort == null ? null : Number(b.socksPort), reaches: Array.isArray(b.reaches) ? b.reaches.map(String) : undefined }));
});

offensive.post('/offensive/pivots/:id/failed', async (req, res) => {
  res.json(await pivotFailed(req.params.id, String(req.body?.why ?? 'It did not come up.')));
});

/** Closing takes everything built on top of it: a tunnel whose carrier is gone is not a tunnel. */
offensive.post('/offensive/pivots/:id/close', async (req, res) => {
  res.json({ closed: await closePivot(req.params.id) });
});

/**
 * How a target would be reached, and whether it may be.
 *
 * It answers with the boundary's own verdict, so the page shows the same refusal the gate would give
 * rather than a guess about what the server would do.
 */
offensive.get('/offensive/engagements/:id/route', async (req, res) => {
  const e = engagementFor(req, req.params.id);
  res.json(await route({ engagementId: e.id, target: String((req.query as any).target ?? ''), scope: e.scope }));
});

/**
 * The engine's tool catalogue.
 *
 * Running the engine is host execution, so this is the instance owner's to see. A member of an
 * organization is not entitled to learn what the owner has installed, and the answer says so rather
 * than returning an empty list that reads like "no tools here".
 */
const ownerOnly = (req: any) => {
  // The person, not the space: host access belongs to an account, and an organization cannot hold it.
  if (!hostExecAllowed(userIdOf(req))) throw new ToolboxError('Only the instance owner can ask the engine what this machine has.', 403);
};

offensive.get('/offensive/toolbox', async (req, res) => {
  ownerOnly(req);
  res.json({ engine: enginePath(), tools: await catalogue() });
});

/**
 * Whether these tools are here.
 *
 * A POST because the list of ids belongs in a body — three hundred of them do not go in a query string,
 * and a tool id in a URL ends up in every access log between here and the browser.
 */
offensive.post('/offensive/toolbox/check', async (req, res) => {
  ownerOnly(req);
  const ids = Array.isArray(req.body?.tools) ? req.body.tools.map(String) : [];
  res.json({ checks: await checkTools(ids, { sandbox: req.body?.sandbox === true }) });
});

/** Forget the cached catalogue: for when the engine has just been installed or rebuilt elsewhere. */
offensive.post('/offensive/toolbox/refresh', async (req, res) => {
  ownerOnly(req);
  forgetCatalogue();
  res.json({ engine: enginePath(), tools: await catalogue() });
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
  if (err instanceof PivotError) return res.status(err.status).json({ error: err.message });
  if (err instanceof ToolboxError) return res.status(err.status).json({ error: err.message });
  if (err?.name === 'ZodError') return res.status(400).json({ error: 'That is not a shape this route accepts.' });
  return next(err);
});
