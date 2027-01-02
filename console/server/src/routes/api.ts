import { budgetsOf, keyUsage, projectSpending, removeBudget, saveBudget } from '../engine/budget.ts';
import { saveTelemetry, telemetryOf, testTelemetry } from '../engine/telemetry.ts';
import { spansOf, traceId } from '../engine/trace.ts';
import { forgetKey, keyHealth, MAIN_KEY } from '../providers/router.ts';
import { reviseText } from '../engine/revise.ts';
import { buildImport, exportWorkflow, saveImport } from '../engine/workflow-file.ts';
import { guardedFetch } from '../tools/index.ts';
import { askContext } from '../engine/ask-context.ts';
import { execFileSync } from 'node:child_process';
import express, { Router, type Request, type Response } from 'express';
import crypto from 'node:crypto';
import path from 'node:path';
import fs from 'node:fs';
import { z } from 'zod';
import { all, get, id as newId, now, parse, run as sqlRun } from '../db.ts';
import { chatFilesSummary } from '../engine/artifacts.ts';
import { acceptSteps, approvePendingInSession, cancelRun, decideApproval, liveRunOf, persistRunGraph, startFollowUpRun, getLiveRun, resumeRunById, finishDeep, rerunSteps, runLimits, setRunNodeModel, startRun, subscribe } from '../engine/executor.ts';
import { layoutGraph } from '../engine/layout.ts';
import { planWorkflow } from '../engine/planner.ts';
import { applyWorkspaceChange, restorePreview, fileReferences, baseFilesOf, commitEdit, commitRun, consolidateMemory, rememberRun, ensureWorkspace, syncFromFolder, latestProject, memoryBlock, projectFiles, projectNotes, projectTree, sessionDigest, workspaceFiles, type FileChange } from '../engine/project.ts';
import type { RunEvent } from '../engine/reducer.ts';
import { cleanEvent } from '../engine/event-trigger.ts';
import { eventError, eventPending } from '../engine/events.ts';
import { describeTrigger, fireWorkflow, nextRunOf, scheduleTrigger } from '../engine/scheduler.ts';
import { projectChecks } from '../engine/validation.ts';
import { dockerStatus } from '../engine/sandbox.ts';
import { addChannel, notifyUser, publicChannels, removeChannel, updateChannel } from '../engine/notify.ts';
import { checkFolder, folderDiff } from '../engine/project-folder.ts';
import { backfillCost, builtinPriceTable } from '../engine/pricing.ts';
import { detectStacks, stackSummary } from '../engine/stacks.ts';
import { editorChat, editorChatBusy, sendToEditorChat, stopEditorChat } from '../engine/editor-chat.ts';
import { activeLessons, addLesson, lessonBlock, lessonFromPlanner, leftOut, listLessons, removeLesson, updateLesson } from '../engine/learning.ts';
import { estimateRun, modelRecords } from '../engine/track-record.ts';
import { listActions } from '../engine/actions.ts';
import { contractOf, parseContract, setContract } from '../engine/contract.ts';
import { isRequirementsFile, parseRequirements } from '../engine/requirements.ts';
import { closePull, listPulls, mergePull, openPull, postReview, previewPull, readPull, startReview } from '../engine/pulls.ts';
import { ensureProjectRepo, projectLog, publicGitSettings, pushProject, readRemoteRepo, updateGitSettings } from '../engine/gitsync.ts';
import { templates } from '../engine/templates.ts';
import { DEMO_PRESET, PRESETS, presetOf } from '../providers/catalog.ts';
import { listModels, streamChat } from '../providers/llm.ts';
import { applyReplacements, bumpSkillUse, invokedSkills, library, skillsByName, skillsForPlanner, uploadsFor } from './library.ts';
import { arsenalForPlanner, invokedAgents } from '../offensive/agent-pack.ts';
import { attachmentsBlock } from '../uploads.ts';
import { bundleHtml, runFiles } from '../engine/reducer.ts';
import { claudeProfileEnv, claudeProfilesDir, listClaudeProfiles } from '../providers/claude-profiles.ts';
import { allCliStatus, cliLogin, cliStatus, isCliKind } from '../providers/cli.ts';
import { getProvider, listProviders, userSettings, mergeModelStatus, markModel, MODEL_UNAVAILABLE, resolveModel } from '../providers/registry.ts';
import { actorIdOf, encrypt, hashPassword, hostExecAllowed, isOwner, requireAuth, revokeSignIns, signInOf, signToken, signupAllowed, userIdOf, verifyPassword } from '../security.ts';
import { actingAs, author, roleAllows, type Actor } from '../actor.ts';
import { orgAccess } from '../org-access.ts';
import { acceptInvite, OrgError, readInvite } from '../orgs.ts';
import { orgRoutes } from './orgs.ts';
import { previewFrame } from '../web-security.ts';
import { toolCatalog } from '../tools/index.ts';
import { userToolset } from '../tools/registry.ts';
import { mcpRoutes, mcpPublic } from './mcp.ts';
import { devServerRoutes } from './dev-servers.ts';
import { v1 } from './v1.ts';
import { mcpServerRoutes } from './mcp-server.ts';
import { currentVersion, ROOT_DIR } from '../version.ts';
import { createKey, listKeys, MAX_KEYS, publicKey, revokeKey, SCOPES } from '../api-keys.ts';
import { bridgeRoutes } from '../tools/bridge.ts';
import type { Graph, ModelInfo, ProviderOptions } from '../types.ts';

export const api = Router();

import { engagements } from './engagements.ts';
import { offensive } from './offensive.ts';
import { arsenal } from './arsenal.ts';
import { referenceBlock, referenced } from '../offensive/arsenal.ts';
import { ScopeError } from '../offensive/engagement.ts';

const wrap = (fn: (req: Request, res: Response) => Promise<any> | any) => async (req: Request, res: Response) => {
  try {
    await fn(req, res);
  } catch (e: any) {
    if (e instanceof z.ZodError) return res.status(400).json({ error: e.issues.map((i) => `${i.path.join('.')}: ${i.message}`).join('; ') });
    if (e instanceof OrgError) return res.status(e.status).json({ error: e.message });
    if (e instanceof ScopeError) return res.status(e.status).json({ error: e.message });
    console.error(e);
    if (!res.headersSent) res.status(500).json({ error: String(e?.message || e) });
  }
};

const publicUser = (u: Record<string, any>) => ({ id: u.id, email: u.email, name: u.name, settings: parse(u.settings_json, {}), createdAt: u.created_at });

// ================================================================ auth

const Creds = z.object({ email: z.string().email().max(200), password: z.string().min(8).max(200), name: z.string().min(1).max(80).optional() });

const attempts = new Map<string, { n: number; until: number }>();
function throttled(key: string) {
  const a = attempts.get(key);
  return a && a.n >= 8 && a.until > Date.now();
}
function fail(key: string) {
  const a = attempts.get(key) || { n: 0, until: 0 };
  a.n++;
  a.until = Date.now() + 10 * 60_000;
  attempts.set(key, a);
}

api.get('/auth/status', (_req, res) => {
  res.json({ hasUsers: !!get('SELECT 1 AS ok FROM users LIMIT 1'), allowSignup: signupAllowed() });
});
/** For load balancers and container health checks: 200 only when the database answers. */
api.get('/health', (_req, res) => {
  try {
    get('SELECT 1 AS ok FROM users LIMIT 1');
    res.json({ ok: true });
  } catch {
    res.status(503).json({ ok: false });
  }
});
api.get('/preview-frame', previewFrame);

function createAccount(email: string, password: string, name?: string): string {
  const uid = newId('usr_');
  sqlRun('INSERT INTO users (id,email,name,password_hash,settings_json,created_at) VALUES (?,?,?,?,?,?)', uid, email, name || email.split('@')[0], hashPassword(password), JSON.stringify({ defaultModel: { providerId: 'sandbox', model: 'sim-pro' } }), now());
  return uid;
}

api.post('/auth/register', wrap((req, res) => {
  if (!signupAllowed()) return res.status(403).json({ error: 'Sign-ups are disabled' });
  const b = Creds.parse(req.body);
  const email = b.email.toLowerCase();
  if (get('SELECT 1 AS ok FROM users WHERE email=?', email)) return res.status(409).json({ error: 'An account with this email already exists' });
  const uid = createAccount(email, b.password, b.name);
  res.json({ token: signToken(uid), user: publicUser(get('SELECT * FROM users WHERE id=?', uid)!) });
}));

api.post('/auth/login', wrap((req, res) => {
  const b = Creds.omit({ name: true }).parse(req.body);
  const email = b.email.toLowerCase();
  const key = `${req.ip}|${email}`;
  if (throttled(key)) return res.status(429).json({ error: 'Too many attempts. Try again in a few minutes.' });
  const u = get('SELECT * FROM users WHERE email=?', email);
  if (!u || !verifyPassword(b.password, u.password_hash)) {
    fail(key);
    return res.status(401).json({ error: 'Invalid email or password' });
  }
  attempts.delete(key);
  res.json({ token: signToken(u.id), user: publicUser(u) });
}));

// Invitations to an organization (public; the token in the link is the permission). It is sent in the body, so it stays out of logs.
const InviteToken = z.object({ token: z.string().min(20).max(100) });
api.post('/auth/invite', wrap((req, res) => {
  const { org: _, ...i } = readInvite(InviteToken.parse(req.body).token);
  res.json(i);
}));
/** An invited person without an account makes one here, also while sign-ups are closed: an admin asked for them by email. */
api.post('/auth/invite/register', wrap((req, res) => {
  const b = InviteToken.extend({ name: z.string().trim().min(1).max(80), password: Creds.shape.password }).parse(req.body);
  const i = readInvite(b.token);
  if (i.hasAccount) return res.status(409).json({ error: 'You already have an account. Sign in to accept the invitation.' });
  const uid = createAccount(i.email, b.password, b.name);
  res.json({ token: signToken(uid, acceptInvite(uid, b.token)) });
}));

// Remote approval links (public; the unguessable token is the permission). GET only shows the question,
// so link previews and scanners cannot approve; the page's buttons POST the decision.
api.get('/approve/:token', (req, res) => {
  res.setHeader('Cache-Control', 'no-store');
  res.type('html').send(approvalPage(String(req.params.token)));
});
api.post('/approve/:token', express.urlencoded({ extended: false }), (req, res) => {
  const d = String(req.body?.d || '');
  const token = String(req.params.token);
  const typed = String(req.body?.r || '').trim().slice(0, 4000);
  const choice = req.body?.c !== undefined ? pendingFor(token)?.choices[Number(req.body.c)] : undefined;
  const result = choice ? decideByToken(token, true, 'from a link', choice)
    : d === 'approve' || d === 'reject' ? decideByToken(token, d === 'approve', 'from a link', typed || undefined)
      : { ok: false, text: 'Choose an answer, or Approve / Reject.' };
  res.setHeader('Cache-Control', 'no-store');
  res.type('html').send(approvalPage(String(req.params.token), result));
});

// Webhook trigger (public, token-protected)
api.post('/hooks/:workflowId/:token', wrap((req, res) => {
  const w = get('SELECT * FROM workflows WHERE id=?', req.params.workflowId);
  const digest = (v: string) => crypto.createHash('sha256').update(v).digest();
  if (!w || !crypto.timingSafeEqual(digest(String(w.webhook_token)), digest(String(req.params.token)))) return res.status(404).json({ error: 'Not found' });
  const body = req.body ?? {};
  const input = typeof body === 'string' ? body : body.input ?? JSON.stringify(body);
  const runId = startRun({ userId: w.user_id, graph: parse(w.graph_json, { nodes: [], edges: [] }), workflowId: w.id, workflowName: w.name, input: String(input), trigger: 'webhook' });
  res.json({ runId });
}));

api.use('/v1', v1); // for programs, with an API key; a sign-in does not work there
api.use('/mcp', (req, res, next) => (req.path === '/' ? mcpServerRoutes(req, res, next) : next())); // the same, for MCP clients; /mcp/… below is the app's own
api.use(bridgeRoutes); // Claude Code's tool bridge: localhost + per-call token
api.use(mcpPublic); // OAuth callback and signed media URLs: no Authorization header there
api.use(requireAuth);
api.use(orgAccess); // in an organization: what this person's role may do, and the record of what they changed
api.use(orgRoutes);
// Engagements, scope and the audit chain. After requireAuth and orgAccess, never before: these routes read
// and change who may touch what, so an unauthenticated request must not reach them at all.
api.use(engagements);
api.use(offensive);
api.use(arsenal);
api.use(library);
api.use(mcpRoutes);
api.use(devServerRoutes);

/** The person, with the settings of the space they are in. */
const meOut = (req: Request) => {
  const s = signInOf(req);
  const me = publicUser(get('SELECT * FROM users WHERE id=?', s.actor.id)!);
  if (!s.org) return { ...me, org: null };
  const o = get('SELECT name, settings_json FROM users WHERE id=?', s.org)!;
  return { ...me, settings: parse(o.settings_json, {}), org: { id: s.org, name: o.name, role: s.role } };
};
api.get('/me', (req, res) => res.json(meOut(req)));

// ---- API keys (Settings → API Keys); the keys themselves only work on /v1
api.get('/keys', (req, res) => res.json(listKeys(userIdOf(req)).map(publicKey)));
api.post('/keys', wrap((req, res) => {
  const uid = userIdOf(req);
  const b = z.object({
    name: z.string().trim().min(1).max(60), scopes: z.array(z.enum(SCOPES)).min(1),
    workflows: z.array(z.string()).min(1).max(200).nullish(), expiresInDays: z.number().int().min(1).max(3650).nullish(),
  }).parse(req.body);
  if (listKeys(uid).length >= MAX_KEYS) return res.status(400).json({ error: `At most ${MAX_KEYS} keys. Revoke one you no longer use.` });
  if (b.workflows?.some((id) => !get('SELECT 1 AS ok FROM workflows WHERE id=? AND user_id=?', id, uid))) return res.status(400).json({ error: 'One of these workflows does not exist' });
  const { key, secret } = createKey(uid, { ...b, expiresAt: b.expiresInDays ? now() + b.expiresInDays * 86_400_000 : null });
  res.setHeader('Cache-Control', 'no-store');
  res.json({ key: publicKey(key), secret });
}));
api.delete('/keys/:id', (req, res) => (revokeKey(userIdOf(req), String(req.params.id)) ? res.json({ ok: true }) : res.status(404).json({ error: 'Not found' })));

api.patch('/me', wrap((req, res) => {
  const uid = actorIdOf(req); // the name and password are the person's; the settings, the space's
  const space = signInOf(req);
  const b = z
    .object({
      name: z.string().min(1).max(80).optional(),
      settings: z.record(z.string(), z.any()).optional(),
      currentPassword: z.string().optional(),
      newPassword: z.string().min(8).max(200).optional(),
    })
    .parse(req.body);
  if (b.settings && !roleAllows('admin')) return res.status(403).json({ error: 'Only admins of this organization can change its settings.' });
  const u = get('SELECT * FROM users WHERE id=?', uid)!;
  if (b.newPassword) {
    if (!b.currentPassword || !verifyPassword(b.currentPassword, u.password_hash)) return res.status(400).json({ error: 'Current password is incorrect' });
    sqlRun('UPDATE users SET password_hash=? WHERE id=?', hashPassword(b.newPassword), uid);
    // Whoever signed in with the old password is out; this browser goes on with the new token.
    revokeSignIns(uid);
    // The generated first-run password is gone once the user picks their own.
    const st = parse<any>(u.settings_json, {});
    if (st.passwordGenerated) {
      delete st.passwordGenerated;
      sqlRun('UPDATE users SET settings_json=? WHERE id=?', JSON.stringify(st), uid);
      u.settings_json = JSON.stringify(st);
    }
  }
  if (b.name) sqlRun('UPDATE users SET name=? WHERE id=?', b.name, uid);
  if (b.settings) sqlRun('UPDATE users SET settings_json=? WHERE id=?', JSON.stringify({ ...parse(get('SELECT settings_json FROM users WHERE id=?', space.userId)!.settings_json, {}), ...b.settings }), space.userId);
  res.json({ ...meOut(req), ...(b.newPassword ? { token: signToken(uid, space.org) } : {}) });
}));

/** Sign out everywhere: every other browser is out, and this one gets a new token. */
api.post('/me/sign-out-everywhere', (req, res) => {
  revokeSignIns(actorIdOf(req));
  res.json({ token: signToken(actorIdOf(req), signInOf(req).org) });
});

/** Who may create accounts (owner only). */
api.get('/signup', (req, res) => {
  const env = process.env.NEUROSPLOIT_DISABLE_SIGNUP === '1' ? 'NEUROSPLOIT_DISABLE_SIGNUP' : process.env.NEUROSPLOIT_ALLOW_SIGNUP === '1' ? 'NEUROSPLOIT_ALLOW_SIGNUP' : null;
  res.json({ owner: isOwner(userIdOf(req)), allowed: signupAllowed(), env });
});

// ================================================================ meta

api.get('/meta', (req, res) => {
  res.json({ presets: [...PRESETS, DEMO_PRESET], tools: toolCatalog(userToolset(userIdOf(req)).list) });
});

api.get('/templates', (req, res) => res.json(templates(userIdOf(req))));

api.get('/stats', (req, res) => {
  const uid = userIdOf(req);
  const totals = get(`SELECT COUNT(*) AS runs, COALESCE(SUM(tokens_in),0) AS tin, COALESCE(SUM(tokens_out),0) AS tout,
    SUM(CASE WHEN status='completed' THEN 1 ELSE 0 END) AS ok, SUM(CASE WHEN status='failed' THEN 1 ELSE 0 END) AS failed FROM runs WHERE user_id=?`, uid)!;
  const plannerTotals = get(`SELECT COALESCE(SUM(json_extract(meta_json,'$.usage.input')),0) AS tin, COALESCE(SUM(json_extract(meta_json,'$.usage.output')),0) AS tout
    FROM messages m JOIN sessions s ON s.id=m.session_id WHERE s.user_id=? AND m.role='assistant'`, uid)!;
  const since = now() - 14 * 86400000;
  const daily = all(`SELECT strftime('%Y-%m-%d', started_at/1000, 'unixepoch', 'localtime') AS day, COUNT(*) AS runs, SUM(tokens_in) AS tin, SUM(tokens_out) AS tout
    FROM runs WHERE user_id=? AND started_at>? GROUP BY day ORDER BY day`, uid, since);
  const byModel: Record<string, { input: number; output: number; calls: number; cached: number; provider?: string }> = {};
  let cachedTotal = 0;
  for (const r of all('SELECT state_json FROM runs WHERE user_id=? ORDER BY started_at DESC LIMIT 300', uid)) {
    const st = parse<any>(r.state_json, {});
    cachedTotal += st.usage?.cached || 0;
    for (const n of Object.values<any>(st.nodes || {})) {
      const add = (model: string | undefined, provider: string | undefined, u: any) => {
        if (!model || !u || !(u.input || u.output)) return;
        const k = model;
        byModel[k] ||= { input: 0, output: 0, calls: 0, cached: 0, provider };
        byModel[k].input += u.input;
        byModel[k].output += u.output;
        byModel[k].cached += u.cached || 0;
        byModel[k].calls++;
      };
      let wIn = 0;
      let wOut = 0;
      let wCached = 0;
      for (const w of Object.values<any>(n.workers || {})) {
        add(w.model || n.model, w.provider || n.provider, w.usage);
        wIn += w.usage?.input || 0;
        wOut += w.usage?.output || 0;
        wCached += w.usage?.cached || 0;
      }
      add(n.model, n.provider, { input: (n.usage?.input || 0) - wIn, output: (n.usage?.output || 0) - wOut, cached: (n.usage?.cached || 0) - wCached });
    }
  }
  res.json({
    runs: totals.runs,
    completed: totals.ok || 0,
    failed: totals.failed || 0,
    tokensIn: totals.tin + plannerTotals.tin,
    tokensOut: totals.tout + plannerTotals.tout,
    /** Input served from prompt caches (recent runs; recorded since cache tracking was added). */
    tokensCached: cachedTotal,
    workflows: get('SELECT COUNT(*) AS c FROM workflows WHERE user_id=?', uid)!.c,
    sessions: get('SELECT COUNT(*) AS c FROM sessions WHERE user_id=?', uid)!.c,
    daily,
    byModel: Object.entries(byModel).map(([model, v]) => ({ model, ...v })).sort((a, b) => b.input + b.output - (a.input + a.output)),
  });
});

// ================================================================ providers

const providerOut = (p: ReturnType<typeof listProviders>[number]) => ({
  id: p.id,
  name: p.name,
  kind: p.kind,
  baseUrl: p.baseUrl,
  hasKey: !!p.apiKey,
  keyPreview: p.apiKey ? `${p.apiKey.slice(0, 4)}…${p.apiKey.slice(-4)}` : '',
  models: p.models,
  color: presetOf(p.kind).color,
  logo: presetOf(p.kind).logo,
  protocol: presetOf(p.kind).protocol,
  builtin: p.kind === 'sandbox',
  options: p.options || {},
  /** More API keys (never the keys themselves), and how each one is doing. */
  keys: [{ id: MAIN_KEY, label: 'Main key', key: p.apiKey }, ...(p.keys || [])]
    .filter((k) => k.key)
    .map((k) => ({ id: k.id, label: k.label, preview: `${k.key.slice(0, 4)}…${k.key.slice(-4)}`, ...keyHealth(p.id, k.id) })),
  pooling: canPool(p),
});

/** Only API keys can be pooled. A subscription is one person's login; Bedrock access keys are one AWS account's. */
const canPool = (p: { kind: string }) => p.kind !== 'sandbox' && presetOf(p.kind).protocol !== 'cli' && presetOf(p.kind).protocol !== 'bedrock';

// Bring-your-own-subscription CLIs: installed? signed in?
/** The Claude login this person's Claude Code provider uses ('' = the default one). */
const claudeProfileOf = (userId: string) => listProviders(userId).find((p) => p.kind === 'cli-claude')?.options?.claudeProfile;
/** The account's email is for people who can use that login, not for members of an organization. */
const withoutAccount = (req: Request, s: Awaited<ReturnType<typeof cliStatus>>) => (sharedLogin(req, s.kind) ? { ...s, auth: { ...s.auth, account: undefined } } : s);
api.get('/cli/status', wrap(async (req, res) => res.json((await allCliStatus(claudeProfileOf(userIdOf(req)))).map((s) => withoutAccount(req, s)))));
/** The Claude Code logins on this machine, the default one first, and whether each is signed in. */
api.get('/cli/claude-profiles', wrap(async (req, res) => {
  if (sharedLogin(req, 'cli-claude')) return res.status(400).json({ error: SHARED_LOGIN });
  const profiles = await Promise.all(['', ...listClaudeProfiles()].map(async (name) => ({ name, auth: (await cliStatus('cli-claude', undefined, name)).auth })));
  res.json({ dir: claudeProfilesDir(), profiles });
}));
api.get('/sandbox/status', wrap(async (_req, res) => res.json(await dockerStatus())));
api.get('/cli/:kind/status', wrap(async (req, res) => {
  const kind = String(req.params.kind);
  if (!isCliKind(kind)) return res.status(404).json({ error: 'Unknown CLI' });
  res.json(withoutAccount(req, await cliStatus(kind, undefined, claudeProfileOf(userIdOf(req)))));
}));
api.post('/cli/:kind/login', wrap(async (req, res) => {
  const kind = String(req.params.kind);
  if (!isCliKind(kind)) return res.status(404).json({ error: 'Unknown CLI' });
  res.json(cliLogin(kind));
}));

api.get('/providers', (req, res) => res.json(listProviders(userIdOf(req)).map(providerOut)));

const ProviderBody = z.object({
  name: z.string().min(1).max(60),
  kind: z.string(),
  baseUrl: z.string().max(500).optional(),
  apiKey: z.string().max(4000).optional(),
  headers: z.record(z.string(), z.string()).optional(),
  options: z.object({ userSettings: z.boolean().optional(), claudeProfile: z.string().max(64).optional() }).optional(),
});

/**
 * "Custom" providers: figure out whether the endpoint speaks the OpenAI or the Anthropic API
 * by trying to list models both ways. Returns the concrete kind plus the models found.
 */
async function detectCustom(b: { name: string; baseUrl?: string; apiKey?: string; headers?: Record<string, string> }, userId: string) {
  const base = (b.baseUrl || '').trim().replace(/\/+$/, '');
  const tries: { kind: string; baseUrl: string }[] = /anthropic|claude/i.test(base)
    ? [{ kind: 'custom-anthropic', baseUrl: base.replace(/\/v1$/, '') }, { kind: 'custom-openai', baseUrl: base }]
    : [{ kind: 'custom-openai', baseUrl: base }, ...(/\/v1$/.test(base) ? [] : [{ kind: 'custom-openai', baseUrl: `${base}/v1` }]), { kind: 'custom-anthropic', baseUrl: base.replace(/\/v1$/, '') }];
  let firstErr = '';
  for (const t of tries) {
    try {
      const models = await listModels({ id: 'test', userId, name: b.name, kind: t.kind, baseUrl: t.baseUrl, apiKey: b.apiKey || '', headers: b.headers || {}, models: [] });
      return { ...t, models, protocol: t.kind === 'custom-anthropic' ? 'Anthropic' : 'OpenAI' };
    } catch (e: any) {
      firstErr ||= String(e?.message || e);
    }
  }
  throw new Error(`Couldn't reach a compatible API at ${base || '(empty URL)'}: ${firstErr}`);
}

/** On startup: refresh the model list of every CLI provider, so models added to NeuroSploit (or to the CLI) show up without a manual Refresh. */
export async function refreshCliModelsOnStartup() {
  const rows = all("SELECT id, user_id FROM providers WHERE kind LIKE 'cli-%'") as unknown as { id: string; user_id: string }[];
  for (const r of rows) await refreshModels(r.user_id, r.id).catch(() => {});
}

async function refreshModels(userId: string, pid: string) {
  const p = getProvider(userId, pid)!;
  const models = mergeModelStatus(p.models, await listModels(p));
  sqlRun('UPDATE providers SET models_json=? WHERE id=?', JSON.stringify(models), pid);
  return models;
}

/** A CLI provider runs on the personal subscription signed in on this machine: not something a team can share. */
const sharedLogin = (req: Request, kind: string) => !!signInOf(req).org && presetOf(kind).protocol === 'cli';
const SHARED_LOGIN = "A subscription is one person's login, so an organization cannot use it. Add a provider with an API key.";

api.post('/providers/test', wrap(async (req, res) => {
  const b = ProviderBody.parse(req.body);
  const preset = presetOf(b.kind);
  if (sharedLogin(req, b.kind)) return res.json({ ok: false, error: SHARED_LOGIN });
  if (b.kind === 'custom') {
    try {
      const d = await detectCustom(b, userIdOf(req));
      return res.json({ ok: true, models: d.models, detected: `${d.protocol}-compatible API at ${d.baseUrl}` });
    } catch (e: any) {
      return res.json({ ok: false, error: String(e?.message || e) });
    }
  }
  try {
    const models = await listModels({ id: 'test', userId: userIdOf(req), name: b.name, kind: b.kind, baseUrl: b.baseUrl || preset.baseUrl, apiKey: b.apiKey || '', headers: b.headers || {}, models: [] });
    res.json({ ok: true, models });
  } catch (e: any) {
    res.json({ ok: false, error: String(e?.message || e) });
  }
}));

/** Why a provider cannot use this Claude login; '' = it can. */
async function claudeLoginProblem(kind: string, bin: string, profile: string): Promise<string> {
  if (kind !== 'cli-claude') return 'Only Claude Code has login profiles';
  try {
    claudeProfileEnv(profile);
  } catch (e: any) {
    return e.message;
  }
  const { auth } = await cliStatus(kind, bin, profile);
  if (auth.ok !== false) return '';
  const command = profile ? `CLAUDE_CONFIG_DIR="${path.join(claudeProfilesDir(), profile)}" claude auth login` : 'claude auth login';
  return `${profile ? `Profile "${profile}"` : 'The default login'}: ${auth.detail}. Sign in with: ${command}`;
}

api.post('/providers', wrap(async (req, res) => {
  const uid = userIdOf(req);
  const b = ProviderBody.parse(req.body);
  if (sharedLogin(req, b.kind)) return res.status(400).json({ error: SHARED_LOGIN });
  if (b.kind === 'custom') {
    if (!b.baseUrl?.trim()) return res.status(400).json({ error: 'Base URL is required' });
    try {
      const d = await detectCustom(b, uid);
      b.kind = d.kind;
      b.baseUrl = d.baseUrl;
    } catch (e: any) {
      return res.status(400).json({ error: String(e?.message || e) });
    }
  }
  const preset = presetOf(b.kind);
  const baseUrl = (b.baseUrl || preset.baseUrl).trim();
  if (!baseUrl) return res.status(400).json({ error: 'Base URL is required for custom providers' });
  if (preset.keyRequired && !b.apiKey) return res.status(400).json({ error: 'API key is required' });
  const refused = b.options?.claudeProfile ? await claudeLoginProblem(b.kind, baseUrl, b.options.claudeProfile) : '';
  if (refused) return res.status(400).json({ error: refused });
  const pid = newId('prv_');
  sqlRun('INSERT INTO providers (id,user_id,name,kind,base_url,api_key_enc,headers_json,options_json,created_at) VALUES (?,?,?,?,?,?,?,?,?)', pid, uid, b.name, b.kind, baseUrl, b.apiKey ? encrypt(b.apiKey) : null, JSON.stringify(b.headers || {}), JSON.stringify(b.options || {}), now());
  let warning: string | undefined;
  try {
    const models = await refreshModels(uid, pid);
    // First real provider becomes the default.
    const s = userSettings(uid);
    if ((!s.defaultModel || s.defaultModel.providerId === 'sandbox') && models.length) {
      sqlRun('UPDATE users SET settings_json=? WHERE id=?', JSON.stringify({ ...s, defaultModel: { providerId: pid, model: models[0].id } }), uid);
    }
  } catch (e: any) {
    warning = `Saved, but listing models failed: ${e?.message || e}`;
  }
  res.json({ provider: providerOut(getProvider(uid, pid)!), warning });
}));

api.patch('/providers/:id', wrap(async (req, res) => {
  const uid = userIdOf(req);
  const p = get('SELECT * FROM providers WHERE id=? AND user_id=?', req.params.id, uid);
  if (!p) return res.status(404).json({ error: 'Not found' });
  const b = ProviderBody.partial().parse(req.body);
  const before = parse<ProviderOptions>(p.options_json, {});
  const profile = b.options?.claudeProfile;
  const switched = profile !== undefined && profile !== (before.claudeProfile || '');
  if (switched) {
    const refused = await claudeLoginProblem(p.kind, p.base_url, profile);
    if (refused) return res.status(400).json({ error: refused });
  }
  if (b.name) sqlRun('UPDATE providers SET name=? WHERE id=?', b.name, p.id);
  if (b.baseUrl !== undefined) sqlRun('UPDATE providers SET base_url=? WHERE id=?', b.baseUrl, p.id);
  if (b.apiKey) sqlRun('UPDATE providers SET api_key_enc=? WHERE id=?', encrypt(b.apiKey), p.id);
  if (b.headers) sqlRun('UPDATE providers SET headers_json=? WHERE id=?', JSON.stringify(b.headers), p.id);
  if (b.options) sqlRun('UPDATE providers SET options_json=? WHERE id=?', JSON.stringify({ ...before, ...b.options }), p.id);
  // Which models work was learned on the other account's plan.
  if (switched) sqlRun('UPDATE providers SET models_json=? WHERE id=?', JSON.stringify(parse<ModelInfo[]>(p.models_json, []).map(({ status: _s, note: _n, checkedAt: _c, ...m }) => m)), p.id);
  res.json(providerOut(getProvider(uid, p.id)!));
}));

api.get('/providers/:id/keys/usage', (req, res) => res.json(keyUsage(userIdOf(req), String(req.params.id))));
api.post('/providers/:id/keys', wrap(async (req, res) => {
  const uid = userIdOf(req);
  const p = getProvider(uid, String(req.params.id));
  if (!p) return res.status(404).json({ error: 'Not found' });
  if (!canPool(p)) return res.status(400).json({ error: 'More keys can only be added to providers used with an API key' });
  if (!p.apiKey) return res.status(400).json({ error: 'This provider has no API key yet. Set its main key first.' });
  const b = z.object({ label: z.string().trim().max(60).optional(), key: z.string().trim().min(1).max(4000) }).parse(req.body);
  const stored = parse<{ id: string; label: string; enc: string }[]>(get('SELECT keys_json FROM providers WHERE id=?', p.id)?.keys_json, []);
  if (stored.length >= 20) return res.status(400).json({ error: 'At most 20 more keys per provider' });
  if (b.key === p.apiKey || p.keys?.some((k) => k.key === b.key)) return res.status(400).json({ error: 'This key is already here' });
  // A key that does not work would only show up in the middle of a run.
  try {
    await listModels({ ...p, apiKey: b.key, keys: undefined });
  } catch (e: any) {
    return res.status(400).json({ error: `The provider did not accept this key: ${String(e?.message || e).slice(0, 300)}` });
  }
  stored.push({ id: newId('key_'), label: b.label || `Key ${stored.length + 2}`, enc: encrypt(b.key) });
  sqlRun('UPDATE providers SET keys_json=? WHERE id=?', JSON.stringify(stored), p.id);
  res.json(providerOut(getProvider(uid, p.id)!));
}));
api.delete('/providers/:id/keys/:key', wrap(async (req, res) => {
  const uid = userIdOf(req);
  const row = get('SELECT id, keys_json FROM providers WHERE id=? AND user_id=?', req.params.id, uid);
  if (!row) return res.status(404).json({ error: 'Not found' });
  sqlRun('UPDATE providers SET keys_json=? WHERE id=?', JSON.stringify(parse<{ id: string }[]>(row.keys_json, []).filter((k) => k.id !== req.params.key)), row.id);
  forgetKey(row.id, String(req.params.key));
  res.json(providerOut(getProvider(uid, row.id)!));
}));

const BudgetBody = z.object({
  projectId: z.string().nullable().default(null),
  period: z.enum(['day', 'month']),
  usd: z.number().positive().max(1_000_000).nullable().default(null),
  tokens: z.number().int().positive().max(1e12).nullable().default(null),
  subscriptions: z.boolean().default(false),
});
const budgetReply = (uid: string) => ({ budgets: budgetsOf(uid), projects: projectSpending(uid) });
api.get('/budgets', (req, res) => res.json(budgetReply(userIdOf(req))));
api.post('/budgets', wrap(async (req, res) => {
  try {
    saveBudget(userIdOf(req), BudgetBody.parse(req.body));
  } catch (e: any) {
    if (e?.name === 'ZodError') throw e;
    return res.status(400).json({ error: e.message });
  }
  res.json(budgetReply(userIdOf(req)));
}));
api.put('/budgets/:id', wrap(async (req, res) => {
  try {
    saveBudget(userIdOf(req), BudgetBody.parse(req.body), String(req.params.id));
  } catch (e: any) {
    if (e?.name === 'ZodError') throw e;
    return res.status(400).json({ error: e.message });
  }
  res.json(budgetReply(userIdOf(req)));
}));
api.delete('/budgets/:id', (req, res) => {
  removeBudget(userIdOf(req), String(req.params.id));
  res.json(budgetReply(userIdOf(req)));
});

/**
 * Try each model with a one-line prompt and record which ones this account can use. Streams one NDJSON
 * line per model ({ model, status, note, ms }) so the UI can show progress; ends with { done: true }.
 */
api.post('/providers/:id/models/test', wrap(async (req, res) => {
  const uid = userIdOf(req);
  const p = getProvider(uid, String(req.params.id));
  if (!p) return res.status(404).json({ error: 'Not found' });
  const only = z.object({ models: z.array(z.string()).max(200).optional() }).parse(req.body ?? {}).models;
  const targets = p.models.filter((m) => m.id !== 'default' && (!only || only.includes(m.id)));
  res.setHeader('Content-Type', 'application/x-ndjson');
  res.setHeader('Cache-Control', 'no-cache, no-transform');
  res.flushHeaders();
  const ctrl = new AbortController();
  res.on('close', () => !res.writableEnded && ctrl.abort());
  const queue = [...targets];
  const worker = async () => {
    for (let m = queue.shift(); m && !ctrl.signal.aborted; m = queue.shift()) {
      const t0 = Date.now();
      let status: 'ok' | 'unavailable' | 'error' = 'ok';
      let note = '';
      try {
        await streamChat(p, { model: m.id, system: 'Reply with exactly: OK', messages: [{ role: 'user', content: 'OK?' }], maxTokens: 16, signal: AbortSignal.any([ctrl.signal, AbortSignal.timeout(90_000)]) });
        markModel(uid, p.id, m.id, 'ok');
      } catch (e: any) {
        note = String(e?.message || e).slice(0, 300);
        // Only a clear "your plan/account can't use this" hides a model; other failures may be passing.
        status = MODEL_UNAVAILABLE.test(note) ? 'unavailable' : 'error';
        if (status === 'unavailable') markModel(uid, p.id, m.id, 'unavailable', note);
      }
      res.write(JSON.stringify({ model: m.id, status, note, ms: Date.now() - t0 }) + '\n');
    }
  };
  await Promise.all(Array.from({ length: Math.min(3, targets.length) }, worker));
  res.end(JSON.stringify({ done: true, tested: targets.length }) + '\n');
}));

api.post('/providers/:id/refresh', wrap(async (req, res) => {
  const uid = userIdOf(req);
  if (!get('SELECT 1 AS ok FROM providers WHERE id=? AND user_id=?', req.params.id, uid)) return res.status(404).json({ error: 'Not found' });
  await refreshModels(uid, String(req.params.id));
  res.json(providerOut(getProvider(uid, String(req.params.id))!));
}));

api.post('/providers/:id/models', wrap((req, res) => {
  // manually add a model id (for endpoints without /models)
  const uid = userIdOf(req);
  const p = get('SELECT * FROM providers WHERE id=? AND user_id=?', req.params.id, uid);
  if (!p) return res.status(404).json({ error: 'Not found' });
  const { id: mid } = z.object({ id: z.string().min(1).max(200) }).parse(req.body);
  const models = parse<any[]>(p.models_json, []);
  if (!models.some((m) => m.id === mid)) models.push({ id: mid, name: mid });
  sqlRun('UPDATE providers SET models_json=? WHERE id=?', JSON.stringify(models), p.id);
  res.json(providerOut(getProvider(uid, p.id)!));
}));

api.delete('/providers/:id', wrap((req, res) => {
  sqlRun('DELETE FROM providers WHERE id=? AND user_id=?', req.params.id, userIdOf(req));
  res.json({ ok: true });
}));

// ================================================================ workflows

const GraphSchema = z.object({
  nodes: z.array(z.object({ id: z.string(), type: z.string(), position: z.object({ x: z.number(), y: z.number() }), data: z.record(z.string(), z.any()) })),
  edges: z.array(z.object({ id: z.string(), source: z.string(), target: z.string(), sourceHandle: z.string().nullish(), targetHandle: z.string().nullish() })),
});

const workflowOut = (w: Record<string, any>, withGraph = true) => {
  const graph = parse<Graph>(w.graph_json, { nodes: [], edges: [] });
  const trig = graph.nodes.find((n) => n.type === 'trigger');
  const last = get('SELECT id,status,started_at,tokens_in,tokens_out FROM runs WHERE workflow_id=? ORDER BY started_at DESC LIMIT 1', w.id);
  return {
    id: w.id,
    name: w.name,
    description: w.description,
    kind: w.kind || 'workflow',
    access: w.access === 'full' ? 'full' : 'project',
    ...(withGraph ? { graph } : {}),
    stats: { nodes: graph.nodes.length, agents: graph.nodes.filter((n) => n.type === 'agent').length },
    preview: graph.nodes.map((n) => ({ type: n.type, x: n.position.x, y: n.position.y })),
    trigger: trig ? { mode: trig.data?.mode || 'manual', schedule: trig.data?.schedule, enabled: trig.data?.enabled !== false, nextRun: ['schedule', 'event'].includes(trig.data?.mode) ? nextRunOf(w) : null, describe: ['schedule', 'event'].includes(trig.data?.mode) ? describeTrigger(trig) : null } : null,
    // Whoever has it can start runs, so people who may only look do not get it.
    webhookToken: roleAllows('member') ? w.webhook_token : '',
    lastRun: last ? { id: last.id, status: last.status, startedAt: last.started_at, tokensIn: last.tokens_in, tokensOut: last.tokens_out } : null,
    createdAt: w.created_at,
    updatedAt: w.updated_at,
  };
};

api.get('/workflows', (req, res) => res.json(all('SELECT * FROM workflows WHERE user_id=? ORDER BY updated_at DESC', userIdOf(req)).map((w) => workflowOut(w, false))));

api.get('/workflows/:id', (req, res) => {
  const w = get('SELECT * FROM workflows WHERE id=? AND user_id=?', req.params.id, userIdOf(req));
  if (!w) return res.status(404).json({ error: 'Not found' });
  res.json(workflowOut(w));
});

/** Whole-machine access is given by someone who may: in an organization, an admin (and only if the instance owner allowed the organization). */
const mayGrantFull = (uid: string) => hostExecAllowed(uid) && roleAllows('admin');

// ---- Workflow files (.neurosploit.json): export a whole workflow, import one made elsewhere
api.get('/workflows/:id/export', wrap((req, res) => {
  const file = exportWorkflow(userIdOf(req), String(req.params.id), `NeuroSploit ${currentVersion()}`);
  const slug = file.name.toLowerCase().normalize('NFKD').replace(/[^\w]+/g, '-').replace(/^-|-$/g, '').slice(0, 60) || 'workflow';
  res.setHeader('Content-Disposition', `attachment; filename="${slug}.neurosploit.json"`);
  res.type('application/json').send(JSON.stringify(file, null, 2) + '\n');
}));
/** The file sent as JSON ("file"), or fetched from a public https link ("url"; GitHub pages are read raw). */
async function workflowFileFrom(body: any): Promise<unknown> {
  if (body?.file !== undefined) return body.file;
  const raw = String(body?.url || '').trim();
  if (!raw) throw new Error('Send a file or a link');
  let url = raw.replace(/^https:\/\/github\.com\/([^/]+)\/([^/]+)\/blob\//, 'https://raw.githubusercontent.com/$1/$2/');
  url = url.replace(/^https:\/\/gist\.github\.com\/([^/]+)\/([0-9a-f]+)\/?$/, 'https://gist.githubusercontent.com/$1/$2/raw');
  if (!/^https:\/\//i.test(url)) throw new Error('Use an https:// link');
  const r = await guardedFetch(url, { signal: AbortSignal.timeout(20_000), headers: { accept: 'application/json, text/plain, */*' } });
  if (!r.ok) throw new Error(`The link answered ${r.status}`);
  const text = await r.text();
  if (text.length > 5_000_000) throw new Error('The file is too large (5 MB at most)');
  return text;
}
api.post('/workflows/import/preview', wrap(async (req, res) => {
  const uid = userIdOf(req);
  const { graph, report } = buildImport(uid, await workflowFileFrom(req.body));
  res.json({ report, graph, canFull: mayGrantFull(uid) });
}));
api.post('/workflows/import', wrap(async (req, res) => {
  const uid = userIdOf(req);
  const { workflowId, report } = saveImport(uid, await workflowFileFrom(req.body), { canFull: mayGrantFull(uid) });
  res.json({ workflow: workflowOut(get('SELECT * FROM workflows WHERE id=?', workflowId)!, true), report });
}));

api.post('/workflows', wrap((req, res) => {
  const uid = userIdOf(req);
  const b = z.object({ name: z.string().min(1).max(120), description: z.string().max(500).optional(), graph: GraphSchema.optional(), layout: z.boolean().optional() }).parse(req.body);
  let graph: Graph = (b.graph as Graph) || {
    nodes: [{ id: newId('tri_'), type: 'trigger', position: { x: 0, y: 0 }, data: { label: 'Trigger', mode: 'manual' } }],
    edges: [],
  };
  if (b.layout) graph = layoutGraph(graph);
  const wid = newId('wf_');
  sqlRun('INSERT INTO workflows (id,user_id,name,description,graph_json,webhook_token,created_at,updated_at) VALUES (?,?,?,?,?,?,?,?)', wid, uid, b.name, b.description || '', JSON.stringify(graph), crypto.randomBytes(18).toString('base64url'), now(), now());
  res.json(workflowOut(get('SELECT * FROM workflows WHERE id=?', wid)!));
}));

api.put('/workflows/:id', wrap((req, res) => {
  const uid = userIdOf(req);
  const w = get('SELECT * FROM workflows WHERE id=? AND user_id=?', req.params.id, uid);
  if (!w) return res.status(404).json({ error: 'Not found' });
  const b = z.object({ name: z.string().min(1).max(120).optional(), description: z.string().max(500).optional(), graph: GraphSchema.optional() }).parse(req.body);
  sqlRun('UPDATE workflows SET name=?, description=?, graph_json=?, updated_at=? WHERE id=?', b.name ?? w.name, b.description ?? w.description, b.graph ? JSON.stringify(b.graph) : w.graph_json, now(), w.id);
  if (b.graph) {
    // A changed schedule counts from now: no catch-up run for times that passed under the old one.
    const key = (g: Graph) => { const t = scheduleTrigger(g); return t ? JSON.stringify([t.data?.mode, t.data?.schedule, t.data?.event, t.data?.enabled]) : ''; };
    if (key(b.graph as Graph) !== key(parse<Graph>(w.graph_json, { nodes: [], edges: [] }))) sqlRun('UPDATE workflows SET last_scheduled_at=? WHERE id=?', now(), w.id);
  }
  res.json(workflowOut(get('SELECT * FROM workflows WHERE id=?', w.id)!));
}));

// ================================================================ notifications
api.get('/notifications/channels', (req, res) => res.json(publicChannels(userIdOf(req))));
api.post('/notifications/channels', wrap((req, res) => {
  const b = z.object({ kind: z.enum(['slack', 'discord', 'telegram', 'ntfy', 'webhook']), label: z.string().max(60).optional(), url: z.string().max(500).optional(), botToken: z.string().max(200).optional(), chatId: z.string().max(60).optional() }).parse(req.body);
  try {
    addChannel(userIdOf(req), b);
    res.json(publicChannels(userIdOf(req)));
  } catch (e: any) {
    res.status(400).json({ error: e.message });
  }
}));
api.patch('/notifications/channels/:cid', wrap((req, res) => {
  updateChannel(userIdOf(req), String(req.params.cid), z.object({ enabled: z.boolean().optional(), label: z.string().max(60).optional() }).parse(req.body));
  res.json(publicChannels(userIdOf(req)));
}));
api.delete('/notifications/channels/:cid', wrap((req, res) => {
  removeChannel(userIdOf(req), String(req.params.cid));
  res.json(publicChannels(userIdOf(req)));
}));
api.post('/notifications/channels/:cid/test', wrap(async (req, res) => {
  const errors = await notifyUser(userIdOf(req), { title: 'NeuroSploit test notification', status: 'completed', text: 'Scheduled runs will report here.' }, String(req.params.cid));
  if (errors.length) return res.status(400).json({ error: errors[0].error });
  res.json({ ok: true });
}));

// ================================================================ schedules

const ScheduleSchema = z.object({
  every: z.enum(['once', 'interval', 'hourly', 'daily', 'weekdays', 'weekly', 'monthly']),
  time: z.string().regex(/^\d{1,2}:\d{2}$/).optional(),
  days: z.array(z.enum(['Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat', 'Sun'])).max(7).optional(),
  day: z.string().optional(),
  minutes: z.number().int().min(1).max(10080).optional(),
  at: z.string().max(40).optional(),
  dayOfMonth: z.number().int().min(1).max(31).optional(),
});

const scheduleOut = (w: Record<string, any>) => {
  const graph = parse<Graph>(w.graph_json, { nodes: [], edges: [] });
  const trig = scheduleTrigger(graph)!;
  const last = get(`SELECT id,status,started_at,finished_at,trigger FROM runs WHERE workflow_id=? ORDER BY started_at DESC LIMIT 1`, w.id);
  const count = get(`SELECT COUNT(*) AS n FROM runs WHERE workflow_id=? AND trigger IN ('schedule','event')`, w.id)?.n || 0;
  const session = get('SELECT id, title FROM sessions WHERE workflow_id=? AND user_id=? ORDER BY updated_at DESC LIMIT 1', w.id, w.user_id);
  return {
    workflowId: w.id,
    name: w.name,
    description: w.description,
    schedule: trig.data?.schedule || { every: 'daily', time: '09:00' },
    enabled: trig.data?.enabled !== false,
    input: trig.data?.input || '',
    notify: trig.data?.notify || 'changes',
    kind: trig.data?.mode === 'event' ? 'event' : 'schedule',
    event: trig.data?.event || null,
    error: trig.data?.mode === 'event' ? eventError(w.id) : null,
    pending: trig.data?.mode === 'event' ? eventPending(w.id) : 0,
    describe: describeTrigger(trig),
    nextRun: nextRunOf(w),
    lastRun: last ? { id: last.id, status: last.status, startedAt: last.started_at, finishedAt: last.finished_at, trigger: last.trigger } : null,
    scheduledRuns: count,
    agents: graph.nodes.filter((n) => n.type === 'agent').length,
    session: session ? { id: session.id, title: session.title } : null,
  };
};

api.get('/schedules', (req, res) => {
  const rows = all('SELECT * FROM workflows WHERE user_id=? ORDER BY updated_at DESC', userIdOf(req)).filter((w) => scheduleTrigger(parse<Graph>(w.graph_json, { nodes: [], edges: [] })));
  res.json(rows.map(scheduleOut).sort((a, b) => (a.nextRun ?? Infinity) - (b.nextRun ?? Infinity)));
});

/** One schedule with every run it made: the history page (newest first; outputs load per run). */
api.get('/schedules/:id', (req, res) => {
  const uid = userIdOf(req);
  const w = get('SELECT * FROM workflows WHERE id=? AND user_id=?', req.params.id, uid);
  if (!w || !scheduleTrigger(parse<Graph>(w.graph_json, { nodes: [], edges: [] }))) return res.status(404).json({ error: 'Not found' });
  const runs = all('SELECT id, status, trigger, started_at, finished_at, tokens_in, tokens_out, error FROM runs WHERE workflow_id=? AND user_id=? ORDER BY started_at DESC LIMIT 1000', w.id, uid).map((r) => ({
    id: r.id, status: getLiveRun(r.id)?.state.status || r.status, trigger: r.trigger, startedAt: r.started_at, finishedAt: r.finished_at,
    tokensIn: getLiveRun(r.id)?.state.usage.input ?? r.tokens_in, tokensOut: getLiveRun(r.id)?.state.usage.output ?? r.tokens_out, error: r.error,
  }));
  res.json({ ...scheduleOut(w), access: w.access === 'full' ? 'full' : 'project', mode: w.mode === 'auto' ? 'auto' : 'manual', canFull: hostExecAllowed(uid), runs });
});

/** /mode for a workflow (the schedule page): approval steps of its runs approve themselves. */
api.put('/workflows/:id/mode', wrap((req, res) => {
  const uid = userIdOf(req);
  const mode = z.object({ mode: z.enum(['auto', 'manual']) }).parse(req.body).mode;
  const w = get('SELECT id FROM workflows WHERE id=? AND user_id=?', req.params.id, uid);
  if (!w) return res.status(404).json({ error: 'Not found' });
  sqlRun('UPDATE workflows SET mode=? WHERE id=?', mode, w.id);
  // Its chat follows (a chat's own setting wins for its runs).
  sqlRun('UPDATE sessions SET mode=? WHERE workflow_id=? AND user_id=?', mode, w.id, uid);
  res.json({ mode });
}));

/** Pause/resume a schedule, change when it runs or what input it starts with. */
api.patch('/schedules/:id', wrap((req, res) => {
  const uid = userIdOf(req);
  const w = get('SELECT * FROM workflows WHERE id=? AND user_id=?', req.params.id, uid);
  if (!w) return res.status(404).json({ error: 'Not found' });
  const b = z.object({ enabled: z.boolean().optional(), schedule: ScheduleSchema.optional(), event: z.any().optional(), input: z.string().max(20000).optional(), notify: z.enum(['always', 'failures', 'changes', 'never']).optional() }).parse(req.body);
  const graph = parse<Graph>(w.graph_json, { nodes: [], edges: [] });
  let trig = graph.nodes.find((n) => n.type === 'trigger');
  if (!trig) return res.status(400).json({ error: 'This workflow has no trigger' });
  const event = b.event !== undefined ? cleanEvent(b.event) : null;
  if (b.event !== undefined && !event) return res.status(400).json({ error: 'Say what to watch: a web address, a folder or a tool' });
  trig.data = { ...trig.data, mode: event ? 'event' : b.schedule ? 'schedule' : trig.data?.mode === 'event' ? 'event' : 'schedule', ...(event ? { event } : {}), ...(b.enabled !== undefined ? { enabled: b.enabled } : {}), ...(b.schedule ? { schedule: b.schedule } : {}), ...(b.input !== undefined ? { input: b.input } : {}), ...(b.notify ? { notify: b.notify } : {}) };
  sqlRun('UPDATE workflows SET graph_json=?, updated_at=?, last_scheduled_at=? WHERE id=?', JSON.stringify(graph), now(), now(), w.id);
  res.json(scheduleOut(get('SELECT * FROM workflows WHERE id=?', w.id)!));
}));

/** Remove the schedule (the workflow stays, with a manual trigger). */
api.delete('/schedules/:id', wrap((req, res) => {
  const uid = userIdOf(req);
  const w = get('SELECT * FROM workflows WHERE id=? AND user_id=?', req.params.id, uid);
  if (!w) return res.status(404).json({ error: 'Not found' });
  const graph = parse<Graph>(w.graph_json, { nodes: [], edges: [] });
  const trig = scheduleTrigger(graph);
  if (trig) trig.data = { ...trig.data, mode: 'manual' };
  sqlRun('UPDATE workflows SET graph_json=?, updated_at=? WHERE id=?', JSON.stringify(graph), now(), w.id);
  res.json({ ok: true });
}));

api.post('/schedules/:id/run', wrap((req, res) => {
  const uid = userIdOf(req);
  const w = get('SELECT * FROM workflows WHERE id=? AND user_id=?', req.params.id, uid);
  if (!w) return res.status(404).json({ error: 'Not found' });
  res.json({ runId: fireWorkflow(w, 'manual') });
}));

api.post('/workflows/:id/duplicate', wrap((req, res) => {
  const uid = userIdOf(req);
  const w = get('SELECT * FROM workflows WHERE id=? AND user_id=?', req.params.id, uid);
  if (!w) return res.status(404).json({ error: 'Not found' });
  const wid = newId('wf_');
  sqlRun('INSERT INTO workflows (id,user_id,name,description,graph_json,webhook_token,created_at,updated_at) VALUES (?,?,?,?,?,?,?,?)', wid, uid, `${w.name} (copy)`, w.description, w.graph_json, crypto.randomBytes(18).toString('base64url'), now(), now());
  res.json(workflowOut(get('SELECT * FROM workflows WHERE id=?', wid)!));
}));

api.delete('/workflows/:id', wrap((req, res) => {
  sqlRun('DELETE FROM workflows WHERE id=? AND user_id=?', req.params.id, userIdOf(req));
  sqlRun("DELETE FROM lessons WHERE scope='workflow' AND scope_id=? AND user_id=?", req.params.id, userIdOf(req));
  res.json({ ok: true });
}));

api.post('/workflows/:id/run', wrap((req, res) => {
  const uid = userIdOf(req);
  const w = get('SELECT * FROM workflows WHERE id=? AND user_id=?', req.params.id, uid);
  if (!w) return res.status(404).json({ error: 'Not found' });
  const b = z.object({ input: z.string().max(200000).optional(), graph: GraphSchema.optional() }).parse(req.body ?? {});
  const graph = (b.graph as Graph) || parse<Graph>(w.graph_json, { nodes: [], edges: [] });
  if (!graph.nodes.length) return res.status(400).json({ error: 'Workflow is empty' });
  const trig = graph.nodes.find((n) => n.type === 'trigger');
  const runId = startRun({ userId: uid, graph, workflowId: w.id, workflowName: w.name, input: b.input ?? trig?.data?.input ?? '', trigger: 'manual' });
  res.json({ runId });
}));

// ================================================================ runs

/** A finished run's state, with the cost worked out for steps saved without one. */
const savedState = (userId: string, json: string) => backfillCost(parse<any>(json, {}), runLimits(userId).prices);
const runOut = (r: Record<string, any>, full = false) => ({
  id: r.id,
  workflowId: r.workflow_id,
  sessionId: r.session_id,
  workflowName: r.workflow_name,
  trigger: r.trigger,
  status: getLiveRun(r.id)?.state.status || r.status,
  input: full ? r.input : String(r.input || '').slice(0, 200),
  tokensIn: getLiveRun(r.id)?.state.usage.input ?? r.tokens_in,
  tokensOut: getLiveRun(r.id)?.state.usage.output ?? r.tokens_out,
  error: r.error,
  // The one number behind a paused run: when its usage limit lifts. The page counts down to it, so it
  // travels as a number and not only inside the sentence in `error`.
  retryAt: parse<any>(r.options_json, {}).retryAt || undefined,
  startedAt: r.started_at,
  finishedAt: r.finished_at,
  startedBy: r.started_by || null,
  ...(full ? { graph: parse(r.graph_json, { nodes: [], edges: [] }), state: getLiveRun(r.id)?.state || savedState(r.user_id, r.state_json) } : {}),
});

api.get('/runs', (req, res) => {
  const uid = userIdOf(req);
  const wf = req.query.workflowId ? String(req.query.workflowId) : null;
  const rows = wf
    ? all('SELECT * FROM runs WHERE user_id=? AND workflow_id=? ORDER BY started_at DESC LIMIT 200', uid, wf)
    : all('SELECT * FROM runs WHERE user_id=? ORDER BY started_at DESC LIMIT 200', uid);
  res.json(rows.map((r) => runOut(r)));
});

api.get('/runs/:id', (req, res) => {
  const r = get('SELECT * FROM runs WHERE id=? AND user_id=?', req.params.id, userIdOf(req));
  if (!r) return res.status(404).json({ error: 'Not found' });
  res.json(runOut(r, true));
});

/** Every step, model call and tool call of a run, with times, cost and decisions. Kept for 30 days. */
api.get('/runs/:id/trace', (req, res) => {
  if (!get('SELECT id FROM runs WHERE id=? AND user_id=?', req.params.id, userIdOf(req))) return res.status(404).json({ error: 'Not found' });
  res.json({ traceId: traceId(String(req.params.id)), spans: spansOf(String(req.params.id), userIdOf(req)) });
});

api.get('/telemetry', (req, res) => res.json(telemetryOf(userIdOf(req))));
api.put('/telemetry', wrap(async (req, res) => {
  const b = z.object({
    enabled: z.boolean().optional(), url: z.string().max(500).optional(), service: z.string().max(80).optional(), content: z.boolean().optional(),
    headers: z.record(z.string().regex(/^[\w-]{1,80}$/, 'Header names use letters, digits and dashes'), z.string().max(4000).regex(/^[^\r\n]*$/)).optional(),
  }).parse(req.body);
  try {
    saveTelemetry(userIdOf(req), b);
  } catch (e: any) {
    return res.status(400).json({ error: e.message });
  }
  res.json(telemetryOf(userIdOf(req)));
}));
api.post('/telemetry/test', wrap(async (req, res) => {
  try {
    res.json({ ok: true, url: await testTelemetry(userIdOf(req)) });
  } catch (e: any) {
    res.json({ ok: false, error: e.message });
  }
}));

/** NDJSON stream: a snapshot, then live events until the run ends. */
api.get('/runs/:id/stream', (req, res) => {
  const r = get('SELECT * FROM runs WHERE id=? AND user_id=?', req.params.id, userIdOf(req));
  if (!r) return res.status(404).json({ error: 'Not found' });
  res.setHeader('Content-Type', 'application/x-ndjson');
  res.setHeader('Cache-Control', 'no-cache, no-transform');
  res.setHeader('X-Accel-Buffering', 'no');
  res.flushHeaders();
  const write = (o: unknown) => res.write(JSON.stringify(o) + '\n');
  const FINAL = ['completed', 'failed', 'cancelled'];
  let unsub = () => {};
  let closed = false;
  let wait: NodeJS.Timeout | undefined;
  const ping = setInterval(() => write({ type: 'ping' }), 15000);
  const finish = () => {
    closed = true;
    clearInterval(ping);
    clearInterval(wait);
    unsub();
    res.end();
  };
  const attach = (): boolean => {
    const lr = getLiveRun(r.id);
    if (lr) {
      write({ type: 'snapshot', state: lr.state, graph: lr.graph || parse(r.graph_json, {}) });
      if (FINAL.includes(lr.state.status)) return finish(), true;
      unsub = subscribe(r.id, (e: RunEvent) => {
        write(e);
        if (e.type === 'run:done') finish();
      });
      return true;
    }
    const row = get('SELECT status, state_json, graph_json FROM runs WHERE id=?', r.id);
    if (!row || FINAL.includes(row.status)) {
      write({ type: 'snapshot', state: savedState(r.user_id, row?.state_json || r.state_json), graph: parse(row?.graph_json || r.graph_json, {}) });
      return finish(), true;
    }
    return false;
  };
  // Not live yet but not finished either (the server just restarted and is about to resume it): show the
  // saved state and wait for the run to come back instead of closing (the page would think it is stuck).
  if (!attach()) {
    write({ type: 'snapshot', state: savedState(r.user_id, r.state_json), graph: parse(r.graph_json, {}) });
    wait = setInterval(() => {
      if (!closed && attach()) clearInterval(wait);
    }, 2000);
  }
  req.on('close', () => {
    closed = true;
    clearInterval(ping);
    clearInterval(wait);
    unsub();
  });
});

api.post('/runs/:id/approve', wrap((req, res) => {
  if (!get('SELECT 1 AS ok FROM runs WHERE id=? AND user_id=?', req.params.id, userIdOf(req))) return res.status(404).json({ error: 'Not found' });
  const b = z.object({ nodeId: z.string(), approved: z.boolean(), reply: z.string().max(4000).optional() }).parse(req.body);
  res.json({ ok: decideApproval(String(req.params.id), b.nodeId, b.approved, b.reply) });
}));

/** Change the model of a step that hasn't started yet (also while the run is going), optionally in the saved workflow too. */
api.patch('/runs/:id/nodes/:nodeId', wrap((req, res) => {
  const b = z.object({ providerId: z.string().max(80).optional(), model: z.string().max(200).optional(), saveToWorkflow: z.boolean().optional() }).parse(req.body);
  try {
    res.json(setRunNodeModel(String(req.params.id), userIdOf(req), String(req.params.nodeId), { providerId: b.providerId, model: b.model }, b.saveToWorkflow));
  } catch (e: any) {
    res.status(/not found/i.test(e.message) ? 404 : 400).json({ error: e.message });
  }
}));

/** Deep work: finish after the current round. */
api.post('/runs/:id/nodes/:nodeId/finish', wrap((req, res) => {
  try {
    finishDeep(String(req.params.id), userIdOf(req), String(req.params.nodeId));
    res.json({ ok: true });
  } catch (e: any) {
    res.status(400).json({ error: e.message });
  }
}));

/** Redo the given steps (and everything after them) of a finished or stopped run, keeping the other steps. */
api.post('/runs/:id/rerun', wrap((req, res) => {
  const b = z.object({ nodeIds: z.array(z.string().max(80)).min(1).max(200), guidance: z.string().max(2000).optional() }).parse(req.body);
  try {
    res.json({ ok: true, nodes: rerunSteps(String(req.params.id), userIdOf(req), b.nodeIds, b.guidance) });
  } catch (e: any) {
    res.status(/not found/i.test(e.message) ? 404 : 400).json({ error: e.message });
  }
}));

/** Continue a failed or stopped run: finished steps are kept, interrupted ones continue from their checkpoint. */
api.post('/runs/:id/resume', wrap((req, res) => {
  try {
    resumeRunById(String(req.params.id), userIdOf(req));
    res.json({ ok: true });
  } catch (e: any) {
    res.status(/not found/i.test(e.message) ? 404 : 400).json({ error: e.message });
  }
}));

api.post('/runs/:id/cancel', wrap((req, res) => {
  if (!get('SELECT 1 AS ok FROM runs WHERE id=? AND user_id=?', req.params.id, userIdOf(req))) return res.status(404).json({ error: 'Not found' });
  res.json({ ok: cancelRun(String(req.params.id)) });
}));

api.delete('/runs/:id', wrap((req, res) => {
  sqlRun("DELETE FROM runs WHERE id=? AND user_id=? AND status NOT IN ('running','waiting')", req.params.id, userIdOf(req));
  res.json({ ok: true });
}));

/** Serve a run's HTML artifact standalone (open in new tab). */
// ---- source files: extracted from agent output, editable by the user (edits are stored per run)
const savedFiles = (runId: string) => all('SELECT path, content, deleted, updated_at FROM run_files WHERE run_id=?', runId).map((f) => ({ path: f.path, content: f.content, deleted: !!f.deleted, updatedAt: f.updated_at }));
const FilePath = z.string().trim().min(1).max(300).refine((p) => !p.split('/').some((seg) => seg === '..' || seg === ''), 'Invalid path');

// Manual checks use the same queue, limits, sandbox and stream as chat checks.
// A detached run cannot publish changes without an explicit file-level review.
api.post('/checks', wrap(async (req, res) => {
  const uid = userIdOf(req);
  const b = z.object({ source: z.enum(['run', 'project']), id: z.string(), repair: z.boolean().default(false) }).parse(req.body);
  const source = b.source === 'run'
    ? get('SELECT r.id, r.status, s.project_id FROM runs r LEFT JOIN sessions s ON s.id=r.session_id WHERE r.id=? AND r.user_id=?', b.id, uid)
    : get('SELECT id, id AS project_id FROM projects WHERE id=? AND user_id=?', b.id, uid);
  if (!source) return res.status(404).json({ error: 'Not found' });
  if (['running', 'waiting'].includes(source.status)) return res.status(409).json({ error: 'Wait for this run to finish.' });
  const files = b.source === 'project' ? workspaceFiles(b.id) : projectFiles(b.id);
  if (!projectChecks(new Map(files.map(f => [f.path, f.content]))).length)
    return res.status(400).json({ error: 'No supported checks found in this snapshot.' });
  if (!(await dockerStatus()).ok) return res.status(409).json({ error: 'Docker is unavailable.' });
  const runId = startRun({
    userId: uid, trigger: 'manual', workflowName: b.repair ? 'Check and repair' : 'Project checks',
    graph: { nodes: [{ id: 'start', type: 'trigger', position: { x: 0, y: 0 }, data: { label: 'Saved files' } }], edges: [] },
    base: { runId: b.id, files }, input: 'Validate the saved files. Keep existing behaviour and tests.',
    verify: true, manualCheck: { repair: b.repair, projectId: source.project_id },
  });
  res.json({ runId });
}));

function reviewSource(id: string, uid: string) {
  const r = get('SELECT r.status, r.options_json, s.project_id FROM runs r LEFT JOIN sessions s ON s.id=r.session_id WHERE r.id=? AND r.user_id=?', id, uid);
  if (!r || ['running', 'waiting'].includes(r.status)) return;
  const manual = parse<any>(r.options_json, {}).manualCheck;
  const projectId = manual?.repair ? manual.projectId : r.status !== 'completed' ? r.project_id : null;
  return projectId && get('SELECT id, name FROM projects WHERE id=? AND user_id=?', projectId, uid);
}

api.get('/runs/:id/review', (req, res) => {
  res.json(reviewSource(String(req.params.id), userIdOf(req)) || null);
});

api.post('/runs/:id/recover', wrap((req, res) => {
  const id = String(req.params.id);
  const p = reviewSource(id, userIdOf(req));
  if (!p) return res.status(404).json({ error: 'No project for this snapshot' });
  const b = z.object({ path: FilePath, content: z.string().max(2_000_000), projectId: z.string() }).parse(req.body);
  const before = baseFilesOf(id).find(f => f.path === b.path)?.content ?? null;
  const current = get('SELECT content FROM project_files WHERE project_id=? AND path=?', p.id, b.path)?.content ?? null;
  const after = projectFiles(id).find(f => f.path === b.path)?.content;
  if (p.id !== b.projectId || current !== before || after !== b.content || after === before)
    return res.status(409).json({ error: 'File or project changed. Review the current versions first.' });
  applyWorkspaceChange(p.id, { source: 'edit', summary: 'Recovered ' + b.path, runId: id, files: [{ path: b.path, after }] });
  res.json({ ok: true });
}));

api.get('/runs/:id/files', (req, res) => {
  if (!get('SELECT 1 AS ok FROM runs WHERE id=? AND user_id=?', req.params.id, userIdOf(req))) return res.status(404).json({ error: 'Not found' });
  const id = String(req.params.id);
  res.json([...baseFilesOf(id).map((f) => ({ ...f, base: true })), ...savedFiles(id)]);
});
api.put('/runs/:id/files', wrap((req, res) => {
  if (!get('SELECT 1 AS ok FROM runs WHERE id=? AND user_id=?', req.params.id, userIdOf(req))) return res.status(404).json({ error: 'Not found' });
  const b = z.object({ path: FilePath, content: z.string().max(2_000_000), deleted: z.boolean().optional() }).parse(req.body);
  const path = b.path.replace(/^\.?\//, '');
  sqlRun('INSERT INTO run_files (run_id,path,content,deleted,updated_at) VALUES (?,?,?,?,?) ON CONFLICT(run_id,path) DO UPDATE SET content=excluded.content, deleted=excluded.deleted, updated_at=excluded.updated_at', req.params.id, path, b.content, b.deleted ? 1 : 0, now());
  commitEdit(String(req.params.id), path, b.deleted ? null : b.content);
  res.json(savedFiles(String(req.params.id)));
}));
api.delete('/runs/:id/files', wrap((req, res) => {
  // Revert: forget the user's edit (the agent's version shows again).
  if (!get('SELECT 1 AS ok FROM runs WHERE id=? AND user_id=?', req.params.id, userIdOf(req))) return res.status(404).json({ error: 'Not found' });
  const path = String(req.query.path || '');
  sqlRun('DELETE FROM run_files WHERE run_id=? AND path=?', req.params.id, path);
  commitEdit(String(req.params.id), path, projectFiles(String(req.params.id)).find((f) => f.path === path)?.content ?? null);
  res.json(savedFiles(String(req.params.id)));
}));

api.get('/runs/:id/artifact', (req, res) => {
  const r = get('SELECT * FROM runs WHERE id=? AND user_id=?', req.params.id, userIdOf(req));
  if (!r) return res.status(404).end();
  const st: any = getLiveRun(r.id)?.state || parse(r.state_json, {});
  let html = req.query.node ? st.nodes?.[String(req.query.node)]?.html : st.html;
  if (!req.query.node && (r.base_run_id || savedFiles(r.id).length)) html = bundleHtml(projectFiles(r.id)) || html;
  if (!html) return res.status(404).send('No artifact');
  res.setHeader('Content-Security-Policy', 'sandbox allow-scripts allow-forms allow-modals allow-popups');
  res.type('html').send(html);
});

// ================================================================ chat sessions

const sessionOut = (s: Record<string, any>) => ({
  id: s.id,
  title: s.title,
  workflowId: s.workflow_id,
  tokensIn: s.tokens_in,
  tokensOut: s.tokens_out,
  createdAt: s.created_at,
  updatedAt: s.updated_at,
  projectId: s.project_id || null,
  access: s.access === 'full' ? 'full' : 'project',
  mode: s.mode === 'auto' ? 'auto' : 'manual',
  runs: get('SELECT COUNT(*) AS c FROM runs WHERE session_id=?', s.id)!.c,
  status: sessionStatus(s.id),
});
/** What the chat is doing, for the dot in the list: planning, running, waiting for an approval, or how its last run ended. */
function sessionStatus(sid: string): 'planning' | 'running' | 'waiting' | 'completed' | 'failed' | 'paused' | 'stopped' | null {
  if (planningJobs.has(sid) || chatCommandRunning(sid)) return 'planning';
  const r = get("SELECT CASE WHEN status='failed' AND json_extract(options_json,'$.retryAt') IS NOT NULL THEN 'paused' ELSE status END AS status FROM runs WHERE session_id=? ORDER BY started_at DESC LIMIT 1", sid)?.status as string | undefined;
  if (!r) return null;
  return r === 'cancelled' ? 'stopped' : (r as any);
}

// ---- projects: folders that group chat sessions
const projectOut = (p: Record<string, any>) => ({ id: p.id, name: p.name, color: p.color, instructions: p.instructions, folder: p.folder || null, createdAt: p.created_at, updatedAt: p.updated_at });
const ProjectBody = z.object({ name: z.string().trim().min(1).max(80), color: z.string().regex(/^#[0-9a-f]{6}$/i).optional(), instructions: z.string().max(8000).optional(), folder: z.string().max(1000).nullish() });

/** Linking a folder reads and writes files on this machine: only on this computer, for accounts allowed to run programs here. */
function linkFolder(req: Request, pid: string, raw: string) {
  if (!isLocalRequest(req) || !hostExecAllowed(userIdOf(req))) throw Object.assign(new Error('Linking a folder works only on the computer NeuroSploit runs on, with Host access on (Settings → Code Execution).'), { status: 403 });
  const folder = checkFolder(raw);
  const other = get('SELECT name FROM projects WHERE folder=? AND id<>? AND user_id=?', folder, pid, userIdOf(req));
  if (other) throw Object.assign(new Error(`That folder is already linked to the project "${other.name}"`), { status: 400 });
  sqlRun('UPDATE projects SET folder=? WHERE id=?', folder, pid);
  const { scan } = folderDiff(pid, folder);
  const changes = syncFromFolder(pid, true) || [];
  return { imported: changes.length, skipped: scan.skipped.slice(0, 50), truncated: scan.truncated };
}

api.get('/projects', (req, res) => res.json(all('SELECT * FROM projects WHERE user_id=? ORDER BY name COLLATE NOCASE', userIdOf(req)).map(projectOut)));
api.post('/projects', wrap((req, res) => {
  const b = ProjectBody.parse(req.body);
  const pid = newId('prj_');
  sqlRun('INSERT INTO projects (id,user_id,name,color,instructions,created_at,updated_at) VALUES (?,?,?,?,?,?,?)', pid, userIdOf(req), b.name, b.color || '#45b4ff', b.instructions || '', now(), now());
  let imported: ReturnType<typeof linkFolder> | null = null;
  if (b.folder?.trim()) {
    try {
      imported = linkFolder(req, pid, b.folder);
    } catch (e: any) {
      sqlRun('DELETE FROM projects WHERE id=?', pid);
      return res.status(e.status || 400).json({ error: e.message });
    }
  }
  res.json({ ...projectOut(get('SELECT * FROM projects WHERE id=?', pid)!), imported });
}));
api.patch('/projects/:id', wrap((req, res) => {
  const uid = userIdOf(req);
  const p = get('SELECT * FROM projects WHERE id=? AND user_id=?', req.params.id, uid);
  if (!p) return res.status(404).json({ error: 'Not found' });
  const b = ProjectBody.partial().parse(req.body);
  sqlRun('UPDATE projects SET name=?, color=?, instructions=?, updated_at=? WHERE id=?', b.name ?? p.name, b.color ?? p.color, b.instructions ?? p.instructions, now(), p.id);
  let imported: ReturnType<typeof linkFolder> | null = null;
  if (b.folder === null || b.folder === '') sqlRun('UPDATE projects SET folder=NULL WHERE id=?', p.id); // unlink: files stay in NeuroSploit and on disk
  else if (b.folder && b.folder !== p.folder) {
    try {
      imported = linkFolder(req, p.id, b.folder);
    } catch (e: any) {
      return res.status(e.status || 400).json({ error: e.message });
    }
  }
  res.json({ ...projectOut(get('SELECT * FROM projects WHERE id=?', p.id)!), imported });
}));
api.delete('/projects/:id', wrap((req, res) => {
  const uid = userIdOf(req);
  // Sessions are kept; they just move out of the folder.
  sqlRun('UPDATE sessions SET project_id=NULL WHERE project_id=? AND user_id=?', req.params.id, uid);
  sqlRun('DELETE FROM projects WHERE id=? AND user_id=?', req.params.id, uid);
  sqlRun("DELETE FROM lessons WHERE scope='project' AND scope_id=? AND user_id=?", req.params.id, userIdOf(req));
  res.json({ ok: true });
}));
/** Pick up edits made in a linked folder outside NeuroSploit now. */
api.post('/projects/:id/sync', wrap((req, res) => {
  const p = get('SELECT * FROM projects WHERE id=? AND user_id=?', req.params.id, userIdOf(req));
  if (!p) return res.status(404).json({ error: 'Not found' });
  if (!p.folder) return res.status(400).json({ error: 'This project is not linked to a folder' });
  const changes = syncFromFolder(p.id, true) || [];
  res.json({ changed: changes.length, files: changes.map((c) => ({ path: c.path, kind: c.kind })) });
}));

/** The system's folder picker (Finder, Explorer, zenity) on the machine NeuroSploit runs on. */
api.post('/choose-folder', wrap(async (req, res) => {
  if (!isLocalRequest(req) || !hostExecAllowed(userIdOf(req))) return res.status(403).json({ error: 'Choosing a folder works only on the computer NeuroSploit runs on.' });
  const { execFile } = await import('node:child_process');
  const run = (cmd: string, args: string[]) => new Promise<string>((resolve, reject) => execFile(cmd, args, { timeout: 300_000 }, (e, out) => (e ? reject(e) : resolve(String(out).trim()))));
  try {
    const folder = process.platform === 'darwin'
      ? await run('osascript', ['-e', 'POSIX path of (choose folder with prompt "Choose the project folder")'])
      : process.platform === 'win32'
        ? await run('powershell', ['-NoProfile', '-Command', "Add-Type -AssemblyName System.Windows.Forms; $d = New-Object System.Windows.Forms.FolderBrowserDialog; if ($d.ShowDialog() -eq 'OK') { $d.SelectedPath }"])
        : await run('zenity', ['--file-selection', '--directory', '--title=Choose the project folder']);
    res.json({ folder: folder.replace(/\/$/, '') || null });
  } catch {
    res.json({ folder: null }); // cancelled, or no picker on this system: type the path instead
  }
}));

const ownedProject = (req: any) => get('SELECT * FROM projects WHERE id=? AND user_id=?', req.params.id, userIdOf(req));

/** Everything the Project page shows except file contents. */
api.get('/projects/:id/overview', (req, res) => {
  const p = ownedProject(req);
  if (!p) return res.status(404).json({ error: 'Not found' });
  ensureWorkspace(p.id);
  const sessions = all('SELECT * FROM sessions WHERE project_id=? ORDER BY updated_at DESC', p.id).map(sessionOut);
  const changes = all('SELECT c.*, s.title AS session_title FROM project_changes c LEFT JOIN sessions s ON s.id=c.session_id WHERE c.project_id=? ORDER BY c.rowid DESC LIMIT 200', p.id).map((c) => ({
    id: c.id, source: c.source, summary: c.summary, sessionId: c.session_id, sessionTitle: c.session_title, runId: c.run_id, createdAt: c.created_at,
    files: parse<FileChange[]>(c.files_json, []).map((f) => ({ path: f.path, kind: f.kind })),
  }));
  const files = all('SELECT path, LENGTH(content) AS size, updated_at FROM project_files WHERE project_id=?', p.id);
  const runs = get('SELECT COUNT(*) AS n, COALESCE(SUM(r.tokens_in),0) AS ti, COALESCE(SUM(r.tokens_out),0) AS tout FROM runs r JOIN sessions s ON s.id=r.session_id WHERE s.project_id=?', p.id)!;
  res.json({
    project: projectOut(p), sessions, changes, notes: projectNotes(p.id),
    // Only manifests are read for detection, so this stays cheap on big projects.
    stacks: detectStacks({
      list: files.map((f) => String(f.path)),
      read: (path: string) => (/(^|\/)(package\.json|Cargo\.toml|CMakeLists\.txt|go\.mod|pyproject\.toml|requirements\.txt|pom\.xml|build\.gradle(\.kts)?|.*\.(cs|fs)proj|composer\.json|Gemfile|Package\.swift|pubspec\.yaml|mix\.exs|deno\.jsonc?|Makefile|meson\.build|manage\.py|main\.py|app\.py|.*\.go)$/.test(path)
        ? get('SELECT content FROM project_files WHERE project_id=? AND path=?', p.id, path)?.content
        : ''),
    }).map((s) => ({ id: s.id, label: s.label, dir: s.dir, build: s.build, test: s.test, run: s.run?.command })),
    stats: { files: files.length, bytes: files.reduce((n, f) => n + f.size, 0), runs: runs.n, tokensIn: runs.ti, tokensOut: runs.tout },
  });
});
api.get('/projects/:id/paths', (req, res) => {
  const p = ownedProject(req);
  if (!p) return res.status(404).json({ error: 'Not found' });
  ensureWorkspace(p.id);
  res.json(all('SELECT path FROM project_files WHERE project_id=? ORDER BY path', p.id).map(f => f.path));
});
api.get('/sessions/:id/paths', (req, res) => {
  const s = get('SELECT id FROM sessions WHERE id=? AND user_id=?', req.params.id, userIdOf(req));
  if (!s) return res.status(404).json({ error: 'Not found' });
  res.json(latestProject(s.id)?.files.map(f => f.path) || []);
});
api.get('/projects/:id/files', (req, res) => {
  const p = ownedProject(req);
  if (!p) return res.status(404).json({ error: 'Not found' });
  ensureWorkspace(p.id);
  res.json(workspaceFiles(p.id));
});
api.put('/projects/:id/files', wrap((req, res) => {
  const p = ownedProject(req);
  if (!p) return res.status(404).json({ error: 'Not found' });
  const b = z.object({ path: FilePath, content: z.string().max(2_000_000), deleted: z.boolean().optional() }).parse(req.body);
  applyWorkspaceChange(p.id, { source: 'edit', summary: b.deleted ? `Deleted ${b.path}` : `Edited ${b.path}`, files: [{ path: b.path, after: b.deleted ? null : b.content }] });
  res.json(workspaceFiles(p.id));
}));
api.post('/projects/:id/changes/:cid/restore', wrap((req, res) => {
  const p = ownedProject(req);
  const preview = p && restorePreview(p.id, String(req.params.cid));
  if (!preview) return res.status(404).json({ error: 'Not found' });
  if (preview.head !== req.body?.head) return res.status(409).json({ error: 'Project changed. Preview the differences again.' });
  const applied = applyWorkspaceChange(p.id, { source: 'edit', summary: 'Restored version after ' + preview.summary, files: preview.files });
  res.json({ reverted: applied.length });
}));
api.get('/projects/:id/changes/:cid', (req, res) => {
  const p = ownedProject(req);
  const c = p && get('SELECT * FROM project_changes WHERE id=? AND project_id=?', req.params.cid, p.id);
  if (!c) return res.status(404).json({ error: 'Not found' });
  if (req.query.restore === '1') return res.json(restorePreview(c.project_id, c.id));
  res.json({ id: c.id, summary: c.summary, createdAt: c.created_at, files: parse<FileChange[]>(c.files_json, []) });
});
/** Undo one change: put back each file as it was before it unless a later edit would be lost. */
api.post('/projects/:id/changes/:cid/revert', wrap((req, res) => {
  const p = ownedProject(req);
  const c = p && get('SELECT * FROM project_changes WHERE id=? AND project_id=?', req.params.cid, p.id);
  if (!c) return res.status(404).json({ error: 'Not found' });
  const changes = parse<FileChange[]>(c.files_json, []);
  const selected = req.body?.path === undefined ? changes : changes.filter(f => f.path === req.body.path);
  if (!selected.length) return res.status(404).json({ error: 'No such file in this change' });
  const current = new Map(workspaceFiles(p.id).map(f => [f.path, f.content]));
  const conflict = selected.find(f => (current.get(f.path) ?? null) !== f.after && (current.get(f.path) ?? null) !== f.before);
  if (conflict) return res.status(409).json({ error: `Cannot revert: ${conflict.path} has newer edits.` });
  const files = selected.map(f => ({ path: f.path, after: f.before }));
  const applied = applyWorkspaceChange(p.id, { source: 'edit', summary: `Reverted: ${c.summary}`, files });
  res.json({ reverted: applied.length });
}));
api.get('/projects/:id/download', wrap(async (req, res) => {
  const p = ownedProject(req);
  if (!p) return res.status(404).json({ error: 'Not found' });
  const { default: JSZip } = await import('jszip');
  const zip = new JSZip();
  for (const f of workspaceFiles(p.id)) zip.file(f.path, f.content);
  const buf = await zip.generateAsync({ type: 'nodebuffer', compression: 'DEFLATE' });
  res.setHeader('Content-Disposition', `attachment; filename="${String(p.name).replace(/[^\w.-]+/g, '-').toLowerCase() || 'project'}.zip"`);
  res.type('application/zip').send(buf);
}));
// ---- git: the project's repository, remote and import
api.get('/projects/:id/git', wrap(async (req, res) => {
  const p = ownedProject(req);
  if (!p) return res.status(404).json({ error: 'Not found' });
  await ensureProjectRepo(p.id);
  res.json({ ...publicGitSettings(p.id), commits: await projectLog(p.id) });
}));
api.put('/projects/:id/git', wrap((req, res) => {
  const p = ownedProject(req);
  if (!p) return res.status(404).json({ error: 'Not found' });
  const b = z.object({ remoteUrl: z.string().max(500).optional(), branch: z.string().regex(/^[\w./-]{1,100}$/).optional(), autoPush: z.boolean().optional(), token: z.string().max(500).nullable().optional() }).parse(req.body);
  res.json(updateGitSettings(p.id, b));
}));
api.post('/projects/:id/git/push', wrap(async (req, res) => {
  const p = ownedProject(req);
  if (!p) return res.status(404).json({ error: 'Not found' });
  try {
    res.json(await pushProject(p.id));
  } catch (e: any) {
    res.status(400).json({ error: e.message });
  }
}));
/** Bring an existing repository into the project (its files become the project's code). */
api.post('/projects/:id/git/import', wrap(async (req, res) => {
  const p = ownedProject(req);
  if (!p) return res.status(404).json({ error: 'Not found' });
  const b = z.object({ url: z.string().min(8).max(500), branch: z.string().max(100).optional(), token: z.string().max(500).optional() }).parse(req.body);
  try {
    const { files, skipped } = await readRemoteRepo(b.url, { branch: b.branch || undefined, token: b.token || undefined });
    const changes = applyWorkspaceChange(p.id, { source: 'import', summary: `Imported ${b.url.replace(/^https:\/\//, '').replace(/\.git$/, '')}${b.branch ? `@${b.branch}` : ''}`, files: files.map((f) => ({ path: f.path, after: f.content })) });
    // The repository it came from is where its changes go back to, unless another one was set.
    if (!publicGitSettings(p.id).remoteUrl) updateGitSettings(p.id, { remoteUrl: b.url, ...(b.branch ? { branch: b.branch } : {}) });
    res.json({ imported: files.length, changed: changes.length, skipped });
  } catch (e: any) {
    res.status(400).json({ error: String(e.message).slice(0, 500) });
  }
}));

// ---- pull requests on GitHub (only from the app: no agent and no API key reaches these)
const pullRoute = (work: (projectId: string, req: Request, number: number) => Promise<unknown>) => wrap(async (req, res) => {
  const p = ownedProject(req);
  const number = Number(req.params.number || 1);
  if (!p || !Number.isInteger(number) || number < 1) return res.status(404).json({ error: 'Not found' });
  try {
    res.json(await work(p.id, req, number));
  } catch (e: any) {
    if (e instanceof z.ZodError) throw e;
    res.status(400).json({ error: String(e.message).slice(0, 600) });
  }
});
const BranchName = z.string().regex(/^(?![-/.])(?!.*(\.\.|\/\/|\.lock$|[/.]$))[\w./-]{1,100}$/, 'Use letters, numbers, - _ / . in the branch name');
const PullTargetBody = z.object({ base: BranchName.optional(), keepMine: z.boolean().optional(), number: z.number().int().positive().optional() });
api.get('/projects/:id/pulls', pullRoute((id) => listPulls(id)));
api.post('/projects/:id/pulls/preview', pullRoute((id, req) => previewPull(id, PullTargetBody.parse(req.body))));
api.post('/projects/:id/pulls', pullRoute((id, req) => openPull(id, PullTargetBody.extend({ title: z.string().trim().min(1).max(200), body: z.string().max(60_000), branch: BranchName, draft: z.boolean().optional(), tree: z.string().regex(/^[0-9a-f]{40,64}$/) }).parse(req.body))));
api.get('/projects/:id/pulls/:number', pullRoute((id, _req, n) => readPull(id, n)));
api.post('/projects/:id/pulls/:number/review', pullRoute(async (id, req, n) => startReview(id, userIdOf(req), n)));
api.post('/projects/:id/pulls/:number/review/post', pullRoute((id, req, n) => {
  const b = z.object({ reviewId: z.string().max(60), findings: z.array(z.number().int().min(0)).max(60).optional() }).parse(req.body);
  return postReview(id, n, b.reviewId, b.findings);
}));
api.post('/projects/:id/pulls/:number/merge', pullRoute((id, req, n) => mergePull(id, n, z.object({ sha: z.string().regex(/^[0-9a-f]{40,64}$/), method: z.enum(['merge', 'squash', 'rebase']) }).parse(req.body))));
api.post('/projects/:id/pulls/:number/close', pullRoute((id, _req, n) => closePull(id, n)));

const NoteBody = z.object({ title: z.string().trim().min(1).max(120), content: z.string().trim().min(1).max(8000) });
api.post('/projects/:id/notes', wrap((req, res) => {
  const p = ownedProject(req);
  if (!p) return res.status(404).json({ error: 'Not found' });
  const b = NoteBody.parse(req.body);
  sqlRun('INSERT INTO project_notes (id,project_id,session_id,run_id,title,content,kind,created_at,updated_at) VALUES (?,?,?,?,?,?,?,?,?)', newId('pnt_'), p.id, null, null, b.title, b.content, 'user', now(), now());
  res.json(projectNotes(p.id));
}));
api.patch('/projects/:id/notes/:nid', wrap((req, res) => {
  const p = ownedProject(req);
  if (!p) return res.status(404).json({ error: 'Not found' });
  const b = NoteBody.partial().extend({ pinned: z.boolean().optional(), archived: z.boolean().optional() }).parse(req.body);
  const n = get('SELECT * FROM project_notes WHERE id=? AND project_id=?', req.params.nid, p.id);
  if (!n) return res.status(404).json({ error: 'Not found' });
  sqlRun(
    'UPDATE project_notes SET title=?, content=?, pinned=?, archived=?, updated_at=? WHERE id=?',
    b.title ?? n.title, b.content ?? n.content, b.pinned === undefined ? n.pinned : b.pinned ? 1 : 0, b.archived === undefined ? n.archived : b.archived ? 1 : 0, now(), n.id,
  );
  res.json(projectNotes(p.id));
}));
api.post('/projects/:id/memory/consolidate', wrap(async (req, res) => {
  const p = ownedProject(req);
  if (!p) return res.status(404).json({ error: 'Not found' });
  try {
    const r = await consolidateMemory(p.id, userIdOf(req));
    res.json({ archived: r.archived, notes: projectNotes(p.id) });
  } catch (e: any) {
    res.status(400).json({ error: String(e.message).slice(0, 300) });
  }
}));
api.delete('/projects/:id/notes/:nid', wrap((req, res) => {
  const p = ownedProject(req);
  if (!p) return res.status(404).json({ error: 'Not found' });
  sqlRun('DELETE FROM project_notes WHERE id=? AND project_id=?', req.params.nid, p.id);
  res.json(projectNotes(p.id));
}));

const ownProject = (uid: string, pid: unknown) => (typeof pid === 'string' && pid && get('SELECT 1 AS ok FROM projects WHERE id=? AND user_id=?', pid, uid) ? pid : null);

api.get('/sessions', (req, res) => res.json(all('SELECT * FROM sessions WHERE user_id=? ORDER BY updated_at DESC LIMIT 300', userIdOf(req)).map(sessionOut)));

api.post('/sessions', wrap((req, res) => {
  const uid = userIdOf(req);
  const sid = newId('ses_');
  const access = req.body?.access === 'full' && mayGrantFull(uid) ? 'full' : 'project';
  const mode = req.body?.mode === 'auto' ? 'auto' : 'manual';
  sqlRun('INSERT INTO sessions (id,user_id,title,project_id,access,mode,created_at,updated_at) VALUES (?,?,?,?,?,?,?,?)', sid, uid, String(req.body?.title || 'New session').slice(0, 120), ownProject(uid, req.body?.projectId), access, mode, now(), now());
  res.json(sessionOut(get('SELECT * FROM sessions WHERE id=?', sid)!));
}));

// ---- /permissions: how far a chat's (and its workflow's) agents may reach on this machine
/** What agents did outside NeuroSploit: sent, changed, paid, deleted — and what was declined or blocked. */
api.get('/actions', (req, res) => res.json(listActions(userIdOf(req), { runId: req.query.run ? String(req.query.run) : undefined, kind: req.query.kind ? String(req.query.kind) : undefined, before: Number(req.query.before) || undefined })));
/** Rewrite a selected part of a result. Only proposes: the person accepts it, and then it is saved. */
api.post('/revise', wrap(async (req, res) => {
  const uid = userIdOf(req);
  const b = z.object({ name: z.string().max(400).default('text'), content: z.string().max(3_000_000), start: z.number().int().min(0), end: z.number().int().min(1), instruction: z.string().trim().min(2).max(4000), workflowId: z.string().nullish() }).parse(req.body);
  if (b.end <= b.start || b.end > b.content.length) return res.status(400).json({ error: 'Select the part to change first' });
  const ctl = new AbortController();
  res.on('close', () => ctl.abort());
  const r = await reviseText({ ...b, userId: uid, rules: lessonBlock(activeLessons(uid, { workflowId: b.workflowId })), signal: ctl.signal });
  res.json(r);
}));

/** Save an edited text file of a run where it is. `was` is the version it was edited from. */
api.put('/artifacts/:id/content', wrap((req, res) => {
  const b = z.object({ content: z.string().max(5_000_000), was: z.string().max(5_000_000) }).parse(req.body);
  const a = get('SELECT * FROM artifacts WHERE id=? AND user_id=?', req.params.id, userIdOf(req));
  if (!a) return res.status(404).json({ error: 'Not found' });
  if (!/\.(txt|md|markdown|csv|tsv|json|jsonl|ya?ml|toml|xml|html?|css|m?[jt]sx?|py|sql|srt|vtt|ini|cfg|tex|svg)$/i.test(a.path)) return res.status(400).json({ error: 'Only text files can be edited here' });
  let now_: string;
  try {
    now_ = fs.readFileSync(a.path, 'utf8');
  } catch {
    return res.status(410).json({ error: `The file is no longer at ${a.path}` });
  }
  if (now_ !== b.was) return res.status(409).json({ error: 'This file changed on disk since you opened it. Open it again and redo the edit.' });
  fs.writeFileSync(a.path, b.content);
  sqlRun('UPDATE artifacts SET size=? WHERE id=?', Buffer.byteLength(b.content), a.id);
  res.json({ ok: true });
}));

/** Save an edited final output of a finished run. */
api.put('/runs/:id/output', wrap((req, res) => {
  const b = z.object({ content: z.string().max(3_000_000) }).parse(req.body);
  const r = get('SELECT * FROM runs WHERE id=? AND user_id=?', req.params.id, userIdOf(req));
  if (!r) return res.status(404).json({ error: 'Not found' });
  const live = getLiveRun(r.id)?.state;
  const st: any = live || parse(r.state_json, null);
  if (!st || ['running', 'waiting'].includes(st.status)) return res.status(409).json({ error: 'Wait for this run to finish' });
  st.output = b.content;
  sqlRun('UPDATE runs SET state_json=? WHERE id=?', JSON.stringify(st), r.id);
  res.json({ ok: true });
}));

/** Rules learned from the person. */
api.get('/lessons', (req, res) => {
  const uid = userIdOf(req);
  const list = listLessons(uid);
  const out = leftOut(uid, list);
  res.json(list.map((l) => (out.has(l.id) ? { ...l, leftOut: true } : l)));
});
/** Keep, widen or remove many rules at once. */
api.post('/lessons/bulk', wrap((req, res) => {
  const b = z.object({ ids: z.array(z.string()).min(1).max(5000), action: z.enum(['keep', 'everywhere', 'remove']) }).parse(req.body);
  const uid = userIdOf(req);
  let done = 0;
  for (const id of new Set(b.ids)) {
    if (b.action === 'remove') done += Number(removeLesson(uid, id).changes);
    else if (updateLesson(uid, id, b.action === 'keep' ? { status: 'active' } : { scope: 'user' })) done++;
  }
  res.json({ done });
}));
api.post('/lessons', wrap((req, res) => {
  const b = z.object({ text: z.string().trim().min(3).max(500), scope: z.enum(['user', 'project', 'workflow']).default('user'), scopeId: z.string().nullish() }).parse(req.body);
  const uid = userIdOf(req);
  const owned = b.scope === 'user' || get(`SELECT 1 AS ok FROM ${b.scope === 'project' ? 'projects' : 'workflows'} WHERE id=? AND user_id=?`, b.scopeId || '', uid);
  if (!owned) return res.status(404).json({ error: 'Not found' });
  const l = addLesson({ userId: uid, ...b, why: 'Added by you' });
  if (!l) return res.status(409).json({ error: 'You already have this rule' });
  res.json(l);
}));
api.patch('/lessons/:id', wrap((req, res) => {
  const b = z.object({ text: z.string().trim().min(3).max(500).optional(), status: z.enum(['active']).optional(), scope: z.enum(['user']).optional() }).parse(req.body);
  const l = updateLesson(userIdOf(req), String(req.params.id), b);
  if (!l) return res.status(404).json({ error: 'Not found' });
  res.json(l);
}));
api.delete('/lessons/:id', (req, res) => {
  removeLesson(userIdOf(req), String(req.params.id));
  res.json({ ok: true });
});

/** How models did in the person's own work, and what a workflow should cost and take. */
api.get('/track-record', (req, res) => res.json(modelRecords(userIdOf(req))));
api.get('/workflows/:id/estimate', (req, res) => {
  const w = get('SELECT * FROM workflows WHERE id=? AND user_id=?', req.params.id, userIdOf(req));
  if (!w) return res.status(404).json({ error: 'Not found' });
  res.json(estimateRun(userIdOf(req), parse<Graph>(w.graph_json, { nodes: [], edges: [] }), w.id));
});
api.get('/pricing', (_req, res) => res.json(builtinPriceTable()));
api.get('/permissions', (req, res) => res.json({ canFull: mayGrantFull(userIdOf(req)) }));

const setAccess = (table: 'sessions' | 'workflows') => wrap((req, res) => {
  const uid = userIdOf(req);
  const access = z.object({ access: z.enum(['project', 'full']) }).parse(req.body).access;
  if (access === 'full' && !hostExecAllowed(uid))
    return res.status(403).json({ error: 'This account may not run programs on the NeuroSploit host, so full machine access is not available.' });
  const row = get(`SELECT id${table === 'sessions' ? ', workflow_id' : ''} FROM ${table} WHERE id=? AND user_id=?`, req.params.id, uid);
  if (!row) return res.status(404).json({ error: 'Not found' });
  sqlRun(`UPDATE ${table} SET access=? WHERE id=?`, access, row.id);
  // A chat's setting follows its workflow, so scheduled and webhook runs of it get the same access.
  if (table === 'sessions' && row.workflow_id) sqlRun('UPDATE workflows SET access=? WHERE id=? AND user_id=?', access, row.workflow_id, uid);
  if (table === 'workflows') sqlRun('UPDATE sessions SET access=? WHERE workflow_id=? AND user_id=?', access, row.id, uid);
  console.log(`[permissions] ${table.slice(0, -1)} ${row.id} → ${access}`);
  res.json({ access });
});
api.put('/sessions/:id/access', setAccess('sessions'));

// ---- /mode auto: approval steps of this chat (and its workflow's schedule) approve themselves
api.put('/sessions/:id/mode', wrap((req, res) => {
  const uid = userIdOf(req);
  const mode = z.object({ mode: z.enum(['auto', 'manual']) }).parse(req.body).mode;
  const s = get('SELECT id, workflow_id FROM sessions WHERE id=? AND user_id=?', req.params.id, uid);
  if (!s) return res.status(404).json({ error: 'Not found' });
  sqlRun('UPDATE sessions SET mode=? WHERE id=?', mode, s.id);
  if (s.workflow_id) sqlRun('UPDATE workflows SET mode=? WHERE id=? AND user_id=?', mode, s.workflow_id, uid);
  res.json({ mode, ...(mode === 'auto' ? approvePendingInSession(s.id, uid) : { approved: 0, stillAsking: 0 }) });
}));
api.put('/workflows/:id/access', setAccess('workflows'));

// ---- Remote access: tunnels to reach NeuroSploit from outside this network (accounts with host access, from this machine)
api.get('/remote', (req, res) => {
  if (!hostExecAllowed(userIdOf(req))) return res.status(403).json({ error: 'Remote access is for accounts allowed to run programs on this machine (Settings → Code Execution → Host access).' });
  res.json({ ...tunnelStatus(), local: isLocalRequest(req) });
});
api.post('/remote/start', wrap(async (req, res) => {
  if (!hostExecAllowed(userIdOf(req))) return res.status(403).json({ error: 'Remote access is for accounts allowed to run programs on this machine (Settings → Code Execution → Host access).' });
  if (!isLocalRequest(req)) return res.status(403).json({ error: 'Start a tunnel from the machine NeuroSploit runs on.' });
  const b = z.object({ kind: z.enum(['tailscale', 'cloudflare', 'ngrok']), secret: z.string().max(4000).optional(), url: z.string().max(300).optional(), autoStart: z.boolean().optional() }).parse(req.body);
  if (b.url && !/^https:\/\/[\w.-]+(:\d+)?\/?$/.test(b.url.trim())) return res.status(400).json({ error: 'The address must look like https://name.example.com' });
  res.json(await startTunnel(b.kind, { ...b, userId: userIdOf(req) }));
}));
api.post('/remote/stop', wrap(async (req, res) => {
  if (!hostExecAllowed(userIdOf(req))) return res.status(403).json({ error: 'Remote access is for accounts allowed to run programs on this machine (Settings → Code Execution → Host access).' });
  res.json(await stopTunnel(true));
}));

const TeamBody = z.array(z.object({ providerId: z.string().max(80), model: z.string().max(200) })).max(8);

/**
 * The models of a chat. Chats from before this was saved get the ones they really used: the planner's, then those
 * of the workflow's agents. Models of providers that are gone are left out.
 */
export function teamOf(s: Record<string, any>): { providerId: string; model: string }[] | null {
  const known = new Set(all('SELECT id FROM providers WHERE user_id=?', s.user_id).map((p) => p.id));
  const saved = parse<any>(s.team_json, null);
  if (Array.isArray(saved)) return saved.filter((m) => known.has(m.providerId));
  const used: any[] = [];
  const last = get("SELECT meta_json FROM messages WHERE session_id=? AND role='assistant' AND json_extract(meta_json,'$.model') IS NOT NULL ORDER BY created_at DESC LIMIT 1", s.id);
  const meta = parse<any>(last?.meta_json, {});
  if (meta.model) used.push({ providerId: meta.defaultModel?.providerId || get('SELECT id FROM providers WHERE user_id=? AND name=?', s.user_id, meta.provider ?? '')?.id, model: meta.model });
  const w = s.workflow_id && get('SELECT graph_json FROM workflows WHERE id=? AND user_id=?', s.workflow_id, s.user_id);
  for (const n of parse<Graph>(w?.graph_json, { nodes: [], edges: [] }).nodes || []) used.push(n.data, ...(Array.isArray(n.data?.workers) ? n.data.workers : []));
  const team = new Map<string, { providerId: string; model: string }>();
  for (const m of used) if (m?.model && known.has(m.providerId)) team.set(`${m.providerId}::${m.model}`, { providerId: m.providerId, model: m.model });
  return team.size ? [...team.values()].slice(0, 8) : null;
}

api.get('/sessions/:id', (req, res) => {
  const s = get('SELECT * FROM sessions WHERE id=? AND user_id=?', req.params.id, userIdOf(req));
  if (!s) return res.status(404).json({ error: 'Not found' });
  const messages = all('SELECT * FROM messages WHERE session_id=? ORDER BY created_at', s.id).map((m) => ({ id: m.id, role: m.role, content: m.content, meta: parse(m.meta_json, {}), createdAt: m.created_at }));
  const runs = all('SELECT * FROM runs WHERE session_id=? ORDER BY started_at', s.id).map((r) => runOut(r));
  res.json({ ...sessionOut(s), team: teamOf(s), messages, runs, planning: planningJobs.has(s.id), queue: queueOf(s.id) });
});

api.patch('/sessions/:id', wrap((req, res) => {
  const uid = userIdOf(req);
  const b = z.object({ title: z.string().min(1).max(120).optional(), projectId: z.string().nullable().optional(), team: TeamBody.optional() }).parse(req.body);
  if (b.team) sqlRun('UPDATE sessions SET team_json=? WHERE id=? AND user_id=?', JSON.stringify(b.team), req.params.id, uid);
  if (b.title) sqlRun('UPDATE sessions SET title=? WHERE id=? AND user_id=?', b.title, req.params.id, uid);
  if (b.projectId !== undefined) {
    const pid = b.projectId ? ownProject(uid, b.projectId) : null;
    sqlRun('UPDATE sessions SET project_id=? WHERE id=? AND user_id=?', pid, req.params.id, uid);
    // A chat moved into a project brings what it built into the project's shared code.
    if (pid) {
      ensureWorkspace(pid);
      for (const r of all(`SELECT id FROM runs WHERE session_id=? AND status='completed' ORDER BY started_at`, req.params.id)) {
        commitRun(r.id, 'import', true);
        rememberRun(r.id, uid).catch(() => {});
      }
    }
  }
  res.json({ ok: true });
}));

api.delete('/sessions/:id', wrap((req, res) => {
  sqlRun('DELETE FROM sessions WHERE id=? AND user_id=?', req.params.id, userIdOf(req));
  res.json({ ok: true });
}));

/**
 * Planning keeps going when the browser goes away (page closed, navigated, laptop asleep): the job lives here,
 * and a client that comes back re-attaches with GET /sessions/:id/planning.
 */
interface PlanningJob {
  text: string;
  listeners: Set<(o: any) => void>;
  ctrl: AbortController;
  /** Stopped by "Send now": the next prompt answers this one too. */
  interrupted?: boolean;
}
const planningJobs = new Map<string, PlanningJob>();

api.get('/sessions/:id/planning', (req, res) => {
  if (!get('SELECT 1 AS ok FROM sessions WHERE id=? AND user_id=?', req.params.id, userIdOf(req))) return res.status(404).json({ error: 'Not found' });
  res.setHeader('Content-Type', 'application/x-ndjson');
  res.setHeader('Cache-Control', 'no-cache, no-transform');
  res.setHeader('X-Accel-Buffering', 'no');
  res.flushHeaders();
  const job = planningJobs.get(String(req.params.id));
  if (!job) return res.end(JSON.stringify({ type: 'planner:none' }) + '\n');
  res.write(JSON.stringify({ type: 'planner:snapshot', text: job.text }) + '\n');
  const ping = setInterval(() => res.write(JSON.stringify({ type: 'ping' }) + '\n'), 15000);
  const fn = (o: any) => {
    res.write(JSON.stringify(o) + '\n');
    if (o.type === 'planner:done' || o.type === 'error') finish();
  };
  const finish = () => {
    clearInterval(ping);
    job.listeners.delete(fn);
    if (!res.writableEnded) res.end();
  };
  job.listeners.add(fn);
  req.on('close', finish);
});

api.post('/sessions/:id/planning/cancel', wrap((req, res) => {
  if (!get('SELECT 1 AS ok FROM sessions WHERE id=? AND user_id=?', req.params.id, userIdOf(req))) return res.status(404).json({ error: 'Not found' });
  planningJobs.get(String(req.params.id))?.ctrl.abort();
  res.json({ ok: true });
}));

const MessageBody = z.object({ content: z.string().min(1).max(50000), providerId: z.string().optional(), model: z.string().optional(), autoRun: z.boolean().default(true), mode: z.enum(['ask', 'plan', 'build']).optional(), verify: z.boolean().optional(), attachments: z.array(z.string()).max(20).default([]), team: z.array(z.object({ providerId: z.string(), model: z.string() })).max(8).default([]), refs: z.array(z.string()).max(10).default([]) });
type MessageInput = z.infer<typeof MessageBody>;

/**
 * Prompts wait only behind the chat's planner (one plan at a time, in order). A run in progress does not block
 * them: they are planned right away and adjust the workflow — steps that have not started pick the change up,
 * and what already ran is redone by a follow-up run when the current one ends.
 */
const sessionBusy = (sid: string) => planningJobs.has(sid);
const activeRunOf = (sid: string) => get("SELECT id FROM runs WHERE session_id=? AND status IN ('running','waiting') ORDER BY started_at DESC LIMIT 1", sid)?.id as string | undefined;
/**
 * What the chat's last run really did, step by step, so the planner answers "why didn't it finish?" from facts
 * (and fixes the right step) instead of guessing or claiming changes nobody made.
 */
function lastRunReport(sid: string): string {
  const r = get('SELECT id, user_id, status, graph_json, state_json, started_at FROM runs WHERE session_id=? ORDER BY started_at DESC LIMIT 1', sid);
  if (!r) return '';
  const g = parse<Graph>(r.graph_json, { nodes: [], edges: [] });
  const st = parse<any>(r.state_json, {});
  const lines = g.nodes.filter((n) => n.type !== 'trigger').map((n) => {
    const ns = st.nodes?.[n.id] || {};
    const text = String(ns.error || ns.output || '').replace(/\s+/g, ' ').trim();
    const reply = ns.reply ? ` · answer given: ${String(ns.reply).slice(0, 300)}` : '';
    return `- [${n.id}] ${n.data?.label || n.type} (${n.type}) — ${ns.status || 'not run'}${reply}${text ? `: ${text.slice(0, 500)}` : ''}`;
  });
  // Answers given in earlier runs too (a run that was stopped and planned again keeps the person's links).
  const answers: string[] = [];
  for (const old of all('SELECT graph_json, state_json FROM runs WHERE session_id=? AND id<>? ORDER BY started_at DESC LIMIT 10', sid, r.id)) {
    const og = parse<Graph>(old.graph_json, { nodes: [], edges: [] });
    const os = parse<any>(old.state_json, {});
    for (const n of og.nodes) {
      const rep = os.nodes?.[n.id]?.reply;
      if (rep && !/^Auto mode: the person is away/.test(rep)) answers.push(`- "${n.data?.label || n.data?.question || n.id}": ${String(rep).slice(0, 600)}`);
    }
  }
  const earlier = answers.length ? `\n\nAnswers the person gave in earlier runs of this chat (still valid):\n${[...new Set(answers)].slice(0, 12).join('\n')}` : '';
  const disk = chatFilesSummary(r.user_id, sid);
  const files = disk ? `\n\nFiles this chat's runs made that are on disk right now (this run or earlier ones — they exist, whatever a step's status says):\n${disk}` : '';
  return `The last run of this chat (${r.id}, ${r.status}) — real results per step. Use them to answer questions about what happened; never say you changed or ran something that is not here. To fix a step, edit it (keep its id) and say that Resume or a follow-up run will redo it:\n${lines.join('\n').slice(0, 9000)}${files}${earlier}`;
}

const lastRunOf = (sid: string) => get("SELECT id, input, workflow_id FROM runs WHERE session_id=? ORDER BY started_at DESC LIMIT 1", sid);

/**
 * The chat's workflow changed (an edit, a re-plan or an undo): save the previous version, then bring the work in
 * line — the run in progress takes changes to steps that have not started; anything else waits for a follow-up
 * run; with no run going, a follow-up of the last run starts now (unchanged steps are kept).
 */
function applyWorkflowChange(o: { uid: string; sid: string; workflowId: string; name: string; prev: Graph; next: Graph; source: string; run: boolean; done?: string[] }): { changes: ReturnType<typeof diffGraphs>; versionId?: string; followUp?: { done?: string[]; applied?: string[]; later?: boolean; runId?: string; kept?: number; redo?: number } } {
  const changes = diffGraphs(o.prev, o.next);
  // Steps the person says are ready: the run in progress stops making them, and a follow-up goes on from there.
  const done = o.next.nodes.filter((n) => n.type !== 'trigger' && o.done?.includes(n.id));
  const lastId = done.length && o.run ? activeRunOf(o.sid) || lastRunOf(o.sid)?.id : undefined;
  if (lastId) {
    let versionId: string | undefined;
    if (hasChanges(changes)) versionId = saveVersion(o.workflowId, o.prev, o.name, o.source);
    sqlRun('UPDATE workflows SET graph_json=?, updated_at=? WHERE id=?', JSON.stringify(o.next), now(), o.workflowId);
    acceptSteps(lastId, done.map((n) => n.id));
    const ready = done.map((n) => String(n.data?.label || n.data?.agentName || n.type));
    if (activeRunOf(o.sid)) {
      sqlRun('UPDATE sessions SET followup_after=? WHERE id=?', lastId, o.sid);
      cancelRun(lastId);
      return { changes, versionId, followUp: { later: true, done: ready } };
    }
    const f = startFollowUpRun({ prevRunId: lastId, userId: o.uid, graph: o.next, workflowId: o.workflowId, workflowName: o.name });
    return { changes, versionId, followUp: { ...(f || {}), done: ready } };
  }
  const contractChanged = JSON.stringify(contractOf(o.prev)) !== JSON.stringify(contractOf(o.next));
  // Redefining what must be delivered changes no step by itself: the run in progress is checked against the new list.
  const running = contractChanged ? liveRunOf(activeRunOf(o.sid) || '') : null;
  if (running) {
    setContract(running.graph, contractOf(o.next));
    persistRunGraph(activeRunOf(o.sid)!);
  }
  if (!hasChanges(changes)) {
    if (contractChanged) sqlRun('UPDATE workflows SET graph_json=?, updated_at=? WHERE id=?', JSON.stringify(o.next), now(), o.workflowId);
    return { changes, versionId: undefined as string | undefined };
  }
  const versionId = saveVersion(o.workflowId, o.prev, o.name, o.source);
  sqlRun('UPDATE workflows SET graph_json=?, updated_at=? WHERE id=?', JSON.stringify(o.next), now(), o.workflowId);
  const active = activeRunOf(o.sid);
  let followUp: { done?: string[]; applied?: string[]; later?: boolean; runId?: string; kept?: number; redo?: number } = {};
  const liveRun = active ? liveRunOf(active) : null;
  if (active && liveRun) {
    const r = adjustLiveRun({ runGraph: liveRun.graph, state: liveRun.state, next: o.next });
    persistRunGraph(active);
    followUp = { applied: r.applied, later: r.later };
    if (r.later) sqlRun('UPDATE sessions SET followup_after=? WHERE id=?', active, o.sid);
  } else if (o.run) {
    const last = lastRunOf(o.sid);
    if (last) {
      const f = startFollowUpRun({ prevRunId: last.id, userId: o.uid, graph: o.next, workflowId: o.workflowId, workflowName: o.name });
      if (f) followUp = f;
    }
  }
  return { changes, versionId, followUp };
}

/** Follow-ups that waited for a run to end: start them now that it has. */
function startWaitingFollowUps() {
  for (const s of all("SELECT id, user_id, workflow_id, followup_after FROM sessions WHERE followup_after IS NOT NULL")) {
    if (activeRunOf(s.id) || planningJobs.has(s.id)) continue;
    sqlRun('UPDATE sessions SET followup_after=NULL WHERE id=?', s.id);
    const w = s.workflow_id && get('SELECT * FROM workflows WHERE id=? AND user_id=?', s.workflow_id, s.user_id);
    if (!w) continue;
    const f = startFollowUpRun({ prevRunId: s.followup_after, userId: s.user_id, graph: parse<Graph>(w.graph_json, { nodes: [], edges: [] }), workflowId: w.id, workflowName: w.name });
    if (!f) continue;
    console.log(`[follow-up] ${s.id}: ${f.runId} keeps ${f.kept} step(s), runs ${f.redo}`);
    sqlRun('INSERT INTO messages (id,session_id,role,content,meta_json,created_at) VALUES (?,?,?,?,?,?)', newId('msg_'), s.id, 'assistant',
      `▶ Applying your changes: kept ${f.kept} finished step(s), running ${f.redo}.`, JSON.stringify({ runId: f.runId, followUp: f }), now());
  }
}
const queueOf = (sid: string) => all('SELECT id, body_json, created_at FROM prompt_queue WHERE session_id=? ORDER BY created_at', sid).map((q) => {
  const b = parse<any>(q.body_json, {});
  return { id: q.id, content: String(b.content || ''), createdAt: q.created_at };
});

/** Start the next queued prompt of each idle chat (also picks queues up again after a restart). */
function drainQueues() {
  for (const { session_id: sid } of all('SELECT DISTINCT session_id FROM prompt_queue')) {
    if (sessionBusy(sid)) continue;
    const q = get('SELECT * FROM prompt_queue WHERE session_id=? ORDER BY created_at LIMIT 1', sid);
    if (!q) continue;
    sqlRun('DELETE FROM prompt_queue WHERE id=?', q.id);
    if (!get('SELECT 1 AS ok FROM sessions WHERE id=? AND user_id=?', sid, q.user_id)) continue;
    console.log(`[queue] ${sid}: starting a queued prompt`);
    const raw = parse<any>(q.body_json, {});
    // Still theirs, though they are not waiting on a request any more.
    const role = raw._author?.id && get('SELECT role FROM org_members WHERE org_id=? AND user_id=?', q.user_id, raw._author.id)?.role;
    const who: Actor | undefined = role ? { id: raw._author.id, name: String(raw._author.name), role } : undefined;
    actingAs(who, () => processMessage(q.user_id, sid, { ...MessageBody.parse(raw), _local: raw._local === true, _interrupted: typeof raw._interrupted === 'string' ? raw._interrupted : undefined })).catch((e) => console.error('[queue]', e));
  }
}
setInterval(() => {
  drainQueues();
  startWaitingFollowUps();
}, 5000).unref();

api.get('/sessions/:id/queue', (req, res) => {
  if (!get('SELECT 1 AS ok FROM sessions WHERE id=? AND user_id=?', req.params.id, userIdOf(req))) return res.status(404).json({ error: 'Not found' });
  res.json(queueOf(String(req.params.id)));
});
api.delete('/sessions/:id/queue/:qid', wrap((req, res) => {
  if (!get('SELECT 1 AS ok FROM sessions WHERE id=? AND user_id=?', req.params.id, userIdOf(req))) return res.status(404).json({ error: 'Not found' });
  sqlRun('DELETE FROM prompt_queue WHERE id=? AND session_id=?', req.params.qid, req.params.id);
  res.json(queueOf(String(req.params.id)));
}));

/**
 * Run a shell command from the chat ("!cmd", or the Run button of a command the planner proposed), in the chat's
 * folder; output streams as it comes and is saved as a message. Same rule as the Terminal tab.
 */
async function execInChat(uid: string, sid: string, command: string, write: (o: any) => void) {
  write({ type: 'command:start', command, cwd: chatFolder(uid, sid) });
  let r;
  try {
    r = await runChatCommand(uid, sid, command, (text) => write({ type: 'command:out', text }));
  } catch (e: any) {
    write({ type: 'error', error: String(e?.message || e) });
    return;
  }
  const head = r.stopped ? '⏹ Stopped' : r.code === 0 ? '✓ Done' : `✗ Exit code ${r.code}`;
  const content = `${head} · \`${command.length > 120 ? command.slice(0, 120) + '…' : command}\``;
  const meta = { command: { ...r } };
  const msgId = newId('msg_');
  sqlRun('INSERT INTO messages (id,session_id,role,content,meta_json,created_at) VALUES (?,?,?,?,?,?)', msgId, sid, 'assistant', content, JSON.stringify(meta), now());
  sqlRun('UPDATE sessions SET updated_at=? WHERE id=?', now(), sid);
  write({ type: 'command:done', message: { id: msgId, role: 'assistant', content, meta, createdAt: now() } });
}

api.post('/sessions/:id/command', async (req, res) => {
  const uid = userIdOf(req);
  const s = get('SELECT * FROM sessions WHERE id=? AND user_id=?', req.params.id, uid);
  if (!s) return res.status(404).json({ error: 'Not found' });
  const command = String(req.body?.command || '').trim().slice(0, 8000);
  if (!command) return res.status(400).json({ error: 'Type a command after !' });
  if (!hostExecAllowed(uid)) return res.status(403).json({ error: 'This account may not run programs on this machine (Settings → Code Execution).' });
  if (!isLocalRequest(req)) return res.status(403).json({ error: 'Commands run only from the machine NeuroSploit runs on, like the Terminal tab — not through a tunnel.' });
  if (chatCommandRunning(s.id)) return res.status(409).json({ error: 'A command is already running in this chat.' });
  res.setHeader('Content-Type', 'application/x-ndjson');
  res.setHeader('Cache-Control', 'no-cache, no-transform');
  res.setHeader('X-Accel-Buffering', 'no');
  res.flushHeaders();
  const write = (o: any) => !res.writableEnded && !res.destroyed && res.write(JSON.stringify(o) + '\n');
  if (req.body?.echo !== false) {
    const id = newId('msg_');
    sqlRun('INSERT INTO messages (id,session_id,role,content,meta_json,created_at) VALUES (?,?,?,?,?,?)', id, s.id, 'user', `!${command}`, JSON.stringify({ shell: true, author: author() }), now());
    if (s.title === 'New session') sqlRun('UPDATE sessions SET title=? WHERE id=?', `!${command}`.slice(0, 60), s.id);
    write({ type: 'command:echo', message: { id, role: 'user', content: `!${command}`, meta: { shell: true }, createdAt: now() } });
  }
  await execInChat(uid, s.id, command, write);
  if (!res.writableEnded) res.end();
});
api.post('/sessions/:id/command/stop', wrap((req, res) => {
  if (!get('SELECT 1 AS ok FROM sessions WHERE id=? AND user_id=?', req.params.id, userIdOf(req))) return res.status(404).json({ error: 'Not found' });
  res.json({ stopped: stopChatCommand(String(req.params.id)) });
}));

/** "Send now": a queued prompt jumps ahead — the planner working on the previous one stops and both are handled together. */
api.post('/sessions/:id/queue/:qid/now', wrap((req, res) => {
  const sid = String(req.params.id);
  if (!get('SELECT 1 AS ok FROM sessions WHERE id=? AND user_id=?', sid, userIdOf(req))) return res.status(404).json({ error: 'Not found' });
  const q = get('SELECT * FROM prompt_queue WHERE id=? AND session_id=?', req.params.qid, sid);
  if (!q) return res.status(404).json({ error: 'That prompt already started' });
  const first = get('SELECT MIN(created_at) AS t FROM prompt_queue WHERE session_id=?', sid)?.t ?? now();
  const job = planningJobs.get(sid);
  const body = parse<any>(q.body_json, {});
  if (job) {
    // The interrupted prompt is already in the chat; the next plan answers it too.
    const last = get("SELECT content FROM messages WHERE session_id=? AND role='user' ORDER BY created_at DESC LIMIT 1", sid)?.content;
    if (last) body._interrupted = String(last);
    job.interrupted = true;
    job.ctrl.abort();
  }
  stopChatCommand(sid);
  sqlRun('UPDATE prompt_queue SET created_at=?, body_json=? WHERE id=?', Math.min(first, q.created_at) - 1, JSON.stringify(body), q.id);
  setTimeout(drainQueues, 300);
  res.json({ ok: true, interrupted: !!job, queue: queueOf(sid) });
}));

/** A change waiting for the run to end: stop the run now and apply the change (finished steps are kept). */
api.post('/sessions/:id/followup/now', wrap((req, res) => {
  const sid = String(req.params.id);
  const s = get('SELECT followup_after FROM sessions WHERE id=? AND user_id=?', sid, userIdOf(req));
  if (!s) return res.status(404).json({ error: 'Not found' });
  if (!s.followup_after) return res.status(409).json({ error: 'Nothing is waiting for the run' });
  const active = activeRunOf(sid);
  if (active) cancelRun(active);
  setTimeout(startWaitingFollowUps, 800);
  res.json({ ok: true });
}));

/** Chat → plan a workflow (streamed) → save it → optionally run it. NDJSON response; queued while the chat is busy. */
api.post('/sessions/:id/messages', async (req, res) => {
  const uid = userIdOf(req);
  const s = get('SELECT * FROM sessions WHERE id=? AND user_id=?', req.params.id, uid);
  if (!s) return res.status(404).json({ error: 'Not found' });
  let b: MessageInput;
  try {
    b = MessageBody.parse(req.body);
  } catch {
    return res.status(400).json({ error: 'Invalid message' });
  }
  res.setHeader('Content-Type', 'application/x-ndjson');
  res.setHeader('Cache-Control', 'no-cache, no-transform');
  res.setHeader('X-Accel-Buffering', 'no');
  res.flushHeaders();
  const local = isLocalRequest(req);
  if (sessionBusy(s.id) || get('SELECT 1 AS ok FROM prompt_queue WHERE session_id=?', s.id)) {
    sqlRun('INSERT INTO prompt_queue (id,session_id,user_id,body_json,created_at) VALUES (?,?,?,?,?)', newId('pq_'), s.id, uid, JSON.stringify({ ...b, _local: local, _author: author() }), now());
    return res.end(JSON.stringify({ type: 'queued', queue: queueOf(s.id) }) + '\n');
  }
  await processMessage(uid, s.id, { ...b, _local: local }, (o) => {
    if (!res.writableEnded && !res.destroyed) res.write(JSON.stringify(o) + '\n');
  });
  if (!res.writableEnded) res.end();
});

/** Plan one chat message; `out` gets the events while the starting request is open, re-attached clients always. */
async function processMessage(uid: string, sid: string, b: MessageInput & { _local?: boolean; _interrupted?: string }, out?: (o: any) => void) {
  const s = get('SELECT * FROM sessions WHERE id=? AND user_id=?', sid, uid)!;
  const ctrl = new AbortController();
  const job: PlanningJob = { text: '', listeners: new Set(), ctrl };
  planningJobs.set(s.id, job);
  // Leaving the page doesn't stop the planner.
  const write = (o: any) => {
    if (o?.type === 'planner:delta') job.text += o.text;
    out?.(o);
    for (const fn of job.listeners) fn(o);
  };

  // The chat remembers the models it is used with.
  const picked = b.team.length ? b.team : b.providerId && b.model ? [{ providerId: b.providerId, model: b.model }] : null;
  if (picked) sqlRun('UPDATE sessions SET team_json=? WHERE id=?', JSON.stringify(picked), s.id);

  const history = all('SELECT role, content FROM messages WHERE session_id=? ORDER BY created_at', s.id).map((m) => ({ role: m.role as 'user' | 'assistant', content: m.content }));
  const userMsgId = newId('msg_');
  const files = uploadsFor(uid, b.attachments);
  const skills = invokedSkills(uid, b.content);
  // `/playbook` and `/category` from the offensive library. It is read from disk, not from the skills table,
  // so a token that is one of the user's own skills is left to the line above rather than claimed twice.
  const invoked = invokedAgents(b.content, new Set(skills.map((k) => k.name)));
  for (const f of files) sqlRun('UPDATE uploads SET session_id=? WHERE id=?', s.id, f.id);
  const userMeta = {
    refs: b.refs.map((id) => ({ id, title: get('SELECT title FROM sessions WHERE id=? AND user_id=?', id, uid)?.title })).filter((r) => r.title),
    attachments: files.map(({ text: _t, ...f }) => f),
    skills: skills.map((k) => ({ name: k.name, title: k.title, color: k.color })),
    // What the operator chose is shown back on their own message: a `/token` that matched nothing is named
    // rather than dropped, so a typo does not quietly become "no playbook".
    playbooks: invoked.named.map((a) => ({ name: a.name, title: a.title, category: a.category })),
    categories: invoked.categories.map((c) => ({ name: c.name, count: c.agents.length })),
    unknownTokens: invoked.unknown,
    author: author(),
  };
  sqlRun('INSERT INTO messages (id,session_id,role,content,meta_json,created_at) VALUES (?,?,?,?,?,?)', userMsgId, s.id, 'user', b.content, JSON.stringify(userMeta), now());
  if (!history.length) sqlRun('UPDATE sessions SET title=? WHERE id=?', b.content.replace(/\s+/g, ' ').slice(0, 60), s.id);

  const current = s.workflow_id ? parse<Graph | null>(get('SELECT graph_json FROM workflows WHERE id=?', s.workflow_id)?.graph_json, null) : null;
  const ref = b.providerId ? { providerId: b.providerId, model: b.model } : userSettings(uid).plannerModel;
  const project = latestProject(s.id);
  const memory = s.project_id ? memoryBlock(s.project_id) : '';
  // "@chat" references: what other chats of this user decided and produced.
  const refs = b.refs.filter((id) => id !== s.id && get('SELECT 1 AS ok FROM sessions WHERE id=? AND user_id=?', id, uid));
  const refsBlock = refs.map((id) => sessionDigest(id)).filter(Boolean).join('\n\n');
  try {
    write({ type: 'planner:start', userMessageId: userMsgId, userMeta });
    const proj = s.project_id ? get('SELECT name, instructions FROM projects WHERE id=?', s.project_id) : null;
    const parts: string[] = [];
    const selected = project ? fileReferences(project.files, b.content) : '';
    if (selected) parts.push(selected);
    if (proj?.instructions) parts.push(`Project "${proj.name}" guidelines (apply to everything you design):\n${proj.instructions}`);
    if (skills.length) bumpSkillUse(skills.map((k) => k.id));
    // Follow-ups ("make it 15 minutes") don't name the skill again: the workflow's own skills still apply.
    const inUse = b.mode === 'ask' ? [] : skillsByName(uid, [...new Set((current?.nodes || []).flatMap((x) => (Array.isArray(x.data?.skills) ? x.data.skills.map(String) : [])))]);
    const skillText = skillsForPlanner(skills, inUse);
    if (skillText) parts.push(skillText);
    const arsenalText = arsenalForPlanner(invoked);
    if (arsenalText) parts.push(arsenalText);
    // `@file` and `$secret`: the agent is told the path and the hash of a file, and the name of a secret
    // with no value. The value is put in by the tool layer when a command runs, never by the model.
    const referencedHere = referenceBlock(referenced(uid, b.content));
    if (referencedHere) parts.push(referencedHere);
    const rules = lessonBlock(activeLessons(uid, { projectId: s.project_id, workflowId: s.workflow_id }), b.mode !== 'ask');
    if (rules) parts.push(`Rules this user set in earlier work. Design with them (every agent is given them too, so do not copy them into instructions):\n${rules}`);
    if (refsBlock) parts.push(`The user referenced earlier work with @ — use it:\n${refsBlock}`);
    // Ask mode looks things up (every workflow, full step results, files the question names); plan mode gets the summary.
    const lastReport = b.mode === 'ask' ? askContext(uid, s.id, b.content) : lastRunReport(s.id);
    if (lastReport) parts.push(lastReport);
    if (b._interrupted) parts.push(`The person's previous message was interrupted before you answered it, so they could send this one right away: "${b._interrupted.slice(0, 4000)}". Handle both together, unless this message replaces it.`);
    // A requirements file, attached or named with @, becomes the contract item by item.
    const reqFiles = b.mode === 'ask' ? [] : [
      ...files.filter((f) => isRequirementsFile(f.name)).map((f) => ({ name: f.name, text: f.text, attached: true })),
      ...(project?.files || []).filter((f) => isRequirementsFile(f.path) && b.content.includes(`@${f.path}`)).map((f) => ({ name: f.path, text: f.content, attached: false })),
    ];
    if (reqFiles.length > 1) throw new Error(`Send one requirements file at a time (got ${reqFiles.map((f) => f.name).join(', ')}).`);
    const reqFile = reqFiles[0];
    const requirements = reqFile ? parseRequirements(reqFile.text) : [];
    const reqDoc = requirements.length && !reqFile.attached ? `# ${reqFile.name}\n${reqFile.text}` : '';
    if (reqDoc) parts.push(reqDoc);
    if (files.length) parts.push(`${attachmentsBlock(files, 24_000)}\n\n(The full attachments are passed to the workflow as part of its input; design steps that use them.)`);
    const message = parts.length ? `${parts.join('\n\n---\n\n')}\n\n---\n\n${b.content}` : b.content;
    const canShell = !!b._local && b.mode !== 'ask' && b.mode !== 'plan' && hostExecAllowed(uid);
    const plan = await planWorkflow({ projectId: s.project_id, requirements, shell: canShell ? { cwd: chatFolder(uid, s.id) } : undefined, ask: b.mode === 'ask', userId: uid, message, history, current, ref, team: b.team, project: project ? { tree: projectTree(project.files), count: project.files.length, stack: stackSummary(detectStacks(new Map(project.files.map((f) => [f.path, f.content])))) } : undefined, memory: memory || undefined, signal: ctrl.signal, onDelta: (text) => write({ type: 'planner:delta', text }) });
    if (reqFile && (plan.workflow || plan.edit)) plan.reply += requirements.length
      ? `\n\nAll ${requirements.length} requirements in ${reqFile.name} are in the delivery contract.`
      : `\n\n${reqFile.name} has no items I can check one by one, so it was used as plain context. List them under a "Requirements" heading, or as checkboxes.`;
    // A correction becomes a rule from now on; the chat shows it, with Undo.
    const learned = b.mode === 'ask' ? null : lessonFromPlanner(uid, plan.lesson, { projectId: s.project_id, workflowId: s.workflow_id }, b.content);
    const learnedMeta = learned ? { learned: learned.lesson.id } : {};
    if (plan.command && canShell) {
      const ask = looksDestructive(plan.command);
      const meta = { command: { suggested: plan.command, confirm: ask }, usage: plan.usage, model: plan.model, provider: plan.provider };
      const msgId = newId('msg_');
      sqlRun('INSERT INTO messages (id,session_id,role,content,meta_json,created_at) VALUES (?,?,?,?,?,?)', msgId, s.id, 'assistant', plan.reply, JSON.stringify(meta), now());
      sqlRun('UPDATE sessions SET tokens_in=tokens_in+?, tokens_out=tokens_out+?, updated_at=? WHERE id=?', plan.usage.input, plan.usage.output, now(), s.id);
      write({ type: 'planner:done', message: { id: msgId, role: 'assistant', content: plan.reply, meta, createdAt: now() } });
      // Commands that wipe, overwrite or push wait for a click; the rest run right away.
      if (!ask) await execInChat(uid, s.id, plan.command, write);
      return;
    }
    let workflowId = s.workflow_id as string | null;
    // A follow-up edit of the current workflow: only the steps it names change.
    if (plan.edit && current && workflowId && b.mode !== 'plan') {
      const wrow = get('SELECT * FROM workflows WHERE id=? AND user_id=?', workflowId, uid);
      const next = applyEdit(current, plan.edit, uid, b.team);
      const r = applyWorkflowChange({ uid, sid: s.id, workflowId, name: wrow?.name || 'Workflow', prev: current, next, source: 'chat', run: b.autoRun !== false, done: plan.edit.done });
      const meta = { ...learnedMeta, workflowId, workflow: { name: wrow?.name, description: wrow?.description, input: '', graph: next }, changes: r.changes, versionId: r.versionId, followUp: r.followUp, runId: r.followUp?.runId, defaultModel: ref, usage: plan.usage, model: plan.model, provider: plan.provider };
      const msgId = newId('msg_');
      sqlRun('INSERT INTO messages (id,session_id,role,content,meta_json,created_at) VALUES (?,?,?,?,?,?)', msgId, s.id, 'assistant', plan.reply, JSON.stringify(meta), now());
      sqlRun('UPDATE sessions SET tokens_in=tokens_in+?, tokens_out=tokens_out+?, updated_at=? WHERE id=?', plan.usage.input, plan.usage.output, now(), s.id);
      write({ type: 'planner:done', message: { id: msgId, role: 'assistant', content: plan.reply, meta, createdAt: now() } });
      return;
    }
    const patch = plan.workflow?.patch && project ? project : null;
    let changes: ReturnType<typeof diffGraphs> | undefined;
    let versionId: string | undefined;
    if (plan.workflow) {
      // Scheduled runs start from the trigger's own input.
      const t = scheduleTrigger(plan.workflow.graph);
      if (t && b.mode === 'plan') t.data.enabled = false;
      if (t && !t.data?.input) t.data = { ...t.data, input: plan.workflow.input };
    }
    if (plan.workflow && patch) {
      // A patch is its own workflow: the session keeps the workflow that built the project.
      workflowId = newId('wf_');
      sqlRun("INSERT INTO workflows (id,user_id,name,description,graph_json,webhook_token,kind,created_at,updated_at) VALUES (?,?,?,?,?,?,'patch',?,?)", workflowId, uid, plan.workflow.name, plan.workflow.description, JSON.stringify(plan.workflow.graph), crypto.randomBytes(18).toString('base64url'), now(), now());
    } else if (plan.workflow) {
      if (b.mode !== 'plan' && workflowId && get('SELECT 1 AS ok FROM workflows WHERE id=?', workflowId)) {
        // Re-planned: keep the previous version for Undo and say what changed.
        if (current) {
          changes = diffGraphs(current, plan.workflow.graph);
          if (hasChanges(changes)) versionId = saveVersion(workflowId, current, get('SELECT name FROM workflows WHERE id=?', workflowId)?.name || plan.workflow.name, 'chat');
        }
        sqlRun('UPDATE workflows SET name=?, description=?, graph_json=?, updated_at=? WHERE id=?', plan.workflow.name, plan.workflow.description, JSON.stringify(plan.workflow.graph), now(), workflowId);
      } else {
        workflowId = newId('wf_');
        sqlRun('INSERT INTO workflows (id,user_id,name,description,graph_json,webhook_token,created_at,updated_at) VALUES (?,?,?,?,?,?,?,?)', workflowId, uid, plan.workflow.name, plan.workflow.description, JSON.stringify(plan.workflow.graph), crypto.randomBytes(18).toString('base64url'), now(), now());
      }
      if (b.mode !== 'plan') sqlRun('UPDATE sessions SET workflow_id=? WHERE id=?', workflowId, s.id);
    }
    let runId: string | undefined;
    let followUpNote: Record<string, any> | undefined;
    // A scheduled workflow is armed, not run now; its first run is the next scheduled time.
    const schedTrig = plan.workflow ? scheduleTrigger(plan.workflow.graph) : undefined;
    const scheduled = schedTrig && schedTrig.data?.enabled !== false && !patch ? { describe: describeTrigger(schedTrig), watching: schedTrig.data?.mode === 'event', nextRun: 0 as number | null } : undefined;
    if (scheduled && workflowId) {
      sqlRun('UPDATE workflows SET last_scheduled_at=? WHERE id=?', now(), workflowId);
      scheduled.nextRun = nextRunOf(get('SELECT * FROM workflows WHERE id=?', workflowId)!);
    }
    if (plan.workflow && !scheduled) {
      let input = files.length ? `${plan.workflow.input || b.content}\n\n${attachmentsBlock(files)}` : plan.workflow.input;
      if (selected) input += '\n\n' + selected;
      if (reqDoc) input += '\n\n' + reqDoc;
      if (refsBlock) input += `\n\n# Referenced work\n${refsBlock}`;
      const active = activeRunOf(s.id);
      const last = lastRunOf(s.id);
      if (b.mode === 'plan' || !b.autoRun) plan.workflow.input = input;
      else if (active && !patch) {
        // Never two runs of one chat at once: this one starts when the current run ends.
        sqlRun('UPDATE sessions SET followup_after=? WHERE id=?', active, s.id);
        followUpNote = { later: true };
      } else if (!patch && current && last && last.workflow_id === workflowId && String(last.input) === input && changes) {
        // Same task, re-planned: reuse the steps that stayed the same.
        const f = startFollowUpRun({ prevRunId: last.id, userId: uid, graph: plan.workflow.graph, workflowId, workflowName: plan.workflow.name });
        runId = f?.runId;
        followUpNote = f || undefined;
      }
      if (!runId && !followUpNote && b.mode !== 'plan' && b.autoRun)
        runId = startRun({ userId: uid, graph: plan.workflow.graph, workflowId, workflowName: plan.workflow.name, sessionId: s.id, input, trigger: 'chat', verify: b.verify, defaultModel: ref, base: patch || undefined, memory: memory || undefined });
    }
    const meta = {
      ...learnedMeta,
      workflowId: plan.workflow ? workflowId : undefined, workflow: plan.workflow, defaultModel: ref, runId, usage: plan.usage, model: plan.model, provider: plan.provider,
      patch: patch ? { baseRunId: patch.runId, files: patch.files.length } : undefined,
      schedule: scheduled,
      changes: changes && hasChanges(changes) ? changes : undefined,
      versionId,
      followUp: followUpNote,
    };
    const msgId = newId('msg_');
    sqlRun('INSERT INTO messages (id,session_id,role,content,meta_json,created_at) VALUES (?,?,?,?,?,?)', msgId, s.id, 'assistant', plan.reply, JSON.stringify(meta), now());
    sqlRun('UPDATE sessions SET tokens_in=tokens_in+?, tokens_out=tokens_out+?, updated_at=? WHERE id=?', plan.usage.input, plan.usage.output, now(), s.id);
    write({ type: 'planner:done', message: { id: msgId, role: 'assistant', content: plan.reply, meta, createdAt: now() } });
  } catch (e: any) {
    if (job.interrupted) {
      const text = '↪ Interrupted to send your next message now — it is answered together with that one.';
      const msgId = newId('msg_');
      sqlRun('INSERT INTO messages (id,session_id,role,content,meta_json,created_at) VALUES (?,?,?,?,?,?)', msgId, s.id, 'assistant', text, JSON.stringify({ interrupted: true }), now());
      write({ type: 'planner:done', message: { id: msgId, role: 'assistant', content: text, meta: { interrupted: true }, createdAt: now() } });
      return;
    }
    const msg = String(e?.message || e);
    const msgId = newId('msg_');
    sqlRun('INSERT INTO messages (id,session_id,role,content,meta_json,created_at) VALUES (?,?,?,?,?,?)', msgId, s.id, 'assistant', `⚠️ ${msg}`, JSON.stringify({ error: true }), now());
    write({ type: 'error', error: msg });
  } finally {
    planningJobs.delete(s.id);
    setTimeout(drainQueues, 1500);
  }
}

/** Undo a change to the chat's workflow (back to a saved version); the work follows like for any change. */
api.post('/sessions/:id/workflow/restore', wrap((req, res) => {
  const uid = userIdOf(req);
  const s = get('SELECT * FROM sessions WHERE id=? AND user_id=?', req.params.id, uid);
  if (!s?.workflow_id) return res.status(404).json({ error: 'This chat has no workflow' });
  const { versionId, run } = z.object({ versionId: z.string(), run: z.boolean().default(false) }).parse(req.body);
  const w = get('SELECT * FROM workflows WHERE id=? AND user_id=?', s.workflow_id, uid);
  const v = get('SELECT graph_json FROM workflow_versions WHERE id=? AND workflow_id=?', versionId, s.workflow_id);
  if (!w || !v) return res.status(404).json({ error: 'That version is gone' });
  const r = applyWorkflowChange({ uid, sid: s.id, workflowId: w.id, name: w.name, prev: parse<Graph>(w.graph_json, { nodes: [], edges: [] }), next: parse<Graph>(v.graph_json, { nodes: [], edges: [] }), source: 'before undo', run });
  const text = hasChanges(r.changes) ? '↩ Undone — the workflow is back to how it was before that change.' : 'Nothing to undo: the workflow is already like that.';
  const meta = { workflowId: w.id, changes: hasChanges(r.changes) ? r.changes : undefined, versionId: r.versionId, followUp: r.followUp, runId: r.followUp?.runId, undo: true };
  const msgId = newId('msg_');
  sqlRun('INSERT INTO messages (id,session_id,role,content,meta_json,created_at) VALUES (?,?,?,?,?,?)', msgId, s.id, 'assistant', text, JSON.stringify(meta), now());
  res.json({ message: { id: msgId, role: 'assistant', content: text, meta, createdAt: now() } });
}));

/** Edit what a workflow must deliver. Applies to its next runs, and to the check of one still going. */
api.put('/workflows/:id/contract', wrap((req, res) => {
  const uid = userIdOf(req);
  const w = get('SELECT * FROM workflows WHERE id=? AND user_id=?', req.params.id, uid);
  if (!w) return res.status(404).json({ error: 'Not found' });
  const g = parse<Graph>(w.graph_json, { nodes: [], edges: [] });
  const ids = new Set(g.nodes.map((n) => n.id));
  const items = parseContract(req.body?.items, (id) => (ids.has(id) ? id : undefined));
  setContract(g, items);
  sqlRun('UPDATE workflows SET graph_json=?, updated_at=? WHERE id=?', JSON.stringify(g), now(), w.id);
  for (const r of all("SELECT id FROM runs WHERE workflow_id=? AND user_id=? AND status IN ('running','waiting')", w.id, uid)) {
    const live = liveRunOf(r.id);
    if (!live) continue;
    setContract(live.graph, items);
    persistRunGraph(r.id);
  }
  res.json({ items });
}));

/** The chat inside the visual editor. */
const ownWorkflow = (req: express.Request) => get('SELECT id FROM workflows WHERE id=? AND user_id=?', req.params.id, userIdOf(req))?.id as string | undefined;
api.get('/workflows/:id/chat', (req, res) => {
  const id = ownWorkflow(req);
  if (!id) return res.status(404).json({ error: 'Not found' });
  res.json(editorChat(id));
});
api.post('/workflows/:id/chat', wrap((req, res) => {
  const b = z.object({ content: z.string().trim().min(1).max(50_000), providerId: z.string().optional(), model: z.string().optional() }).parse(req.body);
  const id = ownWorkflow(req);
  if (!id) return res.status(404).json({ error: 'Not found' });
  if (editorChatBusy(id)) return res.status(409).json({ error: 'The previous message is still being worked on.' });
  sendToEditorChat({ userId: userIdOf(req), workflowId: id, content: b.content, ref: b.providerId && b.model ? { providerId: b.providerId, model: b.model } : undefined });
  res.status(202).json(editorChat(id));
}));
api.post('/workflows/:id/chat/stop', (req, res) => {
  const id = ownWorkflow(req);
  if (!id) return res.status(404).json({ error: 'Not found' });
  stopEditorChat(id);
  res.json({ ok: true });
});
api.post('/workflows/:id/versions/:versionId/restore', wrap((req, res) => {
  const id = ownWorkflow(req);
  if (!id || !get('SELECT 1 AS ok FROM workflow_versions WHERE id=? AND workflow_id=?', req.params.versionId, id)) return res.status(404).json({ error: 'That version is no longer kept' });
  if (editorChatBusy(id)) return res.status(409).json({ error: 'Wait for the message being worked on.' });
  res.json(restoreVersion(userIdOf(req), id, String(req.params.versionId)));
}));

api.get('/workflows/:id/versions', (req, res) => {
  if (!get('SELECT 1 AS ok FROM workflows WHERE id=? AND user_id=?', req.params.id, userIdOf(req))) return res.status(404).json({ error: 'Not found' });
  res.json(versionsOf(String(req.params.id)));
});

/** Re-run the session's workflow with an input. */
api.post('/sessions/:id/run', wrap((req, res) => {
  const uid = userIdOf(req);
  const s = get('SELECT * FROM sessions WHERE id=? AND user_id=?', req.params.id, uid);
  if (!s) return res.status(404).json({ error: 'No such session' });
  const message = req.body?.messageId && get("SELECT meta_json FROM messages WHERE id=? AND session_id=? AND role='assistant'", req.body.messageId, s.id);
  const meta = parse<any>(message?.meta_json, {});
  if (req.body?.messageId && !meta.workflowId) return res.status(404).json({ error: 'No such plan' });
  const w = get('SELECT * FROM workflows WHERE id=? AND user_id=?', meta.workflowId || s.workflow_id || '', uid);
  if (!w) return res.status(404).json({ error: 'Workflow deleted' });
  const input = String(req.body?.input ?? '');
  const base = w.kind === 'patch' ? latestProject(s.id) : undefined;
  if (w.kind === 'patch' && !base) return res.status(409).json({ error: 'No project files to patch' });
  const runId = startRun({ userId: uid, graph: parse(w.graph_json, { nodes: [], edges: [] }), workflowId: w.id, workflowName: w.name, sessionId: s.id, input, trigger: 'chat', defaultModel: meta.defaultModel, verify: req.body?.verify === true, base: base || undefined, memory: s.project_id ? memoryBlock(s.project_id) : undefined });
  if (message && !meta.runId) sqlRun('UPDATE messages SET meta_json=? WHERE id=?', JSON.stringify({ ...meta, runId }), req.body.messageId);
  res.json({ runId });
}));

// ---------------------------------------------------------------- auto-update

const GITHUB_REPO = 'JoasASantos/NeuroSploit';
const UPDATE_STATUS = path.join(ROOT_DIR, 'data', 'update-status.json');

let cachedRelease: { version: string; tag: string; url: string; body: string; publishedAt: string; checkedAt: number; sha?: string; behindBy?: number; head?: string } | null = null;

const semverGt = (a: string, b: string) => {
  const pa = a.split('.').map(Number), pb = b.split('.').map(Number);
  for (let i = 0; i < 3; i++) if ((pa[i] || 0) !== (pb[i] || 0)) return (pa[i] || 0) > (pb[i] || 0);
  return false;
};
/** The git checkout holding this copy: the console workspace, or the repository above it. */
const REPO_DIR: string | null = [ROOT_DIR, path.resolve(ROOT_DIR, '..')].find((d) => fs.existsSync(path.join(d, '.git'))) || null;

const localHead = (): string | null => {
  try {
    return execFileSync('git', ['rev-parse', 'HEAD'], { cwd: REPO_DIR || ROOT_DIR, encoding: 'utf8', timeout: 5000 }).trim();
  } catch { return null; }
};
/**
 * How many commits the latest release has that this copy lacks, through GitHub's compare (no local fetch).
 * Catches a release whose tag moved to a newer commit under the same version number. null when unknown
 * (no git, a local commit GitHub doesn't have, offline).
 */
async function commitsBehind(head: string | null, tag: string): Promise<number | null> {
  if (!head) return null;
  try {
    const r = await fetch(`https://api.github.com/repos/${GITHUB_REPO}/compare/${head}...${encodeURIComponent(tag)}`, {
      headers: { Accept: 'application/vnd.github+json', 'User-Agent': 'NeuroSploitUpdater/1.0' },
      signal: AbortSignal.timeout(10000),
    });
    if (!r.ok) return null;
    const d: any = await r.json();
    return d.status === 'ahead' || d.status === 'diverged' ? Number(d.ahead_by) || 0 : 0;
  } catch { return null; }
}
const updateOut = () => {
  const current = currentVersion();
  const l = cachedRelease;
  if (!l) return { current, latest: null };
  const available = semverGt(l.version, current) || (l.version === current && (l.behindBy || 0) > 0);
  return { current, latest: l, available, behindBy: l.behindBy ?? null };
};

async function checkRelease(force: boolean): Promise<Record<string, unknown>> {
  // The cache is dropped as soon as this copy changes (an update was applied).
  if (cachedRelease && !force && Date.now() - cachedRelease.checkedAt < 3600_000 && cachedRelease.head === localHead()) {
    return updateOut();
  }
  try {
    const r = await fetch(`https://api.github.com/repos/${GITHUB_REPO}/releases/latest`, {
      headers: { Accept: 'application/vnd.github+json', 'User-Agent': 'NeuroSploitUpdater/1.0' },
      signal: AbortSignal.timeout(10000),
    });
    if (!r.ok) return { current: currentVersion(), latest: null, error: r.status === 404 ? 'No releases published yet' : `GitHub ${r.status}` };
    const data: any = await r.json();
    const tag = String(data.tag_name || '').replace(/^v/, '');
    cachedRelease = {
      version: tag,
      tag: data.tag_name,
      url: data.html_url,
      body: String(data.body || '').slice(0, 4000),
      publishedAt: data.published_at,
      checkedAt: Date.now(),
    };
    const head = localHead();
    cachedRelease.head = head || undefined;
    const behind = await commitsBehind(head, data.tag_name);
    if (behind !== null) cachedRelease.behindBy = behind;
    return updateOut();
  } catch (e: any) {
    return { current: currentVersion(), latest: null, error: e.message };
  }
}

api.get('/update/check', wrap(async (req, res) => res.json(await checkRelease(req.query.force === '1'))));

api.get('/update/version', (_req, res) => {
  res.json({ version: currentVersion() });
});

api.get('/update/status', (_req, res) => {
  try { res.json(JSON.parse(fs.readFileSync(UPDATE_STATUS, 'utf8'))); } catch { res.json({ step: 'idle' }); }
});

/** Starts the update in a detached process and answers at once: the UI follows it on /update/status. */
api.post('/update/apply', wrap(async (req, res) => {
  if (!hostExecAllowed(userIdOf(req))) return res.status(403).json({ ok: false, error: 'Only an account that may run programs on this machine can update NeuroSploit.' });
  // In a container there is no checkout to fast-forward: the new version arrives as a new image.
  if (process.env.NEUROSPLOIT_DOCKER === '1') return res.status(400).json({ ok: false, error: 'This NeuroSploit runs in a container, so it updates by pulling the new image rather than by changing files. On the host, in the folder holding docker-compose.yml, run: docker compose pull && docker compose up -d' });
  // ROOT_DIR is the console workspace; the repository is the folder above it.
  if (!REPO_DIR) return res.status(400).json({ ok: false, error: 'This copy of NeuroSploit is not a git checkout, so it cannot update itself. Install the new release with install.sh, or pull it with git.' });
  try {
    const cur = JSON.parse(fs.readFileSync(UPDATE_STATUS, 'utf8'));
    if (!cur.done && Date.now() - cur.at < 15 * 60_000) return res.json({ ok: true, status: 'started', message: 'An update is already running.' });
  } catch { /* none yet */ }
  const release: any = await checkRelease(false);
  if (!release.latest) return res.status(502).json({ ok: false, error: `Could not read the latest release: ${release.error || 'no answer from GitHub'}` });
  fs.mkdirSync(path.dirname(UPDATE_STATUS), { recursive: true });
  fs.writeFileSync(UPDATE_STATUS, JSON.stringify({ step: 'Starting', at: Date.now(), from: currentVersion() }));
  const { spawn } = await import('node:child_process');
  const dev = process.execArgv.some((a) => a.startsWith('--watch')) || process.env.NODE_ENV !== 'production';
  const child = spawn(process.execPath, ['--disable-warning=ExperimentalWarning', path.join(ROOT_DIR, 'server/src/updater.ts'), ROOT_DIR, UPDATE_STATUS, String(process.pid), dev ? 'dev' : 'prod', release.latest.tag], { cwd: ROOT_DIR, detached: true, stdio: 'ignore' });
  child.unref();
  res.json({ ok: true, status: 'started', message: 'Updating…' });
}));

// ---------------------------------------------------------------- browser extension status
import { browserConnected, connectedExtensionVersion, disconnectBrowser } from '../browser-bridge.ts';
import { extensionKey, rotateExtensionKey } from '../extension-key.ts';
import { approvalPage, decideByToken, pendingFor } from '../engine/remote-approval.ts';
import { adjustLiveRun, applyEdit, diffGraphs, hasChanges, restoreVersion, saveVersion, versionsOf } from '../engine/workflow-edit.ts';
import { startTunnel, stopTunnel, tunnelStatus } from '../tunnel.ts';
import { isLocalRequest } from '../remote.ts';
import { chatCommandRunning, chatFolder, looksDestructive, runChatCommand, stopChatCommand } from '../chat-command.ts';
import { fileURLToPath } from 'node:url';
import { bundledExtensionVersion } from '../extension-tasks.ts';
import { defaultExtensionFolder, extensionFiles, installExtension, installedFolders } from '../extension-install.ts';
api.get('/browser/status', (req, res) => {
  res.json({ connected: browserConnected(userIdOf(req)) });
});

const extServerUrl = (req: Request) => {
  // A browser on this machine talks to the main port; through a tunnel there is no extension socket.
  const host = String(req.headers.host || '');
  return isLocalRequest(req) ? `ws://${host || '127.0.0.1:8787'}/ws/browser` : undefined;
};

api.get('/browser/extension.zip', wrap(async (req, res) => {
  const { default: JSZip } = await import('jszip');
  const zip = new JSZip();
  // Only shipped assets, plus config.json: pre-paired, the extension connects with the account's key.
  for (const f of extensionFiles(userIdOf(req), extServerUrl(req))) zip.file(f.path, f.data);
  const buf = await zip.generateAsync({ type: 'nodebuffer', compression: 'DEFLATE' });
  res.attachment('neurosploit-browser-extension.zip').type('application/zip').send(buf);
}));

// The same files for the browser's folder picker (Install into a folder, from any machine).
api.get('/browser/extension/files', wrap(async (req, res) => {
  res.json({ version: bundledExtensionVersion(), files: extensionFiles(userIdOf(req), extServerUrl(req)).map((f) => ({ path: f.path, base64: f.data.toString('base64') })) });
}));

// Install into a folder on this machine (typed path): NeuroSploit keeps it up to date from then on.
api.get('/browser/extension/install', (req, res) => {
  res.json({ suggested: defaultExtensionFolder(), folders: installedFolders(userIdOf(req)), canWrite: hostExecAllowed(userIdOf(req)) && isLocalRequest(req) });
});
api.post('/browser/extension/install', wrap((req, res) => {
  const uid = userIdOf(req);
  if (!hostExecAllowed(uid) || !isLocalRequest(req)) return res.status(403).json({ error: 'Writing a folder on this machine is for accounts with host access, from this machine. Use “Choose a folder” instead.' });
  const { folder } = z.object({ folder: z.string().max(1000).default('') }).parse(req.body || {});
  try {
    res.json(installExtension(uid, folder));
  } catch (e: any) {
    res.status(400).json({ error: e.message });
  }
}));

// The extension's pairing key (shown so a folder-loaded extension can be paired by pasting it).
api.get('/browser/extension-key', (req, res) => res.json({ key: extensionKey(userIdOf(req)), connected: browserConnected(userIdOf(req)), folder: path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../../../extension'), version: bundledExtensionVersion(), connectedVersion: connectedExtensionVersion() || null }));
api.post('/browser/extension-key/rotate', (req, res) => {
  const key = rotateExtensionKey(userIdOf(req));
  disconnectBrowser(userIdOf(req));
  res.json({ key });
});

// ---------------------------------------------------------------- /btw — quick conversational status

function gatherBtwContext(uid: string) {
  const runs = all('SELECT id, workflow_name, status, started_at FROM runs WHERE user_id=? ORDER BY started_at DESC LIMIT 10', uid);
  const active = runs.filter((r: any) => r.status === 'running' || r.status === 'waiting');
  const completed = runs.filter((r: any) => r.status === 'completed');
  const failed = runs.filter((r: any) => r.status === 'failed');
  const skillCount = all('SELECT COUNT(*) as count FROM skills WHERE user_id=?', uid)[0]?.count ?? 0;
  const sessionCount = all('SELECT COUNT(*) as count FROM sessions WHERE user_id=?', uid)[0]?.count ?? 0;
  const extensionConnected = browserConnected();
  const uptime = process.uptime();
  const h = Math.floor(uptime / 3600);
  const m = Math.floor((uptime % 3600) / 60);
  return [
    `NeuroSploit v${currentVersion()}`,
    `Server uptime: ${h ? `${h}h ${m}m` : `${m}m`}, memory: ${Math.round(process.memoryUsage.rss() / 1024 / 1024)} MB`,
    `Active runs (${active.length}): ${active.length ? active.map((r: any) => `"${r.workflow_name}" (${r.status})`).join(', ') : 'none'}`,
    `Recent completed: ${completed.length}, failed: ${failed.length} (last 10 runs)`,
    `All recent runs: ${runs.map((r: any) => `"${r.workflow_name}" — ${r.status}`).join('; ') || 'none'}`,
    `Skills: ${skillCount}, Sessions: ${sessionCount}`,
    `Browser extension: ${extensionConnected ? 'connected' : 'not connected'}`,
  ].join('\n');
}

api.post('/btw', wrap(async (req, res) => {
  const uid = userIdOf(req);
  const question = String(req.body?.question || '').trim();
  const context = gatherBtwContext(uid);

  const { provider, model } = resolveModel(uid);
  const system = `You are NeuroSploit's assistant. Answer the user's question about their NeuroSploit instance concisely and helpfully, in the same language they use. Here is the current system state:\n\n${context}`;
  const messages = [{ role: 'user' as const, content: question || 'Como esta o status do sistema?' }];

  try {
    const result = await streamChat(provider, { model, system, messages, maxTokens: 500, temperature: 0.3 });
    res.json({ answer: result.text, context });
  } catch {
    res.json({ answer: null, context });
  }
}));
