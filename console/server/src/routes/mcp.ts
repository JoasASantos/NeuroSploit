/** MCP servers, the media pipeline's status, and binary artifacts. */
import { isLocalRequest } from '../remote.ts';
import express, { Router } from 'express';
import fs from 'node:fs';
import path from 'node:path';
import { execFile } from 'node:child_process';
import { z } from 'zod';
import { all, get, parse, run as sqlRun } from '../db.ts';
import { roleAllows } from '../actor.ts';
import { hostExecAllowed, isOwner, userIdOf, verifyUrl } from '../security.ts';
import { artifactRow, artifactsOfProject, artifactsOfRun, artifactsOfSession, removeArtifact, shotsOfRun } from '../engine/artifacts.ts';
import { createServer, deleteServer, disconnectOAuth, finishOAuth, getServer, listServers, MCP_PRESETS, PRESET_GROUPS, publicServer, refreshTools, startOAuth, updateServer } from '../tools/mcp.ts';
import { buildServer, builtFile, builtOf, draftOf, MAX_TOOLS, readApi, removeBuilt, tryServer } from '../mcpgen/generate.ts';
import { mediaStatus } from '../tools/media.ts';
import { canMakeImages, IMAGE_MODELS, imageCandidates, imageDoctor, imageModelLabel, imageConfig, makeImages, markImageFailure } from '../tools/image.ts';
import { cliStatus } from '../providers/cli.ts';
import { listProviders } from '../providers/registry.ts';
import { saveInlineMedia } from '../engine/artifacts.ts';

const wrap = (fn: (req: express.Request, res: express.Response) => any) => (req: express.Request, res: express.Response) =>
  Promise.resolve(fn(req, res)).catch((e: any) => {
    if (res.headersSent) return;
    res.status(e?.issues ? 400 : /not found/i.test(String(e?.message)) ? 404 : 400).json({ error: e?.issues ? e.issues.map((i: any) => `${i.path.join('.')}: ${i.message}`).join('; ') : String(e?.message || e) });
  });

// ================================================================ public (no bearer token)

export const mcpPublic = Router();

const page = (title: string, body: string, ok: boolean) => `<!doctype html><meta charset="utf-8"><title>${title}</title>
<body style="font:14px system-ui;background:#0b0e12;color:#e5e5e5;display:grid;place-items:center;height:100vh;margin:0">
<div style="text-align:center;max-width:420px"><div style="font-size:28px">${ok ? '✓' : '⚠'}</div><h3>${title}</h3><p style="color:#a1a1aa">${body}</p></div>
<script>try{window.opener&&window.opener.postMessage({type:'neurosploit-mcp-oauth',ok:${ok}},location.origin)}catch(e){}${ok ? 'setTimeout(()=>window.close(),1200)' : ''}</script></body>`;
const esc = (s: string) => s.replace(/[&<>"']/g, (c) => `&#${c.charCodeAt(0)};`);

mcpPublic.get('/mcp/oauth/callback', async (req, res) => {
  res.setHeader('Content-Security-Policy', "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'");
  if (req.query.error) return res.status(400).type('html').send(page('Sign-in cancelled', esc(String(req.query.error_description || req.query.error)), false));
  try {
    const s = await finishOAuth(String(req.query.code || ''), String(req.query.state || ''));
    res.type('html').send(page(`${esc(s.name)} connected`, `${s.tools.length} tools available. You can close this window.`, true));
  } catch (e: any) {
    res.status(400).type('html').send(page('Sign-in failed', esc(String(e?.message || e)).slice(0, 400), false));
  }
});

/** Stream an artifact (Range requests supported, for seeking in video/audio). The URL is signed. */
mcpPublic.get('/artifacts/:id/raw', (req, res) => {
  const id = String(req.params.id);
  if (!verifyUrl(id, req.query.exp, req.query.sig)) return res.status(403).end();
  const r = artifactRow(id);
  if (!r || !fs.existsSync(r.path)) return res.status(404).end();
  res.setHeader('Content-Security-Policy', "sandbox; default-src 'none'; style-src 'unsafe-inline'");
  res.setHeader('Cache-Control', 'private, max-age=3600');
  if (req.query.download) res.setHeader('Content-Disposition', `attachment; filename*=UTF-8''${encodeURIComponent(r.name)}`);
  // The sandbox CSP above keeps scripts in an opened SVG from running.
  res.type(r.mime);
  res.sendFile(r.path, { dotfiles: 'allow', acceptRanges: true });
});

/**
 * Preview an HTML artifact with the files beside it: the signature sits in the path, so relative links
 * ("_base.css", "img/x.png") resolve to this route too. Only files inside the HTML file's own folder are served.
 * The page runs sandboxed (opaque origin, no network beyond this folder), so it can't reach NeuroSploit or the account.
 */
mcpPublic.get(/^\/artifacts\/([^/]+)\/site\/(\d+)\/([^/]+)\/(.+)$/, (req, res) => {
  const [id, exp, sig, rest] = [0, 1, 2, 3].map((i) => String((req.params as any)[i]));
  if (!verifyUrl(id, exp, sig)) return res.status(403).end();
  const r = artifactRow(id);
  if (!r || r.mime !== 'text/html') return res.status(404).end();
  const root = path.dirname(r.path);
  let rel: string;
  try {
    rel = decodeURIComponent(rest);
  } catch {
    return res.status(400).end();
  }
  const file = path.resolve(root, rel);
  if (!file.startsWith(root + path.sep) || rel.split(/[\\/]/).some((p) => p.startsWith('.'))) return res.status(403).end();
  let real: string;
  try {
    real = fs.realpathSync(file);
    if (!fs.statSync(real).isFile()) return res.status(404).end();
  } catch {
    return res.status(404).end();
  }
  const realRoot = fs.realpathSync(root);
  if (!real.startsWith(realRoot + path.sep)) return res.status(403).end();
  const origin = `${req.protocol}://${req.get('host')}`;
  res.setHeader('Content-Security-Policy', `sandbox allow-scripts; default-src 'self' ${origin} data: blob: 'unsafe-inline'; script-src 'self' ${origin} 'unsafe-inline'; connect-src 'none'; form-action 'none'; frame-ancestors 'self'`);
  res.setHeader('Cache-Control', 'private, max-age=60');
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.sendFile(real, { dotfiles: 'deny' });
});

// ================================================================ authenticated

export const mcpRoutes = Router();

const ConfigBody = z.object({
  command: z.string().max(500).optional(),
  args: z.array(z.string().max(2000)).max(100).optional(),
  env: z.record(z.string().max(200), z.string().max(4000)).optional(),
  cwd: z.string().max(500).optional(),
  url: z.string().max(1000).optional(),
  headers: z.record(z.string().max(200), z.string().max(4000)).optional(),
  token: z.string().max(4000).optional(),
  timeoutSec: z.number().int().min(10).max(21600).optional(),
});
const ServerBody = z.object({
  name: z.string().trim().min(1).max(60),
  preset: z.string().max(40).nullish(),
  transport: z.enum(['stdio', 'http', 'sse']),
  auth: z.enum(['none', 'bearer', 'oauth']).default('none'),
  config: ConfigBody,
  enabled: z.boolean().optional(),
  disabledTools: z.array(z.string().max(200)).max(5000).optional(),
  // Shown in the UI only (an <img>): a small uploaded raster image, or an https image URL. No SVG data: URLs.
  logo: z.string().max(300_000).regex(/^(data:image\/(png|jpeg|webp|gif);base64,[A-Za-z0-9+/=]+|https:\/\/\S+)$/, 'The logo must be an image upload or an https:// image URL').nullish(),
});

/**
 * Which presets this machine could actually run.
 *
 * A catalogue of forty servers is a catalogue of guesses until something looks. This checks two cheap
 * things and nothing else: whether a stdio preset's command is on PATH, and whether an http preset's
 * address answers on loopback. It never starts a server, never sends a preset's credentials anywhere, and
 * only probes addresses that are already in the catalogue — the operator's own typed URLs are not touched.
 *
 * Owner only, because "which" runs a program on this machine, and a member of an organization is not
 * entitled to learn what the instance owner has installed.
 */
mcpRoutes.get('/mcp/presets/detect', async (req, res) => {
  const uid = userIdOf(req);
  if (!hostExecAllowed(uid)) return res.json({ detected: {}, why: 'Only the instance owner can look at what is installed on this machine.' });

  const { execFile } = await import('node:child_process');
  const { promisify } = await import('node:util');
  const run = promisify(execFile);
  const finder = process.platform === 'win32' ? 'where' : 'which';

  /** Is this program on PATH? A name from our own catalogue, never anything the user typed. */
  const onPath = async (cmd: string): Promise<string | null> => {
    if (!/^[a-zA-Z0-9._+-]{1,60}$/.test(cmd)) return null;
    try {
      const { stdout } = await run(finder, [cmd], { timeout: 2500, windowsHide: true });
      return stdout.split(/\r?\n/).find((l) => l.trim())?.trim() ?? null;
    } catch {
      return null;
    }
  };

  /** Does something answer here? Loopback only: a catalogue entry pointing elsewhere is not probed. */
  const answers = async (url: string): Promise<boolean> => {
    let u: URL;
    try {
      u = new URL(url);
    } catch {
      return false;
    }
    if (!['127.0.0.1', 'localhost', '::1', '[::1]'].includes(u.hostname)) return false;
    const stop = AbortSignal.timeout(1500);
    try {
      await fetch(u, { method: 'GET', signal: stop });
      return true;
    } catch (e: any) {
      // A server that refuses the request is still a server that is there; only a refused connection is a no.
      return !/ECONNREFUSED|fetch failed|ENOTFOUND/i.test(String(e?.cause?.code || e?.message || e));
    }
  };

  const detected: Record<string, { found: boolean; where?: string }> = {};
  await Promise.all(
    MCP_PRESETS.filter((p) => !p.custom).map(async (p) => {
      if (p.transport === 'stdio' && p.config.command) {
        // A launcher says nothing about the server behind it, so npx/uvx/docker are not evidence of anything.
        if (['npx', 'uvx', 'docker', 'node', 'python3', 'uv'].includes(p.config.command)) return;
        const where = await onPath(p.config.command);
        if (where) detected[p.key] = { found: true, where };
      } else if (p.config.url) {
        if (await answers(p.config.url)) detected[p.key] = { found: true, where: p.config.url };
      }
    }),
  );
  res.json({ detected });
});

mcpRoutes.get('/mcp/presets', (req, res) => res.json({ presets: MCP_PRESETS, groups: PRESET_GROUPS, hostExec: hostExecAllowed(userIdOf(req)) }));
/** Addresses and arguments often carry a key of their own: only admins of an organization see them. */
const hideConfig = (c: { url?: string }) => ({ url: c.url && URL.canParse(c.url) ? new URL(c.url).origin : undefined });
mcpRoutes.get('/mcp/servers', (req, res) => res.json(listServers(userIdOf(req)).map(publicServer).map((s) => (roleAllows('admin') ? s : { ...s, config: hideConfig(s.config) }))));

mcpRoutes.post('/mcp/servers', wrap(async (req, res) => {
  const uid = userIdOf(req);
  const s = createServer(uid, ServerBody.parse(req.body));
  // Try right away (OAuth servers usually answer "sign in first"; that's expected).
  let warning: string | undefined;
  try {
    await refreshTools(uid, s.id);
  } catch (e: any) {
    warning = String(e?.message || e);
  }
  res.json({ server: publicServer(getServer(uid, s.id)!), warning });
}));

mcpRoutes.patch('/mcp/servers/:id', wrap((req, res) => {
  const uid = userIdOf(req);
  res.json(publicServer(updateServer(uid, String(req.params.id), ServerBody.partial().parse(req.body))));
}));

mcpRoutes.delete('/mcp/servers/:id', wrap((req, res) => {
  const uid = userIdOf(req);
  const made = madeHere(getServer(uid, String(req.params.id))?.config.args);
  deleteServer(uid, String(req.params.id));
  // The file of a server made here goes with the last MCP server that runs it.
  if (made && !listServers(uid).some((s) => madeHere(s.config.args) === made)) {
    try {
      removeBuilt(uid, made);
    } catch {}
  }
  res.json({ ok: true });
}));

// ---------------------------------------------------------------- make a server from an API

const madeHere = (args?: string[]) => (args?.length === 1 ? args[0].match(/[\\/]mcp-servers[\\/](gen_[\w-]+)[\\/]server\.mjs$/)?.[1] : undefined);
const Env = z.record(z.string().regex(/^API_[A-Z0-9_]{1,60}$/), z.string().max(4000));

mcpRoutes.post('/mcp/generate/read', wrap(async (req, res) => {
  const uid = userIdOf(req);
  const b = z.object({ url: z.string().trim().url().max(2000).optional(), text: z.string().max(8_000_000).optional(), projectId: z.string().max(60).optional() }).parse(req.body);
  if (b.projectId && !get('SELECT 1 AS ok FROM projects WHERE id=? AND user_id=?', b.projectId, uid)) throw new Error('Project not found');
  const stop = new AbortController();
  res.on('close', () => !res.writableEnded && stop.abort());
  const d = await readApi(uid, { ...b, signal: stop.signal });
  res.json({
    id: d.id, source: d.source, model: d.model, title: d.api.title, baseUrl: d.api.baseUrl, warnings: d.warnings, maxTools: MAX_TOOLS,
    operations: d.api.operations.map((o) => ({ name: o.name, method: o.method, path: o.path, description: o.description.split('\n')[0].slice(0, 200), evidence: o.evidence, unsure: o.unsure })),
  });
}));

mcpRoutes.post('/mcp/generate/build', wrap(async (req, res) => {
  const b = z.object({ draft: z.string().max(60), tools: z.array(z.string().max(80)).min(1).max(5000) }).parse(req.body);
  draftOf(userIdOf(req), b.draft);
  res.json(await buildServer(userIdOf(req), b.draft, b.tools));
}));

/** One read-only call to the real API. It runs on this computer, so only for accounts that may do that. */
mcpRoutes.post('/mcp/generate/:id/try', wrap(async (req, res) => {
  const uid = userIdOf(req);
  if (!hostExecAllowed(uid)) throw new Error('Only the instance owner may run local servers. Download the server to use it elsewhere.');
  res.json(await tryServer(uid, String(req.params.id), Env.parse(req.body?.env || {})));
}));

mcpRoutes.post('/mcp/generate/:id/add', wrap(async (req, res) => {
  const uid = userIdOf(req);
  const id = String(req.params.id);
  const b = z.object({ name: z.string().trim().min(1).max(60), env: Env.default({}) }).parse(req.body);
  if (!builtOf(uid, id).report.ok) throw new Error('This server did not pass its tests, so it cannot be added');
  const s = createServer(uid, { name: b.name, transport: 'stdio', auth: 'none', config: { command: process.execPath, args: [builtFile(id)], env: Object.fromEntries(Object.entries(b.env).filter(([, v]) => v)) } });
  let warning: string | undefined;
  try {
    await refreshTools(uid, s.id);
  } catch (e: any) {
    warning = String(e?.message || e);
  }
  res.json({ server: publicServer(getServer(uid, s.id)!), warning });
}));

mcpRoutes.get('/mcp/generate/:id/zip', wrap(async (req, res) => {
  const id = String(req.params.id);
  builtOf(userIdOf(req), id);
  const { default: JSZip } = await import('jszip');
  const zip = new JSZip();
  for (const f of ['server.mjs', 'README.md']) zip.file(f, fs.readFileSync(path.join(path.dirname(builtFile(id)), f)));
  res.setHeader('Content-Disposition', 'attachment; filename="mcp-server.zip"');
  res.type('application/zip').send(await zip.generateAsync({ type: 'nodebuffer' }));
}));

/** Connect and (re)load the tool list. */
mcpRoutes.post('/mcp/servers/:id/refresh', wrap(async (req, res) => {
  const uid = userIdOf(req);
  try {
    await refreshTools(uid, String(req.params.id));
  } catch {}
  const s = getServer(uid, String(req.params.id));
  if (!s) return res.status(404).json({ error: 'Not found' });
  res.json(publicServer(s));
}));

mcpRoutes.post('/mcp/servers/:id/oauth/start', wrap(async (req, res) => {
  const { origin } = z.object({ origin: z.string().url().max(300) }).parse(req.body);
  res.json(await startOAuth(userIdOf(req), String(req.params.id), origin));
}));

mcpRoutes.post('/mcp/servers/:id/oauth/disconnect', wrap((req, res) => {
  disconnectOAuth(userIdOf(req), String(req.params.id));
  res.json(publicServer(getServer(userIdOf(req), String(req.params.id))!));
}));

// ---- media pipeline status (Settings page)
mcpRoutes.get('/media/status', (req, res) => res.json(mediaStatus(userIdOf(req))));

// ---- host access: the owner decides which other accounts may run programs on this machine
mcpRoutes.get('/host/accounts', (req, res) => {
  const uid = userIdOf(req);
  if (!isOwner(uid)) return res.json({ owner: false, mode: process.env.NEUROSPLOIT_HOST_EXEC || 'owner', accounts: [] });
  const granted: string[] = parse<any>(get('SELECT settings_json FROM users WHERE id=?', uid)?.settings_json, {}).hostExecUsers || [];
  res.json({
    owner: true,
    mode: process.env.NEUROSPLOIT_HOST_EXEC || 'owner',
    accounts: all('SELECT id, email, name, kind FROM users WHERE id != ? ORDER BY created_at', uid).map((u) => ({ id: u.id, email: u.kind === 'org' ? 'Organization: every member' : u.email, name: u.name, allowed: granted.includes(u.id) })),
  });
});
mcpRoutes.put('/host/accounts/:id', wrap((req, res) => {
  const uid = userIdOf(req);
  if (!isOwner(uid)) return res.status(403).json({ error: 'Only the instance owner can change host access' });
  const { allowed } = z.object({ allowed: z.boolean() }).parse(req.body);
  const target = String(req.params.id);
  if (!get('SELECT 1 AS ok FROM users WHERE id=?', target)) return res.status(404).json({ error: 'Not found' });
  const st = parse<any>(get('SELECT settings_json FROM users WHERE id=?', uid)?.settings_json, {});
  const set = new Set<string>(st.hostExecUsers || []);
  if (allowed) set.add(target);
  else set.delete(target);
  st.hostExecUsers = [...set];
  sqlRun('UPDATE users SET settings_json=? WHERE id=?', JSON.stringify(st), uid);
  res.json({ ok: true });
}));

// ---- image generation (Settings page)
mcpRoutes.get('/image/options', (req, res) => {
  const uid = userIdOf(req);
  const cfg = imageConfig(uid);
  res.json({
    providers: listProviders(uid).filter(canMakeImages).map((p) => ({ id: p.id, name: p.name, kind: p.kind, suggested: IMAGE_MODELS[p.kind] || [] })),
    current: cfg ? { providerId: cfg.provider.id, model: cfg.model, size: cfg.size, auto: !!cfg.auto, label: imageModelLabel(cfg.provider, cfg.model), subscription: cfg.provider.kind === 'cli-codex' } : null,
  });
});
/** Image doctor: every way this account can make images, checked now, in the order Automatic tries them. */
mcpRoutes.get('/image/doctor', wrap(async (req, res) => {
  res.json(await imageDoctor(userIdOf(req), (kind, bin) => cliStatus(kind, bin)));
}));
/** Try the configured image model with a prompt; the image becomes an artifact with no run. */
mcpRoutes.post('/image/test', wrap(async (req, res) => {
  const uid = userIdOf(req);
  const cfg = imageConfig(uid);
  if (!cfg) return res.status(400).json({ error: 'No image provider: connect Codex CLI or an API provider with image models' });
  const pid = typeof req.body?.providerId === 'string' ? req.body.providerId : null;
  const target = pid ? imageCandidates(uid).find((c) => c.provider.id === pid) || cfg : cfg;
  let imgs;
  try {
    imgs = await makeImages(target.provider, target.model, 'A small lighthouse on a cliff at dusk, cinematic, minimal', '1024x1024', 1, AbortSignal.timeout(target.provider.kind === 'cli-codex' ? 600_000 : 180_000));
  } catch (e: any) {
    markImageFailure(target.provider, String(e?.message || e));
    throw e;
  }
  saveInlineMedia({ userId: uid, base64: imgs[0].b64, mime: imgs[0].mime, hint: 'image-test', source: 'image' });
  res.json({ ok: true, preview: `data:${imgs[0].mime};base64,${imgs[0].b64}` });
}));

// ---- artifacts
mcpRoutes.get('/runs/:id/artifacts', (req, res) => res.json(artifactsOfRun(userIdOf(req), String(req.params.id))));
/** The pictures taken while a run's app was tried, by id (signed links). */
mcpRoutes.get('/runs/:id/shots', (req, res) => res.json(shotsOfRun(userIdOf(req), String(req.params.id))));
mcpRoutes.get('/sessions/:id/artifacts', (req, res) => res.json(artifactsOfSession(userIdOf(req), String(req.params.id))));
mcpRoutes.get('/projects/:id/artifacts', (req, res) => {
  if (!get('SELECT 1 AS ok FROM projects WHERE id=? AND user_id=?', req.params.id, userIdOf(req))) return res.status(404).json({ error: 'Not found' });
  res.json(artifactsOfProject(userIdOf(req), String(req.params.id)));
});
// Open the folder of a run's files on the machine NeuroSploit runs on (Finder, Explorer or the Linux file manager).
// Only for someone using that machine (a loopback request) who may run programs on the host.
mcpRoutes.post('/artifacts/:id/reveal', wrap(async (req, res) => {
  const uid = userIdOf(req);
  const r = get('SELECT path, name FROM artifacts WHERE id=? AND user_id=?', String(req.params.id), uid);
  if (!r) return res.status(404).json({ error: 'Not found' });
  const local = isLocalRequest(req);
  if (!local || !hostExecAllowed(uid)) return res.status(403).json({ error: 'Opening folders works only on the computer NeuroSploit runs on' });
  const root = req.body?.target === 'root';
  // The run's folder: the file's path without its run-relative name (canal-dark/ep/x.mp4 → the output folder).
  const dir = root && r.path.endsWith('/' + r.name) ? r.path.slice(0, -r.name.length - 1) : path.dirname(r.path);
  if (!fs.existsSync(root ? dir : r.path)) return res.status(404).json({ error: `Not found on disk: ${root ? dir : r.path}` });
  const [bin, args] = process.platform === 'darwin' ? ['open', root ? [dir] : ['-R', r.path]]
    : process.platform === 'win32' ? ['explorer.exe', root ? [dir] : [`/select,${r.path}`]]
    : ['xdg-open', [root ? dir : path.dirname(r.path)]];
  await new Promise<void>((resolve, reject) => execFile(bin, args, { timeout: 10_000 }, (e) => (e && process.platform !== 'win32' ? reject(new Error(`Could not open the folder: ${e.message}`)) : resolve())));
  res.json({ ok: true, path: root ? dir : r.path });
}));
mcpRoutes.delete('/artifacts/:id', wrap((req, res) => {
  removeArtifact(userIdOf(req), String(req.params.id));
  res.json({ ok: true });
}));
