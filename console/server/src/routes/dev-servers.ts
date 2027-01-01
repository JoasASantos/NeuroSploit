/** Preview tab's launch list: the run's dev servers (frontend, backend…), started and stopped on demand. */
import { Router, type Request, type Response } from 'express';
import fs from 'node:fs';
import path from 'node:path';
import { hostExecAllowed, userIdOf } from '../security.ts';
import { isLocalRequest } from '../remote.ts';
import { terminalFolder } from '../terminal/terminal.ts';
import { launchConfig, serverLogs, serverStatus, startServer, stopServer } from '../dev-servers.ts';

export const devServerRoutes = Router();

const allowed = (req: Request) => isLocalRequest(req) && hostExecAllowed(userIdOf(req));

function context(req: Request, res: Response) {
  const uid = userIdOf(req);
  if (!allowed(req)) {
    res.status(403).json({ error: 'Starting servers runs programs on this machine: open NeuroSploit on this computer, with Host access on (Settings → Code Execution).' });
    return null;
  }
  const { dir, why } = terminalFolder(uid, String(req.params.id));
  return { uid, dir, why, cfg: launchConfig(dir) };
}

devServerRoutes.get('/runs/:id/servers', (req, res) => {
  const uid = userIdOf(req);
  if (!allowed(req)) return res.json({ allowed: false, servers: [] });
  const { dir, why } = terminalFolder(uid, String(req.params.id));
  const cfg = launchConfig(dir);
  res.json({ allowed: true, dir, why, source: cfg.source, file: cfg.file ? path.relative(dir, cfg.file) : null, servers: cfg.servers.map((s) => serverStatus(uid, dir, s)) });
});

devServerRoutes.post('/runs/:id/servers/:name/start', async (req, res) => {
  const c = context(req, res);
  if (!c) return;
  const s = c.cfg.servers.find((x) => x.name === req.params.name);
  if (!s) return res.status(404).json({ error: 'No such server' });
  try {
    await startServer(c.uid, c.dir, s);
    res.json(serverStatus(c.uid, c.dir, s));
  } catch (e: any) {
    res.status(400).json({ error: String(e?.message || e) });
  }
});

devServerRoutes.post('/runs/:id/servers/:name/stop', async (req, res) => {
  const c = context(req, res);
  if (!c) return;
  await stopServer(c.uid, c.dir, String(req.params.name));
  const s = c.cfg.servers.find((x) => x.name === req.params.name);
  res.json(s ? serverStatus(c.uid, c.dir, s) : { ok: true });
});

devServerRoutes.get('/runs/:id/servers/:name/logs', (req, res) => {
  const c = context(req, res);
  if (!c) return;
  res.json({ lines: serverLogs(c.uid, c.dir, String(req.params.name)).slice(-400) });
});

/** Write the detected list to .neurosploit/launch.json so it can be edited. */
devServerRoutes.post('/runs/:id/servers/config', (req, res) => {
  const c = context(req, res);
  if (!c) return;
  const file = path.join(c.dir, '.neurosploit', 'launch.json');
  if (!fs.existsSync(file)) {
    fs.mkdirSync(path.dirname(file), { recursive: true });
    const servers = c.cfg.servers.length ? c.cfg.servers : [{ name: 'app', command: 'npm run dev', port: 5173 }];
    fs.writeFileSync(file, JSON.stringify({ servers }, null, 2) + '\n');
  }
  res.json({ file: path.relative(c.dir, file), path: file });
});
