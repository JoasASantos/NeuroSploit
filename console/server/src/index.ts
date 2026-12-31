import express from 'express';
import fs from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import { attachBrowserBridge } from './browser-bridge.ts';
import { ensureAdmin } from './bootstrap.ts';
import { run as sqlRun } from './db.ts';
import { resumeInterruptedRuns } from './engine/executor.ts';
import { attachTerminal } from './terminal/terminal.ts';
import { setBudgetNotifier } from './engine/budget.ts';
import { notifyUser } from './engine/notify.ts';
import { startTelemetry } from './engine/telemetry.ts';
import { startScheduler } from './engine/scheduler.ts';
import { api, refreshCliModelsOnStartup } from './routes/api.ts';
import { getRemotePort, setRemotePort } from './remote.ts';
import { autoStartTunnel } from './tunnel.ts';
import { APP_CSP } from './web-security.ts';

const app = express();
app.disable('x-powered-by');
app.set('trust proxy', 'loopback');
app.use(express.json({ limit: '10mb' }));
app.use(express.text({ limit: '2mb', type: 'text/*' }));
app.use((_req, res, next) => {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('Referrer-Policy', 'same-origin');
  // No other site may put NeuroSploit in a frame and trick someone into clicking Approve.
  res.setHeader('X-Frame-Options', 'SAMEORIGIN');
  next();
});

app.use('/api', api);
// A body that is not valid JSON, or too large: say so in JSON.
app.use('/api', (e: any, req: express.Request, res: express.Response, next: express.NextFunction) => {
  if (res.headersSent) return next(e);
  const status = e?.status >= 400 && e.status < 500 ? e.status : 500;
  if (status === 500) console.error(e);
  const message = status === 500 ? 'Something went wrong. See the server log.' : String(e.message);
  res.status(status).json({ error: req.path.startsWith('/v1/') ? { code: status === 500 ? 'internal_error' : 'invalid_request', message } : message });
});

// Production: serve the built web app.
const dist = path.resolve(import.meta.dirname, '../../web/dist');
if (fs.existsSync(dist)) {
  app.use(express.static(dist, { index: false, maxAge: '1h' }));
  app.get(/^(?!\/api).*/, (_req, res) => {
    res.setHeader('Content-Security-Policy', APP_CSP);
    res.sendFile(path.join(dist, 'index.html'));
  });
}

// A stray rejected promise (a late reply on a closed request, say) must not take down every run in progress.
process.on('unhandledRejection', (e) => console.error('[unhandled rejection]', e));

ensureAdmin();
startTelemetry();
setBudgetNotifier((userId, n) => notifyUser(userId, n));

const port = Number(process.env.PORT) || 8787;
const host = process.env.HOST || '127.0.0.1';
// A clean stop (Ctrl-C, node --watch reload, docker stop) is not a crash: runs in progress resume at the next start
// without using up their resume attempts (those guard against runs that bring the server down).
for (const sig of ['SIGTERM', 'SIGINT'] as const)
  process.once(sig, () => {
    try {
      sqlRun("UPDATE runs SET resumes=0 WHERE status IN ('running','waiting')");
    } catch {}
    process.exit(0);
  });

const server = http.createServer(app);
attachBrowserBridge(server);
attachTerminal(server);

server.listen(port, host, () => {
  console.log(`⚡ NeuroSploit API listening on http://${host}:${port}`);
  startScheduler();
  void refreshCliModelsOnStartup();
  resumeInterruptedRuns();
});

// Tunnels (Settings → Remote access) forward here: the same app, but nothing on this port counts as a request
// from this machine (no terminal, no opening Finder, no browser-extension socket). Loopback only.
const remote = http.createServer(app);
let tries = 0;
remote.on('error', (e: any) => {
  // Taken by another program (Docker Desktop likes 8788): try the next ports.
  if (e.code === 'EADDRINUSE' && tries++ < 20) return remote.listen(setRemotePort(getRemotePort() + 1), '127.0.0.1');
  console.error(`[remote] port ${getRemotePort()}:`, e.message);
});
remote.on('listening', () => {
  console.log(`  remote access port (for tunnels): http://127.0.0.1:${getRemotePort()}`);
  autoStartTunnel();
});
remote.listen(getRemotePort(), '127.0.0.1');
