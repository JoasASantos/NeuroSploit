/**
 * Tool bridge for Claude Code: the agent's NeuroSploit tools are served to the CLI as a local stdio MCP server
 * (bridge-mcp.ts) instead of the text <tool_call> protocol. Claude Code then sees them as real tools next to
 * its MCP tools, and one CLI process can call them as often as it needs.
 *
 * Each CLI call gets a random token; the stdio server reaches back through /api/bridge/:token/...
 * (localhost only, the token is the only credential and dies with the call).
 */
import { isLocalRequest } from '../remote.ts';
import crypto from 'node:crypto';
import path from 'node:path';
import { Router } from 'express';
import type { ToolDef, ToolImage } from '../types.ts';

export interface BridgeSession {
  defs: ToolDef[];
  call: (name: string, args: Record<string, unknown>) => Promise<{ result: string; error?: boolean; images?: ToolImage[] }>;
  busy: number;
}

interface Job {
  done: boolean;
  result?: string;
  error?: boolean;
  images?: ToolImage[];
  waiters: Array<() => void>;
}

const sessions = new Map<string, BridgeSession & { jobs: Map<string, Job> }>();

export const BRIDGE_SERVER = 'neurosploit';
const SCRIPT = path.join(import.meta.dirname, 'bridge-mcp.ts');

export function openBridge(defs: ToolDef[], call: BridgeSession['call']) {
  const token = crypto.randomBytes(24).toString('base64url');
  const s = { defs, call, busy: 0, jobs: new Map<string, Job>() };
  sessions.set(token, s);
  const port = Number(process.env.PORT) || 8787;
  return {
    token,
    /** Entry for Claude Code's --mcp-config. */
    server: {
      type: 'stdio',
      command: process.execPath,
      args: [SCRIPT],
      env: { NEUROSPLOIT_BRIDGE_URL: `http://127.0.0.1:${port}/api/bridge/${token}` },
    },
    allowedTool: `mcp__${BRIDGE_SERVER}`,
    /** True while a bridged tool call is running (the CLI is silent then, but not stuck). */
    busy: () => s.busy > 0,
    close: () => sessions.delete(token),
  };
}

function localOnly(ip: string | undefined) {
  return ip === '127.0.0.1' || ip === '::1' || ip === '::ffff:127.0.0.1';
}

export const bridgeRoutes = Router();

bridgeRoutes.use('/bridge/:token', (req, res, next) => {
  // Only the CLI process on this machine (never through a tunnel), with the run's secret token.
  if (!localOnly(req.socket.remoteAddress) || !isLocalRequest(req) || !sessions.has(req.params.token)) return void res.status(404).json({ error: 'Not found' });
  next();
});

bridgeRoutes.get('/bridge/:token/tools', (req, res) => {
  const s = sessions.get(req.params.token)!;
  res.json({ tools: s.defs.map((d) => ({ name: d.name, description: d.description, inputSchema: d.parameters || { type: 'object', properties: {} } })) });
});

bridgeRoutes.post('/bridge/:token/call', (req, res) => {
  const s = sessions.get(req.params.token)!;
  const name = String(req.body?.name || '');
  const args = req.body?.args && typeof req.body.args === 'object' ? req.body.args : {};
  const id = crypto.randomBytes(8).toString('hex');
  const job: Job = { done: false, waiters: [] };
  s.jobs.set(id, job);
  s.busy++;
  s.call(name, args)
    .then((r) => Object.assign(job, r), (e) => Object.assign(job, { result: `ERROR: ${e?.message || e}`, error: true }))
    .finally(() => {
      s.busy--;
      job.done = true;
      for (const w of job.waiters.splice(0)) {
        try {
          w();
        } catch (e) {
          console.error('[bridge]', e);
        }
      }
    });
  res.json({ job: id });
});

bridgeRoutes.get('/bridge/:token/jobs/:job', (req, res) => {
  const s = sessions.get(req.params.token)!;
  const job = s.jobs.get(req.params.job);
  if (!job) return void res.status(404).json({ error: 'No such job' });
  let sent = false;
  const reply = () => {
    if (sent || res.headersSent) return;
    sent = true;
    job.waiters = job.waiters.filter((w) => w !== wake);
    if (!job.done) return void res.json({ done: false });
    s.jobs.delete(req.params.job);
    res.json({ done: true, result: job.result, error: !!job.error, images: job.images });
  };
  const wake = () => {
    clearTimeout(t);
    reply();
  };
  if (job.done) return reply();
  const wait = Math.min(Number(req.query.wait) || 0, 30) * 1000;
  // One answer per request: a timeout (still running) or the result, whichever comes first.
  const t = setTimeout(reply, wait);
  job.waiters.push(wake);
  req.on('close', () => {
    clearTimeout(t);
    job.waiters = job.waiters.filter((w) => w !== wake);
  });
});
