/** /api/v1: the API for programs outside NeuroSploit, used with an API key. Shapes here are a public contract, described in openapi.ts. */
import path from 'node:path';
import { Router, type Request, type Response } from 'express';
import { z } from 'zod';
import { ApiError, keyOf, keyWorks, requireKey, requireScope, sendError } from '../api-keys.ts';
import { mimeOf } from '../engine/artifacts.ts';
import { openapi } from '../openapi.ts';
import * as pub from '../public-api.ts';

export const v1 = Router();
v1.get('/openapi.json', (_req, res) => res.json(openapi));
v1.use(requireKey);

const wrap = (fn: (req: Request, res: Response) => any) => async (req: Request, res: Response) => {
  try {
    await fn(req, res);
  } catch (e: any) {
    if (res.headersSent) return void res.end();
    if (e instanceof ApiError) return sendError(res, e);
    if (e instanceof z.ZodError) return sendError(res, new ApiError(400, 'invalid_request', e.issues.map((i) => `${i.path.join('.') || 'request'}: ${i.message}`).join('; ')));
    console.error(e);
    sendError(res, new ApiError(500, 'internal_error', 'Something went wrong in NeuroSploit. See the server log.'));
  }
};
const idOf = (req: Request) => String(req.params.id);
/** Aborts when the caller hangs up. */
const gone = (res: Response) => {
  const c = new AbortController();
  res.on('close', () => c.abort());
  return c.signal;
};

/** What this key may do: a way to check that it works. */
v1.get('/key', wrap((req, res) => {
  const k = keyOf(req);
  res.json({ id: k.id, name: k.name, scopes: k.scopes, workflows: k.workflows, expires_at: k.expiresAt ? new Date(k.expiresAt).toISOString() : null });
}));

const read = requireScope('read');
const run = requireScope('run');

v1.get('/workflows', read, wrap((req, res) => res.json({ data: pub.listWorkflows(keyOf(req)) })));
const CreateBody = z.strictObject({ definition: z.union([z.string(), z.record(z.string(), z.any())]).optional(), prompt: z.string().trim().min(1).max(50_000).optional(), requirements: z.string().trim().min(1).max(200_000).optional(), name: z.string().trim().min(1).max(80).optional() })
  .refine((b) => (b.definition === undefined) !== (b.prompt === undefined && b.requirements === undefined), 'send either "definition", or "prompt" and/or "requirements"');
v1.post('/workflows', requireScope('write'), wrap(async (req, res) => res.status(201).json(await pub.createWorkflow(keyOf(req), CreateBody.parse(req.body ?? {}), gone(res)))));
v1.get('/workflows/:id', read, wrap((req, res) => res.json(pub.readWorkflow(keyOf(req), idOf(req)))));
v1.get('/workflows/:id/definition', read, wrap((req, res) => res.json(pub.workflowDefinition(keyOf(req), idOf(req)))));

const RunBody = z.strictObject({ input: z.string().max(200_000).optional() });
v1.post('/workflows/:id/runs', run, wrap((req, res) => {
  const once = req.get('idempotency-key');
  if (once !== undefined && (!once.trim() || once.length > 200)) throw new ApiError(400, 'invalid_request', 'Idempotency-Key: 1 to 200 characters.');
  const r = pub.startWorkflow(keyOf(req), idOf(req), { ...RunBody.parse(req.body ?? {}), once });
  res.status(r.created ? 201 : 200).json(r.run);
}));

const RunsQuery = z.object({ workflow_id: z.string().optional(), limit: z.coerce.number().int().min(1).max(100).optional(), cursor: z.string().optional() });
v1.get('/runs', read, wrap((req, res) => res.json(pub.listRuns(keyOf(req), RunsQuery.parse(req.query)))));
const WaitQuery = z.object({ wait: z.coerce.number().int().min(0).max(60).default(0) });
v1.get('/runs/:id', read, wrap(async (req, res) => res.json(await pub.waitForRun(keyOf(req), idOf(req), WaitQuery.parse(req.query).wait, gone(res)))));

v1.get('/runs/:id/events', read, wrap(async (req, res) => {
  const k = keyOf(req);
  pub.readRun(k, idOf(req)); // 404 before the stream opens
  res.writeHead(200, { 'content-type': 'text/event-stream', 'cache-control': 'no-cache, no-transform', 'x-accel-buffering': 'no' });
  for await (const e of pub.watchRun(k, idOf(req), () => keyWorks(k.id), gone(res))) res.write(e.event === 'ping' ? ': ping\n\n' : `event: ${e.event}\ndata: ${JSON.stringify(e.data)}\n\n`);
  res.end();
}));

v1.get('/runs/:id/files', read, wrap((req, res) => res.json({ data: pub.runFiles(keyOf(req), idOf(req)) })));
v1.get('/runs/:id/files/content', read, wrap((req, res) => {
  const f = pub.runFile(keyOf(req), idOf(req), z.object({ name: z.string().min(1) }).parse(req.query).name);
  res.setHeader('Content-Disposition', `attachment; filename*=UTF-8''${encodeURIComponent(path.basename(f.name))}`);
  res.type(mimeOf(f.name) || (f.content === undefined ? 'application/octet-stream' : 'text/plain'));
  if (f.content !== undefined) return res.send(f.content);
  res.sendFile(f.file!, { dotfiles: 'allow' }, (e) => e && !res.headersSent && sendError(res, new ApiError(404, 'not_found', 'The file is no longer on disk.')));
}));

v1.post('/runs/:id/stop', run, wrap((req, res) => res.json(pub.stopRun(keyOf(req), idOf(req)))));
v1.post('/runs/:id/resume', run, wrap((req, res) => res.json(pub.resumeRun(keyOf(req), idOf(req)))));

v1.use((_req, res) => sendError(res, new ApiError(404, 'not_found', 'No such endpoint.')));
