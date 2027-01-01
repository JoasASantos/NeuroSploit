/** /api/mcp: NeuroSploit as an MCP server (streamable HTTP, no session), so Claude Code, Codex and others can create and run workflows with an API key. */
import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { StreamableHTTPServerTransport } from '@modelcontextprotocol/sdk/server/streamableHttp.js';
import { Router } from 'express';
import { z } from 'zod';
import { ApiError, keyOf, requireKey, type ApiKey, type Scope } from '../api-keys.ts';
import * as pub from '../public-api.ts';
import { currentVersion } from '../version.ts';

const INSTRUCTIONS = `Run multi-agent workflows on the person's own installation.
Usual order: list_workflows (reuse one that fits) or create_workflow, then run_workflow, then get_run until status is completed, failed or cancelled.
- "deliverables" is the proof: each is passed, failed or not_verified, with evidence. Report failed and not_verified ones as such; completed alone does not mean everything was proved, and an empty list means nothing was checked.
- status waiting: the person must answer "waiting_for" in the app. You cannot approve it; tell them and stop polling.
- status paused: the models are out of usage; it goes on by itself at resumes_at.
- Runs spend the person's usage. Do not start one twice: get_run shows how it is going, and resume_run continues a failed or stopped one keeping finished steps.`;

/** Long enough to save polling, short enough for clients that give up after a minute. */
const MAX_WAIT = 50;
const MAX_TEXT = 40_000;
const cut = (s: string) => (s.length > MAX_TEXT ? `${s.slice(0, MAX_TEXT)}\n[cut: ${s.length - MAX_TEXT} more characters]` : s);
const show = (r: pub.PublicRun) => ({ ...r, output: r.output && cut(r.output) });

export function mcpServerFor(k: ApiKey): McpServer {
  const server = new McpServer({ name: 'workflows', version: currentVersion() }, { instructions: INSTRUCTIONS });
  const tool = <S extends z.ZodRawShape>(name: string, scope: Scope, hints: { readOnlyHint?: boolean; destructiveHint?: boolean; idempotentHint?: boolean }, description: string, shape: S, fn: (a: z.infer<z.ZodObject<S>>, signal: AbortSignal) => unknown) => {
    // A key is only offered what it may do.
    if (!k.scopes.includes(scope)) return;
    server.registerTool(name, { description, inputSchema: shape, annotations: { openWorldHint: !hints.readOnlyHint, ...hints } }, (async (a: any, extra: { signal: AbortSignal }) => {
      try {
        const r = await fn(a, extra.signal);
        return { content: [{ type: 'text', text: typeof r === 'string' ? r : JSON.stringify(r) }] };
      } catch (e: any) {
        if (!(e instanceof ApiError)) console.error('[mcp server]', name, e);
        return { isError: true, content: [{ type: 'text', text: e instanceof ApiError ? `${e.code}: ${e.message}` : 'Something went wrong in NeuroSploit. See the server log.' }] };
      }
    }) as any);
  };
  const look = { readOnlyHint: true };
  const run_id = z.string().describe('The run, as run_workflow gave it');
  const wait_seconds = z.number().int().min(0).max(MAX_WAIT).optional().describe(`Wait up to this long for it to stop running (default ${MAX_WAIT})`);

  tool('list_workflows', 'read', look, 'Workflows that already exist, newest first.', {}, () => pub.listWorkflows(k));
  tool('create_workflow', 'write', { destructiveHint: false }, 'Create a workflow. Give "prompt" (what it should do and hand over; a model designs it, which can take a minute), "requirements" (the text of a REQUIREMENTS.md: every item is checked at the end), or both; or "definition" (the JSON of a workflow file). It does not run it.', {
    prompt: z.string().min(1).max(50_000).optional(), requirements: z.string().min(1).max(200_000).optional().describe('Markdown. Items listed under a "Requirements" heading, or checkboxes; nested items are the checks of each one'), definition: z.string().optional().describe('Workflow file, as JSON text'), name: z.string().min(1).max(80).optional(),
  }, (a, signal) => {
    if ((a.prompt === undefined && a.requirements === undefined) === (a.definition === undefined)) throw new ApiError(400, 'invalid_request', 'Give either "definition", or "prompt" and/or "requirements".');
    return pub.createWorkflow(k, a, signal);
  });
  tool('run_workflow', 'run', { destructiveHint: false }, 'Start a workflow and wait a little for the result. If it comes back "running", follow it with get_run.', {
    workflow_id: z.string(), input: z.string().max(200_000).optional().describe('What to work on; without it, the workflow uses its own'), wait_seconds,
    request_id: z.string().min(1).max(200).optional().describe('Any value of yours. Calling again with the same one gives the run already started instead of a second one.'),
  }, async (a, signal) => {
    const { run } = pub.startWorkflow(k, a.workflow_id, { input: a.input, once: a.request_id });
    return show(await pub.waitForRun(k, run.id, a.wait_seconds ?? MAX_WAIT, signal));
  });
  tool('get_run', 'read', look, 'How a run is going: status, steps, output, and deliverables with their proof.', { run_id, wait_seconds }, async (a, signal) => show(await pub.waitForRun(k, a.run_id, a.wait_seconds ?? MAX_WAIT, signal)));
  tool('list_runs', 'read', look, 'Runs, newest first.', { workflow_id: z.string().optional(), limit: z.number().int().min(1).max(100).optional(), cursor: z.string().optional() }, (a) => pub.listRuns(k, a));
  tool('list_run_files', 'read', look, 'Files a run produced.', { run_id }, (a) => pub.runFiles(k, a.run_id));
  tool('read_run_file', 'read', look, 'Read a text file a run produced. Other files are downloaded with the HTTP API.', { run_id, name: z.string().describe('The name from list_run_files') }, (a) => cut(pub.runFileText(k, a.run_id, a.name)));
  tool('stop_run', 'run', { destructiveHint: true }, 'Stop a run. Finished steps are kept.', { run_id }, (a) => show(pub.stopRun(k, a.run_id)));
  tool('resume_run', 'run', { destructiveHint: false }, 'Continue a failed or stopped run. Finished steps are not done again.', { run_id }, (a) => show(pub.resumeRun(k, a.run_id)));
  return server;
}

export const mcpServerRoutes = Router();
mcpServerRoutes.post('/', requireKey, async (req, res) => {
  const server = mcpServerFor(keyOf(req));
  const transport = new StreamableHTTPServerTransport({ sessionIdGenerator: undefined, enableJsonResponse: true });
  res.on('close', () => void server.close());
  try {
    await server.connect(transport as any);
    await transport.handleRequest(req, res, req.body);
  } catch (e) {
    console.error('[mcp server]', e);
    if (!res.headersSent) res.status(500).json({ jsonrpc: '2.0', error: { code: -32603, message: 'Internal error' }, id: null });
  }
});
// No session to stream from or end.
mcpServerRoutes.all('/', (_req, res) => void res.status(405).set('Allow', 'POST').json({ jsonrpc: '2.0', error: { code: -32000, message: 'Method not allowed' }, id: null }));
