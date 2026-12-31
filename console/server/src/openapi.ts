/** The OpenAPI description of /api/v1, served at /api/v1/openapi.json. A test checks that it lists exactly the routes there are. */
import { SCOPES } from './api-keys.ts';
import { RUN_STATUS } from './public-api.ts';

const ref = (n: string) => ({ $ref: `#/components/schemas/${n}` });
const str = { type: 'string' };
const nullable = (type: string, extra = {}) => ({ type: [type, 'null'], ...extra });
const time = nullable('string', { format: 'date-time' });
const object = (properties: Record<string, unknown>, optional: string[] = []) => ({ type: 'object', properties, required: Object.keys(properties).filter((k) => !optional.includes(k)) });
const list = (items: unknown) => ({ type: 'array', items });
const json = (schema: unknown, description = 'OK') => ({ description, content: { 'application/json': { schema } } });
const id = { name: 'id', in: 'path', required: true, schema: str };
const query = (name: string, schema: unknown, description: string, required = false) => ({ name, in: 'query', required, schema, description });
const op = (operationId: string, summary: string, scope: string, ok: Record<string, unknown>, more: Record<string, unknown> = {}) => ({
  operationId, summary, description: scope === 'any' ? 'Any key.' : `Needs the "${scope}" permission.`, ...more,
  responses: { ...ok, default: json(ref('Error'), 'Error') },
});
const body = (schema: unknown, required = true) => ({ requestBody: { required, content: { 'application/json': { schema } } } });

const workflow = { id: str, name: str, description: str, created_at: time, updated_at: time };
const brief = { id: str, workflow_id: nullable('string'), workflow_name: str, status: { type: 'string', enum: [...RUN_STATUS] }, error: nullable('string'), resumes_at: time, started_at: time, finished_at: time };

export const openapi = {
  openapi: '3.1.0',
  info: { title: 'Workflow API', version: '1', description: 'Create workflows, run them and read results with proof of what was delivered.' },
  servers: [{ url: '/api/v1' }],
  security: [{ key: [] }],
  paths: {
    '/key': { get: op('getKey', 'What this key may do', 'any', { 200: json(ref('Key')) }) },
    '/workflows': {
      get: op('listWorkflows', 'List workflows', 'read', { 200: json(object({ data: list(ref('Workflow')) })) }),
      post: op('createWorkflow', 'Create a workflow from a request in plain words or from a workflow file', 'write', { 201: json(ref('NewWorkflow'), 'Created') }, body({
        type: 'object', additionalProperties: false, description: 'Send either "definition", or "prompt" and/or "requirements".',
        properties: { prompt: { ...str, description: 'What the workflow should do. A model designs it; this can take a minute.' }, requirements: { ...str, maxLength: 200_000, description: 'The text of a requirements file in Markdown. Every item becomes a deliverable, checked at the end of each run.' }, definition: { type: ['object', 'string'], description: 'The content of a workflow file.' }, name: { ...str, maxLength: 80 } },
      })),
    },
    '/workflows/{id}': { get: op('getWorkflow', 'Read a workflow', 'read', { 200: json(ref('Workflow')) }, { parameters: [id] }) },
    '/workflows/{id}/definition': { get: op('getWorkflowDefinition', 'The workflow as a portable file', 'read', { 200: json({ type: 'object' }) }, { parameters: [id] }) },
    '/workflows/{id}/runs': {
      post: op('startRun', 'Start a workflow', 'run', { 201: json(ref('Run'), 'Started'), 200: json(ref('Run'), 'Already started with this Idempotency-Key') }, {
        parameters: [id, { name: 'Idempotency-Key', in: 'header', required: false, schema: { ...str, maxLength: 200 }, description: 'Repeating a request with the same value never starts a second run.' }],
        ...body({ type: 'object', additionalProperties: false, properties: { input: { ...str, maxLength: 200_000 } } }, false),
      }),
    },
    '/runs': { get: op('listRuns', 'List runs, newest first', 'read', { 200: json(object({ data: list(ref('RunBrief')), next_cursor: nullable('string') })) }, { parameters: [query('workflow_id', str, 'Only runs of this workflow'), query('limit', { type: 'integer', minimum: 1, maximum: 100, default: 20 }, 'How many'), query('cursor', str, 'next_cursor of the previous page')] }) },
    '/runs/{id}': { get: op('getRun', 'Read a run', 'read', { 200: json(ref('Run')) }, { parameters: [id, query('wait', { type: 'integer', minimum: 0, maximum: 60, default: 0 }, 'Hold the answer until the run stops running, for this many seconds at most')] }) },
    '/runs/{id}/events': { get: op('watchRun', 'Follow a run live (server-sent events: run, step, done)', 'read', { 200: { description: 'Event stream', content: { 'text/event-stream': { schema: str } } } }, { parameters: [id] }) },
    '/runs/{id}/files': { get: op('listRunFiles', 'Files the run produced', 'read', { 200: json(object({ data: list(object({ name: str, size: { type: 'integer' }, changed: { type: 'boolean' } })) })) }, { parameters: [id] }) },
    '/runs/{id}/files/content': { get: op('downloadRunFile', 'Download one file', 'read', { 200: { description: 'The file', content: { '*/*': {} } } }, { parameters: [id, query('name', str, 'The name given by the list', true)] }) },
    '/runs/{id}/stop': { post: op('stopRun', 'Stop a run', 'run', { 200: json(ref('Run')) }, { parameters: [id] }) },
    '/runs/{id}/resume': { post: op('resumeRun', 'Resume a failed or stopped run, keeping finished steps', 'run', { 200: json(ref('Run')) }, { parameters: [id] }) },
  },
  components: {
    securitySchemes: { key: { type: 'http', scheme: 'bearer' } },
    schemas: {
      Error: object({ error: object({ code: str, message: str }) }),
      Key: object({ id: str, name: str, scopes: list({ type: 'string', enum: [...SCOPES] }), workflows: nullable('array', { items: str }), expires_at: time }),
      Workflow: object(workflow),
      NewWorkflow: object({ ...workflow, steps: list(object({ id: str, type: str, name: str })), deliverables: list(str), warnings: list(str) }),
      RunBrief: object(brief),
      Run: object({
        ...brief, output: nullable('string'),
        waiting_for: list(object({ step: str, question: str })),
        steps: list(object({ id: str, name: str, status: str, error: nullable('string') })),
        deliverables: list(ref('Deliverable')),
        usage: object({ input_tokens: { type: 'integer' }, output_tokens: { type: 'integer' }, estimated_cost_usd: nullable('number') }),
      }),
      Deliverable: object({ requirement: nullable('string'), title: str, path: nullable('string'), required: { type: 'boolean' }, criteria: list(str), status: { type: 'string', enum: ['pending', 'passed', 'failed', 'not_verified'] }, proof: { type: ['string', 'null'], enum: ['test', 'build', 'inspection', null], description: 'How a passed item was proved: a test written before the code, building it and running its checks, or an independent look at the result' }, evidence: nullable('string'), missing: nullable('string'), files: list(str) }),
    },
  },
};
