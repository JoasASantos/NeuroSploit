/** Client for the workflow API. No dependencies; works in Node 20+, Deno, Bun and edge runtimes. Keep the key on your server. */

export type RunStatus = 'running' | 'waiting' | 'paused' | 'completed' | 'failed' | 'cancelled';
export type Proof = 'pending' | 'passed' | 'failed' | 'not_verified';

export interface Workflow { id: string; name: string; description: string; created_at: string | null; updated_at: string | null }
export interface NewWorkflow extends Workflow {
  steps: { id: string; type: string; name: string }[];
  deliverables: string[];
  /** What did not match on this installation, such as a model that is not connected. */
  warnings: string[];
}
export interface Deliverable {
  /** Its number in the requirements file, when it came from one. */
  requirement: string | null;
  title: string;
  path: string | null;
  required: boolean;
  criteria: string[];
  status: Proof;
  evidence: string | null;
  /** How a passed item was proved: a test written before the code, a build with its checks, or an independent look. */
  proof?: 'test' | 'build' | 'inspection' | null;
  missing: string | null;
  files: string[];
}
export interface RunBrief {
  id: string;
  workflow_id: string | null;
  workflow_name: string;
  status: RunStatus;
  error: string | null;
  /** When a paused run goes on by itself. */
  resumes_at: string | null;
  started_at: string | null;
  finished_at: string | null;
}
export interface Step { id: string; name: string; status: string; error: string | null }
export interface Run extends RunBrief {
  output: string | null;
  /** Questions only the person can answer, in the app. */
  waiting_for: { step: string; question: string }[];
  steps: Step[];
  deliverables: Deliverable[];
  usage: { input_tokens: number; output_tokens: number; estimated_cost_usd: number | null };
}
export interface RunFile { name: string; size: number; changed: boolean }

export interface ClientOptions {
  /** Where it runs, for example http://127.0.0.1:8787 */
  url: string;
  key: string;
  fetch?: typeof fetch;
}
export interface FollowOptions {
  signal?: AbortSignal;
  /** Called with each step that changed. */
  onStep?: (step: Step, run: Run) => void;
}

/** `code` is stable (see the API docs); `status` is the HTTP status, 0 when the server could not be reached. */
export class ApiError extends Error {
  override name = 'ApiError';
  status: number;
  code: string;
  constructor(status: number, code: string, message: string) {
    super(message);
    this.status = status;
    this.code = code;
  }
}

export const isOver = (r: { status: RunStatus }) => r.status === 'completed' || r.status === 'failed' || r.status === 'cancelled';
/** Completed, and everything it had to deliver was checked and passed. False when the workflow defines no deliverables: nothing was checked. */
export const isProved = (r: Run) => r.status === 'completed' && r.deliverables.length > 0 && r.deliverables.every((d) => !d.required || d.status === 'passed');

const RETRY = [500, 2000];
const sleep = (ms: number, signal?: AbortSignal) => new Promise<void>((done, fail) => {
  const stop = () => (clearTimeout(t), fail(signal!.reason));
  const t = setTimeout(() => (signal?.removeEventListener('abort', stop), done()), ms);
  if (signal?.aborted) stop();
  else signal?.addEventListener('abort', stop, { once: true });
});

interface Send { body?: unknown; headers?: Record<string, string>; signal?: AbortSignal; again?: boolean }

export class Client {
  #base: string;
  #key: string;
  #fetch: typeof fetch;

  constructor(o: ClientOptions) {
    if (!o.url || !o.key) throw new Error('Client needs "url" and "key"');
    this.#base = `${o.url.replace(/\/+$/, '')}/api/v1`;
    this.#key = o.key;
    this.#fetch = o.fetch ?? ((...a) => fetch(...a));
  }

  /** `again`: safe to repeat when the connection drops. */
  async #send(method: string, path: string, o: Send = {}): Promise<Response> {
    for (let n = 0; ; n++) {
      let error: ApiError;
      try {
        const r = await this.#fetch(this.#base + path, {
          method, signal: o.signal ?? null,
          headers: { authorization: `Bearer ${this.#key}`, ...(o.body === undefined ? {} : { 'content-type': 'application/json' }), ...o.headers },
          ...(o.body === undefined ? {} : { body: JSON.stringify(o.body) }),
        });
        if (r.ok) return r;
        const e = ((await r.json().catch(() => null)) as { error?: { code?: string; message?: string } } | null)?.error;
        error = new ApiError(r.status, e?.code ?? 'http_error', e?.message ?? `The server answered ${r.status}`);
        // An answer from the API itself is final; a proxy in front of it may just be busy.
        if (e?.code || ![502, 503, 504].includes(r.status)) throw error;
      } catch (e: any) {
        if (e instanceof ApiError || o.signal?.aborted) throw e;
        error = new ApiError(0, 'unreachable', `Could not reach ${this.#base}: ${e?.cause?.message || e?.message || e}`);
      }
      if (!o.again || n >= RETRY.length) throw error;
      await sleep(RETRY[n]!, o.signal);
    }
  }
  async #json<T>(method: string, path: string, o: Send = {}): Promise<T> {
    return (await this.#send(method, path, o)).json() as Promise<T>;
  }
  #get<T>(path: string, query: Record<string, string | number | undefined> = {}, signal?: AbortSignal): Promise<T> {
    const q = new URLSearchParams(Object.entries(query).filter(([, v]) => v !== undefined).map(([k, v]) => [k, String(v)]));
    return this.#json<T>('GET', path + (q.size ? `?${q}` : ''), { again: true, ...(signal ? { signal } : {}) });
  }

  async listWorkflows(): Promise<Workflow[]> {
    return (await this.#get<{ data: Workflow[] }>('/workflows')).data;
  }
  getWorkflow(id: string): Promise<Workflow> {
    return this.#get(`/workflows/${encodeURIComponent(id)}`);
  }
  /** The workflow as a portable file. */
  getDefinition(id: string): Promise<Record<string, unknown>> {
    return this.#get(`/workflows/${encodeURIComponent(id)}/definition`);
  }
  /** From a request in plain words (a model designs it; can take a minute), from a requirements file in Markdown, or from a workflow file. */
  createWorkflow(from: ({ prompt: string; requirements?: string } | { requirements: string } | { definition: string | Record<string, unknown> }) & { name?: string }, o: { signal?: AbortSignal } = {}): Promise<NewWorkflow> {
    return this.#json('POST', '/workflows', { body: from, ...o });
  }

  /** Start a workflow and come back at once. A dropped connection is retried without ever starting it twice. */
  startRun(workflowId: string, o: { input?: string; idempotencyKey?: string; signal?: AbortSignal } = {}): Promise<Run> {
    return this.#json('POST', `/workflows/${encodeURIComponent(workflowId)}/runs`, {
      body: o.input === undefined ? {} : { input: o.input }, headers: { 'idempotency-key': o.idempotencyKey ?? crypto.randomUUID() }, again: true, ...(o.signal ? { signal: o.signal } : {}),
    });
  }
  getRun(id: string, o: { wait?: number; signal?: AbortSignal } = {}): Promise<Run> {
    return this.#get(`/runs/${encodeURIComponent(id)}`, { wait: o.wait }, o.signal);
  }
  listRuns(o: { workflow_id?: string; limit?: number; cursor?: string } = {}): Promise<{ data: RunBrief[]; next_cursor: string | null }> {
    return this.#get('/runs', o);
  }
  /**
   * Follow a run until it is over or needs the person (`status` "waiting"). A run paused for lack of usage is still
   * followed, since it goes on by itself; pass a signal to stop waiting. The run itself is not stopped by that.
   */
  async followRun(id: string, o: FollowOptions = {}): Promise<Run> {
    const seen = new Map<string, string>();
    for (;;) {
      const run = await this.getRun(id, { wait: o.onStep ? 2 : 50, ...(o.signal ? { signal: o.signal } : {}) });
      for (const s of run.steps) {
        const now = `${s.status}\n${s.error}`;
        if (seen.get(s.id) !== now && (seen.set(s.id, now), s.status !== 'queued')) o.onStep?.(s, run);
      }
      if (isOver(run) || run.status === 'waiting') return run;
      if (run.status === 'paused') await sleep(30_000, o.signal);
    }
  }
  /** Start a workflow and follow it. Check `isProved(run)` before trusting the result. */
  async run(workflowId: string, o: { input?: string; idempotencyKey?: string } & FollowOptions = {}): Promise<Run> {
    return this.followRun((await this.startRun(workflowId, o)).id, o);
  }
  stopRun(id: string): Promise<Run> {
    return this.#json('POST', `/runs/${encodeURIComponent(id)}/stop`);
  }
  /** Continue a failed or stopped run; finished steps are kept. */
  resumeRun(id: string): Promise<Run> {
    return this.#json('POST', `/runs/${encodeURIComponent(id)}/resume`);
  }

  async listFiles(runId: string): Promise<RunFile[]> {
    return (await this.#get<{ data: RunFile[] }>(`/runs/${encodeURIComponent(runId)}/files`)).data;
  }
  /** The response is not read yet: use .text(), .arrayBuffer() or .body. */
  downloadFile(runId: string, name: string): Promise<Response> {
    return this.#send('GET', `/runs/${encodeURIComponent(runId)}/files/content?${new URLSearchParams({ name })}`, { again: true });
  }
}
