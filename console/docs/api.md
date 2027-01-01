# API

Use NeuroSploit from your own programs: list workflows, start them and read the result. The API is at `/api/v1` on your NeuroSploit address, for example `http://127.0.0.1:8787/api/v1`.

## API keys

Create one in **Settings → API Keys → New key**:

| Setting | Meaning |
|---|---|
| **Name** | Where the key is used, so you know which one to revoke. |
| **Permission** | **Read only**: see workflows, runs and their files. **Read and run**: also start, stop and resume. **Create and run**: also create workflows. |
| **Workflows** | All of them, or only the ones you pick. A limited key does not see the others or their runs; it does see the ones it creates. |
| **Expires** | 30 days, 90 days, 1 year or never. |

The key is shown once. NeuroSploit keeps only a hash of it, so a lost key cannot be recovered: revoke it and make another. **Revoke** works at once; runs the key already started go on.

A key works only under `/api/v1`. It cannot open your settings, providers, chats or terminal, and it cannot create or revoke keys. Signing in to the web app does not give access to `/api/v1`.

Treat a key like a password. Do not put it in a web page or an app you hand out: anyone could read it there. Keep it on your server.

**What a run may do** comes from the workflow, not from the key: its approval mode, its [access to the machine](permissions-and-security.md#project-access-and-full-machine-access), your models and your run limits. Before giving a key to a program that passes on text from other people, check that its workflows do not have full machine access. [Actions that cannot be taken back](permissions-and-security.md#actions-outside-neurosploit) still wait for you; a key cannot approve them.

## Requests

Send the key in the `Authorization` header:

```bash
export KEY='ak_…'
curl http://127.0.0.1:8787/api/v1/workflows -H "Authorization: Bearer $KEY"
```

| Request | Permission | What it does |
|---|---|---|
| `GET /key` | any | What this key may do. A quick way to test it. |
| `GET /workflows` | read | Your workflows, in `data`. |
| `POST /workflows` | write | [Creates one](#create-a-workflow). |
| `GET /workflows/{id}` | read | One workflow. |
| `GET /workflows/{id}/definition` | read | The workflow as a [file](workflow-format.md). |
| `POST /workflows/{id}/runs` | run | [Starts it](#run-it-and-read-the-result). |
| `GET /runs` | read | Runs, newest first. `workflow_id`, `limit` (100 at most) and `cursor` are optional. |
| `GET /runs/{id}` | read | A run: status, steps, output, deliverables, usage. |
| `GET /runs/{id}/events` | read | [Follows it live](#follow-a-run-live). |
| `GET /runs/{id}/files` | read | Files it produced. |
| `GET /runs/{id}/files/content?name=…` | read | Downloads one. |
| `POST /runs/{id}/stop` | run | Stops it. |
| `POST /runs/{id}/resume` | run | Resumes a failed or stopped run. Finished steps are kept. |

The full description, for code generators, is at `/api/v1/openapi.json` (OpenAPI 3.1, no key needed).

## Create a workflow

Describe it, and a model designs it. This can take a minute and uses your default model:

```bash
curl -X POST http://127.0.0.1:8787/api/v1/workflows \
  -H "Authorization: Bearer $KEY" -H 'content-type: application/json' \
  -d '{"prompt":"Compare the three texts I send and write a summary with the differences"}'
```

Send the text of a [requirements file](requirements.md) in `requirements`, alone or with a `prompt`, and every item in it becomes a deliverable.

Or send a [workflow file](workflow-format.md) in `definition`. The answer has the new `id`, its `steps`, its `deliverables` and `warnings` about anything that did not match, such as a model you have not connected.

A workflow created this way is kept narrow, whatever the file asks for:

- Its agents work in the project, never on the whole machine.
- Schedules and event triggers start paused.
- No action is allowed in advance: sending, paying and deleting ask you.
- Its run limits can be lower than your account's, not higher.

It can still use your models, tools and connectors. Give **Create and run** only to programs you trust.

## Run it and read the result

```bash
curl -X POST http://127.0.0.1:8787/api/v1/workflows/wf_…/runs \
  -H "Authorization: Bearer $KEY" -H 'content-type: application/json' \
  -H 'Idempotency-Key: order-1042' \
  -d '{"input":"hello"}'
curl "http://127.0.0.1:8787/api/v1/runs/run_…?wait=60" -H "Authorization: Bearer $KEY"
```

- `input` is optional; without it, the trigger's own is used.
- `Idempotency-Key` is optional and recommended. If the connection drops and you send the request again with the same value, you get the run that was already started, not a second one.
- `wait` holds the answer until the run stops running, for 60 seconds at most. Call it again while `status` is `running`.

| `status` | Meaning |
|---|---|
| `running` | Working, or waiting for a free slot. |
| `waiting` | Needs your approval. `waiting_for` has the question. A key cannot answer it. |
| `paused` | Every model is out of usage. It goes on by itself at `resumes_at`. |
| `completed`, `failed`, `cancelled` | Over. |

`completed` means the run ended without failing. To know what was proved, read `deliverables`: each has a `status` of `passed`, `failed` or `not_verified` (`pending` until it is checked), with the `evidence` or what is `missing`. An empty list means the workflow defines none, so nothing was checked. The check is made by an agent that did not do the work; see [Reliable results](quality.md).

Times are in ISO 8601, UTC. `estimated_cost_usd` is an estimate at API prices and does not count models without a known price.

## Follow a run live

`GET /runs/{id}/events` is a stream of server-sent events:

```bash
curl -N http://127.0.0.1:8787/api/v1/runs/run_…/events -H "Authorization: Bearer $KEY"
```

| Event | Data |
|---|---|
| `step` | A step that changed: `id`, `name`, `status`, `error`. |
| `run` | The run, when its status changes. |
| `done` | The finished run. The stream then ends. |

It starts with how the run stands now, so you can connect again at any time.

## Errors

Errors have an HTTP status and a body with a stable `code`:

```json
{ "error": { "code": "missing_scope", "message": "This key does not have the \"run\" permission." } }
```

| Status | Code | When |
|---|---|---|
| 400 | `invalid_request` | The body is not what the request expects. |
| 401 | `unauthorized` | The key is missing, wrong, revoked or expired. |
| 403 | `missing_scope` | The key does not have the permission. |
| 404 | `not_found` | It does not exist, or the key may not see it. |
| 409 | `empty_workflow` | The workflow has no steps. |
| 409 | `idempotency_conflict` | The `Idempotency-Key` was used for a different request. |
| 409 | `run_over`, `cannot_resume` | The run is not in a state that allows it. |
| 422 | `no_workflow` | The planner answered without designing a workflow. |
| 502 | `model_error` | The model could not design the workflow. |
| 500 | `internal_error` | Something failed in NeuroSploit. |

From a terminal or a TypeScript app, use the [command line or the client](sdk-cli.md). Coding agents can use the same key through [MCP](mcp-server.md).

To let a service start one workflow without a key, use its [webhook](schedules.md#webhooks).
