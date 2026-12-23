# NeuroSploit Web Console — API reference

Backend: `web/server.js` (Node, zero external dependencies). It does three things:

1. Serves the SPA in `web/public/`.
2. Reads `agents_md/` and `runs/` from the repo root to build the lead board and run history.
3. Shells out to the compiled `neurosploit` CLI binary (`neurosploit-rs/target/release/neurosploit`)
   for every exploitation run and for the REPL — the web UI never reimplements harness logic,
   it only drives the real CLI and parses its stdout.

Base URL: `http://127.0.0.1:4173` (override the port with `PORT` or `NEUROSPLOIT_WEB_PORT`).

All responses are JSON unless noted. JWT authentication is required by default, including for
streams and metadata. Only `GET /api/auth/status` and `POST /api/auth/login` are public unless the
[local development opt-out](./README.md#console-authentication) is active. Account management
always requires a session. After password login, send the issued JWT as `Authorization: Bearer …`
or the `ns_token` cookie. The same-origin browser uses the cookie for both fetch and `EventSource`.

## Authentication

| Method and path | Behavior |
|---|---|
| `GET /api/auth/status` | Public version and sign-in setup status (`enabled`, `configured`, `hasUsers`, `no_users`, `first_login`); no server paths. |
| `POST /api/auth/login` | JSON `{username, password}`. Returns a JWT in `token` and sets `ns_token`. Bad credentials return `401`; the sixth and later failures in the rate window are delayed. A socket peer gets at most 10 login attempts per minute before `429`. |
| `POST /api/auth/verify` | Reports the current account for a valid session. |
| `POST /api/auth/register` | Administrator session required. JSON `{username, password}` creates an operator, never another administrator. |
| `POST /api/auth/change-password` | JSON `{currentPassword, newPassword}` for the signed-in account. Revokes its previous sessions and issues new credentials. |
| `POST /api/auth/logout` | Revokes all sessions for the signed-in account and clears the cookie. |

JWTs last 24 hours. `ns_token` is `HttpOnly`, `SameSite=Strict`, scoped to `/`, and `Secure`
on HTTPS (see [TLS proxy setup](./README.md#console-authentication)). Password changes and logout
also close open authenticated streams for that account. To keep sessions across a server restart,
retain the same signing key and account store.

---

## Request policy

Every `/api` request passes the same checks before the router runs:

- **Host allowlist** — the `Host` header must name a loopback host or an entry in
  `NEUROSPLOIT_WEB_TRUSTED_HOSTS` (comma-separated hostnames, optionally `host:port`; `*` is
  refused), otherwise `403`. A request without a `Host` header is allowed. This is what stops DNS
  rebinding: a forged `Host: evil.example` is refused even when it resolves to the console.
- **Origin allowlist** — `POST`/`PUT`/`DELETE` carrying an `Origin` must present one that is
  same-origin or listed in `NEUROSPLOIT_WEB_TRUSTED_HOSTS`, otherwise `403`. Requests without an
  `Origin` (curl, CLI, `Bearer` clients) are allowed.
- **Rate limits** — token bucket per session (or peer when unauthenticated), per minute:
  launches (`POST /api/exploit`, `POST /api/repl`) 6; stdin (`…/input`) 120 (body ≤ 64 KB, else
  `413`); key verify/detect, leads and re-tests 10; everything else 300. Login is throttled
  separately at 10/min per socket peer. Over the limit returns `429` with `Retry-After`.
- **JSON body policy** — `POST`/`PUT`/`DELETE` requests that carry a body must send
  `Content-Type: application/json`, otherwise `415`. Bodyless requests are fine. Uploads
  (`POST /api/upload`, `POST /api/authorization/letter`) keep their raw body policy.
- **Security headers** — all responses set `X-Content-Type-Options: nosniff`,
  `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer` and a Content Security Policy; `/api`
  responses are `Cache-Control: no-store`.

Status codes: `401` without a valid session, `403` for cross-origin, disallowed `Host` or a role
that may not perform the action, `415` for a non-JSON body, `429` over the rate limit.

### Roles and tiers

Every route is classified `R` (read), `W` (launch/drive) or `D` (destructive / secret-write):
`viewer` may only `R`, `operator` may `R+W`, `admin` may `R+W+D`. Non-GET routes default to `W`;
stdin input is `W`; bulk delete (`DELETE /api/runs`) is `D` and additionally requires the body
`{"confirm":"DELETE ALL"}` or it returns `400`.

### Secrets and redaction

`GET /api/config/integrations` and `GET /api/config/vault` return masked sentinels
(`{"__masked__":true,"preview":"…st4"}`) instead of stored secrets. Append `?reveal=1` to read
the stored values — that requires tier `D` (admin), otherwise `403`. A `PUT` that sends the
sentinel object back keeps the stored value (round-trip safe); a sentinel with no stored value is
dropped.

### Idempotent launches

`POST /api/exploit` accepts an `Idempotency-Key` header (the SPA sends one). The first request
spawns the job and its response is replayed for 24 hours for the same key — re-POSTs never spawn
a second job. Reusing a key with a different body returns `422`. Without a key, a second launch
of the same `(mode, target)` while the first is still running returns `409` with
`{"error":"already running","id": …}` — attach to that job instead of starting another.

---

## Meta

### `GET /api/meta`

Requires a session by default. `root` and `binary` are returned only to loopback socket peers;
other signed-in peers get only `version`. Forwarding headers do not affect this check. For an
unauthenticated version check, use `GET /api/auth/status`.

```json
{ "version": "4.2.0", "binary": "/opt/neurosploit-rs/neurosploit-rs/target/release/neurosploit", "root": "/opt/neurosploit-rs" }
```

---

## Agents / lead board

### `GET /api/agents`

Reads every `agents_md/{vulns,ai,infra,code,chains,recon,meta}/*.md`, extracts `name` (filename
stem), `title` (first `# heading`), `cwe` (first `CWE-\d+` match), `kind` (source directory), and
classifies each into a UI category (`category`) via a keyword taxonomy (Business Logic, Broken
Access Control, Injection, Cross-Site Scripting, LLM Application, Auth & Session, SSRF & Network,
API & GraphQL, Cloud & Infra, Client-Side, Cryptography, Rate Limiting & DoS, Cache & CDN,
Recon & Fingerprint, Linux Host, Windows Host, Attack Chains, Code Review, Recon, Other).
`meta/` (orchestration/doctrine agents) is loaded but excluded from `categories` — those aren't
selectable "leads". Cached in-memory for 5s.

```json
{
  "total": 435,
  "agents": [ { "id": "sqli_error", "name": "sqli_error", "title": "SQL Injection (Error-Based) Specialist Agent", "cwe": "CWE-89", "kind": "vuln", "category": "Injection" } ],
  "categories": [ { "category": "Business Logic", "agents": [ /* Agent[] */ ] } ]
}
```

An agent's `id`/`name` is exactly what the CLI's `--only <name>` flag expects (see `neurosploit agents`).

---

## Providers / models / API keys

### `GET /api/providers`

Static mirror of `crates/harness/src/models.rs` `providers()` — every provider the harness
supports, its models, and whether it's usable via a local CLI subscription login (`kind: "cli"`)
or API key only (`kind: "api"`).

```json
[ { "key": "anthropic", "label": "Anthropic Claude", "kind": "cli", "models": ["claude-opus-5", "..."] } ]
```

### `GET /api/keys`

Which providers currently have an API key set **in this server process's memory** (booleans only
— never the value):

```json
[ { "provider": "anthropic", "set": true }, { "provider": "openai", "set": false } ]
```

### `POST /api/keys`

Body `{ "provider": "anthropic", "key": "sk-..." }`. Stores the key in an in-memory `Map` —
**never written to disk**, lost on server restart. Every subsequent `/api/exploit` and `/api/repl`
child process is spawned with `<provider>.envKey` set from this store (merged over `process.env`).
Omitting `key` (or passing an empty string) clears it. 400 on an unknown provider.

### `DELETE /api/keys/:provider`

Clears one provider's key.

---

## Runs (history)

### `GET /api/runs`

Lists `runs/ns-*` directories, newest first, with a summary read from each run's
`meta.json` / `status.json` / `findings.json`.

```json
[ { "id": "ns-1787504238-testphp_vulnweb_com", "ts": 1787504238, "name": "Keystone – Digital Banking", "target": "http://testphp.vulnweb.com/", "state": "running", "findings": 3, "severities": { "High": 1, "Medium": 2 }, "hasReport": false } ]
```

`state` mirrors the CLI's `status.json`: `running` | `complete` | `stopped-raw` | `discarded` | `unknown`.

### `GET /api/runs/:id`

Full detail for one run: `{ id, name, meta, status, findings, assets }` (`name` is the engagement
name set in the wizard, `""` if this run predates that or was started outside the web console). `findings` is the raw
`findings.json` array (see [Finding shape](#finding-shape) below). `assets` lists which generated
files exist (`report.html`, `report.pdf`, `report.md`, `recon.md`, `exploitation.md`).

### `GET /api/runs/:id/asset/:path`

Serves a file from that run's workdir (e.g. `report.html`, `report.pdf`, `evidence/foo.png`).
Path-traversal-guarded (resolved path must stay under the run dir). Use this to embed/open the
generated report from the browser.

---

## Exploitation jobs (live runs)

Starting a job spawns `neurosploit <mode> <target> [flags...] --verbose` as a child process and
parses its stdout/stderr line-by-line into structured events — the same signal the interactive
REPL's status line uses (phase, agent counts, findings, report path).

### `POST /api/exploit`

Body:

```jsonc
{
  "mode": "run",            // run | whitebox | greybox | host | aitest | skills
  "name": "Keystone – Digital Banking",  // engagement name — required by the wizard UI
  "target": "https://example.com",   // required for run/host/aitest/greybox
  "repo": "owner/repo",      // required for whitebox; source repo for greybox
  "models": ["anthropic:claude-opus-4-8"],  // optional, repeatable in the CLI
  "votes": 3,                // --vote-n
  "chainDepth": 2,           // --chain-depth
  "recon": 3,                // --recon (1-4)
  "maxAgents": 0,            // --max-agents (0 = all)
  "subscription": false,     // --subscription
  "offline": false,          // --offline
  "mcp": false,              // --mcp
  "creds": "creds.yaml",     // --creds
  "focus": "injection and business logic",   // --focus
  "objective": "pre-launch review of checkout",  // --objective
  "outOfScope": "staging.example.com",           // --out-of-scope
  "agents": ["sqli_error", "idor"],  // --only <name>, repeated — the lead-board selection
  "auth": "Authorization: Bearer <token>",  // target auth header — see Target auth below
  "roles": [{ "name": "admin", "header": "Authorization: Bearer ..." }],  // multi-identity access-control testing
  "playbookId": "pb-7f3c…",  // arm a saved engagement Playbook — see Playbooks below
}
```

### Arming a Playbook (`playbookId`)

`playbookId` names one of the signed-in operator's **saved** Playbooks. The server resolves it,
checks the owner, writes the document to `os.tmpdir()/neurosploit-web/<job-id>.playbook.json` and
adds `/playbook <file>` to the REPL script before `/run`. Everything else about the launch is
unchanged: same route, same argv, same SSE stream, same `Idempotency-Key`.

- A Playbook cannot be sent inline in the launch body — only a saved id arms one, and only its
  owner's.
- `422` when the launch is not on the interactive path (`run`/`whitebox`/`greybox` with no option
  that forces the one-shot CLI); `404` for an unknown or another operator's id.
- A launch **without** `playbookId` emits `/playbook clear`, so it cannot inherit a plan a previous
  run left in the shared session file.
- `target`, `inScope` and the capability token are **not** read from the document. The Playbook
  names phases; these fields name the boundary. The harness refuses the run if the document asks
  for anything the grant does not cover.
- The job snapshot gains `playbook: {id, name}` (or `null`), so the console can say which plan a
  run is on.

### Scope config (`scope`)

The boundary the operator built in **Scope & safety** — the hard allowlist, the
exclusions and the guardrails (rate limit, destructive methods, account creation).
The server writes it as a scope YAML to `os.tmpdir()/neurosploit-web/<job-id>.scope.yaml`
and passes it at launch: `--scope-file` on the one-shot CLI modes,
`--session-scope-file` on the interactive path.

It is the **base** of the grant and the whole allowlist — nothing seeds the target
into it, exactly as `run --scope-file` behaves — and `inScope` entries are added on
top. A target outside it produces a run that is denied rather than one that is
quietly authorized; the session says so at launch. A config whose allowlist is empty
authorizes nothing, so it is not written and not passed.

It is carried in the job record by value, so a resumed run comes back inside the
same boundary even though the temp file may not have survived the restart.

### Target auth (`auth` / `roles`)

If `creds` is omitted and either `auth` or `roles` is set, the server writes a minimal
`creds.yaml`-compatible file (matching `neurosploit-rs/creds.example.yaml`'s schema) to
`os.tmpdir()/neurosploit-web/<job-id>.creds.yaml` and passes it via `--creds`. An explicit `creds`
path always wins over `auth`/`roles`. These ephemeral files are not cleaned up automatically —
they live in the OS temp dir, never in the repo.

`name` is not a harness/CLI concept — the server persists a `runId -> name` map to
`.neurosploit/web-engagement-names.json` (keyed on the CLI's own run id, captured from its
"run id : ns-…" log line) so `/api/runs` and `/api/runs/:id` can label a run by its engagement
name, surviving a server restart.

Response: `{ "id": "<job-uuid>" }`. This `id` is the **web job id**, not the run id — the CLI's own
`ns-<timestamp>-<target>` run id is discovered from its own log line and exposed as `runId` in the
job snapshot once the engagement starts writing to `runs/`.

If `agents` is empty, no `--only` flag is passed and the harness falls back to its normal
recon-driven agent selection (the intelligent default) — the lead board's "0 selected" state is a
valid, meaningful choice, not an error.

### `GET /api/exploit`

List all jobs known to this server process (in-memory; lost on restart) as snapshots (see below).

### `GET /api/exploit/:id`

One job's current snapshot:

```json
{
  "id": "d98f51ad-...", "target": "http://testphp.vulnweb.com/",
  "runId": "ns-1787504238-testphp_vulnweb_com",
  "phase": "exploiting", "findings": [ /* Finding[] */ ],
  "agents": 245, "agentsDone": 12, "done": false, "exitCode": null,
  "reportUrl": null, "startedAt": 1787504238594
}
```

`phase` tracks the same lifecycle the REPL's `/status` shows: `starting → recon → planning →
exploiting → validating → chaining → complete`, or `paused (quota)` / `paused (auth)` if the
harness parks the run (token/quota exhaustion or auth failure — findings are preserved either way).

### `POST /api/exploit/:id/stop`

Sends `SIGINT` to the child process — identical to pressing Ctrl-C in the terminal. The harness's
own graceful-stop logic decides whether to keep partial findings.

### `GET /api/exploit/:id/events` (Server-Sent Events)

Live stream. On connect, replays every buffered event so a reconnecting client doesn't miss
history, then streams new ones. Named SSE events:

| event      | data                                  | meaning |
|------------|---------------------------------------|---------|
| `log`      | `{ "type": "log", "line": "..." }`    | one stdout/stderr line (ANSI stripped) |
| `finding`  | `{ "type": "finding", "finding": {…} }` | a `finding_json:` line, parsed |
| `snapshot` | job snapshot (see above)              | phase/progress update |
| `done`     | job snapshot with `done: true`        | process exited; stream closes |

Client example:

```js
const es = new EventSource(`/api/exploit/${id}/events`);
es.addEventListener('finding', (e) => console.log(JSON.parse(e.data).finding));
es.addEventListener('done', () => es.close());
```

---

## Engagement Playbooks

A Playbook is a reviewed engagement plan — an objective and an ordered set of phases — drafted in
chat, edited by the operator, and compiled by the harness into the goals, scope and operator-gated
steps a normal run already uses. See [docs/playbooks.md](../docs/playbooks.md) for the format and
the authorization model.

The planner **proposes**. It runs nothing, and it cannot authorize anything: the target, the scope
and the authorization reference are collected from the operator at Run and never come from the
plan. Both this server and the harness blank `target` and `scope` on every proposal, and the
document is rebuilt from an explicit key allowlist, so an `authorization` or `capability` a model
invents is never copied rather than merely deleted.

| Method and path | Behavior |
|---|---|
| `POST /api/playbook/plan` | JSON `{message, history?, model?, mcpProfiles?}`. Drives `neurosploit chat` with `mode: "playbook"` — the model call lives in the harness, which owns the keys and the pool. Responds with SSE. Rate-limited with the `heavy` bucket (10/min). Same-origin only. |
| `GET /api/playbooks` | The signed-in operator's saved Playbooks: `{id, name, at, phases, gated, armed}`. `armed` is always true — a saved Playbook is armed, never running. |
| `GET /api/playbooks/:id` | One saved Playbook, with its notes and the chat turns that produced it. `404` for another operator's. |
| `PUT /api/playbooks/:id` | The **operator's** own edit, under `playbook`. Unlike a planner revision this one may set `target` and `scope` — that is its purpose, and it is the operator typing. Validated: a dependency cycle returns `422` with the offending ids. Pushes a version. Same-origin only. |
| `GET /api/playbooks/:id/versions` | History, oldest first: `{index, at, superseded_by, phases}`. |
| `POST /api/playbooks/:id/undo` | Restores the previous version and consumes it, so a second undo steps further back. `409` when there is nothing left. Same-origin only. |
| `POST /api/playbooks/:id/preview` | Compile this Playbook against the grant in the body (`{target, inScope, capability?, environment?, policyProfile?}`) and report what the run would do — goals, scope, gated steps — **without running anything**. `422` with `refused: true` and the harness's own wording when the compile is refused. Rate-limited with the `heavy` bucket. Same-origin only. |
| `DELETE /api/playbooks/:id` | Removes one. Same-origin only. `404` for another operator's. |

### `POST /api/playbook/plan` stream

| `event: data` payload | Meaning |
|---|---|
| `{type:"plan_status", phase, message}` | `planning`, or `repairing` after a draft that could not be read |
| `{type:"model", label}` | Which model answered |
| `{type:"status", phase, message}` | The planner's own progress — `drafting an engagement Playbook…`, `revising…`, a repair attempt. Progress only; it never carries a plan |
| `{type:"result", reply, playbook, notes}` | The proposal. `playbook` is `null` when the operator only asked a question. `notes` lists everything validation dropped |
| `{type:"saved", id}` | The proposal is on disk, armed |
| `{type:"error", message}` | The planner failed, or the plan was refused (a dependency cycle is refused, never reordered) |

```js
const res = await fetch('/api/playbook/plan', {
  method: 'POST',
  headers: { 'Content-Type': 'application/json' },
  body: JSON.stringify({ message: 'test the checkout flow end to end' }),
});
// text/event-stream — read it with a streaming reader, not res.json()
```

### Follow-ups

Send an `id` with the message and the same route becomes a revision: the planner
is asked for a **delta**, not a replacement, and the console applies it to the phases it already
has. Every phase the delta does not name is carried across as the object it already was — a
planner handed a whole plan reliably rewords the parts nobody asked about, and this is what stops
it. An omitted key means "leave it alone"; an empty array means "make it empty".

```jsonc
{ "id": "…", "message": "split recon into mapping and parameter discovery" }
```

A revision is stripped in both layers. The harness removes `target`, `scope`, `authorization`,
`capability`, `policy` and `environment` from the delta and from each phase inside it; this server's
merge then sets `target` and `scope` back to the saved document's regardless. A delta is applied
*by key*, so without that second strip an invented key would reach the operator's document without
passing a parser that has no field for it.

A revision that would make the plan unrunnable is refused with `{type:"error"}` and the saved
document is left exactly as it was. Each accepted change pushes the previous document onto the
version stack.

Validation runs here as well as in the harness: unknown goal categories drop the phase, unknown
recipe scopes drop the value, phase ids are regenerated rather than trusted, dangling and
self-referencing dependencies are dropped with a note, and a real dependency cycle is refused. The
duplication is deliberate — the planner's answer reaches this process first, so this is where a
malformed document is stopped before it is written to disk. An unreadable draft gets exactly one
repair attempt.

---

## REPL sessions

Spawns the CLI with **no subcommand** — the same interactive session `neurosploit` launches from
a terminal — and pipes stdin/stdout. Because stdin isn't a TTY, the CLI's `Reader::Plain` path
takes over: it prints each prompt to stdout then reads one line at a time from stdin, so it works
perfectly over a plain pipe. This is a real harness process; every `/command` (`/run`, `/status`,
`/stop`, `/model`, `/target`, natural-language input, etc.) behaves exactly as it would in a
terminal.

### `POST /api/repl`

Starts a session. Response: `{ "id": "<session-uuid>" }`.

### `POST /api/repl/:id/input`

Body: `{ "line": "/status" }` — writes `line + "\n"` to the child's stdin — or `{ "data": "..." }`
to write bytes verbatim (what the browser terminal sends, newline included). A `data` payload
containing `\u0003` (Ctrl-C) is delivered as `SIGINT` to the child instead of being written:
without a tty in between, nothing else turns that byte into an interrupt. Responds `409` once the
session's stdin has closed.

### `POST /api/repl/:id/stop`

Sends `SIGTERM` to the session's child process.

### `GET /api/repl/:id/events` (SSE)

| event   | data                    | meaning |
|---------|-------------------------|---------|
| `data`  | `{ "chunk": "..." }`   | raw stdout/stderr chunk, ANSI **preserved**, not line-buffered |
| `close` | `{}`                    | child process exited |

Replays the session's buffered output (capped at the last ~512 KB) on connect, same as the exploit
stream. Chunks are decoded with a streaming UTF-8 decoder, so a multi-byte character split across
two reads still arrives intact — the browser feeds them straight into xterm.js.

---

## Finding shape

Findings are exactly the harness's `harness::types::Finding` struct (see
`neurosploit-rs/crates/harness/src/types.rs`), serialized as JSON — the web UI does not transform
or rename any field:

```ts
{
  id: string, agent: string, title: string, severity: string, cwe: string, cvss: string,
  endpoint: string, payload: string, evidence: string, impact: string, remediation: string,
  confidence: number, validated: boolean, votes: string,
  owasp: string, mitre: string, stage: string, exploitability: string, business_impact: string,
  chains_from: string[], auth_context: string, account: string, secret: string,
  review_status: string, review_reason: string, screenshots: string[],
}
```

---

## Running it

```bash
cd neurosploit-rs && cargo build --release   # once, or after a harness change
node web/server.js                            # http://127.0.0.1:4173
```

`PORT` (or `NEUROSPLOIT_WEB_PORT`) overrides the port. The server auto-locates the compiled binary
under `neurosploit-rs/target/{release,debug}/neurosploit` relative to the repo root; if neither
exists, `/api/exploit` and `/api/repl` return a 500 with a build hint.

`NEUROSPLOIT_WEB_HOST` overrides the loopback bind. The startup banner reports the address and port
actually bound, and a non-loopback bind warns with the active auth mode. The application image
listens internally on `0.0.0.0:8787`; Compose still publishes on `127.0.0.1` unless `NS_BIND_ADDR`
is set separately.

## Attack graph, traffic, traces, re-test

Everything below reads files the CLI wrote into the run directory, or shells out
to the CLI — the console never re-implements harness logic.

| Method | Path | What |
|---|---|---|
| `GET` | `/api/runs/:id/graph` | `{ chains, todo, graph }` — `graph/{live-chains,chains}.json`, `graph/todo.json`, `graph/{live,graph}.json` (live files win while the run is in progress) |
| `POST` | `/api/runs/:id/graph` | Recompute with `neurosploit graph <run>`; body `{ "push": true }` adds `--push` (Neo4j credentials from the server's `NEO4J_URI` / `NEO4J_USER` / `NEO4J_PASSWORD`). Returns the CLI output and the refreshed graph. |
| `GET` | `/api/runs/:id/traffic?host=&method=&q=&offset=&limit=` | The recording interceptor's `flows.jsonl`, filtered, newest first; `hosts` lists every host seen. |
| `GET` | `/api/runs/:id/traces?q=` | The shared agent traces (`traces/*.md`) and, with `q`, line hits across all of them. |
| `POST` | `/api/runs/:id/retest` | Body `{}` → `neurosploit poc <run>`, re-runs every finding's proof (report only). Body `{ "finding": "<id>" }` → `neurosploit poc <run> --only <id> --json`, re-tests one finding, appends the dated outcome to `retests/<id>.json`, and returns `{ result, history }`. Nothing is written back to `findings.json`. |
| `GET` | `/api/runs/:id/retests/:findingId` | The re-test history for one finding — each entry `{ at, reproduction, detail, … }`, oldest first. |
| `GET` | `/api/runs/:id/findings/:findingId/traffic` | The HTTP exchanges that back one finding: the exchanges the harness measured (`evidence_data` — baseline/attack, the identity pair, matrix probes, the oracle), each with its wire `provenance`; the finding's `wire` check summary; and the recorded `flows.jsonl` entries on the same endpoint. Real bytes, not the agent's prose. |

`GET /api/runs/:id` now also returns `extras`: `{ graph, todo, traces, flows, deliverables[] }`.

---

## Toolbox (200+ tools) and MCP tool servers

These endpoints shell out to `neurosploit tools … --json`; the catalog, scope
checks and runner live in the harness. Nothing runs until the operator clicks
Run (or an agent with opt-in tool access requests it).

| Method | Path | What |
|---|---|---|
| `GET` | `/api/tools?q=&category=` | Catalog list/search. Returns the `ToolSpec` array (`id, name, binary, category, description, usage, tags, intrusive, requires_root, install, mcp`). |
| `GET` | `/api/tools/profiles` | Recommended tool IDs per engagement mode (`run`, `host`, `ad`, `cloud`, `container`, `mobile`, `binary`, `aitest`). |
| `GET` | `/api/tools/:id` | One tool's descriptor + install hints. |
| `GET/POST` | `/api/tools/:id/check` | `neurosploit tools check <id>`; body `{ "sandbox": true }` checks inside Kali. Never runs a scan. |
| `POST` | `/api/tools/run` | Body `{ tool, target?, args?, sandbox?, provision?, timeout? }`. Returns `{ tool, command, code, timed_out, duration_ms, stdout, stderr }`. |
| `POST` | `/api/tools/install` | Body `{ tool, sandbox? }`. Explicit provisioning (apt/pipx/go/cargo/npm/gem/docker). |
| `GET` | `/api/mcp/servers` | Curated MCP server catalog plus `configured` flags and the local `mcp.servers.json` path. |
| `POST` | `/api/mcp/servers` | Body `{ action: "add"\|"remove", server }`. Writes `./mcp.servers.json`, merged into `.mcp.json` on the next `--mcp` run. |
| `POST` | `/api/mcp/servers/test` | Body `{ server }` — checks the executable on PATH, or the HTTP endpoint. |
| `GET` | `/api/mcp/servers/:name` | JSON `mcpServers` snippet for that server. |

---

## C2 and WebShell management

Opt-in and disabled by default. Mutating calls fail closed until
`POST /api/c2/enable` receives an authorization reference. State and the audit
trail live under `.neurosploit/c2/`; the local daemon binds `127.0.0.1`.

| Method | Path | What |
|---|---|---|
| `GET` | `/api/c2/status` | `{ policy, listeners, sessions, tasks, webshells, events, payloads, counts }`. |
| `POST` | `/api/c2/enable` | Body `{ authorization, persistence?, lateral?, allowPublic?, hosts? }`. Required to use C2. |
| `POST` | `/api/c2/disable` | Stops every listener and disables the module. |
| `PUT/POST` | `/api/c2/policy` | Update guardrails (`allow_persistence`, `allow_lateral`, `allow_public_targets`, `allowed_hosts`, …). |
| `GET/POST` | `/api/c2/listeners` | List/create HTTP beacon listeners (loopback by default). |
| `POST` | `/api/c2/listeners/:id/start` · `/stop` | Listener lifecycle. |
| `DELETE` | `/api/c2/listeners/:id` | Delete listener + its sessions/tasks. |
| `GET` | `/api/c2/sessions` | Sessions (`hostname, username, os, arch, internal_ip, status, sleep_seconds, note`). |
| `POST` | `/api/c2/sessions/:id/sleep` | Body `{ seconds, jitter }`. |
| `POST` | `/api/c2/sessions/:id/note` | Body `{ note }`. |
| `DELETE` | `/api/c2/sessions/:id` | Mark killed and cancel queued tasks. |
| `GET/POST` | `/api/c2/tasks` | List/enqueue tasks (`exec`, `persist`, `lateral`, `pwd`, `ls`, `cd`, `upload`, `download`, `sleep`, `exit`). |
| `GET` | `/api/c2/tasks/:id` · `/wait?timeout=` | Task result. `wait` blocks up to the timeout. |
| `POST` | `/api/c2/tasks/:id/cancel` | Cancel a queued task. |
| `GET` | `/api/c2/events?limit=` | Recent audit events. |
| `GET` | `/api/c2/payloads` | Generated payloads (metadata). |
| `GET` | `/api/c2/payloads/:name` | Raw payload download (0600 on disk). |
| `POST` | `/api/c2/payloads/webshell` | Body `{ shell_type, password?, pass_param?, cmd_param?, filename? }`. |
| `POST` | `/api/c2/payloads/beacon` | Body `{ listener_id, kind: bash\|python\|powershell\|php, host?, filename? }`. |
| `POST` | `/api/c2/payloads/oneliner` | Body `{ listener_id }`. |
| `GET/POST` | `/api/webshell/connections` | Saved WebShell connections (passwords never returned). |
| `PUT/DELETE` | `/api/webshell/connections/:id` | Update/delete a connection. |
| `POST` | `/api/webshell/connections/:id/test` | OS probe + `whoami`. |
| `POST` | `/api/webshell/connections/:id/exec` | Body `{ command }`. |
| `POST` | `/api/webshell/connections/:id/file` | Body `{ action: list\|read\|write\|upload\|delete\|mkdir\|rename, path, content?, target_path? }`. |
