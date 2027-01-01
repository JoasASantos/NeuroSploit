# NeuroSploit console

The web platform: plan an engagement in a chat, watch it run on a canvas, read the findings and the
attack path, and hand over a report.

It never touches a target itself. Everything that puts a packet on the wire is the
[engine](../neurosploit-rs/README.md) or a tool on your machine; the console is what decides whether it
may, and what records that it did.

![The console](../docs/screenshots/chat.png)

## Run it

```bash
cd console
npm install
npm run dev          # API on :8787, interface on :5173
```

The first run prints an admin password, once, in the log. Take it before you close the terminal.

For a real install, the [root installer](../README.md#install) sets up Docker, the engine and the
console together.

## The pages

| | |
|---|---|
| **Chat** | Describe the work. `/skill` aims a playbook, `@` a file or artefact, `$` a secret, `#` an earlier chat. |
| **Workflows** | The graph the planner designed: recon, engagement, exploit-chain, retest and report steps. Editable. |
| **Engagements** | Who authorized the work, against which document, until when, over which hosts. |
| **Runs** | Live: every agent's tokens, tool calls and hand-offs. Then Findings, Attack path, Files, Logs. |
| **Skills** | The 529 shipped playbooks and the ones you write, in one library. |
| **Arsenal** | Your payloads by `@name`, your credentials by `$name`. |
| **Toolbox** | What the engine can run, and what this machine has. |
| **MCP servers** | C2 team servers, scanners, fuzzers, an Android emulator. |

![Engagements](../docs/screenshots/engagements.png)

## What it enforces

The console is the part of NeuroSploit that says no, so this is most of what it is for:

- **Scope, on the server.** Checked before anyone is asked to approve. An exclusion always wins; a
  boundary can only be narrowed. Nothing a model reads can widen it.
- **Intrusive is its own class.** Never auto-approved, never covered by "always allow", and the target
  is checked before the question is asked — out of scope is a refusal, not a prompt.
- **An audit chain.** Append-only, with no foreign key to anything that could cascade. Arguments are
  hashed, never stored; identity is a salted hash inside the chain and a plain id outside it, so
  redacting a person touches no hash.
- **The vault.** No route returns a secret's value. The value leaves the database only in the tool
  layer, at the moment a command runs.

## Storage

SQLite by default, in `console/data`. Nothing to install.

Point `NEUROSPLOIT_PG_URL` (or `DATABASE_URL`) at Postgres and the memory graph and attack path move
there — for a team sharing one estate's knowledge. The rest stays in SQLite.

## Configuration

| Variable | What it does |
|---|---|
| `PORT` | The API port (default 8787). |
| `NEUROSPLOIT_DATA_DIR` | Where the database, vault and artefacts live. |
| `NEUROSPLOIT_BIN` | The engine binary, if it is not on `PATH`. |
| `NEUROSPLOIT_AGENTS_DIR` | The playbook library, if it is not beside the repository. |
| `NEUROSPLOIT_HOST_EXEC` | `owner` (default), `all` or `off`. |
| `NEUROSPLOIT_PG_URL` | Postgres for the graphs. |
| `NEUROSPLOIT_BROWSER_PROXY` | Send the built-in browser through Burp. |

## Tests

```bash
npm test             # 483 tests
npm run typecheck
```

Against Postgres as well, which is worth doing if you touch `server/src/offensive/`:

```bash
docker run -d --name ns-pg -e POSTGRES_PASSWORD=dev -e POSTGRES_USER=ns \
  -e POSTGRES_DB=neurosploit -p 55432:5432 postgres:17-alpine
NEUROSPLOIT_PG_URL=postgres://ns:dev@localhost:55432/neurosploit npm test
```

## Layout

```
server/   Express API, the executor, tools, the offensive modules
web/      React interface
sdk/      TypeScript client
docs/     what the console serves at /docs
```

## Licence

AGPL-3.0-only, like the rest of the repository. This directory was imported from Synapse 0.4.1 — the
same author's open orchestration platform — and rebranded; it has been AGPL since it arrived, and as of
v5 the engine and the playbook library are too.

There is no longer a licence boundary running through this repository. The protocol between the console
and the engine is still the only thing that crosses between them — that split is architectural, and it
outlived the licensing reason it was first drawn for.
