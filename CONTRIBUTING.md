# Contributing to NeuroSploit

Thanks for being here. This file is what the project expects of a change, so
that the review is about the change rather than about the conventions.

## Before anything else

**Licence.** NeuroSploit is AGPL-3.0-only. By opening a pull request you agree
that your contribution is released under that licence. There is no CLA and you
keep your copyright.

**Security bugs do not go in a pull request.** If your change fixes something
that lets NeuroSploit escape its own boundary, read
[SECURITY.md](SECURITY.md) first and report it privately — a public patch is a
public disclosure.

## What this project is, and what it will not take

NeuroSploit is a penetration-testing framework for authorized work. The line we
hold is authorization, not capability:

- **Yes:** techniques, playbooks, engine work, tooling, integrations, anything
  that makes authorized testing better or its evidence stronger.
- **No:** anything whose purpose is to defeat the engagement boundary, hide the
  audit trail, remove the approval gate on an intrusive action, make a target
  harder to recover, or spread on its own. The whole design of v5 is that the
  operator's authorization is checked on the server and cannot be argued past;
  a change that weakens that is not a feature, whatever it is called.
- **No:** code you cannot license, and code from a client engagement. A
  playbook written from what you learned is welcome; their hostnames,
  credentials and data are not.

## Getting set up

```bash
git clone https://github.com/JoasASantos/NeuroSploit.git
cd NeuroSploit
```

The Rust engine:

```bash
cd neurosploit-rs && cargo build && cargo test
```

The console (Node 22+, npm workspaces):

```bash
cd console && npm install && npm run dev
```

`npm run dev` starts the API on 8787 and the web app on 5173. The first run
prints a generated admin password — it is in the log, once.

Before you push:

```bash
cd console && npm run typecheck && npm test
```

The graph store runs on SQLite by default and on Postgres when
`NEUROSPLOIT_PG_URL` is set. If you touch `server/src/offensive/`, run the
tests both ways — the two backends have different timing and have already
turned up one real bug that only SQLite hid:

```bash
docker run -d --name ns-pg -e POSTGRES_PASSWORD=dev -e POSTGRES_USER=ns \
  -e POSTGRES_DB=neurosploit -p 55432:5432 postgres:17-alpine
NEUROSPLOIT_PG_URL=postgres://ns:dev@localhost:55432/neurosploit npm test
```

## How a change is reviewed

**One change per pull request.** A fix and a refactor in the same diff take
twice as long to review and are twice as likely to be sent back.

**Tests.** Anything that changes behaviour comes with a test that fails before
your change and passes after it. For the offensive modules, write the test
against the rule rather than the implementation: "an exclusion wins over an
allow", not "`check` returns false on line 140". Those tests are the
specification of what this tool will and will not do.

**Comments say why.** The codebase explains decisions, not mechanics. A comment
that restates the line below it will be asked about; one that says what would
break if the line were written the obvious way will not.

**Say what you did not do.** If part of your change is untested, partly done,
or you are unsure about it, write that in the description. It is never held
against you and it is always noticed if you leave it out.

## Playbooks (`agents_md/`)

A playbook is a reviewed methodology for one class of finding. The format is
YAML frontmatter, then a title, then the prompt sections:

```markdown
---
triggers: /api, graphql
chains: idor_chain
priority: 80
---

# GraphQL Batching Attack

## User Prompt
…

## System Prompt
…
```

- `triggers` are recon signals that make this playbook worth running. They are
  matched as written, so `/api` keeps its slash.
- `chains` names the playbooks this one hands work to. Those become the
  "hand-offs" the planner is offered.
- `priority` orders it against the others in its class.

Every playbook must state what counts as proof for its class, and must say
that a finding which cannot be demonstrated is not a finding. That rule is the
reason the library exists; a playbook without it will be sent back.

Keep one class of finding per file, and keep it under about 40 KB — the step
that runs it is handed the whole text.

## Commits and pull requests

Write the commit message for someone reading it in a year with no context:
what changed, and why that and not the obvious alternative. Present tense,
no ticket-speak, and the body is more useful than a long subject.

If your change alters what the tool will do to a target — scope, gating,
evidence, the audit chain — say so in the first line of the PR description.
Those get a closer read, which is the point.

## Reporting a bug

Open an issue with: the version or commit, the exact command or the steps in
the console, what you expected, what happened, and the relevant log. If it
involves a target, describe the shape of it rather than naming it.

Issues that say only "does not work" get closed, not out of unfriendliness but
because nobody can act on them.
