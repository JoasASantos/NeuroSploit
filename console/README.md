# NeuroSploit v5 console

The operator console of NeuroSploit v5: the multi-agent orchestration platform
that plans an engagement, gates it, and reads back findings and evidence. It
never touches a target itself — everything that puts a packet on the wire lives
in the Rust engine at the root of this repository, behind the engagement
contract in [`docs/v5-offensive-edition.md`](../docs/v5-offensive-edition.md).

## Licensing

This directory is **AGPL-3.0-only** (see `LICENSE` here), imported from
Synapse 0.4.1 — the same author's open orchestration platform — and rebranded.
The rest of the repository, including the Rust workspace and the agent library
in `agents_md/`, stays MIT. The split is deliberate: judgement about a target is
permissive, the platform around an engagement is copyleft, so anyone who offers
this console as a service has to open their changes.

A file in this directory is AGPL. A file outside it is MIT. Nothing imports
across that line except through the documented protocol.

## Layout

- `server/` — the API, the executor, the planner, providers, tools, the action
  ledger and the role matrix.
- `web/` — the React console: canvas, chat, runs, findings, settings.
- `sdk/` — the TypeScript client and CLI for the public API.

## Running it

```
npm install
npm run dev      # api + web
npm test         # server tests
npm run typecheck
```
