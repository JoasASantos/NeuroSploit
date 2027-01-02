# NeuroSploit CLI

The engine. One command, one target, a report at the end — no browser, no server, scriptable.

This is the Rust workspace. For the web console, see [`console/`](../console/README.md); for the
project as a whole, the [root README](../README.md).

## Install

```bash
curl -fsSL https://raw.githubusercontent.com/JoasASantos/NeuroSploit/v5.0.2/install-cli.sh | sh
```

It verifies the download against the release's `SHA256SUMS` and refuses a binary whose hash does not
match. Builds exist for Linux, macOS and Windows, on x64 and ARM64; on Windows, take the archive
straight from the [releases page](https://github.com/JoasASantos/NeuroSploit/releases).

From source:

```bash
git clone https://github.com/JoasASantos/NeuroSploit && cd NeuroSploit/neurosploit-rs
cargo build --release        # → target/release/neurosploit
```

The binary reads its playbooks from `agents_md/` beside it, or from `NEUROSPLOIT_AGENTS_DIR`.

## First run

```bash
neurosploit                  # the wizard: asks everything, explains as it goes
```

```bash
# Black box, against a target you are authorized to test
neurosploit run https://target.example.com --model anthropic:claude-opus-4-8 -v

# White box, over a checkout
neurosploit whitebox /path/to/repo --model anthropic:claude-opus-4-8 -v

# A host, a domain controller, an internal range
neurosploit host 10.0.5.7 --model anthropic:claude-opus-4-8 -v
```

A model comes from an API key or from a subscription CLI you already pay for — Claude Code, Codex,
Gemini CLI, opencode, Cursor, Copilot, Qwen, Grok. `--subscription` uses the latter.

## The boundary

The same rule as the console, enforced in the engine: the grant comes from whoever launched the run,
and a session cannot widen its own.

```bash
# Everything this run may touch, and what it may never touch
neurosploit run https://app.example.com \
  --in-scope '*.example.com' \
  --out-of-scope 'payments.example.com' \
  --engagement SOW-2026-114
```

```bash
# Or the whole boundary from a file
neurosploit run https://app.example.com --scope-file engagement.toml
```

An exclusion always wins. A playbook proposes; the launcher's grant decides. An internal target with no
`--transport` is refused rather than tested against whatever network this host happens to be on.

## The toolbox

240 tools the engine knows how to drive.

```bash
neurosploit tools list                    # the catalogue
neurosploit tools check nmap ffuf jq      # several at once, one process
neurosploit tools check --all --json      # all 240, about ten seconds
neurosploit tools install ffuf            # or --provision during a run
neurosploit tools run nmap --target 10.0.5.7 --args '-sV -p-'
```

`tools check` reads `PATH` directly, so it is correct on Windows without a POSIX layer. Install recipes
are POSIX shell and need a real shell there — Git for Windows, MSYS2 or busybox all provide one; when
there is none, the refusal says so.

## MCP and C2

```bash
neurosploit tools mcp profiles            # built-in profiles, including the C2s
neurosploit tools mcp add nmap            # into ./mcp.servers.json
neurosploit run https://target --mcp      # give the agents those servers
```

```bash
# Sessions from a C2 that speaks MCP
neurosploit c2x sync --http http://127.0.0.1:9100/mcp \
  --header "Authorization: Bearer $TOKEN" --kind nukerat
neurosploit c2x task --session WIN-DEV-01 --command whoami
```

Profiles: `web`, `infra`, `ad`, `cloud`, `kali`, `nmap`, `burp`, `binary`, `mobile-android`,
`mobile-ios`, and the C2s — `sliver`, `havoc`, `mythic`, `adaptix`, `cobaltstrike`, `nukerat`.

## Other commands

```bash
neurosploit doctor                        # what is installed, what is reachable, what is missing
neurosploit graph <run-id>                # the attack graph of a run, reasoned in-process
neurosploit report <run-id>               # the write-up
neurosploit tools mcp test <server>       # check a server starts, without a run
```

`neurosploit --help` lists the rest; every subcommand has its own `--help`.

## Environment

| Variable | What it does |
|---|---|
| `NEUROSPLOIT_BASE` | Where runs, config and data live. |
| `NEUROSPLOIT_AGENTS_DIR` | The playbook library, if it is not beside the binary. |
| `NEUROSPLOIT_HOST_EXEC` | `owner` (default), `all` or `off`: whether agents may run programs here. |
| `NEUROSPLOIT_CMD_CAP` | How much of a tool's output is kept. |
| `NEO4J_URI` | Optional: push the cross-run graph to a Neo4j you already run. |

## Workspace layout

```
crates/harness/     the engine: planning, gates, scope, tools, C2, graphs, reporting
app/                the binary and its subcommands
```

`cargo test` runs about 1,500 tests. Most of them are about what the engine refuses to do.

## Licence

AGPL-3.0-only, with the earlier MIT grant preserved — see [LICENSE](../LICENSE).
