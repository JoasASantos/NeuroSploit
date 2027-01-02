# The CLI

The console plans, authorizes and reads. The `neurosploit` CLI is what touches the target.

They are the same product seen from two ends. A console run ends up calling the engine; the CLI calls it directly, from a terminal, a CI job or an MCP client. Everything on this page is the engine's own surface — 53 commands — and it works without the console, on a laptop with nothing but the binary and a model.

> Authorized testing only. Every command that reaches a target is refused outside the scope it was given. See [Engagements and scope](engagements.md).

## Install

```bash
curl -fsSL https://raw.githubusercontent.com/JoasASantos/NeuroSploit/v5.0.1/install-cli.sh | sh
```

Pin the tag. The script works out your platform, downloads the release archive, verifies it against the checksum the release publishes, and puts `neurosploit` and the `agents_md/` playbook library under `~/.local` (`NS_DIR` moves it, `NS_REF` picks the release). A checksum mismatch aborts and deletes the download.

`install.sh` is a different thing: it sets up the console's Docker Compose stack.

Check the machine before the first run:

```bash
neurosploit doctor        # tools, API keys, Neo4j, MCP servers, disk space, dependencies
neurosploit models        # which providers and models are reachable
neurosploit agents        # how many playbooks the library holds
```

Run it with no arguments at all and you get an interactive wizard instead of a flag to memorise.

## Connecting a model

Two ways, and they can be mixed in one run.

```bash
neurosploit key add                       # paste a key on stdin: the provider is identified for you
neurosploit key list                      # saved keys, masked, and where they are stored
neurosploit run https://target --subscription --model anthropic:claude-opus-4-8
```

`--subscription` uses a CLI you are already logged into (Claude Code, Codex, Gemini, Grok, OpenCode, Hermes) instead of an API key. `--model` takes `provider:model` and repeats: the first is primary, the rest fail over and vote.

For an endpoint that is not in the presets, register it once rather than editing source:

```bash
neurosploit provider add …     # proxy, headers, rate limits and pricing
neurosploit provider list
neurosploit provider show <id>
```

## The five ways in

Each one is a whole engagement: recon, agent selection against what recon actually found, exploitation, cross-model validation, report.

| Command | For | Target |
|---|---|---|
| `run <url>` | Black-box web and API | A URL |
| `network <target>` | Internal network, Linux and Windows, no AD assumed | Host, IP or CIDR |
| `ad <target>` | Active Directory: DCs, Kerberos, ADCS, delegation, ACLs, trusts | A DC or the domain name |
| `host <target>` | One host, with credentials | Host or IP |
| `cloud <provider>` | AWS · Azure · GCP audit | The provider name |

```bash
# Black-box, a voting panel of two models, verbose
neurosploit run https://target.example.com \
  --model anthropic:claude-opus-4-8 --model openai:gpt-5.1 --vote-n 3 -v

# Internal range over a VPN, with credentials
neurosploit network 10.10.0.0/24 --creds creds.yaml --transport openvpn:/engagement/client.ovpn

# Active Directory from a foothold
neurosploit ad dc01.corp.local --creds creds.yaml --recon 4

# Cloud account, named so the report says which one
neurosploit cloud aws --aws-profile client-prod --label "Production account"
```

### Source, not traffic

| Command | What it does |
|---|---|
| `whitebox <path>` | Reads a repository's source for vulnerabilities. A local path, a GitHub URL or `owner/repo` (cloned for you). |
| `greybox <repo> --url <url>` | Source and the running application together — the combination that finds what neither half can. |
| `pr <owner/repo> <number>` | Reviews a pull request's head. `--comment` posts back, `--fail-on high` fails CI and requests changes. |
| `watch <owner/repo>` | Reviews the branch again each time a commit lands (`--interval`, default 300s). |

`--research` on `whitebox` and `greybox` switches to vulnerability research: it hunts a novel, CVE-reportable bug, with known-CVE dedup and patch-diff variant analysis.

### Artifacts, not hosts

| Command | What it does |
|---|---|
| `mobile <path>` | An APK, IPA, binary or `.so` — Ghidra headless, MobSF, Frida, apktool, jadx. Takes a URL and downloads it first. |
| `container <image>` | An OCI image, tar or Dockerfile: vulnerable packages, exposed secrets, misconfiguration, plus an SBOM (SPDX and CycloneDX) through trivy, grype and syft. |
| `aitest <url>` | Red-teams a live LLM app, agent or MCP endpoint against the OWASP LLM Top 10 and MCP risks. |
| `skills <path>` | Audits AI skills, plugins or exported n8n workflows as white-box files. |

### The terminal UI

```bash
neurosploit tui https://target.example.com --subscription
```

Mission Control: header, feed, findings and targets as concurrent panels, with a composer that stays live during the run, so you can steer it without stopping it. `--repo` makes it greybox.

## The flags that matter on every run

These are the ones worth knowing before the first engagement. They apply to `run`, `network`, `ad`, `host`, `cloud`, `whitebox` and `greybox` unless noted.

### Boundary

| Flag | What it does |
|---|---|
| `--in-scope <host>` | Additional authorized hosts: `host`, `*.domain`, `10.0.0.0/24`, `https://host/path`. Without it the engagement is authorized against the target and nothing else. |
| `--out-of-scope <…>` | Hard exclusions: hosts, paths or techniques the agents must not touch. An exclusion always wins. |
| `--scope-file <yaml>` | The boundary as a file (see `examples/scope.example.yaml`). Its `hard` list *is* the grant: the target is not added to it. |
| `--environment <env>` | `lab` · `development` · `staging` · `production` (default) · `ot-production`. Scales every risk score. |
| `--policy <profile>` | `web`, or `ot` — read-only, paced, with the dangerous industrial primitives removed. |
| `--capability-token <t>` | A signed grant that caps everything else. Nothing inside the run can widen it. |

### Reaching the target

| Flag | What it does |
|---|---|
| `--transport <…>` | Egress: `direct`, `socks5://`, `http://`, `openvpn:/path.ovpn`, `ssh://user@bastion[?forward=host:port]`, `cloudflared://`. An internal target with no transport is **refused** rather than tested against whatever network this machine happens to be on. |
| `--pivot-proxy auto` | Detects unreachable targets and tunnels to them through the engagement's foothold (portproxy, chisel, SOCKS). |
| `--oob-domain <domain>` | A wildcard pointed at this host. Without it the blind classes — SSRF, XXE, blind RCE — can only ever be reported as leads. |
| `--intercept burp` | Routes the harness and the agents' commands through Burp, Caido, ZAP, mitmproxy or your own proxy. |
| `--sandbox` | Runs agent commands in the Kali container instead of on the host. |

### How hard it works

| Flag | Default | What it does |
|---|---|---|
| `--recon <1-4>` | 3 | 1 quick, 4 exhaustive (and installs tools). |
| `--vote-n <n>` | 3 | How many models must agree before a finding is confirmed. |
| `--chain-depth <n>` | 2 | Post-exploitation chaining rounds; 0 disables. |
| `--max-agents <n>` | 0 (auto) | A ceiling on agents selected. |
| `--budget <mode>` | unlimited | `eco` · `balanced` · `aggressive` · `unlimited`: how to spend reasoning. |
| `--token-limit <n>` | 0 | How much there is to spend. Independent of `--budget`. |
| `--quick` | off | One voter, one chain round, light recon, ≤6 agents, eco budget. Applied last, so it wins. |
| `--autonomy <level>` | standard | `cautious` · `standard` · `aggressive` · `full`. |
| `--coverage-first` / `--depth-first` | — | Map the whole surface first, or chase a lead the moment it appears. |

### What reaches the report

| Flag | What it does |
|---|---|
| `--validation strict` | Only what the validator panel confirmed. |
| `--validation normal` | Default: confirmed findings, plus candidates flagged `needs-review` for a person. |
| `--validation off` | No vote; every candidate is reported flagged `unvalidated`. |
| `--no-gates` | Waives the deterministic wire-first re-probe as well. Each such finding is stamped `ungated`. Use it when the re-probe is the problem — a fragile target, a one-shot exploit. |
| `--revalidate-poc` | Re-runs each finding's PoC after validation and demotes whatever stops reproducing. |
| `--compliance pci-dss,soc2` | Maps findings onto controls in the report. |

`--validation off` waives the models' opinion; `--no-gates` waives the measurement. They are different, and the report says which one you used.

### Steering

```bash
neurosploit run https://target.example.com \
  --focus "broken access control and injection" \
  --objective "Pre-launch review of the tenant isolation work" \
  --only bola --only jwt_none \
  --playbook playbooks/tenant-isolation.json --playbook-preview
```

`--focus` is free text. `--objective` says why the test is running and what matters. `--only` skips recon-based selection and re-tests named agents (`neurosploit agents` lists them). `--playbook` arms the run with a reviewed engagement playbook ([docs/playbooks.md](https://github.com/JoasASantos/NeuroSploit/blob/main/docs/playbooks.md)) — it is a proposal that can only narrow the grant, and `--playbook-preview` compiles it, prints what it would do and exits without a single request or model call.

### Turning the opt-in modules on

Nothing in this group runs unless you ask for it by name and give an authorization reference:

```bash
neurosploit network 10.10.0.0/24 \
  --c2 --c2-authorization https://jira.client/SOW-412 --c2-lateral \
  --economy --tools --checkpoints enforce
```

| Flag | What it turns on |
|---|---|
| `--c2` + `--c2-authorization <url>` | The local C2 for this run. `--c2-persistence` and `--c2-lateral` widen it one step at a time. |
| `--phish` + `--phish-authorization <url>` | Authorized phishing. Lure domains must be allow-listed. |
| `--economy` | Credential harvest and reuse across the run. |
| `--tools` | The 200+ tool toolbox and its doctrine. `--provision` lets it install what is missing. |
| `--checkpoints enforce` | Blocks DCSync, ADCS abuse, delegation and persistence unless allow-listed. `record` only writes them down. |
| `--evasion` | Drops the `X-NeuroSploit-Scan` header to reduce attribution. |
| `--stealth` | Slower and quieter throughout: lower recon intensity, native tooling over uploads, paced actions, same coverage. |

## After the run

A finished run is a directory (`ns-…`) and every command below takes its id or its path. None of them re-runs the engagement.

| Command | What you get |
|---|---|
| `paths <run>` | The attack chains: local versus chain severity, next moves, `--mermaid`, `--json`, `--save`. |
| `graph <run> --push` | The same graph MERGEd into Neo4j, reasoning over paths accumulated across runs. |
| `repro <run>` | A step-by-step reproduction kit. Secrets stay as `{{REVEALSECRET:name}}` unless you pass `--reveal`. |
| `poc <run>` | Re-runs each recorded proof and reports what still reproduces. `--apply` writes the demotions back. |
| `rebuild <run>` | Rebuilds `md` · `json` · `html` · `pdf` from the findings. |
| `traffic <run>` | The archived HTTP traffic as a `.http` file for Burp, Caido or anything else. |
| `sarif <run>` | SARIF 2.1.0 for GitHub or Azure DevOps code scanning. |
| `compliance <run>` | The findings re-framed against PCI-DSS, HIPAA or SOC 2. |
| `audit <run>` | Verifies the hash chain; `--anchor` also checks the signed anchors that catch truncation and silent rebuilds. |
| `assurance <run>` | Assembles the P1–P5 bundle, or verifies one with `--verify`. |
| `provenance verify <run>` | Which build made an artifact, and whether it still matches. |
| `improve <run>` | Reads the run's friction signals with a cheap model and writes an improvement issue. |
| `logs push <run> --project <name>` | Ships audit, traces, findings, errors and PoCs to OpenSearch, one index per project. `logs preview` prints them without sending; `logs ping` checks the endpoint. |
| `activity list` · `activity search --q <word>` · `activity get` | Step-level worker activity: what each worker actually did, searchable across tools, commands and output. |

```bash
neurosploit paths ns-2026-11-03-1a2b --top 5 --save
neurosploit repro ns-2026-11-03-1a2b --only F-014
neurosploit poc ns-2026-11-03-1a2b --repeats 3 --apply
neurosploit rebuild ns-2026-11-03-1a2b
```

## The offensive modules

Each is stateful, each is audited, and each is off until an authorization reference turns it on. They are worth knowing as separate tools, not only as run flags.

### C2 and sessions

```bash
neurosploit c2 enable --authorization https://jira.client/SOW-412 --lateral
neurosploit c2 listener create …    # then `listener start`
neurosploit c2 session list
neurosploit c2 task …               # tasks for a session
neurosploit c2 payload …            # payload generation
neurosploit c2 status               # policy, listeners, sessions, tasks, webshells, recent events
neurosploit c2 events               # the audit trail of the module
```

`c2x` reuses what another framework already has: `import` an exported session list from Sliver, Havoc, Mythic or Cobalt Strike, `sync` discovers them from an MCP C2 server, `reuse` picks the best session for a target, and `task` runs a command through it — with high-impact commands gated by the operator checkpoint.

`webshell` manages saved connections: `add`, `test` (detects the OS and whoami), `exec --id <id> --command '…'`, `file`, `list`, `update`, `delete`.

### Phishing

```bash
neurosploit phish enable --authorization https://jira.client/SOW-412 \
  --domain client.com --phishing-domain lure.operator.net
neurosploit phish install            # clone and build Evilginx under the state directory
neurosploit phish setup …            # config for the lure domain
neurosploit phish phishlet …
neurosploit phish campaign …
neurosploit phish capture …          # needs --allow-capture on enable
neurosploit phish status
```

Opt-in, domain allow-list, fully audited. `disable` stops Evilginx and the module with it.

### Credentials, collection and exfiltration

| Command | What it does |
|---|---|
| `economy harvest --file <path>` | Pulls secrets out of JS, source or config. |
| `economy list` | Everything harvested, redacted. |
| `economy secret <id>` | The raw material, on the operator's own machine. |
| `economy export --path creds.yaml` | A `creds.yaml` for the next run to reuse. |
| `collect add --file <path>` | Stages gathered data with SHA-256 and a sensitivity label. `plan`, `list` and `verify` complete the set — `verify` checks the staged files still match their hashes. |
| `exfil upload --file <path> --endpoint <url>` | Size-capped, hash-verified, gated upload. `exfil plan` says what is staged and whether the gate is on. |
| `evasion profile\|selfcheck` | Which NeuroSploit fingerprints are suppressed right now. |
| `checkpoint classify --tool certipy --args '…'` | Shows the gate's decision for an action under the current mode, before you run it. |

### Callbacks

```bash
NGROK_AUTHTOKEN=… neurosploit tunnel --port 8080
```

An ngrok tunnel plus a local HTTP sink for OOB callbacks and webshell check-ins. `--no-serve` opens the tunnel to a service you are already running.

## Preparing an engagement

```bash
neurosploit ingest --ips targets.txt --swagger api.json --ovpn client.ovpn --roe roe.txt
```

Turns what the client sent you into what the engine needs: targets, a `scope.yaml` and a transport suggestion, written to `.neurosploit/ingest`. Lines under `out-of-scope:` or `exclude:` in the RoE become hard exclusions; the rest becomes notes the agents read.

```bash
neurosploit capability issue \
  --scope '*.client.com' --exclude payments.client.com \
  --issuer 'Ana Duarte, SOW-412' --subject 'joas@redteam' --hours 72

neurosploit capability verify <token>    # what it actually grants
```

The signing key is what makes a grant attributable to whoever authorized it.

## Tools, sandbox and graph

```bash
neurosploit tools list --category recon
neurosploit tools search ffuf
neurosploit tools check nmap ffuf jq    # one process answers for all of them
neurosploit tools info sqlmap
neurosploit tools run nuclei --target https://target.example.com
neurosploit tools install nuclei        # explicit opt-in; --sandbox installs it in the container
neurosploit tools profiles              # recommended toolchains per engagement mode
neurosploit tools mcp                   # the MCP tool-server catalog

neurosploit sandbox up                  # the Kali container
neurosploit sandbox exec -- nmap -sV 10.0.0.5
neurosploit sandbox install sqlmap ffuf
neurosploit sandbox down

neurosploit neo4j up                    # local Neo4j on 127.0.0.1, in Docker
neurosploit neo4j sync <run>            # push a run's graphs in and print chain leads
neurosploit neo4j status
```

Once `neo4j up` has run, later runs use it automatically: no `--neo4j` flag, no `NEO4J_*` variables.

`internal` reasons over an attack graph without a run behind it — `--scaffold` seeds the structure every domain has, `--from` says where the attacker starts, `--expand` turns the credential → identity → permission → machine loop, and `--mermaid` draws it.

`adchain classify` turns raw AD tool output into typed receipts, and `adchain plan` shows the next chain steps whose prerequisites you already hold.

## Driving it from somewhere else

```bash
neurosploit mcp
```

Runs the engine as an MCP server over stdio, so Claude Code, Codex, Cursor or any MCP client drives it as a set of tools. The console uses `neurosploit chat` the same way: a JSON request on stdin, JSON lines out.

`integrations show|enable|disable github|gitlab|jira` controls where findings are posted.

## Where this meets the console

The console is not a front end bolted onto these commands — it runs the same engine under an [engagement](engagements.md) that is checked in the server, keeps [findings and the attack path](findings.md) in a database instead of a run directory, and puts approvals in front of the intrusive calls. What the CLI gives you that the console does not is a terminal, a CI job and a machine with no browser.

Use the CLI when the work is one target and one operator, or when it has to run inside a pipeline. Use the console when more than one person has to see what was authorized, what was proved, and by whom.
