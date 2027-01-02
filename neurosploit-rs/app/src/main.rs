//! NeuroSploit — interactive harness + CLI (`run` / `whitebox` / `agents` / `models`).

mod activitycli;
mod adcli;
mod c2cli;
mod c2xcli;
mod checkpointcli;
mod opscli;
mod economycli;
mod phishcli;
mod toolscli;
mod chatcli;
mod keycli;
mod rectify;
mod repl;
mod tui;

use clap::{Parser, Subcommand};
mod mcp;
use harness::{agents, models::ModelRef, pool::ModelPool, types::RunConfig, RunOutput};
use std::path::{Path, PathBuf};

#[derive(Parser)]
#[command(
    name = "neurosploit",
    version,
    about = "NeuroSploit v4.3.3 — multi-model autonomous pentest harness",
    long_about = "NeuroSploit v4.3.3 — a Rust multi-model harness that drives a pool of LLMs \
(API key or local subscription: Claude/Codex/Gemini/Grok/OpenCode/Hermes) to autonomously test a target. \
After recon it INTELLIGENTLY selects only the agents matching the discovered surface, runs \
them in parallel, then validates every finding by cross-model voting before reporting.\n\n\
Run with NO arguments for an interactive wizard.\n\n\
EXAMPLES:\n  \
# Black-box against a known test site (subscription, Opus, browser via Playwright if present)\n  \
neurosploit run http://testphp.vulnweb.com/ --subscription --model anthropic:claude-opus-4-8 --mcp -v\n\n  \
# Black-box via API keys with a multi-model voting panel\n  \
neurosploit run http://testphp.vulnweb.com/ --model anthropic:claude-opus-4-8 --model openai:gpt-5.1 --vote-n 3\n\n  \
# White-box source review of a cloned repo (DVWA)\n  \
git clone https://github.com/digininja/DVWA /tmp/DVWA\n  \
neurosploit whitebox /tmp/DVWA --subscription --model anthropic:claude-opus-4-8 -v\n\n  \
# Offline pipeline self-test (no keys/login)\n  \
neurosploit run http://testphp.vulnweb.com/ --offline\n\n\
TIP: run inside Kali Linux (or `docker run -it kalilinux/kali-rolling`) so curl/nmap/rustscan/ffuf are available."
)]
struct Cli {
    #[command(subcommand)]
    cmd: Option<Cmd>,
    /// Authorization for an interactive session, set before the first command
    /// is typed. The REPL deliberately has no `/`-command that can WIDEN the
    /// grant — a session must not be able to authorize itself — so the ceiling
    /// arrives here, from whoever launched it.
    #[arg(long = "capability-token", global = true)]
    capability_token: Option<String>,
    /// Extra authorized hosts for an interactive session.
    #[arg(long = "session-in-scope", global = true)]
    session_in_scope: Vec<String>,
    /// Import a scope config (hard allowlist + exclusions + guardrails) as an
    /// interactive session's grant. The launcher's equivalent of `/scope-file`:
    /// the boundary comes from whoever starts the session, not from inside it.
    /// Like `--scope-file` on `run`, the imported allowlist is the whole grant —
    /// the target is not added to it.
    #[arg(long = "session-scope-file", global = true)]
    session_scope_file: Option<String>,
    /// Environment for an interactive session: lab · development · staging ·
    /// production · ot-production.
    #[arg(long = "session-environment", global = true)]
    session_environment: Option<String>,
    /// Policy profile for an interactive session: web · ot.
    #[arg(long = "session-policy", global = true)]
    session_policy: Option<String>,
    /// Egress: direct · socks5://host:port · http://host:port ·
    /// openvpn:/path.ovpn · ssh://user@bastion[?forward=host:port] ·
    /// cloudflared://host:port. An internal target with no transport is refused
    /// rather than tested against whatever network this host is on. Global, so
    /// an interactive session cannot change its own route mid-engagement.
    #[arg(long = "transport", global = true)]
    transport: Option<String>,
    /// Pivot proxy: auto-establish tunnels through compromised hosts to reach
    /// deeper subnets. When enabled, the chain engine detects unreachable targets
    /// and sets up portproxy/chisel/SOCKS tunnels via the engagement's foothold.
    /// Values: `auto` (detect and tunnel), `off` (default, no pivot tunneling),
    /// or `host:domain:user:pass` to register a specific pivot host.
    #[arg(long = "pivot-proxy", global = true)]
    pivot_proxy: Option<String>,
    /// Out-of-band domain (a wildcard pointed at this host). Without it the
    /// blind classes — SSRF, XXE, blind RCE — can only be reported as leads.
    #[arg(long = "oob-domain", global = true)]
    oob_domain: Option<String>,
    /// Where the OOB HTTP listener binds (default 0.0.0.0:8080).
    #[arg(long = "oob-http", global = true)]
    oob_http: Option<String>,
    /// Where the OOB DNS listener binds, when the zone is delegated to us.
    #[arg(long = "oob-dns", global = true)]
    oob_dns: Option<String>,
    /// Inbound SMS: twilio:<sid>:<token>:<number> or webhook:<url>:<number>.
    #[arg(long = "sms", global = true)]
    sms: Option<String>,
    /// Intercepting proxy: burp · caido · zap · mitmproxy · own · own+burp ·
    /// http://host:port. Routes the harness AND agent commands through it.
    #[arg(long = "intercept", global = true)]
    intercept: Option<String>,
    /// Run agent commands inside a container instead of on the host. Bare flag
    /// uses the Kali image; give a value to override (e.g. --sandbox my/img).
    #[arg(long = "sandbox", global = true, num_args = 0..=1, default_missing_value = "")]
    sandbox: Option<String>,
    /// TypeSafe System One as an ADDITIONAL confirmation strategy: on · off ·
    /// auto (default: auto = on when TYPESAFE_API_KEY is set). `off` runs the
    /// exact same pipeline without it, so runs can be compared with/without.
    #[arg(long = "typesafe", global = true)]
    typesafe: Option<String>,
    /// Authorization matrix engine: on|off|auto (auto runs when --creds carries
    /// >=2 identities across >=2 privilege tiers). Deterministic, no model calls.
    #[arg(long = "authz-matrix", global = true)]
    authz_matrix: Option<String>,
    /// Neo4j for the attack graph (bolt://host:7687 or http://host:7474).
    /// Falls back to NEO4J_URI; credentials only via NEO4J_USER / NEO4J_PASSWORD.
    #[arg(long = "neo4j", global = true)]
    neo4j: Option<String>,
    /// Import an API collection (Postman / OpenAPI / Swagger / HAR, JSON) as
    /// known in-scope surface: its endpoints are injected into every agent and
    /// tested directly, alongside what recon discovers.
    #[arg(long = "collection", global = true)]
    collection: Option<String>,
    /// Decision backend for the calibrated System One layer:
    /// typesafe (hosted API, needs TYPESAFE_API_KEY) or laya (local, free,
    /// open-source — downloads the model on first use and keeps evidence on the
    /// box). Default: whichever is configured. See tools/laya_shim.py.
    #[arg(long = "decision-backend", global = true)]
    decision_backend: Option<String>,
    /// Sampling temperature for model API calls (0.0..=2.0, default 0.2). Lower
    /// is more deterministic/consistent, higher more exploratory (e.g. 0.0 fully
    /// deterministic, 0.7 creative). Applies to the HTTP API path only; the
    /// subscription-CLI backends (claude/codex/…) expose no temperature knob.
    #[arg(long = "temperature", global = true)]
    temperature: Option<f32>,
    /// Opt-in: give the agents the local C2 (listeners, sessions, tasks,
    /// persistence, lateral movement) for this authorized internal engagement.
    /// Requires --c2-authorization.
    #[arg(long = "c2", global = true)]
    c2: bool,
    /// SOW / ticket / bug-bounty URL authorizing C2 use. Required by --c2.
    #[arg(long = "c2-authorization", global = true)]
    c2_authorization: Option<String>,
    /// Allow persistence tasks on implants (requires --c2).
    #[arg(long = "c2-persistence", global = true)]
    c2_persistence: bool,
    /// Allow lateral-movement/upload tasks (requires --c2).
    #[arg(long = "c2-lateral", global = true)]
    c2_lateral: bool,
    /// Allow C2/WebShell targets outside private address space (explicit opt-in).
    #[arg(long = "c2-allow-public", global = true)]
    c2_allow_public: bool,
    /// Opt-in: give the agents authorized phishing (Evilginx) for this run.
    /// Requires --phish-authorization and allow-listed target/lure domains.
    #[arg(long = "phish", global = true)]
    phish: bool,
    /// SOW / ticket / bug-bounty URL authorizing phishing. Required by --phish.
    #[arg(long = "phish-authorization", global = true)]
    phish_authorization: Option<String>,
    /// Allow phishing captures to be persisted and reused (requires --phish).
    #[arg(long = "phish-capture", global = true)]
    phish_capture: bool,
    /// Opt-in: wire the credential economy (JS/source secret harvest + reuse).
    #[arg(long = "economy", global = true)]
    economy: bool,
    /// Opt-in: enable the 200+ tool toolbox and its doctrine for this run.
    #[arg(long = "tools", global = true)]
    tools: bool,
    /// Opt-in: let API-model agents request cataloged tools in a bounded loop.
    #[arg(long = "agent-tools", global = true)]
    agent_tools: bool,
    /// Opt-in (reactive engine): give each worker a bounded, cost-governed tool
    /// loop (plan → run real tools → observe) with cross-worker dedupe. Off by
    /// default; budget via NEUROSPLOIT_WORKER_TOOL_* env vars.
    #[arg(long = "worker-tools", global = true)]
    worker_tools: bool,
    /// Operator checkpoints for high-impact actions: off | record | enforce.
    /// Off by default. `enforce` blocks DCSync/ADCS abuse/delegation/persistence/
    /// destructive actions unless allow-listed (NEUROSPLOIT_CHECKPOINT_ALLOW).
    #[arg(long = "checkpoints", global = true)]
    checkpoints: Option<String>,
    /// OPSEC/evasion: drop the X-NeuroSploit-Scan header to reduce attribution
    /// (same as NEUROSPLOIT_EVASION=1). See `neurosploit evasion selfcheck`.
    #[arg(long = "evasion", global = true)]
    evasion: bool,
    /// Explicitly allow the toolbox to install missing tools (apt/pipx/go/...).
    #[arg(long = "provision", global = true)]
    provision: bool,
    /// Extra MCP tool server from the curated catalog (nmap, kali, playwright,
    /// burp, rea, aimlapi, neurosploit). Repeatable.
    #[arg(long = "mcp-server", global = true)]
    mcp_server: Vec<String>,
    /// Stealth / OPSEC mode: slower and quieter, living-off-the-land. Lowers
    /// recon intensity, prefers native tooling over noisy uploads (less likely
    /// to trip AV/EDR), paces actions — without dropping test coverage.
    #[arg(long = "stealth", global = true)]
    stealth: bool,
    /// How much of what the agents found reaches the report.
    /// `strict` — only findings the validator panel confirmed.
    /// `normal` (default) — confirmed findings, plus candidates kept for a human,
    /// reported flagged `needs-review`.
    /// `off` — no vote at all; every candidate is reported with the severity its
    /// agent assigned, flagged `unvalidated`.
    /// Deterministic gates run at every setting, so a claim measured to be false
    /// on the wire is never reported — unless `--no-gates` waives measurement too.
    #[arg(long = "validation", global = true, value_name = "MODE")]
    validation: Option<String>,
    /// Alias for `--validation off`.
    #[arg(long = "no-validate", global = true)]
    no_validate: bool,
    /// Skip the deterministic wire-first gates (same as NEUROSPLOIT_NO_GATES=1).
    /// `--validation off` waives the models' opinion; this waives the
    /// measurement. Nothing is re-probed, so a claim the wire would disprove is
    /// reported anyway — each such finding is stamped `ungated`. Use it when the
    /// re-probe is itself the problem: a rate-limited or fragile target, or a
    /// one-shot exploit that must not be replayed.
    #[arg(long = "no-gates", global = true)]
    no_gates: bool,
    /// Route the planner/strategist role to a specific model (provider:model),
    /// e.g. a second provider proposing alternative approaches, while the rest of
    /// the pool executes and validates.
    #[arg(long = "planner-model", global = true)]
    planner_model: Option<String>,
    /// Engagement identifier: groups runs under one test ID, stamps Neo4j
    /// nodes, and keeps separate engagements with overlapping IPs apart.
    #[arg(long = "engagement", alias = "test-id", global = true)]
    engagement: Option<String>,
    /// Disable auto-configuration (the backend otherwise enables models, tools,
    /// economy and MCP when it can detect them). Safety/authorization flags are
    /// never auto-enabled.
    #[arg(long = "no-auto-config", global = true)]
    no_auto_config: bool,
    /// Disable the reactive engine and use the phased pipeline. Overrides the
    /// auto-config default (same as NEUROSPLOIT_NO_REACTIVE=1).
    #[arg(long = "no-reactive", global = true)]
    no_reactive: bool,
    /// Disable PoC re-validation (same as NEUROSPLOIT_NO_REVALIDATE=1).
    #[arg(long = "no-revalidate", global = true)]
    no_revalidate: bool,
    /// Disable OPSEC evasion and keep the scan header (same as NEUROSPLOIT_NO_EVASION=1).
    #[arg(long = "no-evasion", global = true)]
    no_evasion: bool,
    /// Do not auto-use an already-present Kali sandbox (same as NEUROSPLOIT_NO_SANDBOX=1).
    #[arg(long = "no-sandbox", global = true)]
    no_sandbox: bool,
}

/// Flags shared by the infrastructure-style engagements (network · ad · cloud).
#[derive(clap::Args, Clone)]
struct InfraArgs {
    #[arg(long = "model")]
    models: Vec<String>,
    /// Credentials YAML (ssh / windows / ad / cloud blocks).
    #[arg(long)]
    creds: Option<String>,
    #[arg(long)]
    focus: Option<String>,
    #[arg(long, default_value_t = 0)]
    max_agents: usize,
    #[arg(long, default_value_t = 3)]
    vote_n: usize,
    /// Attack-chaining rounds (post-exploitation pivots; 0 disables).
    #[arg(long, default_value_t = 2)]
    chain_depth: usize,
    /// Recon intensity 1-4 (1 quick .. 4 exhaustive; installs tools).
    #[arg(long, default_value_t = 3)]
    recon: usize,
    #[arg(long)]
    offline: bool,
    #[arg(long)]
    subscription: bool,
    #[arg(short, long)]
    verbose: bool,
}

#[derive(Subcommand)]
enum Cmd {
    /// Black-box: recon → intelligent agent selection → exploit → vote → report.
    Run {
        url: String,
        /// Models as provider:model (repeatable). First is primary; rest fail over + vote.
        #[arg(long = "model")]
        models: Vec<String>,
        #[arg(long, default_value_t = 0)]
        max_agents: usize,
        #[arg(long, default_value_t = 3)]
        vote_n: usize,
        /// Attack-chaining rounds (post-exploitation pivots; 0 disables).
        #[arg(long, default_value_t = 2)]
        chain_depth: usize,
        /// Recon intensity 1-4 (1 quick .. 4 exhaustive; installs tools).
        #[arg(long, default_value_t = 3)]
        recon: usize,
        /// Economy preset for a short, low-cost test: one voter, one chain
        /// round, light recon, ≤6 agents, eco budget. Applied last, so it wins
        /// over the per-knob flags above.
        #[arg(long)]
        quick: bool,
        #[arg(long)]
        offline: bool,
        /// Use local agentic CLI subscription (Claude/Codex/Gemini/Grok/OpenCode/Hermes login).
        #[arg(long)]
        subscription: bool,
        /// Enable Playwright MCP (auto-installed if missing; backends that don't
        /// support MCP fall back to their built-in tools).
        #[arg(long)]
        mcp: bool,
        /// MCP tool profile: web · mobile-android · mobile-ios · binary · burp ·
        /// cobaltstrike (official team-server HTTP MCP) · infra · ad · cloud · kali · nmap.
        /// Auto-registers the right MCP server and tool allowlist for the test type.
        #[arg(long = "mcp-profile")]
        mcp_profile: Option<String>,
        /// Credentials YAML for authenticated testing (jwt/header/cookie/login).
        #[arg(long)]
        creds: Option<String>,
        /// Free-text focus, e.g. "injection and broken access control".
        #[arg(long)]
        focus: Option<String>,
        /// Engagement objective / context: WHY the test runs and WHAT matters.
        #[arg(long)]
        objective: Option<String>,
        /// Out-of-scope exclusions (hard constraint): hosts/paths/techniques the
        /// agents must not touch. Repeatable or comma/semicolon-separated.
        #[arg(long = "out-of-scope")]
        out_of_scope: Option<String>,
        /// Additional authorized hosts: host · *.domain · 10.0.0.0/24 · https://host/path.
        /// Without this the engagement is authorized against the target and nothing else.
        #[arg(long = "in-scope")]
        in_scope: Vec<String>,
        /// Load the hard scope + guardrails from a YAML file (see
        /// examples/scope.example.yaml). Its `hard` list is the boundary;
        /// --in-scope adds to it and a capability token still caps it.
        #[arg(long = "scope-file")]
        scope_file: Option<String>,
        /// Arm the run with a reviewed engagement Playbook (JSON — see
        /// docs/playbooks.md). It compiles to the goal seed, the enabled
        /// recipe surfaces and the operator-gated steps. It is a PROPOSAL:
        /// it can only narrow the authorized boundary, and the run is refused
        /// unless --in-scope (or a scope file / capability) and an
        /// authorization reference are already present.
        #[arg(long = "playbook")]
        playbook: Option<String>,
        /// Compile --playbook against the grant, report what it would do as one
        /// JSON line, and exit. Nothing runs: no agent, no request, no model
        /// call. It is the same load + compile the run performs, so a preview
        /// that is refused is a run that would be refused.
        #[arg(long = "playbook-preview")]
        playbook_preview: bool,
        /// Environment, which scales every risk score: lab · development ·
        /// staging · production · ot-production (aliases: ics, scada).
        #[arg(long = "environment", default_value = "production")]
        environment: String,
        /// Engagement policy profile: web · ot (ot = read-only, paced, with the
        /// dangerous industrial primitives removed).
        #[arg(long = "policy", default_value = "web")]
        policy: String,
        /// How to spend reasoning: eco · balanced · aggressive · unlimited.
        /// Omitted means unlimited — the full run, as before budgets existed.
        #[arg(long = "budget")]
        budget: Option<String>,
        /// Hard ceiling on tokens for the run (0 = none). Independent of
        /// --budget: one says how to spend, the other how much there is.
        #[arg(long = "token-limit")]
        token_limit: Option<u64>,
        /// Cap on findings that receive deep reasoning.
        #[arg(long = "deep-test-limit")]
        deep_test_limit: Option<usize>,
        /// Map the whole surface before investigating anything.
        #[arg(long = "coverage-first")]
        coverage_first: bool,
        /// Investigate a promising lead as soon as it appears.
        #[arg(long = "depth-first")]
        depth_first: bool,
        /// Requests per endpoint family (/api/users/{id} is sampled, not enumerated).
        #[arg(long = "sample-per-route", default_value_t = 3)]
        sample_per_route: usize,
        /// Re-run each finding's PoC after validation; demote any that no
        /// longer reproduces.
        #[arg(long = "revalidate-poc")]
        revalidate_poc: bool,
        /// Map findings onto compliance controls in the report: pci-dss, hipaa,
        /// soc2, gdpr (repeatable or comma-separated).
        #[arg(long = "compliance")]
        compliance: Vec<String>,
        /// Open a Jira card per finding (needs the jira integration enabled).
        #[arg(long)]
        jira: bool,
        /// Re-test ONLY these agent(s), skipping recon-based selection — repeatable
        /// or comma/semicolon-separated (e.g. `--only sqli --only cve_hunter`).
        /// Run `neurosploit agents` for the names.
        #[arg(long = "only")]
        only: Vec<String>,
        /// A black-box run uses web-application agents only. This lifts that
        /// restriction so agents that need a direct DB / container / cluster
        /// foothold can be selected too.
        #[arg(long = "all-agents")]
        all_agents: bool,
        /// Verbose: log each agent as it launches, recon, and votes.
        #[arg(short, long)]
        verbose: bool,
        /// Agent autonomy level: cautious, standard (default), aggressive, full.
        #[arg(long, default_value = "standard")]
        autonomy: String,
        /// Use the event-driven reactive engine instead of the default phased
        /// pipeline. The planner wakes on graph changes; workers claim from a
        /// shared intent queue. Experimental opt-in.
        #[arg(long)]
        reactive: bool,
    },
    /// Internal network: hosts, services, Linux/Windows — does NOT assume Active Directory.
    Network {
        /// Host, IP or CIDR-derived target.
        target: String,
        #[command(flatten)]
        a: InfraArgs,
    },
    /// Active Directory: domain controllers, Kerberos, ADCS, delegation, ACLs, trusts.
    Ad {
        /// A domain controller (host/IP) or the domain name.
        target: String,
        #[command(flatten)]
        a: InfraArgs,
    },
    /// Cloud audit of one provider (aws · azure · gcp), using credentials from
    /// `--creds`, the environment, or your logged-in provider CLI.
    Cloud {
        /// aws · azure · gcp
        provider: String,
        /// Name for this account/subscription/project in the report.
        #[arg(long)]
        label: Option<String>,
        #[arg(long = "aws-profile")]
        aws_profile: Option<String>,
        #[arg(long)]
        region: Option<String>,
        #[arg(long = "subscription-id")]
        subscription_id: Option<String>,
        #[arg(long)]
        tenant: Option<String>,
        #[arg(long)]
        project: Option<String>,
        #[command(flatten)]
        a: InfraArgs,
    },
    /// LLM API keys: paste a key, the provider is identified, you pick the model.
    Key {
        #[command(subcommand)]
        cmd: keycli::KeyCmd,
    },
    /// Custom LLM providers: register any endpoint with the proxy, headers,
    /// rate limits and pricing it needs, without editing source.
    Provider {
        #[command(subcommand)]
        cmd: keycli::ProviderCmd,
    },
    /// Ask about the engagement. Reads a JSON request on stdin and streams
    /// JSON lines; the web console drives it.
    Chat,
    /// Toolbox: list/check/run 200+ pentest tools and manage MCP tool servers.
    Tools {
        #[command(subcommand)]
        cmd: toolscli::ToolsCmd,
    },
    /// Ship a run's logs (audit · traces · findings · errors · pocs) to
    /// OpenSearch, one index per engagement project.
    Logs {
        #[command(subcommand)]
        cmd: LogsCmd,
    },
    /// Start an ngrok tunnel plus a local HTTP sink for OOB callbacks and
    /// webshell check-ins. Needs NGROK_AUTHTOKEN (or --authtoken).
    Tunnel {
        /// Local port to forward (the callback sink binds here).
        #[arg(long)]
        port: Option<u16>,
        /// ngrok authtoken (defaults to NGROK_AUTHTOKEN).
        #[arg(long)]
        authtoken: Option<String>,
        /// ngrok region (us, eu, ap, au, sa, jp, in).
        #[arg(long)]
        region: Option<String>,
        /// Reserved/custom ngrok domain, when the plan provides one.
        #[arg(long)]
        domain: Option<String>,
        /// Bind address for the local sink (default 127.0.0.1).
        #[arg(long)]
        bind: Option<String>,
        /// Do not start the sink — only open the tunnel to an existing service.
        #[arg(long = "no-serve")]
        no_serve: bool,
    },
    /// Command & Control for authorized internal engagements: listeners,
    /// sessions, tasks, payloads, persistence and lateral movement.
    C2 {
        #[command(subcommand)]
        cmd: c2cli::C2Cmd,
    },
    /// WebShell management: saved connections, command exec, file operations.
    Webshell {
        #[command(subcommand)]
        cmd: c2cli::WebshellCmd,
    },
    /// Phishing (Evilginx) for authorized engagements: phishlets, lures and
    /// capture — opt-in, domain allow-list, fully audited.
    Phish {
        #[command(subcommand)]
        cmd: phishcli::PhishCmd,
    },
    /// Credential economy: harvested/captured artifacts, redacted listing,
    /// on-demand secret retrieval and `creds.yaml` export for reuse.
    Economy {
        #[command(subcommand)]
        cmd: economycli::EconomyCmd,
    },
    /// Step-level worker activity (Artex-style): list intents, search across
    /// workers' execution steps, fetch one intent's steps.
    Activity {
        #[command(subcommand)]
        cmd: activitycli::ActivityCmd,
    },
    /// Active Directory evidence: classify AD tool output into typed receipts
    /// and plan the next dependency-gated AD chain step.
    Adchain {
        #[command(subcommand)]
        cmd: adcli::AdCmd,
    },
    /// Operator checkpoints: classify a tool/action and show the gate decision.
    Checkpoint {
        #[command(subcommand)]
        cmd: checkpointcli::CheckpointCmd,
    },
    /// External C2 session reuse (Sliver/Havoc/Mythic/CS): import, list, reuse.
    C2x {
        #[command(subcommand)]
        cmd: c2xcli::C2xCmd,
    },
    /// Collection (TA0009): stage/track gathered data with hashes + sensitivity.
    Collect {
        #[command(subcommand)]
        cmd: opscli::CollectCmd,
    },
    /// Exfiltration (TA0010): size-capped, hash-verified, gated upload.
    Exfil {
        #[command(subcommand)]
        cmd: opscli::ExfilCmd,
    },
    /// Defense evasion / OPSEC: attribution suppression + fingerprint self-check.
    Evasion {
        #[command(subcommand)]
        cmd: opscli::EvasionCmd,
    },
    /// Run NeuroSploit as an MCP server (stdio) so Claude Code, Codex, Cursor
    /// and other MCP clients can drive it as a set of tools.
    Mcp,
    /// Rebuild a finished run's report artifacts (md · json · html · pdf) from
    /// its findings, without re-running the engagement.
    Rebuild {
        /// Run id (`ns-…`) or a path to the run directory.
        run: String,
    },
    /// Export a run's archived HTTP traffic (from flows.jsonl) as a .http file
    /// for external inspection tools.
    Traffic {
        /// Run id or path.
        run: String,
    },
    /// Emit SARIF 2.1.0 for a finished run so CI code-scanning (GitHub, Azure
    /// DevOps) can ingest the findings as annotated, severity-coloured alerts.
    Sarif {
        /// Run id (`ns-…`) or a path to the run directory.
        run: String,
        /// Write to this path instead of the run's `report.sarif`.
        #[arg(long = "out")]
        out: Option<String>,
    },
    /// Attack graph for a finished run (web + internal network): attack chains
    /// with local vs chain severity, next moves, a Cypher export — and, with
    /// --push (or NEO4J_URI set), MERGE into Neo4j and reason over paths
    /// accumulated across runs
    /// Cross-domain attack paths for a finished run: the chained story, from
    /// the first weakness to the compromise it ends in, across web, API,
    /// mobile, binaries, hosts, Active Directory, cloud and identity.
    Paths {
        /// Run id (`ns-…`) or a path to the run directory.
        run: String,
        /// How many paths to print.
        #[arg(long = "top", default_value_t = 3)]
        top: usize,
        /// Print the Mermaid graph instead of the terminal view.
        #[arg(long = "mermaid")]
        mermaid: bool,
        /// Print the graph as JSON.
        #[arg(long = "json")]
        json: bool,
        /// Write `attack-paths.json` and `attack-paths.mmd` into the run dir.
        #[arg(long = "save")]
        save: bool,
    },
    Graph {
        /// Run id (`ns-…`) or a path to the run directory.
        run: String,
        /// Internal-network graph JSON to merge (as saved by `internal --save`);
        /// defaults to `<run>/internal-graph.json` when present.
        #[arg(long = "internal")]
        internal: Option<String>,
        /// Push to Neo4j and read accumulated paths back.
        #[arg(long = "push")]
        push: bool,
        /// How many chains to print.
        #[arg(long = "top", default_value_t = 5)]
        top: usize,
    },
    /// Manage the local Neo4j used for the attack/exploration graph: start it in
    /// Docker, check it, stop it, sync a run into it. Once `up`, runs use it
    /// automatically (no --neo4j flag or NEO4J_* variables needed).
    Neo4j {
        #[command(subcommand)]
        cmd: Neo4jCmd,
    },
    /// Verify a finished run's audit trail — the hash chain and, with --anchor,
    /// the signed anchors that catch truncation and silent rebuilds.
    Audit {
        /// Run id (`ns-…`) or path to the run directory.
        run: String,
        /// Also verify anchors (P4): truncation, rebuild and, if a key is set,
        /// anchor signatures.
        #[arg(long = "anchor")]
        anchor: bool,
    },
    /// Compliance mapping: re-frame a finished run's findings against PCI-DSS,
    /// HIPAA or SOC 2 controls.
    Compliance {
        /// Run id (`ns-…`) or path to the run directory.
        run: String,
        /// Frameworks: pci-dss · hipaa · soc2 (repeatable/comma-separated; all if omitted).
        #[arg(long = "framework")]
        framework: Vec<String>,
        /// Include unconfirmed findings (leads) too. Off by default.
        #[arg(long = "include-leads")]
        include_leads: bool,
    },
    /// Re-validate a finished run's PoCs: re-run each finding's recorded proof
    /// and report which still reproduce.
    Poc {
        /// Run id (`ns-…`) or path to the run directory.
        run: String,
        /// Re-runs per finding (a single send can be a fluke).
        #[arg(long = "repeats", default_value_t = 2)]
        repeats: usize,
        /// Write the demoted findings back to findings.json.
        #[arg(long = "apply")]
        apply: bool,
        /// Re-test only this finding id (default: every finding).
        #[arg(long = "only")]
        only: Option<String>,
        /// Emit the results as JSON (one object per finding) instead of a table.
        #[arg(long = "json")]
        json: bool,
    },
    /// Turn engagement inputs (IP list · OpenAPI/Swagger · .ovpn · RoE ·
    /// topology image) into targets, a scope YAML and a transport suggestion.
    Ingest {
        /// File with IPs/hosts/CIDRs, one per line.
        #[arg(long)]
        ips: Option<String>,
        /// OpenAPI/Swagger document (JSON or YAML) — base URLs and paths.
        #[arg(long)]
        swagger: Option<String>,
        /// OpenVPN profile; becomes `openvpn:<path>` transport.
        #[arg(long)]
        ovpn: Option<String>,
        /// Rules of Engagement text; `out-of-scope:` / `exclude:` lines become
        /// hard exclusions, the rest becomes prompt notes.
        #[arg(long)]
        roe: Option<String>,
        /// Topology image to record with the engagement.
        #[arg(long)]
        topology: Option<String>,
        /// Where to write brief.json and scope.yaml (default `.neurosploit/ingest`).
        #[arg(long)]
        out: Option<String>,
    },
    /// Review a run's friction signals with a cheap model and write an
    /// improvement issue (problem · evidence · proposed fix · example patch).
    /// Local Markdown by default; `--create --repo` posts it with `gh`.
    Improve {
        /// Run id (`ns-…`) or path to the run directory.
        run: String,
        /// Cheap model, e.g. `deepseek:deepseek-chat` (default: NEUROSPLOIT_IMPROVE_MODEL).
        #[arg(long)]
        model: Option<String>,
        /// Print the prompt instead of calling a model.
        #[arg(long = "dry-run")]
        dry_run: bool,
        /// Actually create the GitHub issue (requires --repo and `gh`).
        #[arg(long)]
        create: bool,
        /// GitHub repo for `--create`, as `owner/repo`.
        #[arg(long)]
        repo: Option<String>,
    },
    /// Print a rich, step-by-step reproduction kit for a run's findings. Secrets
    /// stay in the vault as `{{REVEALSECRET:name}}` unless --reveal is passed.
    Repro {
        /// Run id (`ns-…`) or path to the run directory.
        run: String,
        /// Only this finding id (or exact title).
        #[arg(long = "only")]
        only: Option<String>,
        /// Substitute vault values instead of masked placeholders. Prints real
        /// credentials — use only on the operator's machine.
        #[arg(long = "reveal")]
        reveal: bool,
    },
    /// Assemble/print/verify a run's assurance bundle (P1–P5 in one manifest).
    Assurance {
        /// Run id (`ns-…`) or path to the run directory.
        run: String,
        /// Verify the bundle against the run dir (hashes + signature) instead
        /// of assembling a fresh one.
        #[arg(long = "verify")]
        verify: bool,
    },
    /// Manage the Kali sandbox container (up · exec · down).
    Sandbox {
        #[command(subcommand)]
        cmd: SandboxCmd,
    },
    /// Issue or inspect a signed capability token (the engagement's authorization).
    Capability {
        #[command(subcommand)]
        cmd: CapCmd,
    },
    /// Provenance: which build made an artifact, and does it still match.
    Provenance {
        #[command(subcommand)]
        cmd: ProvCmd,
    },
    /// Internal network / AD attack graph: paths to the crown jewels, and the
    /// one edge worth fixing first.
    Internal {
        /// Graph file (JSON: {"nodes": [...], "edges": [...]}). Omit to start
        /// from the AD scaffold alone.
        #[arg(long = "graph")]
        graph: Option<String>,
        /// Seed the graph with the structure every domain has.
        #[arg(long = "scaffold")]
        scaffold: Option<String>,
        /// Where the attacker starts — the foothold node's id.
        #[arg(long = "from", default_value = "printer")]
        from: String,
        /// Turn the credential→identity→permission→machine loop this many times.
        #[arg(long = "expand", default_value_t = 3)]
        expand: usize,
        /// Print the Mermaid diagram too.
        #[arg(long)]
        mermaid: bool,
        /// Write the expanded graph back out as JSON.
        #[arg(long = "save")]
        save: Option<String>,
    },
    /// White-box: analyse a repository's source code for vulnerabilities.
    Whitebox {
        /// Local path, a GitHub URL (https://github.com/owner/repo[.git]) or an
        /// `owner/repo` shorthand — git URLs are cloned automatically.
        path: String,
        #[arg(long = "model")]
        models: Vec<String>,
        #[arg(long, default_value_t = 0)]
        max_agents: usize,
        #[arg(long, default_value_t = 2)]
        vote_n: usize,
        /// Attack-chaining rounds (post-exploitation pivots; 0 disables).
        #[arg(long, default_value_t = 2)]
        chain_depth: usize,
        /// Recon intensity 1-4 (1 quick .. 4 exhaustive; installs tools).
        #[arg(long, default_value_t = 3)]
        recon: usize,
        /// Economy preset for a short, low-cost review (see `run --quick`).
        #[arg(long)]
        quick: bool,
        /// Vulnerability-research mode: hunt a NOVEL, CVE-reportable bug (known-CVE dedup + patch-diff variant analysis).
        #[arg(long)]
        research: bool,
        #[arg(long)]
        offline: bool,
        #[arg(long)]
        subscription: bool,
        /// Open a Jira card per finding (needs the jira integration enabled).
        #[arg(long)]
        jira: bool,
        /// Re-test ONLY these code agent(s) — repeatable or comma/semicolon-separated.
        #[arg(long = "only")]
        only: Vec<String>,
        #[arg(short, long)]
        verbose: bool,
    },
    /// Greybox: review a repo's source AND exploit the running app together.
    Greybox {
        /// Source repo: local path, a GitHub URL, or `owner/repo` (cloned if a URL).
        repo: String,
        /// URL of the running application.
        #[arg(long)]
        url: String,
        #[arg(long = "model")]
        models: Vec<String>,
        /// Credentials YAML for authenticated testing (jwt/header/cookie/login).
        #[arg(long)]
        creds: Option<String>,
        /// Free-text focus, e.g. "injection and broken access control".
        #[arg(long)]
        focus: Option<String>,
        #[arg(long, default_value_t = 0)]
        max_agents: usize,
        #[arg(long, default_value_t = 3)]
        vote_n: usize,
        /// Attack-chaining rounds (post-exploitation pivots; 0 disables).
        #[arg(long, default_value_t = 2)]
        chain_depth: usize,
        /// Recon intensity 1-4 (1 quick .. 4 exhaustive; installs tools).
        #[arg(long, default_value_t = 3)]
        recon: usize,
        /// Economy preset for a short, low-cost test (see `run --quick`).
        #[arg(long)]
        quick: bool,
        /// Vulnerability-research mode (see `whitebox --research`).
        #[arg(long)]
        research: bool,
        #[arg(long)]
        offline: bool,
        #[arg(long)]
        subscription: bool,
        #[arg(long)]
        mcp: bool,
        /// Re-test ONLY these agent(s) — repeatable or comma/semicolon-separated.
        #[arg(long = "only")]
        only: Vec<String>,
        #[arg(short, long)]
        verbose: bool,
    },
    /// Mission Control TUI: concurrent panels (header/feed/findings/targets) with
    /// a composer active during the run. Black-box (URL) or, with --repo, greybox.
    Tui {
        url: String,
        #[arg(long = "model")]
        models: Vec<String>,
        #[arg(long)]
        repo: Option<String>,
        #[arg(long)]
        creds: Option<String>,
        #[arg(long)]
        focus: Option<String>,
        #[arg(long, default_value_t = 0)]
        max_agents: usize,
        #[arg(long, default_value_t = 3)]
        vote_n: usize,
        /// Attack-chaining rounds (post-exploitation pivots; 0 disables).
        #[arg(long, default_value_t = 2)]
        chain_depth: usize,
        /// Recon intensity 1-4 (1 quick .. 4 exhaustive; installs tools).
        #[arg(long, default_value_t = 3)]
        recon: usize,
        #[arg(long)]
        subscription: bool,
        #[arg(long)]
        mcp: bool,
    },
    /// Infra/host: scan an IP/host and run Linux/Windows/AD agents. SSH/Windows
    /// credentials come from --creds (creds.yaml ssh:/windows: blocks).
    /// Mobile / binary: analyse a LOCAL artifact (a binary, APK or IPA) with the
    /// mobile RE agents (Ghidra headless, MobSF, Frida, apktool/jadx).
    Mobile {
        /// The artifact: a local path, or an http(s) URL to download first
        /// (.apk .aab .xapk .ipa .jar .dex .so .elf .exe .dll .bin .zip). A
        /// downloaded file is kept under <base>/uploads/.
        path: String,
        /// Force the platform when the file name or content does not say:
        /// android · ios · binary.
        #[arg(long)]
        platform: Option<String>,
        #[arg(long = "model")]
        models: Vec<String>,
        #[arg(long, default_value_t = 0)]
        max_agents: usize,
        #[arg(long, default_value_t = 1)]
        vote_n: usize,
        #[arg(long)]
        offline: bool,
        #[arg(long)]
        subscription: bool,
        #[arg(long)]
        focus: Option<String>,
        #[arg(short, long)]
        verbose: bool,
    },
    /// Container: scan an OCI image (repo:tag / tar / Dockerfile) for vulnerable
    /// packages, exposed secrets and misconfigurations, and emit an SBOM
    /// (SPDX + CycloneDX). Uses trivy / grype / syft headless.
    Container {
        /// Image reference, local tar, or Dockerfile path.
        image: String,
        #[arg(long = "model")]
        models: Vec<String>,
        #[arg(long, default_value_t = 0)]
        max_agents: usize,
        #[arg(long, default_value_t = 1)]
        vote_n: usize,
        #[arg(long)]
        offline: bool,
        #[arg(long)]
        subscription: bool,
        #[arg(long)]
        focus: Option<String>,
        #[arg(short, long)]
        verbose: bool,
    },
    Host {
        /// Target host or IP.
        target: String,
        #[arg(long = "model")]
        models: Vec<String>,
        /// Credentials YAML (ssh / windows / ad blocks).
        #[arg(long)]
        creds: Option<String>,
        #[arg(long)]
        focus: Option<String>,
        #[arg(long, default_value_t = 0)]
        max_agents: usize,
        #[arg(long, default_value_t = 3)]
        vote_n: usize,
        /// Attack-chaining rounds (post-exploitation pivots; 0 disables).
        #[arg(long, default_value_t = 2)]
        chain_depth: usize,
        /// Recon intensity 1-4 (1 quick .. 4 exhaustive; installs tools).
        #[arg(long, default_value_t = 3)]
        recon: usize,
        #[arg(long)]
        offline: bool,
        #[arg(long)]
        subscription: bool,
        #[arg(short, long)]
        verbose: bool,
    },
    /// AI/LLM: red-team a live AI agent / LLM app / MCP endpoint (OWASP LLM Top 10 + MCP risks).
    Aitest {
        /// URL of the AI agent / LLM chat or API endpoint.
        url: String,
        #[arg(long = "model")]
        models: Vec<String>,
        /// Auth header for the AI endpoint (e.g. 'Authorization: Bearer <key>').
        #[arg(long)]
        auth: Option<String>,
        /// Free-text focus, e.g. "prompt injection and excessive agency".
        #[arg(long)]
        focus: Option<String>,
        #[arg(long, default_value_t = 0)]
        max_agents: usize,
        #[arg(long, default_value_t = 3)]
        vote_n: usize,
        #[arg(long)]
        offline: bool,
        #[arg(long)]
        subscription: bool,
        #[arg(short, long)]
        verbose: bool,
    },
    /// Audit AI Skills/plugins or exported n8n workflows (white-box .md/.json file or folder).
    Skills {
        /// Path to a skill/plugin/n8n file (.md/.json) or a folder of them.
        path: String,
        #[arg(long = "model")]
        models: Vec<String>,
        #[arg(long, default_value_t = 2)]
        vote_n: usize,
        #[arg(long)]
        offline: bool,
        #[arg(long)]
        subscription: bool,
        #[arg(short, long)]
        verbose: bool,
    },
    /// Review a GitHub Pull Request's code (clones the PR head, white-box).
    /// Optionally comments back on the PR and/or opens Jira cards per finding.
    Pr {
        /// `owner/repo` or a GitHub URL.
        repo: String,
        /// Pull request number.
        number: u64,
        #[arg(long = "model")]
        models: Vec<String>,
        #[arg(long, default_value_t = 2)]
        vote_n: usize,
        /// Attack-chaining rounds (post-exploitation pivots; 0 disables).
        #[arg(long, default_value_t = 2)]
        chain_depth: usize,
        /// Recon intensity 1-4 (1 quick .. 4 exhaustive; installs tools).
        #[arg(long, default_value_t = 3)]
        recon: usize,
        #[arg(long)]
        subscription: bool,
        /// Post a summary comment back on the PR (needs github integration on).
        #[arg(long)]
        comment: bool,
        /// Block the PR when a confirmed finding is this severity or worse:
        /// critical|high|medium|low. Sets a failing commit status + a
        /// REQUEST_CHANGES review, and exits non-zero so CI fails the check.
        #[arg(long)]
        fail_on: Option<String>,
        /// Open a Jira card per finding (needs jira integration on).
        #[arg(long)]
        jira: bool,
        #[arg(short, long)]
        verbose: bool,
    },
    /// Watch a GitHub repo branch; white-box review each time a new commit lands.
    Watch {
        /// `owner/repo` or a GitHub URL.
        repo: String,
        #[arg(long, default_value = "main")]
        branch: String,
        /// Poll interval in seconds.
        #[arg(long, default_value_t = 300)]
        interval: u64,
        #[arg(long = "model")]
        models: Vec<String>,
        #[arg(long)]
        subscription: bool,
        #[arg(long)]
        jira: bool,
        #[arg(short, long)]
        verbose: bool,
    },
    /// Manage integrations: `integrations [show|enable|disable] [github|gitlab|jira]`.
    Integrations {
        #[arg(default_value = "show")]
        action: String,
        name: Option<String>,
    },
    /// Show agent library counts.
    Agents,
    /// List providers and models.
    Models,
    /// Pre-flight health check: verify tools, API keys, Neo4j, MCP servers,
    /// disk space, and dependencies.
    Doctor,
}

/// Locate the repo root that holds `agents_md/`.
fn find_base() -> PathBuf {
    // 1) Explicit override (set by the installer for a global, run-from-anywhere install).
    if let Ok(b) = std::env::var("NEUROSPLOIT_BASE") {
        if !b.trim().is_empty() {
            return PathBuf::from(b);
        }
    }
    // 2) Walk up from the current directory (running inside a checkout).
    if let Ok(cwd) = std::env::current_dir() {
        let mut dir = cwd.as_path();
        for _ in 0..6 {
            if dir.join("agents_md").is_dir() {
                return dir.to_path_buf();
            }
            match dir.parent() {
                Some(p) => dir = p,
                None => break,
            }
        }
    }
    // 3) Next to the ACTUAL executable (a global install ships the binary and
    // agents_md/ together). current_exe() resolves the PATH symlink to the real
    // install dir — so `neurosploit` works from any folder without any env var.
    if let Ok(exe) = std::env::current_exe() {
        let real = std::fs::canonicalize(&exe).unwrap_or(exe);
        for cand in [real.parent(), real.parent().and_then(|p| p.parent())].into_iter().flatten() {
            if cand.join("agents_md").is_dir() {
                return cand.to_path_buf();
            }
        }
    }
    // 4) Common install locations (matches setup.sh / install.ps1 defaults).
    if let Some(home) = std::env::var_os("HOME").map(PathBuf::from) {
        for c in [home.join(".neurosploit-app"), home.join(".local/share/neurosploit")] {
            if c.join("agents_md").is_dir() { return c; }
        }
    }
    if let Some(la) = std::env::var_os("LOCALAPPDATA").map(PathBuf::from) {
        let c = la.join("NeuroSploit");
        if c.join("agents_md").is_dir() { return c; }
    }
    // 5) A cache the harness populates itself (see ensure_agents). A binary
    // downloaded on its own, with no agents_md/ beside it, lands here.
    if let Some(cache) = agents_cache_dir() {
        if cache.join("agents_md").is_dir() {
            return cache;
        }
    }
    // 6) Last resort: the build-time layout.
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(|p| p.parent())
        .map(|p| p.to_path_buf())
        .unwrap_or_else(|| PathBuf::from("."))
}

/// Where the harness caches an auto-fetched `agents_md/` (`~/.neurosploit/cache`).
/// Bring up the local Laya decision backend and point the client at it.
///
/// Idempotent: if the shim already answers on its port, we just set the env and
/// return. Otherwise we start `tools/laya_shim.py` (which downloads the model on
/// first run) in the background and wait for it to become ready. `pip install
/// laya` is attempted once if the import is missing. Everything here is optional
/// and only runs when the operator explicitly picks `--decision-backend laya`.
fn ensure_laya_backend() -> Result<(), String> {
    let port = std::env::var("LAYA_SHIM_PORT").unwrap_or_else(|_| "8799".into());
    let endpoint = format!("http://127.0.0.1:{port}/systemone");
    let health = format!("http://127.0.0.1:{port}/health");

    let ready = |url: &str| -> bool {
        std::process::Command::new("curl")
            .args(["-s", "-o", "/dev/null", "-w", "%{http_code}", "--max-time", "3", url])
            .output().ok()
            .map(|o| String::from_utf8_lossy(&o.stdout).trim() == "200")
            .unwrap_or(false)
    };

    if ready(&health) {
        std::env::set_var("NEUROSPLOIT_DECISION_ENDPOINT", &endpoint);
        std::env::set_var("NEUROSPLOIT_DECISION_MODEL", "laya");
        println!("  \x1b[2mdecision backend: laya (already running on :{port})\x1b[0m");
        return Ok(());
    }

    // Locate the shim next to the binary/checkout.
    let shim = [
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tools").join("laya_shim.py"),
        std::env::current_dir().unwrap_or_default().join("neurosploit-rs/tools/laya_shim.py"),
        std::env::current_dir().unwrap_or_default().join("tools/laya_shim.py"),
    ].into_iter().find(|p| p.exists())
        .ok_or_else(|| "laya_shim.py not found (expected under tools/)".to_string())?;

    let py = if std::process::Command::new("python3").arg("--version").output().is_ok() { "python3" } else { "python" };
    // Best-effort install of laya if it is missing.
    let has_laya = std::process::Command::new(py).args(["-c", "import laya"]).output().map(|o| o.status.success()).unwrap_or(false);
    if !has_laya {
        println!("  \x1b[2minstalling laya (first run only)…\x1b[0m");
        let _ = std::process::Command::new(py).args(["-m", "pip", "install", "-q", "laya"]).status();
    }

    println!("  \x1b[2mstarting laya shim (downloads the model on first use)…\x1b[0m");
    std::process::Command::new(py)
        .arg(&shim)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::inherit())
        .spawn()
        .map_err(|e| format!("could not start the shim: {e}"))?;

    // Wait for readiness (model download can take a while on the first run).
    for _ in 0..120 {
        if ready(&health) {
            std::env::set_var("NEUROSPLOIT_DECISION_ENDPOINT", &endpoint);
            std::env::set_var("NEUROSPLOIT_DECISION_MODEL", "laya");
            println!("  \x1b[1;32m✓ laya backend ready\x1b[0m on :{port} — evidence stays local, no API key");
            return Ok(());
        }
        std::thread::sleep(std::time::Duration::from_secs(2));
    }
    Err("laya shim did not become ready in time".into())
}

fn agents_cache_dir() -> Option<PathBuf> {
    std::env::var_os("HOME").map(PathBuf::from).map(|h| h.join(".neurosploit").join("cache"))
        .or_else(|| std::env::var_os("LOCALAPPDATA").map(PathBuf::from).map(|l| l.join("NeuroSploit").join("cache")))
}

/// Make sure `<base>/agents_md/` exists; if not, fetch it from the pinned
/// release into the cache and use that. The agent library is prompt/markdown,
/// not code, and is fetched over HTTPS from the official repo at this exact
/// version tag. Opt out with NEUROSPLOIT_NO_FETCH=1 (offline/air-gapped).
async fn ensure_agents(base: &Path) -> PathBuf {
    if base.join("agents_md").is_dir() {
        return base.to_path_buf();
    }
    if std::env::var("NEUROSPLOIT_NO_FETCH").ok().as_deref() == Some("1") {
        return base.to_path_buf();
    }
    let Some(cache) = agents_cache_dir() else { return base.to_path_buf() };
    if cache.join("agents_md").is_dir() {
        return cache;
    }
    let tag = format!("v{}", env!("CARGO_PKG_VERSION"));
    let url = format!("https://codeload.github.com/JoasASantos/NeuroSploit/tar.gz/refs/tags/{tag}");
    eprintln!("  \x1b[2magents_md/ not found locally — fetching the agent library for {tag} from GitHub…\x1b[0m");
    if let Err(e) = fetch_agents(&url, &cache).await {
        eprintln!("  \x1b[33m⚠ could not fetch agents_md ({e}). Run from a checkout, or set NEUROSPLOIT_BASE to a folder that has agents_md/.\x1b[0m");
        return base.to_path_buf();
    }
    if cache.join("agents_md").is_dir() {
        eprintln!("  \x1b[2m✓ agent library cached at {}\x1b[0m", cache.display());
        cache
    } else {
        base.to_path_buf()
    }
}

/// Download the release tarball and extract only its `agents_md/` into `cache`.
/// Resolve `--validation` / `--no-validate` into a mode, and publish it for the
/// harness call sites that have no `RunConfig` to read. A misspelled mode is an
/// error, never a silent default: the setting decides what the run reports, so
/// `--validation stict` must not quietly become `normal`.
fn validation_mode(cli: &Cli) -> anyhow::Result<harness::types::ValidationMode> {
    use harness::types::ValidationMode;
    let mode = if cli.no_validate {
        ValidationMode::Off
    } else {
        match cli.validation.as_deref() {
            None => ValidationMode::default(),
            Some(s) => ValidationMode::parse(s).ok_or_else(|| {
                anyhow::anyhow!("--validation {s}: expected one of strict, normal, off")
            })?,
        }
    };
    std::env::set_var("NEUROSPLOIT_VALIDATION", mode.as_str());
    Ok(mode)
}

/// Whether the deterministic gates are waived. The flag and the env var are the
/// same switch so a shell export and a command line cannot disagree; the config
/// file can set it too, and any one of the three turning it on is enough.
fn skip_gates(cli: &Cli) -> bool {
    cli.no_gates || std::env::var_os("NEUROSPLOIT_NO_GATES").is_some()
}

async fn fetch_agents(url: &str, cache: &Path) -> anyhow::Result<()> {
    let bytes = harness::fetch_bytes(url, 120).await?;
    std::fs::create_dir_all(cache)?;
    // Extract with the system tar (no new crate dependency): the tarball's top
    // dir is `NeuroSploit-<version>/`, and we keep only its agents_md subtree.
    let tmp = cache.join(".download.tar.gz");
    std::fs::write(&tmp, &bytes)?;
    let status = std::process::Command::new("tar")
        .arg("-xzf").arg(&tmp)
        .arg("-C").arg(cache)
        .arg("--strip-components=1")
        .arg("--wildcards").arg("*/agents_md")
        .status();
    let _ = std::fs::remove_file(&tmp);
    match status {
        Ok(s) if s.success() && cache.join("agents_md").is_dir() => Ok(()),
        _ => anyhow::bail!("tar extraction failed or agents_md not in the archive"),
    }
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let mut cli = Cli::parse();
    if cli.no_auto_config {
        std::env::set_var("NEUROSPLOIT_NO_AUTO", "1");
    }
    if cli.no_reactive {
        std::env::set_var("NEUROSPLOIT_NO_REACTIVE", "1");
    }
    if cli.no_revalidate {
        std::env::set_var("NEUROSPLOIT_NO_REVALIDATE", "1");
    }
    if cli.no_gates {
        std::env::set_var("NEUROSPLOIT_NO_GATES", "1");
    }
    if cli.no_evasion {
        std::env::set_var("NEUROSPLOIT_NO_EVASION", "1");
    }
    if cli.no_sandbox {
        std::env::set_var("NEUROSPLOIT_NO_SANDBOX", "1");
    }
    // Auto-configuration (early env): enable tools/economy when detected.
    harness::autoconfig::apply_early();
    let base = ensure_agents(&find_base()).await;
    // Deep harness code (model routing, custom-provider lookup) has no access
    // to this `base` directly; export it once so it can find the same install.
    if std::env::var("NEUROSPLOIT_BASE").map(|v| v.trim().is_empty()).unwrap_or(true) {
        std::env::set_var("NEUROSPLOIT_BASE", base.display().to_string());
    }
    // Keys saved by `neurosploit key add` or the web console; an exported
    // variable still wins.
    harness::keystore::apply_to_env(&base);

    // Resolve the TypeSafe mode into the env var the pipeline reads, so every
    // run type (and the REPL) honours one control. `off` disables it entirely;
    // `on`/`auto` leave it to key presence. This is what makes with/without
    // TypeSafe an A/B a single flag flips.
    // Decision backend selection is additive: it only sets the endpoint/model
    // env vars the client already reads. `typesafe` (or unset) leaves the hosted
    // default untouched; `laya` points at a local shim and starts it if needed.
    if let Some(be) = cli.decision_backend.as_deref().map(|s| s.trim().to_lowercase()) {
        if be == "laya" {
            if let Err(e) = ensure_laya_backend() {
                eprintln!("  \x1b[33m⚠ laya backend: {e} — falling back to whatever else is configured\x1b[0m");
            }
        }
        // `typesafe` needs no action: the client's defaults already point there.
    }
    match cli.typesafe.as_deref().map(|s| s.trim().to_lowercase()) {
        Some(ref m) if m == "off" || m == "false" || m == "0" => std::env::set_var("NEUROSPLOIT_TYPESAFE", "off"),
        Some(ref m) if m == "on" || m == "true" || m == "1" || m == "auto" => std::env::set_var("NEUROSPLOIT_TYPESAFE", "on"),
        _ => {}
    }
    // Sampling temperature → NEUROSPLOIT_TEMPERATURE, read at call time by the
    // model client (so both `run` and the REPL honour it). Set before dispatch.
    if let Some(t) = cli.temperature {
        if (0.0..=2.0).contains(&t) {
            std::env::set_var("NEUROSPLOIT_TEMPERATURE", t.to_string());
        } else {
            eprintln!("  \x1b[33m⚠ --temperature {t} out of range (0.0..=2.0) — ignoring, using default 0.2\x1b[0m");
        }
    }

    // C2 opt-in: bootstrap the local daemon/policy before the engagement runs,
    // so the agents see the same sessions and guardrails the CLI enforces.
    let invoking_c2_tool = matches!(
        &cli.cmd,
        Some(Cmd::C2 { .. }) | Some(Cmd::Webshell { .. })
    );
    if cli.c2 && !invoking_c2_tool {
        let auth = cli.c2_authorization.clone().unwrap_or_default();
        if auth.trim().is_empty() {
            anyhow::bail!(
                "--c2 requires --c2-authorization \"SOW/ticket/URL\" (C2 is opt-in and auditable)"
            );
        }
        std::env::set_var("NEUROSPLOIT_C2", "1");
        if cli.c2_persistence {
            std::env::set_var("NEUROSPLOIT_C2_PERSIST", "1");
        }
        if cli.c2_lateral {
            std::env::set_var("NEUROSPLOIT_C2_LATERAL", "1");
        }
        if let Err(e) = harness::c2::bootstrap(
            &auth,
            cli.c2_persistence,
            cli.c2_lateral,
            cli.c2_allow_public,
        )
        .await
        {
            anyhow::bail!("C2 bootstrap failed: {e}");
        }
        eprintln!("  [*] C2 enabled for this engagement (authorization: {auth})");
    }

    // Phishing opt-in: enable the module + credential economy for the run so
    // the agents see the same phishlets/captures/artifacts the policy enforces.
    if cli.phish && !matches!(&cli.cmd, Some(Cmd::Phish { .. })) {
        let auth = cli.phish_authorization.clone().unwrap_or_default();
        if auth.trim().is_empty() {
            anyhow::bail!(
                "--phish requires --phish-authorization \"SOW/ticket/URL\" (phishing is opt-in and auditable)"
            );
        }
        std::env::set_var("NEUROSPLOIT_PHISH", "1");
        std::env::set_var("NEUROSPLOIT_ECONOMY", "1");
        if let Err(e) = harness::phish::bootstrap(&auth, cli.phish_capture).await {
            anyhow::bail!("phishing bootstrap failed: {e}");
        }
        eprintln!("  [*] Phishing enabled for this engagement (authorization: {auth})");
    }
    if cli.economy {
        std::env::set_var("NEUROSPLOIT_ECONOMY", "1");
    }

    // Toolbox opt-in: the tool catalog is always available, but the doctrine and
    // the agent tool loop only activate when the operator asks for them.
    if cli.tools || cli.agent_tools {
        std::env::set_var("NEUROSPLOIT_TOOLS", "1");
    }
    if cli.agent_tools {
        std::env::set_var("NEUROSPLOIT_AGENT_TOOLS", "1");
    }
    if cli.worker_tools {
        // Reactive workers run bounded tool loops; needs the catalog doctrine.
        std::env::set_var("NEUROSPLOIT_TOOLS", "1");
        std::env::set_var("NEUROSPLOIT_WORKER_TOOLS", "1");
    }
    if let Some(mode) = cli.checkpoints.as_deref() {
        std::env::set_var("NEUROSPLOIT_CHECKPOINTS", mode);
    }
    if cli.evasion {
        std::env::set_var("NEUROSPLOIT_EVASION", "1");
    }
    if cli.provision {
        std::env::set_var("NEUROSPLOIT_PROVISION", "1");
    }
    if !cli.mcp_server.is_empty() {
        std::env::set_var("NEUROSPLOIT_MCP_SERVERS", cli.mcp_server.join(","));
    }
    // An interactive session is handed only its SessionAuth — it never sees
    // `cli`, so a global flag reaches it through the environment or not at all.
    // Resolving the mode here is what makes `--validation` work in a session,
    // and it rejects a typo at launch instead of running the default silently.
    let _ = validation_mode(&cli)?;

    // No subcommand → launch the Claude-Code-style interactive session.
    let cmd = match cli.cmd.take() {
        Some(c) => c,
        None => {
            // The session's authorization comes from whoever launched it, not
            // from inside it.
            let auth = repl::SessionAuth {
                capability: cli.capability_token.clone().or_else(|| std::env::var("NEUROSPLOIT_CAPABILITY").ok()).filter(|t| !t.trim().is_empty()),
                in_scope: cli.session_in_scope.clone(),
                scope_file: cli.session_scope_file.clone(),
                environment: cli.session_environment.clone(),
                policy: cli.session_policy.clone(),
                transport: cli.transport.clone(),
                oob_domain: cli.oob_domain.clone(),
                oob_http: cli.oob_http.clone(),
                oob_dns: cli.oob_dns.clone(),
                sms: cli.sms.clone(),
            };
            repl::repl(&base, auth).await?;
            return Ok(());
        }
    };

    match cmd {
        Cmd::Agents => {
            let lib = agents::load(&base);
            println!(
                "{{\"vulns\":{},\"recon\":{},\"code\":{},\"infra\":{},\"chains\":{},\"ai\":{},\"meta\":{},\"total\":{}}}",
                lib.vulns.len(), lib.recon.len(), lib.code.len(), lib.infra.len(), lib.chains.len(), lib.ai.len(), lib.meta.len(), lib.total()
            );
        }
        Cmd::Models => {
            for p in harness::providers() {
                println!("{:<4} {:<14} {} models  [{}]", p.kind, p.key, p.models.len(), p.label);
                for m in &p.models {
                    println!("      {}:{}", p.key, m);
                }
            }
        }
        Cmd::Doctor => {
            println!("\n  NeuroSploit — Health Check\n");
            let mut ok = 0u32;
            let mut warn = 0u32;
            let mut fail = 0u32;

            let providers_env = [
                ("ANTHROPIC_API_KEY", "Anthropic"),
                ("OPENAI_API_KEY", "OpenAI"),
                ("GEMINI_API_KEY", "Gemini"),
                ("XAI_API_KEY", "xAI/Grok"),
                ("DEEPSEEK_API_KEY", "DeepSeek"),
            ];
            for (env_key, name) in providers_env {
                if std::env::var(env_key).ok().filter(|v| !v.trim().is_empty()).is_some() {
                    println!("  \x1b[32m✓\x1b[0m {name} API key set");
                    ok += 1;
                } else {
                    println!("  \x1b[2m○\x1b[0m {name} API key not set");
                }
            }

            for (cmd, name) in [("claude", "Claude CLI"), ("codex", "Codex CLI"), ("gemini", "Gemini CLI")] {
                if harness::hostcmd::has(cmd) {
                    println!("  \x1b[32m✓\x1b[0m {name} installed");
                    ok += 1;
                }
            }

            for tool in ["nmap", "curl", "git", "python3", "pip3", "docker"] {
                if harness::hostcmd::has(tool) {
                    println!("  \x1b[32m✓\x1b[0m {tool}");
                    ok += 1;
                } else {
                    println!("  \x1b[33m⚠\x1b[0m {tool} not found");
                    warn += 1;
                }
            }

            let neo4j_uri = std::env::var("NEO4J_URI").unwrap_or_default();
            if !neo4j_uri.is_empty() {
                println!("  \x1b[32m✓\x1b[0m Neo4j configured: {neo4j_uri}");
                ok += 1;
            } else {
                println!("  \x1b[2m○\x1b[0m Neo4j not configured (optional)");
            }

            if std::process::Command::new("docker").args(["info"])
                .stdout(std::process::Stdio::null()).stderr(std::process::Stdio::null())
                .status().map(|s| s.success()).unwrap_or(false) {
                println!("  \x1b[32m✓\x1b[0m Docker daemon running");
                ok += 1;
            } else {
                println!("  \x1b[33m⚠\x1b[0m Docker not running");
                warn += 1;
            }

            if base.join("agents_md").is_dir() {
                let count = std::fs::read_dir(base.join("agents_md")).map(|d| d.count()).unwrap_or(0);
                println!("  \x1b[32m✓\x1b[0m Agent library: {count} agents");
                ok += 1;
            } else {
                println!("  \x1b[31m✗\x1b[0m Agent library not found");
                fail += 1;
            }

            if let Ok(output) = std::process::Command::new("df").args(["-h", "."]).output() {
                let text = String::from_utf8_lossy(&output.stdout);
                if let Some(line) = text.lines().nth(1) {
                    let parts: Vec<&str> = line.split_whitespace().collect();
                    if parts.len() >= 4 {
                        println!("  \x1b[2m○\x1b[0m Disk: {} available", parts[3]);
                    }
                }
            }

            let runs = base.join("runs");
            if runs.is_dir() {
                let count = std::fs::read_dir(&runs).map(|d| d.filter(|e| {
                    e.as_ref().map(|e| e.file_name().to_string_lossy().starts_with("ns-")).unwrap_or(false)
                }).count()).unwrap_or(0);
                println!("  \x1b[2m○\x1b[0m Runs: {count} completed");
            }

            println!("\n  Summary: {ok} ok, {warn} warnings, {fail} failures\n");
        }
        Cmd::Network { target, a } => {
            let cfg = build_infra_cfg(&cli, &target, a, "network").await?;
            let out = run_mode(&base, cfg, false, Mode::Host).await?;
            print_findings(&out);
        }
        Cmd::Ad { target, a } => {
            let cfg = build_infra_cfg(&cli, &target, a, "ad").await?;
            let out = run_mode(&base, cfg, false, Mode::Host).await?;
            print_findings(&out);
        }
        Cmd::Cloud { provider, label, aws_profile, region, subscription_id, tenant, project, a } => {
            let prov = harness::profile::normalize_provider(&provider)
                .ok_or_else(|| anyhow::anyhow!("unknown cloud provider '{provider}' — use aws, azure or gcp"))?;
            let set = |k: &str, v: &Option<String>| { if let Some(v) = v.as_deref().filter(|v| !v.trim().is_empty()) { std::env::set_var(k, v.trim()); } };
            match prov {
                "aws" => { set("AWS_PROFILE", &aws_profile); set("AWS_DEFAULT_REGION", &region); set("AWS_REGION", &region); }
                "azure" => { set("AZURE_SUBSCRIPTION_ID", &subscription_id); set("AZURE_TENANT_ID", &tenant); }
                _ => { set("GCP_PROJECT", &project); set("CLOUDSDK_CORE_PROJECT", &project); set("CLOUDSDK_COMPUTE_REGION", &region); }
            }
            let offline = a.offline;
            let target = match label.as_deref().map(str::trim).filter(|l| !l.is_empty()) {
                Some(l) => format!("{prov}-{l}"),
                None => prov.to_string(),
            };
            let cfg = build_infra_cfg(&cli, &target, a, &format!("cloud:{prov}")).await?;
            if !offline {
                if let Some(missing) = cloud_credentials_missing(prov) {
                    anyhow::bail!("{missing}");
                }
            }
            let out = run_mode(&base, cfg, false, Mode::Host).await?;
            print_findings(&out);
        }
        Cmd::Key { cmd } => { keycli::handle(&base, cmd).await?; }
        Cmd::Provider { cmd } => { keycli::handle_provider(&base, cmd)?; }
        Cmd::Chat => { chatcli::handle(&base).await?; }
        Cmd::Tools { cmd } => { toolscli::handle(cmd).await?; }
        Cmd::Logs { cmd } => { handle_logs(&base, cmd).await?; }
        Cmd::Tunnel { port, authtoken, region, domain, bind, no_serve } => {
            let mut cfg = harness::TunnelConfig::from_env(port);
            if authtoken.is_some() { cfg.authtoken = authtoken; }
            if region.is_some() { cfg.region = region; }
            if domain.is_some() { cfg.domain = domain; }
            if let Some(b) = bind { cfg.bind = b; }
            cfg.serve = !no_serve;
            harness::tunnel::run(cfg).await?;
        }
        Cmd::C2 { cmd } => { c2cli::handle_c2(cmd).await?; }
        Cmd::Webshell { cmd } => { c2cli::handle_webshell(cmd).await?; }
        Cmd::Phish { cmd } => { phishcli::handle_phish(cmd).await?; }
        Cmd::Economy { cmd } => { economycli::handle_economy(cmd).await?; }
        Cmd::Activity { cmd } => { activitycli::handle_activity(cmd).await?; }
        Cmd::Adchain { cmd } => { adcli::handle_ad(cmd).await?; }
        Cmd::Checkpoint { cmd } => { checkpointcli::handle_checkpoint(cmd).await?; }
        Cmd::C2x { cmd } => { c2xcli::handle_c2x(cmd).await?; }
        Cmd::Collect { cmd } => { opscli::handle_collect(cmd).await?; }
        Cmd::Exfil { cmd } => { opscli::handle_exfil(cmd).await?; }
        Cmd::Evasion { cmd } => { opscli::handle_evasion(cmd).await?; }
        Cmd::Mcp => { mcp::serve()?; }
        Cmd::Rebuild { run } => {
            // Accept either a path or a bare run id, resolved against the same
            // runs root the engagement wrote to.
            let dir = std::path::PathBuf::from(&run);
            let dir = if dir.is_dir() { dir } else { base.join("runs").join(&run) };
            if !dir.is_dir() {
                anyhow::bail!("no such run directory: {}", dir.display());
            }
            match harness::report::rebuild(&dir) {
                Ok(p) => println!("  report rebuilt → {}", p.display()),
                Err(e) => anyhow::bail!("rebuild failed: {e}"),
            }
        }
        Cmd::Audit { run, anchor } => handle_audit(&base, &run, anchor)?,
        Cmd::Traffic { run } => handle_traffic(&base, &run)?,
        Cmd::Sarif { run, out } => handle_sarif(&base, &run, out.as_deref())?,
        Cmd::Paths { run, top, mermaid, json, save } => handle_paths(&base, &run, top, mermaid, json, save)?,
        Cmd::Graph { run, internal, push, top } => handle_graph(&base, &run, internal.as_deref(), push, top, cli.neo4j.as_deref()).await?,
        Cmd::Assurance { run, verify } => handle_assurance(&base, &run, verify)?,
        Cmd::Compliance { run, framework, include_leads } => handle_compliance(&base, &run, &framework, include_leads)?,
        Cmd::Poc { run, repeats, apply, only, json } => handle_poc(&base, &run, repeats, apply, only, json).await?,
        Cmd::Repro { run, only, reveal } => handle_repro(&base, &run, only.as_deref(), reveal)?,
        Cmd::Ingest { ips, swagger, ovpn, roe, topology, out } => {
            handle_ingest(ips.as_deref(), swagger.as_deref(), ovpn.as_deref(), roe.as_deref(), topology.as_deref(), out.as_deref())?
        }
        Cmd::Improve { run, model, dry_run, create, repo } => {
            handle_improve(&base, &run, model.as_deref(), dry_run, create, repo.as_deref()).await?
        }
        Cmd::Sandbox { cmd } => handle_sandbox(cmd).await?,
        Cmd::Neo4j { cmd } => handle_neo4j(&base, cmd).await?,
        Cmd::Capability { cmd } => handle_capability(cmd)?,
        Cmd::Provenance { cmd } => handle_provenance(cmd)?,
        Cmd::Internal { graph, scaffold, from, expand, mermaid, save } => {
            handle_internal(graph.as_deref(), scaffold.as_deref(), &from, expand, mermaid, save.as_deref())?
        }
        Cmd::Run { url, models, max_agents, vote_n, chain_depth, recon, quick, offline, subscription, mcp, mcp_profile, creds, focus, objective, out_of_scope, in_scope, scope_file, playbook, playbook_preview, environment, policy, budget, token_limit, deep_test_limit, coverage_first, depth_first, sample_per_route, revalidate_poc, compliance, jira, only, all_agents, verbose, autonomy, reactive } => {
            let url = if url.starts_with("http") { url } else { format!("https://{url}") };
            // A wildcard target (`*.zoom.us`) is domain-wide: seed recon with the
            // apex (a literal `*.zoom.us` has no DNS record to probe) and widen
            // the grant to every subdomain so enumeration stays in scope.
            let mut in_scope = in_scope;
            let url = {
                let h = harness::scope::host_of(&url);
                if let Some(apex) = h.strip_prefix("*.") {
                    in_scope.push(format!("*.{apex}"));
                    if recon < 3 { /* leave as set; recon arg is explicit here */ }
                    format!("https://{apex}")
                } else { url }
            };
            let mut cfg = RunConfig::new(&url);
            cfg.max_agents = max_agents;
            cfg.vote_n = vote_n;
            cfg.chain_depth = chain_depth;
            cfg.recon_intensity = recon;
            cfg.offline = offline;
            cfg.subscription = subscription;
            cfg.verbose = verbose;
            cfg.instructions = focus;
            cfg.objective = objective;
            cfg.out_of_scope = out_of_scope;
            cfg.pinned = parse_only(&only);
            if !all_agents { cfg.profile = Some("web".into()); }
            if let Some(path) = scope_file.as_deref() {
                let sp = harness::scope::ScopePolicy::from_file(std::path::Path::new(path))
                    .map_err(|e| anyhow::anyhow!("scope-file {path}: {e}"))?;
                if sp.hard.is_empty() {
                    println!("  \x1b[33m⚠ {path} sets no hard scope — nothing would be authorized; ignoring it\x1b[0m");
                } else {
                    println!("  \x1b[2mscope-file: {} host rule(s), {} exclusion(s), rate {}rpm\x1b[0m", sp.hard.len(), sp.exclude.len(), sp.soft.max_requests_per_minute);
                    cfg.scope = sp;
                }
            }
            apply_authorization(&mut cfg, &in_scope, cli.capability_token.clone(), &environment, &policy)?;
            // A preview answers one question — what would this Playbook do to
            // the goals, the boundary and the gates — and it answers it here,
            // as early as the grant exists. Everything below this line is run
            // setup: budget, egress, credentials. None of it is needed to
            // compile a document, and leaving it out keeps "nothing runs"
            // true of a preview even for a target that has no route yet.
            if playbook_preview {
                println!("playbook-preview {}", preview_playbook(&cfg, playbook.as_deref())?);
                return Ok(());
            }
            apply_budget(&mut cfg, budget.as_deref(), token_limit, deep_test_limit, coverage_first, depth_first, sample_per_route)?;
            if quick { apply_quick(&mut cfg); }
            apply_network(&mut cfg, &cli)?;
            cfg.intercept = cli.intercept.clone();
            cfg.sandbox = cli.sandbox.clone();
            cfg.revalidate_poc = revalidate_poc;
            cfg.compliance = revalidate_split(&compliance);
            cfg.authz_matrix = cli.authz_matrix.clone();
            cfg.creds_file = creds.clone();
            // Economy reuse: if the vault holds cookies/tokens/keys and the
            // operator opted in (--phish/--economy), export them to a creds.yaml
            // so the authenticated-testing and authz-matrix engines use them.
            if cfg.creds_file.is_none()
                && std::env::var("NEUROSPLOIT_ECONOMY").ok().as_deref() == Some("1")
            {
                if let Some(path) = harness::economy::export_creds_default().await {
                    eprintln!("  [*] reusing credential-economy artifacts via {path}");
                    cfg.creds_file = Some(path);
                }
            }
            cfg.neo4j = cli.neo4j.clone();
            apply_collection(&mut cfg, cli.collection.as_deref())?;
            if !models.is_empty() {
                cfg.models = models;
            }
            cfg.reactive = reactive && !cli.no_reactive;
            cfg.mcp_profile = mcp_profile;
            cfg.autonomy = autonomy;
            cfg.stealth = cli.stealth;
            cfg.validation = validation_mode(&cli)?;
            cfg.skip_gates = skip_gates(&cli);
            cfg.planner_model = cli.planner_model.clone();
            cfg.engagement = cli.engagement.clone();
                        if cfg.stealth && cfg.recon_intensity > 2 { cfg.recon_intensity = 2; }
            apply_creds(&mut cfg, creds.as_deref()).await;
            // Last, so the Playbook is checked against the FINAL grant and
            // cannot be widened by a flag parsed after it.
            apply_playbook(&mut cfg, playbook.as_deref())?;
            let out = run_engagement(&base, cfg, mcp, false).await?;
            print_findings(&out);
            if let Some(code) = &out.denied { anyhow::bail!("{code}"); }
            let ig = harness::integrations::Integrations::load(&repl::proj_dir());
            post_integrations(&ig, &url, &out, jira, false, None).await;
        }
        Cmd::Whitebox { path, models, max_agents, vote_n, chain_depth, recon, quick, research, offline, subscription, jira, only, verbose } => {
            let path = resolve_source(&base, &path)?; // local path OR github URL/owner/repo
            let mut cfg = RunConfig::new(&path);
            cfg.max_agents = max_agents;
            cfg.vote_n = vote_n;
            cfg.chain_depth = chain_depth;
            cfg.recon_intensity = recon;
            cfg.offline = offline;
            cfg.subscription = subscription;
            cfg.verbose = verbose;
            cfg.pinned = parse_only(&only);
            cfg.research = research;
            if quick { apply_quick(&mut cfg); }
            if !models.is_empty() {
                cfg.models = models;
            }
            let out = run_engagement(&base, cfg, false, true).await?;
            print_findings(&out);
            let ig = harness::integrations::Integrations::load(&repl::proj_dir());
            post_integrations(&ig, &path, &out, jira, false, None).await;
        }
        Cmd::Greybox { repo, url, models, creds, focus, max_agents, vote_n, chain_depth, recon, quick, research, offline, subscription, mcp, only, verbose } => {
            let repo = resolve_source(&base, &repo)?; // local path OR github URL/owner/repo
            let url = if url.starts_with("http") { url } else { format!("https://{url}") };
            let mut cfg = RunConfig::new(&url);
            cfg.repo = Some(repo);
            cfg.max_agents = max_agents;
            cfg.vote_n = vote_n;
            cfg.chain_depth = chain_depth;
            cfg.recon_intensity = recon;
            cfg.offline = offline;
            cfg.subscription = subscription;
            cfg.verbose = verbose;
            cfg.instructions = focus;
            cfg.pinned = parse_only(&only);
            cfg.research = research;
            cfg.sandbox = cli.sandbox.clone();
            cfg.neo4j = cli.neo4j.clone();
            cfg.stealth = cli.stealth;
            apply_collection(&mut cfg, cli.collection.as_deref())?;
            if quick { apply_quick(&mut cfg); }
            if !models.is_empty() {
                cfg.models = models;
            }
            apply_creds(&mut cfg, creds.as_deref()).await;
            let out = run_greybox_engagement(&base, cfg, mcp).await?;
            print_findings(&out);
        }
        Cmd::Tui { url, models, repo, creds, focus, max_agents, vote_n, chain_depth, recon, subscription, mcp } => {
            let repo = match repo { Some(r) => Some(resolve_source(&base, &r)?), None => None }; // github URL ok
            let url = if url.starts_with("http") { url } else { format!("https://{url}") };
            let mut cfg = RunConfig::new(&url);
            cfg.max_agents = max_agents;
            cfg.vote_n = vote_n;
            cfg.chain_depth = chain_depth;
            cfg.recon_intensity = recon;
            cfg.subscription = subscription;
            cfg.instructions = focus;
            cfg.repo = repo.clone();
            cfg.sandbox = cli.sandbox.clone();
            if !models.is_empty() {
                cfg.models = models;
            }
            apply_creds(&mut cfg, creds.as_deref()).await;
            let mode = if repo.is_some() { Mode::Grey } else { Mode::Black };
            tui::run(&base, cfg, mcp, mode).await?;
        }
        Cmd::Mobile { path, platform, models, max_agents, vote_n, offline, subscription, focus, verbose } => {
            let local = harness::artifact::resolve(&base, &path).await.map_err(|e| anyhow::anyhow!(e))?;
            let info = harness::artifact::inspect(&local).map_err(|e| anyhow::anyhow!(e))?;
            let plat = match platform.as_deref().map(str::trim).filter(|p| !p.is_empty()) {
                Some(p) => match p.to_ascii_lowercase().as_str() {
                    "android" | "ios" | "binary" => p.to_ascii_lowercase(),
                    other => anyhow::bail!("unknown platform '{other}' — use android, ios or binary"),
                },
                None => info.platform.as_str().to_string(),
            };
            println!("  artifact: {} — {} ({}), {} bytes", info.name, plat, info.kind, info.size);
            println!("  sha256:   {}", info.sha256);
            if let Some(w) = &info.warning { println!("  \x1b[33m⚠ {w}\x1b[0m"); }
            let mut cfg = RunConfig::new(&info.path);
            cfg.profile = Some(plat);
            cfg.max_agents = max_agents;
            cfg.vote_n = vote_n;
            cfg.offline = offline;
            cfg.subscription = subscription;
            cfg.verbose = verbose;
            cfg.instructions = focus;
            cfg.sandbox = cli.sandbox.clone();
            cfg.neo4j = cli.neo4j.clone();
            cfg.stealth = cli.stealth;
            cfg.engagement = cli.engagement.clone();
            if cfg.sandbox.is_none() {
                println!("  \x1b[2m(no --sandbox: static analysis only — dynamic/runtime checks will report \"requires --sandbox\")\x1b[0m");
            }
            if !models.is_empty() { cfg.models = models; }
            let out = run_mode(&base, cfg, false, Mode::Mobile).await?;
            print_findings(&out);
        }
        Cmd::Container { image, models, max_agents, vote_n, offline, subscription, focus, verbose } => {
            let mut cfg = RunConfig::new(&image);
            cfg.max_agents = max_agents;
            cfg.vote_n = vote_n;
            cfg.offline = offline;
            cfg.subscription = subscription;
            cfg.verbose = verbose;
            cfg.sandbox = cli.sandbox.clone();
            cfg.neo4j = cli.neo4j.clone();
            cfg.instructions = focus;
            if !models.is_empty() { cfg.models = models; }
            let out = run_mode(&base, cfg, false, Mode::Container).await?;
            print_findings(&out);
        }
        Cmd::Host { target, models, creds, focus, max_agents, vote_n, chain_depth, recon, offline, subscription, verbose } => {
            let mut cfg = RunConfig::new(&target);
            cfg.max_agents = max_agents;
            cfg.vote_n = vote_n;
            cfg.chain_depth = chain_depth;
            cfg.recon_intensity = recon;
            cfg.offline = offline;
            cfg.subscription = subscription;
            cfg.verbose = verbose;
            cfg.instructions = focus;
            if !models.is_empty() {
                cfg.models = models;
            }
            apply_creds(&mut cfg, creds.as_deref()).await;
            // Wire the session authorization (scope / environment / policy) into
            // the engagement. Without this, --session-in-scope is parsed but never
            // applied, so the scope guard only admits the single target host and
            // every pivot target (other subnets/forests) is treated as out-of-scope.
            apply_authorization(
                &mut cfg,
                &cli.session_in_scope,
                cli.capability_token.clone(),
                cli.session_environment.as_deref().unwrap_or("lab"),
                cli.session_policy.as_deref().unwrap_or("web"),
            )?;
            cfg.neo4j = cli.neo4j.clone();
            cfg.stealth = cli.stealth;
            cfg.sandbox = cli.sandbox.clone();
            cfg.validation = validation_mode(&cli)?;
            cfg.skip_gates = skip_gates(&cli);
            cfg.planner_model = cli.planner_model.clone();
            cfg.engagement = cli.engagement.clone();
            // A dedicated planner model also joins the pool so it actually runs
            // (proposes alternative approaches alongside the primary) and takes
            // part in cross-model voting.
            if let Some(pm) = cfg.planner_model.clone() {
                if !pm.trim().is_empty() && !cfg.models.iter().any(|m| m == &pm) {
                    cfg.models.push(pm);
                }
            }
                        if cfg.stealth && cfg.recon_intensity > 2 { cfg.recon_intensity = 2; }
            let out = run_mode(&base, cfg, false, Mode::Host).await?;
            print_findings(&out);
        }
        Cmd::Aitest { url, models, auth, focus, max_agents, vote_n, offline, subscription, verbose } => {
            let url = if url.starts_with("http") { url } else { format!("https://{url}") };
            let mut cfg = RunConfig::new(&url);
            cfg.max_agents = max_agents;
            cfg.vote_n = vote_n;
            cfg.offline = offline;
            cfg.subscription = subscription;
            cfg.verbose = verbose;
            cfg.instructions = focus;
            cfg.auth = auth;
            cfg.sandbox = cli.sandbox.clone();
            cfg.neo4j = cli.neo4j.clone();
            cfg.stealth = cli.stealth;
            apply_collection(&mut cfg, cli.collection.as_deref())?;
            if !models.is_empty() { cfg.models = models; }
            let out = run_mode(&base, cfg, false, Mode::Ai).await?;
            print_findings(&out);
        }
        Cmd::Skills { path, models, vote_n, offline, subscription, verbose } => {
            let path = resolve_source(&base, &path)?; // local path OR github URL
            let mut cfg = RunConfig::new(&path);
            cfg.vote_n = vote_n;
            cfg.offline = offline;
            cfg.subscription = subscription;
            cfg.verbose = verbose;
            if !models.is_empty() { cfg.models = models; }
            let out = run_mode(&base, cfg, false, Mode::Skills).await?;
            print_findings(&out);
        }
        Cmd::Pr { repo, number, models, vote_n, chain_depth, recon, subscription, comment, fail_on, jira, verbose } => {
            let ig = harness::integrations::Integrations::load(&repl::proj_dir());
            let owner_repo = normalize_repo(&repo);
            let path = clone_pr(&base, &ig, &owner_repo, number)?;
            println!("  🔍 white-box review of {owner_repo} PR #{number}");
            let mut cfg = RunConfig::new(&path);
            cfg.vote_n = vote_n;
            cfg.chain_depth = chain_depth;
            cfg.recon_intensity = recon;
            cfg.subscription = subscription;
            cfg.verbose = verbose;
            cfg.instructions = Some(format!("This is the code of pull request #{number} of {owner_repo}. Focus on vulnerabilities introduced or touched by this change."));
            if !models.is_empty() { cfg.models = models; }
            let out = run_engagement(&base, cfg, false, true).await?;
            print_findings(&out);
            post_integrations(&ig, &format!("{owner_repo}#{number}"), &out, jira, comment, Some((&owner_repo, number))).await;
            // Security gate: block the PR when a confirmed finding is >= threshold.
            if let Some(thresh) = fail_on.as_deref() {
                let blocked = gate_pr(&ig, &owner_repo, number, &out, thresh).await;
                if blocked {
                    eprintln!("  \x1b[1;31m⛔ PR gate: confirmed finding ≥ {thresh} — blocking (exit 2)\x1b[0m");
                    std::process::exit(2);
                } else {
                    println!("  \x1b[1;32m✓ PR gate: nothing ≥ {thresh} — clear\x1b[0m");
                }
            }
        }
        Cmd::Watch { repo, branch, interval, models, subscription, jira, verbose } => {
            let ig = harness::integrations::Integrations::load(&repl::proj_dir());
            let owner_repo = normalize_repo(&repo);
            println!("  👀 watching {owner_repo}@{branch} every {interval}s — Ctrl-C to stop");
            let mut last = String::new();
            loop {
                match ig.github_latest_sha(&owner_repo, &branch).await {
                    Ok(sha) if sha != last => {
                        let short = &sha[..7.min(sha.len())];
                        println!("\n  🔔 {} commit {short} on {owner_repo}@{branch} — reviewing",
                            if last.is_empty() { "current" } else { "new" });
                        // fresh clone of the branch tip
                        let dest = base.join("repos").join(sanitize(&format!("{owner_repo}-{branch}")));
                        std::fs::remove_dir_all(&dest).ok();
                        let url = ig.authed_clone_url(&format!("https://github.com/{owner_repo}"));
                        if run_git(&["clone", "--depth", "1", "--branch", &branch, &url, &dest.display().to_string()]).is_ok() {
                            let mut cfg = RunConfig::new(dest.display().to_string());
                            cfg.subscription = subscription;
                            cfg.verbose = verbose;
                            if !models.is_empty() { cfg.models = models.clone(); }
                            if let Ok(out) = run_engagement(&base, cfg, false, true).await {
                                print_findings(&out);
                                post_integrations(&ig, &format!("{owner_repo}@{short}"), &out, jira, false, None).await;
                            }
                        }
                        last = sha;
                    }
                    Ok(_) => {}
                    Err(e) => eprintln!("  watch: {e}"),
                }
                tokio::time::sleep(std::time::Duration::from_secs(interval.max(15))).await;
            }
        }
        Cmd::Integrations { action, name } => {
            let dir = repl::proj_dir();
            let mut ig = harness::integrations::Integrations::load(&dir);
            match action.as_str() {
                "enable" | "disable" => {
                    let on = action == "enable";
                    match name.as_deref() {
                        Some("github") => ig.github.enabled = on,
                        Some("gitlab") => ig.gitlab.enabled = on,
                        Some("jira") => ig.jira.enabled = on,
                        _ => { eprintln!("  usage: integrations {action} <github|gitlab|jira>"); return Ok(()); }
                    }
                    ig.save(&dir)?;
                    println!("  {} {}", name.unwrap_or_default(), if on { "enabled ✓" } else { "disabled" });
                }
                _ => {
                    println!("  integrations · {}", dir.display());
                    for l in ig.status_lines() { println!("    {l}"); }
                    println!("  toggle: `neurosploit integrations enable github|gitlab|jira` · full setup in the REPL: /integrations");
                }
            }
        }
    }
    Ok(())
}

// Helpers the TUI module reuses.
pub(crate) fn now_ts_pub() -> u64 { now_ts() }
pub(crate) fn sanitize_pub(s: &str) -> String { sanitize(s) }
pub(crate) fn write_status_pub(workdir: &Path, state: &str, extra: &str) { write_status(workdir, state, extra); }

/// Load a creds.yaml into the run config. Direct material (jwt/header/cookie) is
/// used as-is; a `login:` flow is EXECUTED now (real HTTP) to capture a live
/// session cookie/token. If the auto-login fails, fall back to instructing the
/// agents to authenticate themselves.
/// The engagement config shared by `network`, `ad` and `cloud`: same wiring as
/// `host`, plus the profile that decides which agents apply.
async fn build_infra_cfg(cli: &Cli, target: &str, a: InfraArgs, profile: &str) -> anyhow::Result<RunConfig> {
    let mut cfg = RunConfig::new(target);
    cfg.max_agents = a.max_agents;
    cfg.vote_n = a.vote_n;
    cfg.chain_depth = a.chain_depth;
    cfg.recon_intensity = a.recon;
    cfg.offline = a.offline;
    cfg.subscription = a.subscription;
    cfg.verbose = a.verbose;
    cfg.instructions = a.focus;
    cfg.profile = Some(profile.to_string());
    if !a.models.is_empty() {
        cfg.models = a.models;
    }
    apply_creds(&mut cfg, a.creds.as_deref()).await;
    apply_authorization(
        &mut cfg,
        &cli.session_in_scope,
        cli.capability_token.clone(),
        cli.session_environment.as_deref().unwrap_or("lab"),
        cli.session_policy.as_deref().unwrap_or("web"),
    )?;
    cfg.neo4j = cli.neo4j.clone();
    cfg.stealth = cli.stealth;
    cfg.sandbox = cli.sandbox.clone();
    cfg.validation = validation_mode(cli)?;
    cfg.skip_gates = skip_gates(cli);
    cfg.planner_model = cli.planner_model.clone();
    cfg.engagement = cli.engagement.clone();
    if let Some(pm) = cfg.planner_model.clone() {
        if !pm.trim().is_empty() && !cfg.models.iter().any(|m| m == &pm) {
            cfg.models.push(pm);
        }
    }
        if cfg.stealth && cfg.recon_intensity > 2 { cfg.recon_intensity = 2; }
    Ok(cfg)
}

/// A cloud run with no credentials would burn model calls on commands that all
/// fail. Returns a how-to-fix message when none are found for the provider.
fn cloud_credentials_missing(provider: &str) -> Option<String> {
    let env = |k: &str| std::env::var(k).map(|v| !v.trim().is_empty()).unwrap_or(false);
    let home = std::env::var("HOME").map(std::path::PathBuf::from).unwrap_or_default();
    let (ok, hint) = match provider {
        "aws" => (
            env("AWS_ACCESS_KEY_ID") || env("AWS_PROFILE") || env("AWS_WEB_IDENTITY_TOKEN_FILE") || home.join(".aws/credentials").exists(),
            "AWS: run `aws configure` / `aws sso login`, export AWS_ACCESS_KEY_ID + AWS_SECRET_ACCESS_KEY, pass --aws-profile, or use --creds with a cloud: block",
        ),
        "azure" => (
            env("AZURE_CLIENT_ID") || home.join(".azure").exists(),
            "Azure: run `az login`, export AZURE_CLIENT_ID/AZURE_CLIENT_SECRET/AZURE_TENANT_ID, or use --creds with a cloud: block",
        ),
        _ => (
            env("GOOGLE_APPLICATION_CREDENTIALS") || home.join(".config/gcloud").exists(),
            "GCP: run `gcloud auth login` / `gcloud auth application-default login`, export GOOGLE_APPLICATION_CREDENTIALS, or use --creds with a cloud: block",
        ),
    };
    if ok { None } else { Some(format!("no {provider} credentials found. {hint}")) }
}

pub(crate) async fn apply_creds(cfg: &mut RunConfig, path: Option<&str>) {
    let Some(p) = path else { return };
    let Some(c) = harness::creds::Creds::load(Path::new(p)) else {
        eprintln!("  [!] no usable credentials in {p}");
        return;
    };
    println!("  [*] loaded credentials from {p}");
    cfg.creds_path = Some(p.to_string());
    if cfg.auth.is_none() {
        cfg.auth = c.auth_header();
    }
    // Multiple identities/roles → access-control testing (IDOR/BOLA/BFLA/privesc).
    if let Some(ri) = c.roles_instruction() {
        if cfg.auth.is_none() {
            cfg.auth = c.roles.iter().find_map(|r| r.header_line());
        }
        let base = cfg.instructions.clone().unwrap_or_default();
        cfg.instructions = Some(format!("{ri}\n{base}"));
        println!("  [*] {} identities loaded ({}) — access-control testing enabled",
            c.roles.len(), c.roles.iter().map(|r| r.name.clone()).collect::<Vec<_>>().join("/"));
    }
    // Host credentials (SSH / Windows-AD) → tell the agents how to authenticate
    // to the host so they can run on-host enumeration / privesc / AD checks.
    if let Some(hi) = c.host_instruction() {
        let base = cfg.instructions.clone().unwrap_or_default();
        cfg.instructions = Some(format!("{hi}\n{base}"));
        println!("  [*] host credentials loaded (SSH/Windows-AD)");
    }
    // Cloud credentials (AWS / GCP / Azure) → export env for the provider CLIs
    // and tell the agents how to authenticate & what to enumerate.
    let cloud_env = c.cloud_env();
    if !cloud_env.is_empty() {
        for (k, v) in &cloud_env {
            std::env::set_var(k, v);
        }
        let names: Vec<&str> = [
            (!c.cloud.as_ref().map(|x| x.aws_access_key_id.is_empty() && x.aws_profile.is_empty()).unwrap_or(true), "AWS"),
            (!c.cloud.as_ref().map(|x| x.gcp_sa_json.is_empty()).unwrap_or(true), "GCP"),
            (!c.cloud.as_ref().map(|x| x.azure_client_id.is_empty()).unwrap_or(true), "Azure"),
        ].iter().filter(|(on, _)| *on).map(|(_, n)| *n).collect();
        println!("  [*] cloud credentials loaded ({}) — {} env var(s) exported", names.join("/"), cloud_env.len());
        if let Some(ci) = c.cloud_instruction() {
            let base = cfg.instructions.clone().unwrap_or_default();
            cfg.instructions = Some(format!("{ci}\n{base}"));
        }
    }
    // No direct material but a login flow → perform it now.
    if cfg.auth.is_none() {
        if let Some(login) = &c.login {
            println!("  [*] auto-login: {} {} ...", login.method, login.url);
            match harness::creds::login(login).await {
                Ok((auth, note)) => {
                    println!("  [*] authenticated — {note}");
                    cfg.auth = Some(auth);
                }
                Err(e) => {
                    eprintln!("  [!] auto-login failed ({e}); agents will attempt to log in themselves");
                    if let Some(instr) = c.login_instruction() {
                        let base = cfg.instructions.clone().unwrap_or_default();
                        cfg.instructions = Some(format!("{instr}\n{base}"));
                    }
                }
            }
        }
    }
}

#[derive(Clone, Copy, PartialEq)]
pub(crate) enum Mode { Black, White, Grey, Host, Ai, Skills, Mobile, Container }

pub(crate) async fn run_greybox_engagement(base: &Path, cfg: RunConfig, mcp: bool) -> anyhow::Result<RunOutput> {
    run_mode(base, cfg, mcp, Mode::Grey).await
}

/// Shared engagement runner for `run` / `whitebox` / the interactive session.
pub(crate) async fn run_engagement(base: &Path, cfg: RunConfig, mcp: bool, whitebox: bool) -> anyhow::Result<RunOutput> {
    run_mode(base, cfg, mcp, if whitebox { Mode::White } else { Mode::Black }).await
}

/// A spawned engagement: the running task, its live event stream, a cancel
/// handle, and the run's output dir. Lets callers drive it blocking (run_mode)
/// or in the background (the REPL), and finalize with `finalize_run`.
pub(crate) struct Spawned {
    pub task: tokio::task::JoinHandle<RunOutput>,
    pub rx: tokio::sync::mpsc::Receiver<String>,
    pub cancel: std::sync::Arc<std::sync::atomic::AtomicBool>,
    pub soft: std::sync::Arc<std::sync::atomic::AtomicBool>,
    /// Set when the run is parked on token/quota exhaustion (awaiting /continue).
    pub paused: std::sync::Arc<std::sync::atomic::AtomicBool>,
    /// Wakes a parked run when the user runs /continue.
    pub resume: std::sync::Arc<tokio::sync::Notify>,
    /// Fallback models pushed by /continue <provider:model> before resuming.
    pub fallback: std::sync::Arc<std::sync::Mutex<Vec<ModelRef>>>,
    pub workdir: PathBuf,
}

/// When running in subscription mode, verify the local CLI is installed AND
/// logged in before the engagement starts — otherwise every agent comes back
/// empty and it looks like "0 findings" when the real cause is auth. Checks the
/// primary model's provider; prints a clear warning (non-fatal).
pub(crate) async fn subscription_preflight(cfg: &RunConfig) {
    if cfg.offline { return; }
    use std::io::Write;
    // Check EVERY configured model, not just the primary — a 3-model jury that
    // silently collapses to 1 (the others not logged in / no key) is the
    // "I set 3 models and only one ran" surprise. Say which are usable and why.
    let mut usable = 0usize;
    for (i, id) in cfg.models.iter().enumerate() {
        let m = ModelRef::parse(id);
        let provider = m.provider.clone();
        let key_present = harness::providers().iter()
            .find(|p| p.key == provider)
            .map(|p| std::env::var(p.env_key).ok().filter(|v| !v.trim().is_empty()).is_some())
            .unwrap_or(false);
        let has_cli = harness::models::cli_binary_for(&provider).is_some();
        let role = if i == 0 { "primary" } else { "voter" };

        // API key always works (subscription or not).
        if key_present {
            println!("  [*] {id} \x1b[2m({role})\x1b[0m — API key present ✓");
            usable += 1;
            continue;
        }
        // Subscription path: needs a logged-in CLI for this provider.
        if cfg.subscription && has_cli {
            print!("  [*] checking {id} ({role}) subscription login… ");
            let _ = std::io::stdout().flush();
            match harness::models::cli_login_status(&provider).await {
                harness::models::LoginStatus::LoggedIn => { println!("\r  [*] {id} \x1b[2m({role})\x1b[0m — subscription logged in ✓        "); usable += 1; }
                harness::models::LoginStatus::Unknown => { println!("\r  [*] {id} \x1b[2m({role})\x1b[0m — login state unknown (will try)   "); usable += 1; }
                harness::models::LoginStatus::NotLoggedIn => {
                    let cli = harness::models::cli_binary_for(&provider).unwrap_or("the CLI");
                    println!("\r  \x1b[1;33m[!] {id} ({role}) NOT logged in\x1b[0m — run `{cli}` and log in, or export {}'s API key. This model will be SKIPPED.        ", provider.to_uppercase());
                }
                harness::models::LoginStatus::NotInstalled => {
                    let cli = harness::models::cli_binary_for(&provider).unwrap_or("?");
                    println!("\r  \x1b[1;33m[!] {id} ({role}) — subscription CLI `{cli}` not installed\x1b[0m. This model will be SKIPPED.        ");
                }
            }
            continue;
        }
        // Not subscription-capable and no key: unusable.
        let hint = if has_cli { "add --subscription and log in, or export its API key" } else { "export its API key (this provider is API-key only, e.g. qwen needs DASHSCOPE_API_KEY — or use nous:<model> for Hermes)" };
        println!("  \x1b[1;33m[!] {id} ({role}) — no API key and not reachable\x1b[0m ({hint}). This model will be SKIPPED.");
    }
    if usable == 0 {
        println!("  \x1b[1;31m[!] NONE of the configured models are usable\x1b[0m — the run will find nothing. Fix a login/key above, then /run.");
    } else if usable < cfg.models.len() {
        println!("  \x1b[2m→ {usable}/{} models usable; validation/voting runs with the usable ones only.\x1b[0m", cfg.models.len());
    }
}

/// Set up + start an engagement (synchronous setup; the work runs in the task).
pub(crate) fn spawn_engagement(base: &Path, mut cfg: RunConfig, mut mcp: bool, mode: Mode) -> Spawned {
    // Auto-configuration: fill what the backend can detect (model, tools,
    // economy, MCP). Never touches scope/authorization/high-impact flags.
    harness::autoconfig::apply(&mut cfg, &mut mcp, matches!(mode, Mode::Black | Mode::Host));
    let lib = agents::load(base);
    let run_id = format!("ns-{}-{}", now_ts(), sanitize(&cfg.target));
    let workdir = base.join("runs").join(&run_id);
    std::fs::create_dir_all(&workdir).ok();
    cfg.workdir = Some(workdir.display().to_string());
    cfg.rl_path = Some(base.join("data").join("rl_state_rs.json").display().to_string());
    // Credential vault lives in the project's .neurosploit store (persistent),
    // NOT the transient run dir, so secrets are kept in one known place.
    let vault_dir = std::env::current_dir().unwrap_or_else(|_| std::path::PathBuf::from("."))
        .join(".neurosploit").join("vault");
    std::fs::create_dir_all(&vault_dir).ok();
    cfg.vault_dir = Some(vault_dir.display().to_string());
    // PoC scratch dir: agents write custom exploit scripts here (see doctrine).
    let pocs = workdir.join("pocs");
    std::fs::create_dir_all(&pocs).ok();
    std::env::set_var("NEUROSPLOIT_POCS", pocs.display().to_string());
    // Local intercepting proxy (Burp/ZAP): agents route HTTP through it. Comes
    // from cfg.proxy (REPL /proxy) or the NEUROSPLOIT_PROXY env var (CLI).
    let proxy = cfg.proxy.clone()
        .or_else(|| std::env::var("NEUROSPLOIT_PROXY").ok())
        .filter(|p| !p.trim().is_empty());
    if let Some(p) = proxy {
        std::env::set_var("NEUROSPLOIT_PROXY", &p);
        println!("  │  proxy  : {p} (traffic routed to Burp/ZAP for inspection)");
    }
    // Identifying User-Agent (attribution): cfg.user_agent overrides the default.
    let ua = cfg.user_agent.clone()
        .or_else(|| std::env::var("NEUROSPLOIT_UA").ok())
        .filter(|u| !u.trim().is_empty())
        .unwrap_or_else(harness::pipeline::default_user_agent);
    std::env::set_var("NEUROSPLOIT_UA", &ua);
    println!("  │  ua     : {ua}");
    write_status(&workdir, "running", &format!("\"target\":{:?}{}",
        cfg.target,
        cfg.engagement.as_ref().map(|e| format!(",\"engagement\":{:?}", e)).unwrap_or_default()));

    println!("  ┌─ NeuroSploit v{}  ·  by Joas A Santos & Red Team Leaders", env!("CARGO_PKG_VERSION"));
    println!("  │  run id : {run_id}");
    println!("  │  target : {}", cfg.target);
    println!("  │  models : {}", cfg.models.join(", "));
    println!("  │  output : {}", workdir.display());
    println!("  │  vault  : {}/{run_id}.json (created test-account credentials; masked in the report)", vault_dir.display());
    if let Mode::Grey = mode {
        println!("  │  repo   : {}", cfg.repo.clone().unwrap_or_default());
    }
    println!("  └─ mode   : {}{}{}",
        match mode { Mode::White => "white-box", Mode::Grey => "greybox", Mode::Host => "host/infra", Mode::Ai => "ai/llm", Mode::Skills => "skills/n8n audit", Mode::Mobile => "mobile/binary", Mode::Container => "container-scan", Mode::Black => "black-box" },
        if cfg.subscription { " · subscription" } else { " · api" },
        if mcp { " · mcp" } else { "" });

    // Why the API path gets no MCP here, said plainly.
    //
    // It used to print "selected backend(s) don't support MCP", which was not
    // true: `mcp_supported` says anthropic and openai do. What is missing is an
    // MCP client in this engine for the API path — the subscription CLIs bring
    // their own. The console has that client and hands MCP tools to every
    // provider, API keys included, so the message points there instead of
    // blaming the model.
    if mcp && !cfg.subscription {
        eprintln!(
            "  [!] MCP over an API key is not implemented in the engine; the console does it \
             for every provider. Running with built-in tools."
        );
    }
    let mcp_config = if mcp && cfg.subscription {
        let providers: Vec<String> = cfg.models.iter().map(|m| ModelRef::parse(m).provider).collect();
        if providers.iter().any(|p| harness::mcp_supported(p)) {
            match harness::ensure_playwright_mcp() {
                Ok(()) => {
                    let extra = base.join("mcp.servers.json");
                    let extra_ref = if extra.is_file() { Some(extra.as_path()) } else { None };
                    match harness::write_mcp_config(&workdir, extra_ref) {
                        Ok(p) => { println!("  [*] Playwright MCP ready → {}", p.display()); Some(p.display().to_string()) }
                        Err(e) => { eprintln!("  [!] MCP config failed: {e}"); None }
                    }
                }
                Err(e) => { eprintln!("  [!] Playwright MCP unavailable ({e}); using built-in tools"); None }
            }
        } else {
            eprintln!("  [!] selected backend(s) don't support MCP; using built-in tools");
            None
        }
    } else { None };

    let refs: Vec<ModelRef> = cfg.models.iter().map(|s| ModelRef::parse(s)).collect();
    let pool = ModelPool::with_auth(refs, cfg.concurrency, cfg.subscription, mcp_config);
    let cancel = pool.cancel_handle();
    let soft = pool.soft_handle();
    let paused = pool.pause_handle();
    let resume = pool.resume_handle();
    let fallback = pool.fallback_handle();
    let (tx, rx) = tokio::sync::mpsc::channel::<String>(256);
    let task = tokio::spawn(async move {
        // Cloud engagements have their own phased pipeline and must not be
        // treated as a generic host by the reactive engine.
        let reactive_host = cfg.reactive
            && !cfg.profile.as_deref().is_some_and(|p| p.starts_with("cloud"));
        match mode {
            Mode::White => harness::run_whitebox(cfg, &lib, &pool, tx).await,
            Mode::Grey => harness::run_greybox(cfg, &lib, &pool, tx).await,
            Mode::Host if reactive_host => harness::run_reactive(cfg, &lib, &pool, tx).await,
            Mode::Host => harness::run_host(cfg, &lib, &pool, tx).await,
            Mode::Ai => harness::pipeline::run_ai(cfg, &lib, &pool, tx).await,
            Mode::Skills => harness::pipeline::run_skills_audit(cfg, &lib, &pool, tx).await,
            Mode::Mobile => harness::run_mobile(cfg, &lib, &pool, tx).await,
            Mode::Container => harness::run_container(cfg, &lib, &pool, tx).await,
            Mode::Black if cfg.reactive => harness::run_reactive(cfg, &lib, &pool, tx).await,
            Mode::Black => harness::run(cfg, &lib, &pool, tx).await,
        }
    });
    Spawned { task, rx, cancel, soft, paused, resume, fallback, workdir }
}

/// Absolute file:// URL of a run's report (PDF if present, else HTML).
pub(crate) fn report_url(workdir: &Path) -> String {
    let pdf = workdir.join("report.pdf");
    let f = if pdf.is_file() { pdf } else { workdir.join("report.html") };
    let abs = f.canonicalize().unwrap_or(f);
    format!("file://{}", abs.display())
}

/// Generate a report directly from raw (unvalidated) findings — used by the REPL
/// when the user chooses "report without validating" on /stop.
pub(crate) fn report_raw(target: &str, findings: &[harness::types::Finding], workdir: &Path) {
    let mut fs = findings.to_vec();
    harness::pipeline::strip_attribution(&mut fs);
    harness::attack_graph::enrich(&mut fs);
    std::fs::write(workdir.join("findings.json"), serde_json::to_string_pretty(&fs).unwrap_or_default()).ok();
    let _ = harness::report::write_all(target, &fs, workdir); // md + json + html + pdf
    write_status(workdir, "stopped-raw", &format!("\"findings\":{}", fs.len()));
}

/// Generate the report + final status for a finished run, ensuring the workdir
/// is always recorded (even on an aborted/partial run).
pub(crate) fn finalize_run(mut out: RunOutput, workdir: &Path) -> RunOutput {
    if out.workdir.is_empty() { out.workdir = workdir.display().to_string(); }
    if out.target.is_empty() {
        out.target = workdir.file_name().and_then(|s| s.to_str()).unwrap_or("").to_string();
    }
    let _ = harness::report::write_all(&out.target, &out.findings, workdir); // md + json + html + pdf
    write_status(workdir, "complete", &format!("\"findings\":{},\"agents_ran\":{}", out.findings.len(), out.agents_ran.len()));
    out
}

async fn run_mode(base: &Path, cfg: RunConfig, mcp: bool, mode: Mode) -> anyhow::Result<RunOutput> {
    subscription_preflight(&cfg).await;
    // Keep the pause/resume handles: a one-shot run that parks on quota/auth
    // exhaustion must still be resumable. Without reading stdin here the pool's
    // "type /continue" notice would be a dead end — nothing would accept it, and
    // the process would hang forever on the parked task.
    let Spawned { mut task, mut rx, cancel, paused, resume, fallback, workdir, .. } =
        spawn_engagement(base, cfg, mcp, mode);
    let printer = tokio::spawn(async move {
        while let Some(line) = rx.recv().await { render_line(&line); }
    });

    // Read operator input ONLY at a real terminal: `/continue [provider:model]`
    // to resume a parked run, `/model provider:model` to switch then resume.
    // Over a pipe (CI, web) there is no one to type, so we skip it and rely on
    // the auto-resume / Ctrl-C paths instead.
    use std::io::IsTerminal as _;
    let interactive = std::io::stdin().is_terminal();
    let mut stdin_lines = interactive.then(|| {
        use tokio::io::AsyncBufReadExt as _;
        tokio::io::BufReader::new(tokio::io::stdin()).lines()
    });

    let resume_run = |arg: &str| {
        let arg = arg.trim();
        if !arg.is_empty() {
            let m = ModelRef::parse(arg);
            println!("  \x1b[1;35m▶ resuming with\x1b[0m {}:{}", m.provider, m.model);
            if let Ok(mut fb) = fallback.lock() { fb.push(m); }
        } else {
            println!("  \x1b[1;35m▶ resuming\x1b[0m — retrying with the current model(s).");
        }
        paused.store(false, std::sync::atomic::Ordering::Relaxed);
        resume.notify_waiters();
    };

    let mut cancelled = false;
    let out: RunOutput = loop {
        tokio::select! {
            r = &mut task => break r.unwrap_or_default(),
            _ = tokio::signal::ctrl_c() => {
                cancelled = true;
                cancel.store(true, std::sync::atomic::Ordering::Relaxed);
                paused.store(false, std::sync::atomic::Ordering::Relaxed); // don't let a parked task hold the Ctrl-C
                resume.notify_waiters();
                println!("\n  \x1b[33m⏸  stopping — finishing in-flight work… (Ctrl-C again to abort now)\x1b[0m");
                break tokio::select! {
                    r = &mut task => r.unwrap_or_default(),
                    _ = tokio::signal::ctrl_c() => { task.abort(); println!("  \x1b[31m✗ aborted.\x1b[0m"); RunOutput::default() }
                };
            }
            line = async { match stdin_lines.as_mut() { Some(l) => l.next_line().await, None => Ok(None) } }, if stdin_lines.is_some() => {
                match line {
                    Ok(Some(l)) => {
                        let t = l.trim();
                        let (cmd, arg) = t.split_once(char::is_whitespace).unwrap_or((t, ""));
                        match cmd {
                            "/continue" | "/resume" => {
                                if paused.load(std::sync::atomic::Ordering::Relaxed) { resume_run(arg); }
                                else { println!("  run is not paused — it's still working."); }
                            }
                            "/model" => {
                                // Switch provider/model and resume if parked.
                                if arg.trim().is_empty() { println!("  usage: /model <provider:model>"); }
                                else { resume_run(arg); }
                            }
                            "" => {}
                            other => println!("  while a run is active only /continue [provider:model], /model <provider:model> and Ctrl-C are accepted (got {other})"),
                        }
                    }
                    Ok(None) => { stdin_lines = None; } // EOF — stop polling stdin
                    Err(_) => { stdin_lines = None; }
                }
            }
        }
    };
    let _ = printer.await;

    // On a graceful stop, ask whether to keep (generate report) or discard.
    if cancelled {
        let keep = ask_yes_no("Generate a report from partial results? [Y/n]");
        if !keep {
            std::fs::remove_dir_all(&workdir).ok();
            write_status(&workdir, "discarded", "");
            println!("  🗑  discarded run {}", workdir.display());
            return Ok(out);
        }
    }

    let out = finalize_run(out, &workdir);
    println!("  ✓ COMPLETE — {}", findings_summary(&out.findings));
    println!("  \x1b[36mreport: {}\x1b[0m", report_url(&workdir));
    Ok(out)
}

/// How the run's findings actually stand, for the closing banner.
///
/// The banner used to call every reported finding "validated", counting
/// `findings.len()`. In the reactive engine nothing validates anything, so a
/// run whose six findings all carried `validated=false` still announced "6
/// validated finding(s)". A count nobody earned is worse than no count: it
/// tells the operator a probe confirmed the claim when none ran.
pub(crate) fn findings_summary(findings: &[harness::types::Finding]) -> String {
    let n = findings.len();
    if n == 0 {
        return "0 finding(s)".into();
    }
    let ok = findings.iter().filter(|f| f.validated).count();
    let ungated = findings
        .iter()
        .filter(|f| f.validation_level == "ungated")
        .count();
    let mut s = format!("{n} finding(s)");
    if ok == n {
        s.push_str(", all validated");
    } else if ok == 0 {
        s.push_str(", none validated");
    } else {
        s.push_str(&format!(", {ok} validated"));
    }
    if ungated > 0 {
        s.push_str(&format!(" · {ungated} ungated (not measured)"));
    }
    s
}

pub(crate) fn print_findings(out: &RunOutput) {
    if let Some(code) = &out.denied {
        eprintln!("\n\x1b[1;31m⛔ RUN REFUSED\x1b[0m — {code}");
        eprintln!("  The target was not authorized. Nothing was tested. See audit.jsonl.");
        return;
    }
    println!("\n=== {} ===", findings_summary(&out.findings));
    if !out.findings.is_empty() {
        let mut by = std::collections::BTreeMap::new();
        for f in &out.findings { *by.entry(f.severity.as_str()).or_insert(0) += 1; }
        let chips: Vec<String> = by.iter().map(|(k, v)| format!("{k}:{v}")).collect();
        println!("  severity: {}", chips.join("  "));
        println!("\n  \x1b[1mAttack path / kill chain\x1b[0m");
        print!("{}", harness::attack_graph::ascii_killchain(&out.findings));
        // The chained view: what each step handed the next one, across every
        // plane the run touched. Printed only when something actually chained.
        let paths = harness::attack_path::build("", &out.findings, &[]);
        if paths.paths(1).iter().any(|p| p.steps >= 2) {
            println!("\n  \x1b[1mChained attack paths\x1b[0m  ({})", harness::attack_path::summary(&paths));
            print!("{}", paths.ascii(3));
        }
    }
    let toks = token_summary();
    if !toks.is_empty() {
        println!("\n  {toks}");
    }
    if !out.artifacts.is_empty() {
        println!("  artifacts: {}", out.artifacts.join(", "));
        println!("  (full attack graph rendered in report.html)");
    }
}

/// Parse repeated `--only` values into a clean agent allowlist. Accepts repeats
/// and comma/semicolon-separated lists (`--only sqli,xss` == `--only sqli --only xss`).
/// Apply the engagement's authorization to a config: extra scope, the signed
/// grant, the environment (which scales every risk score) and the policy
/// profile.
///
/// The token is verified HERE, before anything runs, so an invalid grant fails
/// at the command line with a readable message instead of halfway through an
/// engagement.
fn apply_authorization(
    cfg: &mut RunConfig,
    in_scope: &[String],
    token: Option<String>,
    environment: &str,
    policy: &str,
) -> anyhow::Result<()> {
    use harness::policy::{EngagementPolicy, Environment};

    // The engagement's authorization reference (SOW, ticket, bug-bounty URL,
    // engagement letter) set by the operator console. Framing only: it is
    // recorded and given to the models as rules-of-engagement context; it
    // never widens scope.
    if cfg.authorization.as_deref().map(str::trim).unwrap_or("").is_empty() {
        if let Ok(a) = std::env::var("NEUROSPLOIT_AUTHORIZATION") {
            if !a.trim().is_empty() { cfg.authorization = Some(a.trim().to_string()); }
        }
    }

    let env = Environment::parse(environment).ok_or_else(|| {
        anyhow::anyhow!("unknown environment '{environment}' — use lab, development, staging, production or ot-production")
    })?;
    cfg.policy = match policy.trim().to_lowercase().as_str() {
        "ot" | "ics" | "scada" => EngagementPolicy::ot(),
        "web" | "" => EngagementPolicy::web(env),
        other => anyhow::bail!("unknown policy profile '{other}' — use web or ot"),
    };
    cfg.policy.safety.environment = env;

    if !in_scope.is_empty() {
        // Seed from the target first: adding one host to an empty policy would
        // otherwise leave the target itself out of scope.
        if cfg.scope.hard.is_empty() {
            cfg.scope.allow(&harness::scope::host_of(&cfg.target));
        }
        for entry in in_scope {
            cfg.scope.allow(entry);
        }
    }

    cfg.capability = token.or_else(|| std::env::var("NEUROSPLOIT_CAPABILITY").ok()).filter(|t| !t.trim().is_empty());
    match harness::pipeline::verify_capability(cfg) {
        Ok(Some(cap)) => {
            println!("  \x1b[32m🔏 capability verified\x1b[0m — {}", cap.summary());
            let (_, dropped) = cap.constrain(&cfg.scope);
            if !dropped.is_empty() {
                println!("  \x1b[33m⚠ outside the grant, removed from scope:\x1b[0m {}", dropped.join(", "));
            }
        }
        Ok(None) => {}
        Err(e) => anyhow::bail!("{e}"),
    }
    Ok(())
}

/// Arm a run with an operator-reviewed Playbook.
///
/// Must run AFTER [`apply_authorization`], because the grant it checks against
/// is the policy that function builds from the target, `--in-scope`, a scope
/// file and a capability token. The Playbook is a *proposal*: it may narrow
/// that boundary and never widen it, so this only ever adds exclusions, and
/// refuses outright when the document asks for something the operator did not
/// authorize or when there is no authorization reference to run under.
///
/// `models` and `mcp_profile` in the document are advisory — the console reads
/// them to pre-fill the operator's form. The run takes both from the launcher,
/// so a flag the operator typed is never silently overridden by a file.
pub fn apply_playbook(cfg: &mut RunConfig, path: Option<&str>) -> anyhow::Result<()> {
    let Some(path) = path.map(str::trim).filter(|p| !p.is_empty()) else { return Ok(()) };
    let v = harness::playbook::load(std::path::Path::new(path)).map_err(|e| anyhow::anyhow!("playbook {e}"))?;
    for note in &v.notes {
        println!("  \x1b[33m⚠ playbook: {note}\x1b[0m");
    }
    let compiled = harness::playbook::compile(
        &v,
        &harness::playbook::Grant {
            scope: &cfg.scope,
            authorization: cfg.authorization.as_deref(),
            target: &cfg.target,
        },
    )
    .map_err(|e| anyhow::anyhow!("{e}"))?;

    let plan = compiled.summary();
    println!("  \x1b[1;35m▣ playbook\x1b[0m {} — {}", if plan.name.is_empty() { "(unnamed)" } else { &plan.name }, plan.summary_line());
    for line in &plan.phase_lines {
        println!("    \x1b[2m{line}\x1b[0m");
    }
    if !plan.gated_steps.is_empty() {
        let mut ids: Vec<&str> = plan.gated_steps.iter().map(|g| g.step.as_str()).collect();
        ids.sort_unstable();
        ids.dedup();
        println!("  \x1b[33m⛔ operator-gated steps:\x1b[0m {}", ids.join(", "));
    }

    // The boundary: the operator's allowlist, plus whatever the Playbook
    // excluded. Exclusions already beat the allowlist in `ScopePolicy::check`.
    let added = compiled.scope.exclude.len().saturating_sub(cfg.scope.exclude.len());
    cfg.scope = compiled.scope;
    if added > 0 {
        println!("  \x1b[2mplaybook scope: {added} exclusion(s) added; allowlist unchanged\x1b[0m");
    }

    // Objective and exclusions also reach the prompts as text. A value the
    // operator already set on the command line wins.
    if cfg.objective.as_deref().map(str::trim).unwrap_or("").is_empty() && !plan.objective.is_empty() {
        cfg.objective = Some(plan.objective.clone());
    }
    if !plan.out_of_scope.is_empty() {
        cfg.out_of_scope = Some(match cfg.out_of_scope.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            Some(prev) if !prev.contains(&plan.out_of_scope) => format!("{prev}; {}", plan.out_of_scope),
            Some(prev) => prev.to_string(),
            None => plan.out_of_scope.clone(),
        });
    }
    // A ceiling from the Playbook applies only where the operator set none.
    if cfg.budget.token_limit == 0 && compiled.limits.max_tokens > 0 {
        cfg.budget.token_limit = compiled.limits.max_tokens;
        println!("  \x1b[2mplaybook limit: {} tokens\x1b[0m", compiled.limits.max_tokens);
    }

    raise_checkpoints(&plan);
    cfg.playbook = Some(plan);
    Ok(())
}

/// Compile a Playbook against the grant and report what it would do, as JSON,
/// without running anything.
///
/// The operator's confirmation screen reads this. It shares `load` + `compile`
/// with [`apply_playbook`] and differs only in stopping instead of continuing
/// into the engagement, so a preview that compiles is the compile the run
/// performs — and one that is refused names the same refusal.
///
/// Takes `cfg` by shared reference on purpose: a preview must not be able to
/// move the boundary, raise the checkpoint mode or seed the prompts.
pub fn preview_playbook(cfg: &RunConfig, path: Option<&str>) -> anyhow::Result<String> {
    let Some(path) = path.map(str::trim).filter(|p| !p.is_empty()) else {
        anyhow::bail!("--playbook-preview needs --playbook <file>");
    };
    let v = harness::playbook::load(std::path::Path::new(path)).map_err(|e| anyhow::anyhow!("playbook {e}"))?;
    let compiled = harness::playbook::compile(
        &v,
        &harness::playbook::Grant {
            scope: &cfg.scope,
            authorization: cfg.authorization.as_deref(),
            target: &cfg.target,
        },
    )
    .map_err(|e| anyhow::anyhow!("{e}"))?;

    let plan = compiled.summary();
    let goals: Vec<serde_json::Value> = compiled
        .goals
        .pending_goals()
        .iter()
        .map(|g| {
            serde_json::json!({
                "id": g.id,
                "title": g.title,
                "category": serde_json::to_value(&g.category).unwrap_or(serde_json::Value::Null),
                "priority": g.priority,
            })
        })
        .collect();
    let mut notes = v.notes.clone();
    notes.extend(compiled.notes.iter().cloned());

    let preview = serde_json::json!({
        "name": plan.name,
        "objective": plan.objective,
        "phase_order": plan.phase_order,
        "phase_lines": plan.phase_lines,
        "recipe_scopes": plan.recipe_scopes,
        "goals": goals,
        "goal_count": compiled.goals.goal_count(),
        // The boundary as the run would enforce it. `allow` is the operator's
        // grant, byte for byte; `deny` is it plus whatever the Playbook
        // excluded. Exclusions already beat the allowlist in ScopePolicy.
        "scope": {
            "allow": compiled.scope.hard.iter().map(|p| p.as_text()).collect::<Vec<_>>(),
            "deny": compiled.scope.exclude.iter().map(|p| p.as_text()).collect::<Vec<_>>(),
            "out_of_scope": plan.out_of_scope,
        },
        "gated_steps": plan.gated_steps,
        // Named separately because "gated" promises less for these: no
        // command-level rule recognizes them, so only the plan and the
        // first-active checkpoint hold them.
        "unenforceable_steps": harness::playbook::unenforceable_steps(&plan.gated_steps),
        // What the plan REQUIRES, not the delta against whatever this process's
        // environment happens to say. The run raises to at least this and never
        // lowers, so two previews of one document always agree.
        "checkpoints_at_least": if plan.gated_steps.is_empty() { "record" } else { "enforce" },
        "limits": compiled.limits,
        "notes": notes,
    });
    Ok(serde_json::to_string(&preview)?)
}

/// The mode to raise to, or `None` when the current one is already at least as
/// strong. Pure, so the precedence is tested without touching process state.
fn raised_mode(has_gated_steps: bool, have: harness::checkpoint::Enforcement) -> Option<&'static str> {
    use harness::checkpoint::Enforcement;
    let rank = |e: Enforcement| match e {
        Enforcement::Off => 0,
        Enforcement::Record => 1,
        Enforcement::Enforce => 2,
    };
    let want = if has_gated_steps { Enforcement::Enforce } else { Enforcement::Record };
    (rank(want) > rank(have)).then_some(if want == Enforcement::Enforce { "enforce" } else { "record" })
}

/// Raise the checkpoint enforcement a Playbook run needs — never lower it.
///
/// A Playbook that names gated phases is asking for a gate, so it must not run
/// under `off`; and every Playbook run keeps the operator checkpoint before the
/// first active step, which is the one an engagement most needs. Raising is
/// always safe (it adds a place that says no), so it wins over a weaker
/// `--checkpoints` on the same command line. Lowering is never done here: an
/// operator who typed `enforce` keeps `enforce`.
fn raise_checkpoints(plan: &harness::playbook::PlanSummary) {
    use harness::checkpoint::{self, Enforcement};
    if let Some(mode) = raised_mode(!plan.gated_steps.is_empty(), Enforcement::from_env()) {
        std::env::set_var("NEUROSPLOIT_CHECKPOINTS", mode);
        println!("  \x1b[2mplaybook: checkpoints raised to {mode}\x1b[0m");
    }

    // Be honest about what "gated" buys. A step whose execution is a command is
    // held by a rule the gate enforces; one whose execution is an HTTP payload
    // reaches the target through a request body the gate never inspects, and is
    // held only by the first-active checkpoint and the agent's instructions.
    let soft = harness::playbook::unenforceable_steps(&plan.gated_steps);
    if !soft.is_empty() {
        println!(
            "  \x1b[2mgated by the plan + the first-active checkpoint only (no command-level rule): {}\x1b[0m",
            soft.join(", ")
        );
    }
    if Enforcement::from_env() == Enforcement::Enforce && !checkpoint::allow_channel_open() {
        println!(
            "  \x1b[33m⚠ checkpoints enforce, but no operator allow channel: set {} to a file the \
             console can write, or the run stops before active testing\x1b[0m",
            checkpoint::ALLOW_FILE_ENV
        );
    }
}

#[derive(Subcommand)]
enum LogsCmd {
    /// Check the OpenSearch endpoint, credentials and reachability.
    Ping,
    /// Ship a run's artifacts (audit · traces · findings · errors · usage · pocs)
    /// to OpenSearch, under one index per engagement project.
    Push {
        /// Run id (`ns-…`) or path to the run directory.
        run: String,
        /// Engagement/customer/domain label for the index (defaults to
        /// NS_LOG_PROJECT). The index is `ns-<project>` unless OPENSEARCH_INDEX
        /// overrides it.
        #[arg(long)]
        project: Option<String>,
    },
    /// Print the events that would be shipped, without sending them.
    Preview {
        run: String,
        #[arg(long)]
        project: Option<String>,
        #[arg(long, default_value_t = 10)]
        limit: usize,
    },
}

#[derive(Subcommand)]
enum Neo4jCmd {
    /// Create/start the Neo4j container (127.0.0.1 only), save the connection,
    /// and wait until it answers. Safe to re-run.
    Up {
        /// Image (default neo4j:5-community).
        #[arg(long)]
        image: Option<String>,
        /// Start it but do not let runs use it automatically.
        #[arg(long = "no-auto")]
        no_auto: bool,
    },
    /// Stop and remove the container (data volume kept unless --purge).
    Down {
        /// Also delete the data volume and the saved connection.
        #[arg(long)]
        purge: bool,
    },
    /// Show container and connection state.
    Status {
        #[arg(long)]
        json: bool,
    },
    /// Push a finished run's graphs into Neo4j and print chain leads.
    Sync {
        /// Run id (`ns-…`) or a path to the run directory.
        run: String,
    },
    /// Print the saved connection (password hidden unless --show-password).
    Info {
        #[arg(long = "show-password")]
        show_password: bool,
    },
}

#[derive(Subcommand)]
enum SandboxCmd {
    /// Pull the image and start the container.
    Up {
        /// Image (default kalilinux/kali-rolling).
        #[arg(long)]
        image: Option<String>,
        /// Host path mounted at /work.
        #[arg(long)]
        mount: Option<String>,
    },
    /// Run a command inside the container.
    Exec {
        /// The command line to run.
        command: Vec<String>,
        #[arg(long)]
        image: Option<String>,
    },
    /// Install packages inside the container (e.g. sqlmap ffuf nuclei).
    Install {
        packages: Vec<String>,
    },
    /// Stop and remove the container.
    Down,
}

#[derive(Subcommand)]
enum ProvCmd {
    /// Print this build's fingerprint and the markers it mints.
    Show,
    /// Find NeuroSploit markers in a file — a report, a log, a response body.
    /// Answers "did this come from us?" for a document that arrived from
    /// somewhere else.
    Scan {
        /// File to search.
        path: String,
    },
    /// Check a run's provenance.json against its findings.json.
    Verify {
        /// Run directory (the one holding provenance.json and findings.json).
        dir: String,
    },
}

#[derive(Subcommand)]
enum CapCmd {
    /// Mint a token. Requires the signing key (NEUROSPLOIT_CAPABILITY_KEY),
    /// which is what makes the grant attributable to whoever authorized it.
    Issue {
        /// Hosts this grant covers: host · *.domain · 10.0.0.0/24 · https://host/path.
        #[arg(long = "scope", required = true)]
        scope: Vec<String>,
        /// Carve-outs inside that scope.
        #[arg(long = "exclude")]
        exclude: Vec<String>,
        /// Who authorized it (client contact, ticket, system).
        #[arg(long)]
        issuer: String,
        /// Who it is issued to.
        #[arg(long)]
        subject: String,
        /// Hours until it expires. A grant without an end is a standing
        /// permission nobody remembers issuing.
        #[arg(long, default_value = "72")]
        hours: u64,
        /// Strongest permitted action: read · enumerate · authenticate ·
        /// probe-exploit · write · disruptive.
        #[arg(long = "max-action", default_value = "probe-exploit")]
        max_action: String,
        /// Ceiling on effective_risk.
        #[arg(long = "max-risk", default_value = "3.5")]
        max_risk: f64,
        /// lab · development · staging · production · ot-production.
        #[arg(long, default_value = "production")]
        environment: String,
        /// Engagement reference (SOW, ticket).
        #[arg(long, default_value = "")]
        reference: String,
    },
    /// Verify a token and print what it grants.
    Verify {
        token: String,
    },
}

/// Signing key for run manifests. Separate from the capability key: one
/// authorizes an engagement, the other attests to its output.
fn provenance_key() -> Option<Vec<u8>> {
    std::env::var("NEUROSPLOIT_PROVENANCE_KEY")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .map(|s| s.into_bytes())
}

fn handle_internal(
    graph: Option<&str>,
    scaffold: Option<&str>,
    from: &str,
    expand: usize,
    mermaid: bool,
    save: Option<&str>,
) -> anyhow::Result<()> {
    use harness::internal::InternalGraph;
    let mut g = match (graph, scaffold) {
        (Some(path), _) => {
            let text = std::fs::read_to_string(path).map_err(|e| anyhow::anyhow!("cannot read {path}: {e}"))?;
            let mut loaded: InternalGraph = serde_json::from_str(&text)
                .map_err(|e| anyhow::anyhow!("{path} is not an internal graph: {e}"))?;
            // A loaded graph plus the scaffold: the domain's built-in structure
            // is true whether or not the operator typed it out.
            if let Some(domain) = scaffold {
                let base = harness::internal::ad_scaffold(domain);
                for n in base.nodes {
                    loaded.add(n);
                }
                for e in base.edges {
                    loaded.link(e);
                }
            }
            loaded
        }
        (None, Some(domain)) => harness::internal::ad_scaffold(domain),
        (None, None) => anyhow::bail!("nothing to work with — pass --graph <file.json> or --scaffold <domain>"),
    };
    if !g.has(from) {
        anyhow::bail!(
            "no node `{from}` in the graph — known nodes: {}",
            g.nodes.iter().map(|n| n.id.clone()).collect::<Vec<_>>().join(", ")
        );
    }
    let turns = g.expand(expand);
    println!("  \x1b[2mcredential loop turned {turns} time(s)\x1b[0m");
    print!("  {}", g.summary(from));

    let proven = g.paths(from, true);
    let all = g.paths(from, false);
    if proven.is_empty() && !all.is_empty() {
        println!("  \x1b[33mno path was walked end to end — {} hypothesis(es) to test next:\x1b[0m", all.len());
        for p in all.iter().take(5) {
            for a in &p.assumptions {
                println!("    · {a}");
            }
        }
    }
    let gaps = g.detection_gaps();
    if !gaps.is_empty() {
        println!("  \x1b[2m{} proven hop(s) with no detection answer — untested, not unmonitored\x1b[0m", gaps.len());
    }
    if mermaid {
        println!("\n{}", g.mermaid());
    }
    if let Some(path) = save {
        std::fs::write(path, serde_json::to_string_pretty(&g)?)?;
        println!("  saved {path}");
    }
    Ok(())
}

fn resolve_run(base: &std::path::Path, run: &str) -> anyhow::Result<std::path::PathBuf> {
    let dir = std::path::PathBuf::from(run);
    let dir = if dir.is_dir() { dir } else { base.join("runs").join(run) };
    if !dir.is_dir() {
        anyhow::bail!("no such run directory: {}", dir.display());
    }
    Ok(dir)
}

fn load_findings(dir: &std::path::Path) -> anyhow::Result<Vec<harness::types::Finding>> {
    let text = std::fs::read_to_string(dir.join("findings.json"))
        .map_err(|e| anyhow::anyhow!("no findings.json in {}: {e}", dir.display()))?;
    Ok(serde_json::from_str(&text)?)
}

fn handle_assurance(base: &std::path::Path, run: &str, verify: bool) -> anyhow::Result<()> {
    let dir = resolve_run(base, run)?;
    let key = std::env::var("NEUROSPLOIT_PROVENANCE_KEY").ok().filter(|k| !k.trim().is_empty()).map(|k| k.into_bytes());
    if verify {
        let text = std::fs::read_to_string(dir.join("assurance.json"))
            .map_err(|e| anyhow::anyhow!("no assurance.json in {}: {e}", dir.display()))?;
        let bundle: harness::assurance::Bundle = serde_json::from_str(&text)?;
        match bundle.verify(&dir, key.as_deref()) {
            Ok(()) => println!("  \x1b[1;32m✓ assurance bundle verified\x1b[0m — {} artifact(s){}", bundle.artifacts.iter().filter(|a| a.present).count(), if key.is_some() { ", signature valid" } else { " (signature NOT checked)" }),
            Err(e) => { println!("  \x1b[1;31m✗ {e}\x1b[0m"); anyhow::bail!("assurance verification failed"); }
        }
    } else {
        let bundle = harness::assurance::Bundle::build(&dir);
        let bundle = match &key { Some(k) => bundle.sign(k), None => bundle };
        let out = dir.join("assurance.json");
        std::fs::write(&out, serde_json::to_string_pretty(&bundle)?)?;
        print!("\n{}", bundle.summary());
        println!("  \x1b[2mbundle hash {} · saved → {}\x1b[0m", &bundle.bundle_hash[..16.min(bundle.bundle_hash.len())], out.display());
    }
    Ok(())
}

fn handle_traffic(base: &std::path::Path, run: &str) -> anyhow::Result<()> {
    let dir = resolve_run(base, run)?;
    let flows = std::fs::read_to_string(dir.join("flows.jsonl"))
        .map_err(|e| anyhow::anyhow!("no flows.jsonl in {} (was the run started with --intercept own?): {e}", dir.display()))?;
    let mut out = String::from("# NeuroSploit HTTP traffic archive\n# One exchange per block; bodies are not captured for tunnelled HTTPS.\n\n");
    let mut n = 0usize;
    for line in flows.lines().filter(|l| !l.trim().is_empty()) {
        let v: serde_json::Value = match serde_json::from_str(line) { Ok(x) => x, Err(_) => continue };
        let method = v.get("method").and_then(|x| x.as_str()).unwrap_or("GET");
        let url = v.get("url").and_then(|x| x.as_str()).unwrap_or("");
        let status = v.get("status").and_then(|x| x.as_u64()).unwrap_or(0);
        let ct = v.get("content_type").and_then(|x| x.as_str()).unwrap_or("");
        out.push_str(&format!("### {method} {url}\n=> HTTP {status} {ct}\n\n"));
        n += 1;
    }
    let dest = dir.join("traffic.http");
    std::fs::write(&dest, out)?;
    println!("  exported {n} exchange(s) -> {}", dest.display());
    Ok(())
}

/// The attack-path view of a finished run.
fn handle_paths(base: &std::path::Path, run: &str, top: usize, mermaid: bool, json: bool, save: bool) -> anyhow::Result<()> {
    let dir = resolve_run(base, run)?;
    let findings = load_findings(&dir)?;
    let target = std::fs::read_to_string(dir.join("meta.json"))
        .ok()
        .and_then(|t| serde_json::from_str::<serde_json::Value>(&t).ok())
        .and_then(|v| v.get("target").and_then(|x| x.as_str()).map(String::from))
        .unwrap_or_else(|| run.to_string());
    let loot: Vec<String> = std::fs::read_to_string(dir.join("loot.json"))
        .ok()
        .and_then(|t| serde_json::from_str(&t).ok())
        .unwrap_or_default();
    let g = harness::attack_path::build(&target, &findings, &loot);
    if json {
        println!("{}", g.json());
    } else if mermaid {
        println!("{}", g.mermaid());
    } else {
        println!("target: {target}  ·  {}", harness::attack_path::summary(&g));
        print!("{}", g.ascii(top));
    }
    if save {
        std::fs::write(dir.join("attack-paths.json"), g.json())?;
        std::fs::write(dir.join("attack-paths.mmd"), g.mermaid())?;
        println!("\nwrote {} and {}", dir.join("attack-paths.json").display(), dir.join("attack-paths.mmd").display());
    }
    Ok(())
}

async fn handle_graph(base: &std::path::Path, run: &str, internal: Option<&str>, push: bool, top: usize, neo4j: Option<&str>) -> anyhow::Result<()> {
    use harness::graph_memory as gm;
    let dir = resolve_run(base, run)?;
    let findings = load_findings(&dir)?;
    let target = std::fs::read_to_string(dir.join("meta.json"))
        .ok()
        .and_then(|t| serde_json::from_str::<serde_json::Value>(&t).ok())
        .and_then(|v| v.get("target").and_then(|x| x.as_str()).map(String::from))
        .unwrap_or_else(|| run.to_string());
    let run_id = dir.file_name().and_then(|s| s.to_str()).unwrap_or("run").to_string();
    let ipath = internal.map(std::path::PathBuf::from).unwrap_or_else(|| dir.join("internal-graph.json"));
    let ig: Option<harness::internal::InternalGraph> = std::fs::read_to_string(&ipath).ok().and_then(|t| serde_json::from_str(&t).ok());
    if internal.is_some() && ig.is_none() {
        anyhow::bail!("{} is not a readable internal graph", ipath.display());
    }
    let mut b = gm::build(&target, &run_id, &findings, ig.as_ref(), None);
    let neo = gm::Neo4j::resolve(neo4j).filter(|_| {
        push || neo4j.is_some() || std::env::var("NEO4J_URI").is_ok() || harness::neo4j_managed::auto_connection().is_some()
    });
    if let Some(n) = &neo {
        let mut pushed = b.clone();
        let local = gm::chains(&pushed, 8, 50);
        gm::record_paths(&mut pushed, &local, &run_id);
        match n.push(&pushed, &run_id).await {
            Ok((nn, ne)) => println!("  neo4j: merged {nn} node(s), {ne} relationship(s) → {}", n.label()),
            Err(e) => println!("  neo4j: push failed ({e}) — continuing offline"),
        }
        match n.fetch_paths(&b.target_id, 500).await {
            Ok(remote) => {
                let before = b.edges.len();
                b.absorb(remote);
                println!("  neo4j: read back accumulated paths (+{} relationship(s))", b.edges.len().saturating_sub(before));
            }
            Err(e) => println!("  neo4j: read failed ({e})"),
        }
    }
    let cs = gm::chains(&b, 8, 50);
    let moves = gm::next_moves(&b, &cs, 12);
    gm::record_paths(&mut b, &cs, &run_id);
    let out = dir.join("graph");
    std::fs::create_dir_all(&out)?;
    std::fs::write(out.join("attack-chains.md"), gm::chains_markdown(&target, &cs, &moves))?;
    std::fs::write(out.join("chains.json"), gm::chains_json(&cs, &moves))?;
    let td = gm::todo(&b, &cs);
    std::fs::write(out.join("todo.md"), gm::todo_markdown(&target, &td))?;
    std::fs::write(out.join("todo.json"), gm::todo_json(&td))?;
    std::fs::write(out.join("graph.cypher"), gm::export_cypher(&b, &run_id))?;
    std::fs::write(out.join("graph.json"), gm::export_json(&b))?;
    let confirmed = cs.iter().filter(|c| c.status == gm::Status::Confirmed).count();
    println!(
        "  graph: {} node(s), {} relationship(s) · {} chain(s), {} confirmed{}",
        b.nodes.len(),
        b.edges.len(),
        cs.len(),
        confirmed,
        if ig.is_some() { " · internal network merged" } else { "" }
    );
    for (i, c) in cs.iter().take(top).enumerate() {
        println!(
            "  {}. [{}] {} — chain {}{} · conf {:.2}",
            i + 1,
            c.status.as_str(),
            c.title,
            c.chain_severity,
            c.potential_severity.as_deref().map(|p| format!(" (→{p} if validated)")).unwrap_or_default(),
            c.confidence
        );
    }
    if !moves.is_empty() {
        println!("  next moves:");
        for m in moves.iter().take(top) {
            println!("   - {m}");
        }
    }
    println!("  → {}/attack-chains.md · graph.cypher · graph.json", out.display());
    Ok(())
}

fn handle_sarif(base: &std::path::Path, run: &str, out: Option<&str>) -> anyhow::Result<()> {
    let dir = resolve_run(base, run)?;
    let findings = load_findings(&dir)?;
    let target = std::fs::read_to_string(dir.join("meta.json"))
        .ok()
        .and_then(|t| serde_json::from_str::<serde_json::Value>(&t).ok())
        .and_then(|v| v.get("target").and_then(|x| x.as_str()).map(String::from))
        .unwrap_or_else(|| run.to_string());
    let doc = harness::sarif::to_string(&target, &harness::redact::for_people(&findings));
    let dest = out.map(std::path::PathBuf::from).unwrap_or_else(|| dir.join("report.sarif"));
    std::fs::write(&dest, doc)?;
    println!("  {} finding(s) -> SARIF 2.1.0 at {}", findings.len(), dest.display());
    Ok(())
}

async fn handle_logs(base: &std::path::Path, cmd: LogsCmd) -> anyhow::Result<()> {
    let runs = base.join("runs");
    match cmd {
        LogsCmd::Ping => {
            let cfg = harness::logship::Config::from_env(None)
                .ok_or_else(|| anyhow::anyhow!("OPENSEARCH_URL is not set (see docker-compose.opensearch.yml)"))?;
            let body = harness::logship::ping(&cfg).await?;
            let version = serde_json::from_str::<serde_json::Value>(&body)
                .ok()
                .and_then(|v| v.get("version").and_then(|x| x.get("number")).and_then(|x| x.as_str()).map(String::from));
            match version {
                Some(v) => println!("  \x1b[32mOpenSearch reachable\x1b[0m {} (v{v})", cfg.url),
                None => println!("  \x1b[32mOpenSearch reachable\x1b[0m {}", cfg.url),
            }
        }
        LogsCmd::Push { run, project } => {
            let cfg = harness::logship::Config::from_env(project.as_deref())
                .ok_or_else(|| anyhow::anyhow!("OPENSEARCH_URL is not set (see docker-compose.opensearch.yml)"))?;
            let dir = harness::logship::resolve_run(&runs, &run)
                .ok_or_else(|| anyhow::anyhow!("no such run: {run}"))?;
            let (report, total) = harness::logship::push_run(&cfg, &dir).await?;
            let index = cfg.index_for(&harness::logship::today());
            println!(
                "  \x1b[32mshipped\x1b[0m {}/{} event(s) → {} ({index})",
                report.indexed, total, cfg.url
            );
            if report.failed > 0 {
                eprintln!("  \x1b[33m⚠ {} document(s) rejected by OpenSearch\x1b[0m", report.failed);
            }
            if report.indexed == 0 && report.failed > 0 {
                anyhow::bail!("OpenSearch rejected every document");
            }
        }
        LogsCmd::Preview { run, project, limit } => {
            let dir = harness::logship::resolve_run(&runs, &run)
                .ok_or_else(|| anyhow::anyhow!("no such run: {run}"))?;
            let label = project
                .or_else(|| std::env::var("NS_LOG_PROJECT").ok())
                .unwrap_or_else(|| "default".to_string());
            let events = harness::logship::collect_run(&dir, &label);
            println!("{} event(s) for project '{label}'", events.len());
            for e in events.iter().take(limit) {
                println!("{}", serde_json::to_string(e)?);
            }
        }
    }
    Ok(())
}

fn handle_audit(base: &std::path::Path, run: &str, anchor: bool) -> anyhow::Result<()> {
    let dir = resolve_run(base, run)?;
    let log = harness::audit::AuditLog::open(dir.join("audit.jsonl"));
    if anchor {
        // A provenance key verifies anchor signatures too; without it we still
        // catch truncation and rebuilds by hash, and say the sigs are unchecked.
        let key = std::env::var("NEUROSPLOIT_PROVENANCE_KEY").ok().filter(|k| !k.trim().is_empty()).map(|k| k.into_bytes());
        match log.verify_anchored(key.as_deref()) {
            Ok(rep) => {
                println!("  \x1b[1;32m✓ audit chain intact\x1b[0m — {} record(s)", rep.records);
                println!("  \x1b[1;32m✓ {} anchor(s) consistent\x1b[0m{}", rep.anchors, if rep.signed { " (signatures verified)" } else { " (signatures NOT checked — set NEUROSPLOIT_PROVENANCE_KEY)" });
            }
            Err(e) => {
                println!("  \x1b[1;31m✗ {e}\x1b[0m");
                anyhow::bail!("audit verification failed");
            }
        }
    } else {
        match log.verify() {
            Ok(n) => println!("  \x1b[1;32m✓ audit chain intact\x1b[0m — {n} record(s). (Add --anchor to check truncation/rebuild.)"),
            Err(e) => { println!("  \x1b[1;31m✗ {e}\x1b[0m"); anyhow::bail!("audit verification failed"); }
        }
    }
    Ok(())
}

fn handle_compliance(base: &std::path::Path, run: &str, frameworks: &[String], include_leads: bool) -> anyhow::Result<()> {
    use harness::compliance::{map_findings, Framework};
    let dir = resolve_run(base, run)?;
    let findings = load_findings(&dir)?;
    let wanted: Vec<Framework> = if frameworks.is_empty() {
        Framework::all().to_vec()
    } else {
        frameworks.iter().flat_map(|v| v.split([',', ';'])).filter_map(|f| Framework::parse(f.trim())).collect()
    };
    if wanted.is_empty() {
        anyhow::bail!("no recognised framework — use pci-dss, hipaa or soc2");
    }
    for fw in wanted {
        let report = map_findings(&findings, fw, !include_leads);
        let md = report.to_markdown();
        let out = dir.join(format!("compliance-{}.md", fw.as_str()));
        std::fs::write(&out, &md)?;
        println!("\n{}", md);
        println!("  \x1b[2msaved → {}\x1b[0m", out.display());
    }
    Ok(())
}

fn handle_ingest(
    ips: Option<&str>,
    swagger: Option<&str>,
    ovpn: Option<&str>,
    roe: Option<&str>,
    topology: Option<&str>,
    out: Option<&str>,
) -> anyhow::Result<()> {
    let brief = harness::ingest::from_files(
        ips.map(std::path::Path::new),
        swagger.map(std::path::Path::new),
        ovpn.map(std::path::Path::new),
        roe.map(std::path::Path::new),
        topology.map(std::path::Path::new),
    )?;
    let out_dir = out.map(std::path::PathBuf::from).unwrap_or_else(|| std::path::PathBuf::from(".neurosploit/ingest"));
    let (brief_path, scope_path) = harness::ingest::write(&brief, &out_dir)?;
    println!("{}", brief.summary());
    for t in brief.targets().iter().take(25) {
        println!("  target  : {t}");
    }
    for e in brief.endpoints.iter().take(25) {
        println!("  endpoint: {e}");
    }
    println!("\n  brief → {}", brief_path.display());
    println!("  scope → {}", scope_path.display());
    if let Some(first) = brief.targets().first() {
        let mut cmd = format!("neurosploit run '{first}' --scope-file '{}'", scope_path.display());
        if let Some(t) = &brief.transport {
            cmd.push_str(&format!(" --transport '{t}'"));
        }
        println!("\n  next: {cmd}");
    }
    Ok(())
}

async fn handle_improve(
    base: &std::path::Path,
    run: &str,
    model: Option<&str>,
    dry_run: bool,
    create: bool,
    repo: Option<&str>,
) -> anyhow::Result<()> {
    let dir = resolve_run(base, run)?;
    let signals = harness::improve::collect(&dir);
    let user = harness::improve::prompt(&dir, &signals);
    if dry_run {
        println!("{user}");
        return Ok(());
    }
    let model = model
        .map(str::to_string)
        .or_else(|| std::env::var("NEUROSPLOIT_IMPROVE_MODEL").ok().filter(|s| !s.trim().is_empty()))
        .unwrap_or_else(|| "deepseek:deepseek-chat".to_string());
    let pool = ModelPool::new(vec![ModelRef::parse(&model)], 1);
    println!("  reviewing {} signal(s) with {model}…", signals.len());
    let (_m, text) = pool.complete(harness::improve::SYSTEM, &user).await
        .map_err(|e| anyhow::anyhow!("improvement model failed: {e}"))?;
    let run_id = dir.file_name().and_then(|s| s.to_str()).unwrap_or("run").to_string();
    let path = harness::improve::save(&dir, &run_id, &text)?;
    println!("\n{text}\n\n  \x1b[2mwritten → {}\x1b[0m", path.display());
    if create {
        let repo = repo.ok_or_else(|| anyhow::anyhow!("--create needs --repo owner/repo"))?;
        let title = text
            .lines()
            .find(|l| l.trim_start().starts_with("# "))
            .map(|l| l.trim_start_matches('#').trim().to_string())
            .unwrap_or_else(|| format!("Improve run {run_id}"));
        let out = tokio::process::Command::new("gh")
            .args(["issue", "create", "--repo", repo, "--title", &title, "--body-file"])
            .arg(&path)
            .output()
            .await
            .map_err(|e| anyhow::anyhow!("could not run gh: {e}"))?;
        if !out.status.success() {
            anyhow::bail!("gh issue create failed: {}", String::from_utf8_lossy(&out.stderr));
        }
        println!("  \x1b[32missue created\x1b[0m {}", String::from_utf8_lossy(&out.stdout).trim());
    }
    Ok(())
}

fn handle_repro(base: &std::path::Path, run: &str, only: Option<&str>, reveal: bool) -> anyhow::Result<()> {
    let dir = resolve_run(base, run)?;
    let findings = load_findings(&dir)?;
    let store = harness::repro::SecretStore::load(&dir);
    let md = harness::repro::markdown(&dir, &findings, &store, reveal, only);
    let out = dir.join("reproduction.md");
    std::fs::write(&out, &md)?;
    print!("{md}");
    println!("\n  \x1b[2mwritten → {}\x1b[0m", out.display());
    if store.is_empty() {
        eprintln!("  \x1b[33m⚠ no vault entries found — REVEALSECRET tokens stay unresolved\x1b[0m");
    } else if !reveal {
        println!("  \x1b[2m{} secret(s) in the vault; pass --reveal to print them\x1b[0m", store.len());
    }
    Ok(())
}

async fn handle_poc(base: &std::path::Path, run: &str, repeats: usize, apply: bool, only: Option<String>, json: bool) -> anyhow::Result<()> {
    let dir = resolve_run(base, run)?;
    let mut findings = load_findings(&dir)?;
    // `--only <id>`: re-test a single finding (the web console's per-finding
    // Re-test). The scope is still derived from every finding, so the one we
    // replay stays inside the same authorized hosts.
    if let Some(id) = &only {
        if !findings.iter().any(|f| &f.id == id) {
            anyhow::bail!("no finding with id `{id}` in {}", dir.display());
        }
    }
    // Scope the replay to the hosts the findings are on — a re-validation run
    // must not reach past where the engagement was authorized.
    let target = findings.iter().map(|f| harness::scope::host_of(&f.endpoint)).find(|h| !h.is_empty()).unwrap_or_default();
    let policy = harness::scope::ScopePolicy::for_target(&format!("https://{target}"));
    let validator = harness::poc::PocValidator::new(policy).with_repeats(repeats);
    let subset: Vec<harness::types::Finding> = match &only {
        Some(id) => findings.iter().filter(|f| &f.id == id).cloned().collect(),
        None => findings.clone(),
    };
    let results = validator.validate_all(&subset).await;
    if json {
        // Machine-readable for the web console; it persists the history itself.
        println!("{}", serde_json::to_string(&results)?);
        if apply {
            let by_id: std::collections::HashMap<&str, &harness::poc::PocResult> = results.iter().map(|r| (r.finding_id.as_str(), r)).collect();
            for f in findings.iter_mut() {
                if let Some(r) = by_id.get(f.id.as_str()) { harness::poc::apply(f, r); }
            }
            std::fs::write(dir.join("findings.json"), serde_json::to_string_pretty(&findings)?)?;
        }
        return Ok(());
    }
    println!("  re-validating {} finding(s)…", subset.len());
    for r in &results {
        let color = match r.reproduction {
            harness::poc::Reproduction::Reproduced => "1;32",
            harness::poc::Reproduction::Gone => "1;31",
            harness::poc::Reproduction::Changed => "1;33",
            harness::poc::Reproduction::Unverifiable => "2",
        };
        println!("  \x1b[{color}m{:<13}\x1b[0m {}", r.reproduction.as_str(), r.detail);
    }
    println!("\n  {}", harness::poc::summary(&results));
    if apply {
        let by_id: std::collections::HashMap<&str, &harness::poc::PocResult> = results.iter().map(|r| (r.finding_id.as_str(), r)).collect();
        for f in findings.iter_mut() {
            if let Some(r) = by_id.get(f.id.as_str()) {
                harness::poc::apply(f, r);
            }
        }
        std::fs::write(dir.join("findings.json"), serde_json::to_string_pretty(&findings)?)?;
        println!("  \x1b[2mwrote demotions back to findings.json — run `neurosploit rebuild {run}` to refresh the report\x1b[0m");
    }
    Ok(())
}

async fn handle_neo4j(base: &std::path::Path, cmd: Neo4jCmd) -> anyhow::Result<()> {
    use harness::neo4j_managed as nm;
    match cmd {
        Neo4jCmd::Up { image, no_auto } => {
            println!("  starting Neo4j (this can take a minute on first boot)…");
            let c = nm::up(image.as_deref(), !no_auto).await.map_err(|e| anyhow::anyhow!(e))?;
            println!("  \x1b[1;32m✓\x1b[0m neo4j ready");
            println!("    browser : {}", c.http_uri());
            println!("    bolt    : {}", c.bolt_uri());
            println!("    user    : {}   (password saved to {}, mode 0600)", c.user,
                nm::config_path().map(|p| p.display().to_string()).unwrap_or_default());
            println!("    runs use it {}", if c.auto { "automatically" } else { "only with --neo4j (auto disabled)" });
        }
        Neo4jCmd::Down { purge } => {
            nm::down(purge).await.map_err(|e| anyhow::anyhow!(e))?;
            println!("  neo4j stopped{}", if purge { " and data purged" } else { " (data volume kept)" });
        }
        Neo4jCmd::Status { json } => {
            let s = nm::status().await;
            if json {
                println!("{}", serde_json::to_string(&s)?);
            } else {
                println!("  state   : {:?}{}", s.state, if s.ready { " (ready)" } else { "" });
                if let Some(r) = &s.runtime { println!("  runtime : {r}"); }
                if let Some(u) = &s.browser { println!("  browser : {u}"); }
                println!("  auto-use: {}", s.auto);
            }
        }
        Neo4jCmd::Info { show_password } => {
            let c = nm::load().ok_or_else(|| anyhow::anyhow!("no managed neo4j configured — run `neurosploit neo4j up`"))?;
            println!("  http: {}\n  bolt: {}\n  user: {}\n  db  : {}\n  pass: {}", c.http_uri(), c.bolt_uri(), c.user, c.database,
                if show_password { c.password.clone() } else { "(hidden; use --show-password)".into() });
        }
        Neo4jCmd::Sync { run } => {
            let n = harness::graph_memory::Neo4j::resolve(None)
                .ok_or_else(|| anyhow::anyhow!("no neo4j configured — run `neurosploit neo4j up` or set NEO4J_URI"))?;
            let dir = resolve_run(base, &run)?;
            let target = std::fs::read_to_string(dir.join("meta.json")).ok()
                .and_then(|t| serde_json::from_str::<serde_json::Value>(&t).ok())
                .and_then(|v| v.get("target").and_then(|x| x.as_str()).map(String::from))
                .unwrap_or_else(|| run.clone());
            let rid = dir.file_name().and_then(|s| s.to_str()).unwrap_or("run").to_string();
            let dg = harness::exploration_graph::DualGraph::load(&dir.join("graphs"))
                .map_err(|e| anyhow::anyhow!("no exploration graph in {} ({e})", dir.join("graphs").display()))?;
            let leads = harness::neo4j_exploration::sync(&n, &dg, &target, &rid).await?;
            println!("  neo4j: synced {} asset(s), {} exploration node(s) → {}", dg.assets.nodes.len(), dg.exploration.nodes.len(), n.label());
            if leads.is_empty() { println!("  no chain leads yet"); }
            for l in &leads { println!("  lead: {l}"); }
        }
    }
    Ok(())
}

async fn handle_sandbox(cmd: SandboxCmd) -> anyhow::Result<()> {
    use harness::sandbox::{Sandbox, SandboxConfig};
    let mk = |image: Option<String>, mount: Option<String>| -> anyhow::Result<Sandbox> {
        let mut sc = SandboxConfig::default();
        if let Some(i) = image { sc = sc.with_image(&i); }
        if let Some(m) = mount { sc = sc.mounting(&m); }
        Sandbox::new(sc).map_err(|e| anyhow::anyhow!(e))
    };
    match cmd {
        SandboxCmd::Up { image, mount } => {
            let sb = mk(image, mount)?;
            println!("  {} runtime", sb.runtime().bin());
            match sb.ensure().await {
                Ok(msg) => println!("  \x1b[1;32m✓\x1b[0m {msg}"),
                Err(e) => anyhow::bail!(e),
            }
        }
        SandboxCmd::Exec { command, image } => {
            let sb = mk(image, None)?;
            let line = command.join(" ");
            if line.trim().is_empty() { anyhow::bail!("nothing to run"); }
            let r = sb.exec(&line).await.map_err(|e| anyhow::anyhow!(e))?;
            print!("{}", r.stdout);
            eprint!("{}", r.stderr);
            if r.timed_out { anyhow::bail!("command timed out"); }
            std::process::exit(r.code);
        }
        SandboxCmd::Install { packages } => {
            if packages.is_empty() { anyhow::bail!("name at least one package"); }
            let sb = mk(None, None)?;
            let refs: Vec<&str> = packages.iter().map(|s| s.as_str()).collect();
            println!("  installing {} in the sandbox…", refs.join(", "));
            let r = sb.install(&refs).await.map_err(|e| anyhow::anyhow!(e))?;
            if r.ok() { println!("  \x1b[1;32m✓ installed\x1b[0m"); } else { eprintln!("{}", r.stderr); anyhow::bail!("install failed"); }
        }
        SandboxCmd::Down => {
            let sb = mk(None, None)?;
            sb.teardown().await;
            println!("  container removed");
        }
    }
    Ok(())
}

fn handle_provenance(cmd: ProvCmd) -> anyhow::Result<()> {
    use harness::provenance::{Manifest, Provenance, SIGIL};
    match cmd {
        ProvCmd::Show => {
            let p = Provenance::process();
            println!("  \x1b[1mbuild\x1b[0m      {}", p.build);
            println!("  \x1b[1mversion\x1b[0m    {}", p.version);
            println!("  \x1b[1mcustomer\x1b[0m   {}", p.customer.clone().unwrap_or_else(|| "(none — set NEUROSPLOIT_CUSTOMER_ID for a per-customer build)".into()));
            println!("  \x1b[1mtag\x1b[0m        {}", p.tag());
            println!("  \x1b[1msample\x1b[0m     {}", p.marker("xss"));
            println!("  \x1b[2msigil {SIGIL} — grep for it to find every trace at once\x1b[0m");
            println!("  \x1b[2msigning:   {}\x1b[0m", if provenance_key().is_some() { "NEUROSPLOIT_PROVENANCE_KEY set — manifests are signed" } else { "no key — manifests name the build but cannot prove it" });
        }
        ProvCmd::Scan { path } => {
            let text = std::fs::read_to_string(&path)
                .map_err(|e| anyhow::anyhow!("cannot read {path}: {e}"))?;
            let marks = Provenance::extract(&text);
            if marks.is_empty() {
                println!("  no NeuroSploit markers in {path}");
                return Ok(());
            }
            println!("  {} marker(s) in {path}:", marks.len());
            for m in &marks {
                println!("    {m}");
            }
            // A marker carrying this build's fingerprint came from this binary;
            // one that does not still came from NeuroSploit, just elsewhere.
            let bld = Provenance::process().build;
            let mine = marks.iter().filter(|m| m.contains(&bld[..6.min(bld.len())])).count();
            println!("  \x1b[2m{mine} of them minted by this build ({bld}), the rest by another\x1b[0m");
        }
        ProvCmd::Verify { dir } => {
            let dir = std::path::Path::new(&dir);
            let manifest: Manifest = serde_json::from_str(
                &std::fs::read_to_string(dir.join("provenance.json"))
                    .map_err(|e| anyhow::anyhow!("no provenance.json in {}: {e}", dir.display()))?,
            )?;
            let findings: Vec<harness::types::Finding> = serde_json::from_str(
                &std::fs::read_to_string(dir.join("findings.json"))
                    .map_err(|e| anyhow::anyhow!("no findings.json in {}: {e}", dir.display()))?,
            )?;
            println!("  engine   {} {} · build {}", manifest.engine, manifest.version, manifest.build);
            println!("  run      {} · {} finding(s) claimed", manifest.run, manifest.findings);
            match provenance_key() {
                Some(k) => match manifest.verify(&k, &findings) {
                    Ok(()) => println!("  \x1b[1;32m✓ signature valid and findings match the manifest\x1b[0m"),
                    Err(e) => {
                        println!("  \x1b[1;31m✗ {e}\x1b[0m");
                        anyhow::bail!("provenance verification failed");
                    }
                },
                None => {
                    // Without the key the structure can still be checked, which
                    // catches an edited finding set even though it cannot catch
                    // a forged manifest. Say which of the two this is.
                    let actual = harness::provenance::structural_signature(&findings);
                    if actual == manifest.structure {
                        println!("  \x1b[33m~ findings match the manifest's structure, but no NEUROSPLOIT_PROVENANCE_KEY is set — the manifest itself is unverified\x1b[0m");
                    } else {
                        println!("  \x1b[1;31m✗ findings do not match the manifest: {actual} vs {}\x1b[0m", manifest.structure);
                        anyhow::bail!("provenance verification failed");
                    }
                }
            }
        }
    }
    Ok(())
}

fn handle_capability(cmd: CapCmd) -> anyhow::Result<()> {
    use harness::capability::{key_from_env, Capability};
    use harness::policy::{ActionKind, Environment};

    let key = key_from_env().ok_or_else(|| {
        anyhow::anyhow!("no signing key — set NEUROSPLOIT_CAPABILITY_KEY or NEUROSPLOIT_CAPABILITY_KEY_FILE")
    })?;
    match cmd {
        CapCmd::Issue { scope, exclude, issuer, subject, hours, max_action, max_risk, environment, reference } => {
            let env = Environment::parse(&environment)
                .ok_or_else(|| anyhow::anyhow!("unknown environment '{environment}'"))?;
            let action = match max_action.trim().to_lowercase().replace('_', "-").as_str() {
                "read" => ActionKind::Read,
                "enumerate" => ActionKind::Enumerate,
                "authenticate" => ActionKind::Authenticate,
                "probe-exploit" | "exploit" => ActionKind::ProbeExploit,
                "write" => ActionKind::Write,
                "disruptive" => ActionKind::Disruptive,
                other => anyhow::bail!("unknown action '{other}'"),
            };
            let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
            let cap = Capability {
                id: format!("cap-{now:x}"),
                issuer,
                subject,
                scope,
                exclude,
                environment: env,
                max_action: action,
                max_risk,
                expires_at: now + hours * 3600,
                not_before: 0,
                reference,
            };
            println!("{}", cap.issue(&key));
            eprintln!("  \x1b[2m{}\x1b[0m", cap.summary());
        }
        CapCmd::Verify { token } => match Capability::verify(&token, &key) {
            Ok(c) => {
                println!("  \x1b[32m🔏 verified\x1b[0m — {}", c.summary());
                println!("{}", serde_json::to_string_pretty(&c).unwrap_or_default());
            }
            Err(e) => anyhow::bail!("{e}"),
        },
    }
    Ok(())
}

/// Translate the budget flags into a configuration.
///
/// Omitting them all leaves `Budget::default()`, which is unlimited — the run
/// behaves exactly as it did before any of this existed. A budget is something
/// an operator opts into, never a silent cap on a run they asked for in full.
fn apply_budget(
    cfg: &mut RunConfig,
    mode: Option<&str>,
    token_limit: Option<u64>,
    deep_test_limit: Option<usize>,
    coverage_first: bool,
    depth_first: bool,
    sample_per_route: usize,
) -> anyhow::Result<()> {
    use harness::budget::{Budget, Mode, Order};
    if mode.is_none() && token_limit.is_none() && deep_test_limit.is_none() && !coverage_first && !depth_first {
        cfg.budget.sample_per_route = sample_per_route.max(1);
        return Ok(());
    }
    let m = match mode {
        Some(s) => Mode::parse(s).ok_or_else(|| anyhow::anyhow!("unknown budget '{s}' — use eco, balanced, aggressive or unlimited"))?,
        // A token ceiling with no strategy still needs one to spend under.
        None => Mode::Balanced,
    };
    let mut b = Budget::with_mode(m);
    if let Some(t) = token_limit {
        b.token_limit = t;
    }
    if let Some(d) = deep_test_limit {
        b.max_deep_tests = d;
    }
    if coverage_first && depth_first {
        anyhow::bail!("--coverage-first and --depth-first are opposites; pick one");
    }
    b.order = if depth_first { Order::DepthFirst } else { Order::CoverageFirst };
    b.sample_per_route = sample_per_route.max(1);
    println!("  \x1b[2mbudget: {}\x1b[0m", b.summary());
    cfg.budget = b;
    Ok(())
}

/// `--quick`: a single economy preset for a short, low-cost test. Applied LAST,
/// so it deliberately wins over the per-knob flags — one switch the operator
/// reaches for when they just want a fast, cheap pass instead of a full
/// engagement: one voter, one chaining round, light recon, a hard cap on
/// breadth, under the `eco` budget (deep reasoning only on the strongest
/// signals). The single biggest token saver here is dropping voting from 2-3
/// models to one.
fn apply_quick(cfg: &mut RunConfig) {
    use harness::budget::{Budget, Mode};
    cfg.vote_n = 1;
    cfg.chain_depth = 1;
    cfg.recon_intensity = 1;
    cfg.max_agents = 6;
    cfg.budget = Budget::with_mode(Mode::Eco);
    println!("  \x1b[2mquick: economy preset — 1 voter, 1 chain round, light recon, ≤6 agents, eco budget\x1b[0m");
}

/// Validate and attach an imported API collection (Postman/OpenAPI/HAR) so a
/// bad file or format fails on the command line, not mid-run, and the operator
/// sees how many endpoints were seeded.
fn apply_collection(cfg: &mut RunConfig, path: Option<&str>) -> anyhow::Result<()> {
    let Some(path) = path.filter(|p| !p.trim().is_empty()) else { return Ok(()) };
    let eps = harness::collection::parse_path(path)
        .map_err(|e| anyhow::anyhow!("--collection {path}: {e}"))?;
    let kind = if std::path::Path::new(path).is_dir() { "directory" } else { "file" };
    println!("  \x1b[2mcollection: imported {} endpoint(s) from {kind} {} — tested as known surface\x1b[0m", eps.len(), path);
    cfg.api_collection = Some(path.to_string());
    Ok(())
}

/// Egress route, out-of-band channel and inbound SMS.
///
/// The transport spec is parsed here rather than at run time so a typo fails
/// on the command line instead of three minutes into an engagement.
fn apply_network(cfg: &mut RunConfig, cli: &Cli) -> anyhow::Result<()> {
    let (transport, oob_domain, oob_http, oob_dns, sms) = (
        cli.transport.clone(),
        cli.oob_domain.clone(),
        cli.oob_http.clone(),
        cli.oob_dns.clone(),
        cli.sms.clone(),
    );
    if let Some(spec) = transport {
        let egress = harness::transport::Egress::parse(&spec).map_err(|e| anyhow::anyhow!(e))?;
        println!("  \x1b[2megress: {}\x1b[0m", egress.label());
        cfg.transport = Some(spec);
    }
    if let Some(pivot) = &cli.pivot_proxy {
        let mode = pivot.to_lowercase();
        if mode != "off" {
            println!("  \x1b[2mpivot-proxy: {}\x1b[0m", if mode == "auto" { "auto-detect" } else { pivot });
            cfg.pivot_proxy = Some(pivot.clone());
        }
    }
    if let Some(d) = oob_domain {
        if !d.contains('.') {
            anyhow::bail!("--oob-domain needs a real domain whose wildcard points at this host");
        }
        println!("  \x1b[2mout-of-band: *.{d}\x1b[0m");
        cfg.oob_domain = Some(d);
    }
    for (val, label) in [(&oob_http, "--oob-http"), (&oob_dns, "--oob-dns")] {
        if let Some(v) = val {
            v.parse::<std::net::SocketAddr>()
                .map_err(|_| anyhow::anyhow!("{label} must be host:port, got `{v}`"))?;
        }
    }
    cfg.oob_http = oob_http;
    cfg.oob_dns = oob_dns;
    cfg.sms = sms;
    Ok(())
}

/// Split comma/semicolon-joined framework names into a flat, lowercased list.
fn revalidate_split(vals: &[String]) -> Vec<String> {
    vals.iter()
        .flat_map(|v| v.split([',', ';']))
        .map(|s| s.trim().to_lowercase())
        .filter(|s| !s.is_empty())
        .collect()
}

fn parse_only(vals: &[String]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for v in vals {
        for part in v.split([',', ';']) {
            let name = part.trim();
            if !name.is_empty() && !out.iter().any(|x| x == name) {
                out.push(name.to_string());
            }
        }
    }
    out
}

fn sanitize(s: &str) -> String {
    let s = s.replace("https://", "").replace("http://", "");
    let mut o: String = s.chars().map(|c| if c.is_alphanumeric() { c } else { '_' }).collect();
    o.truncate(40);
    let o = o.trim_matches('_').to_string();
    if o.is_empty() { "target".into() } else { o }
}

fn now_ts() -> u64 {
    use std::time::{SystemTime, UNIX_EPOCH};
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

/// Resolve a source argument (white-box `path` / grey-box `--repo`) to a local
/// directory. A git URL (`https://…`, `git@…`, `ssh://…`, `*.git`) or a GitHub
/// `owner/repo` shorthand is **cloned** (shallow) into `<base>/repos/<name>` and
/// that path is returned; an existing local path is returned unchanged.
pub(crate) fn resolve_source(base: &Path, arg: &str) -> anyhow::Result<String> {
    let is_url = arg.starts_with("http://") || arg.starts_with("https://")
        || arg.starts_with("git@") || arg.starts_with("ssh://") || arg.ends_with(".git");
    // `owner/repo` GitHub shorthand: no scheme, exactly one slash, not a real path.
    let is_shorthand = !is_url
        && !Path::new(arg).exists()
        && arg.matches('/').count() == 1
        && !arg.starts_with('.') && !arg.starts_with('/') && !arg.starts_with('~')
        && arg.chars().all(|c| c.is_ascii_alphanumeric() || "._-/".contains(c));
    if !is_url && !is_shorthand {
        return Ok(arg.to_string()); // already a local path
    }

    let url = if is_shorthand { format!("https://github.com/{arg}") } else { arg.to_string() };
    let name = sanitize(url.trim_end_matches('/').trim_end_matches(".git").rsplit('/').next().unwrap_or("repo"));
    let repos_dir = base.join("repos");
    std::fs::create_dir_all(&repos_dir).ok();
    let dest = repos_dir.join(&name);

    if dest.join(".git").is_dir() {
        println!("  [*] repo cache hit → {} (delete it to re-clone)", dest.display());
        return Ok(dest.display().to_string());
    }
    // If a GitHub/GitLab integration is enabled, inject its token so PRIVATE
    // repos clone without an interactive prompt (token never printed).
    let ig = harness::integrations::Integrations::load(&repl::proj_dir());
    let clone_url = ig.authed_clone_url(&url);
    let private = clone_url != url;
    println!("  [*] cloning {url}{} → {}", if private { " (private, via token)" } else { "" }, dest.display());
    let status = std::process::Command::new("git")
        .args(["clone", "--depth", "1", &clone_url, &dest.display().to_string()])
        .status()
        .map_err(|e| anyhow::anyhow!("could not start `git clone` (is git installed?): {e}"))?;
    if !status.success() {
        std::fs::remove_dir_all(&dest).ok();
        anyhow::bail!("git clone failed for {url}");
    }
    Ok(dest.display().to_string())
}

/// Normalize a GitHub repo reference to `owner/name`.
fn normalize_repo(s: &str) -> String {
    s.trim()
        .trim_end_matches('/')
        .trim_end_matches(".git")
        .replace("https://github.com/", "")
        .replace("http://github.com/", "")
        .replace("git@github.com:", "")
}

/// Run a git command, returning Ok(()) on success.
fn run_git(args: &[&str]) -> anyhow::Result<()> {
    let status = std::process::Command::new("git").args(args).status()
        .map_err(|e| anyhow::anyhow!("could not run git (is it installed?): {e}"))?;
    if !status.success() { anyhow::bail!("git {:?} failed", args.first().unwrap_or(&"")); }
    Ok(())
}

/// Clone a repo and check out a Pull Request's HEAD (`refs/pull/N/head`).
fn clone_pr(base: &Path, ig: &harness::integrations::Integrations, owner_repo: &str, number: u64) -> anyhow::Result<String> {
    let dest = base.join("repos").join(sanitize(&format!("{owner_repo}-pr{number}")));
    std::fs::create_dir_all(base.join("repos")).ok();
    std::fs::remove_dir_all(&dest).ok(); // always fresh — PR code changes
    let url = ig.authed_clone_url(&format!("https://github.com/{owner_repo}"));
    let private = url.contains('@');
    println!("  [*] cloning {owner_repo}{} + PR #{number} head → {}", if private { " (private)" } else { "" }, dest.display());
    let d = dest.display().to_string();
    run_git(&["clone", "--depth", "1", &url, &d])?;
    run_git(&["-C", &d, "fetch", "--depth", "1", "origin", &format!("pull/{number}/head:pr-{number}")])?;
    run_git(&["-C", &d, "checkout", &format!("pr-{number}")])?;
    Ok(d)
}

/// After a run, optionally open Jira cards and/or comment on a GitHub PR.
/// Enforce the PR security gate. Sets a GitHub commit status (success/failure)
/// on the PR head and, when it trips, submits a REQUEST_CHANGES review so branch
/// protection blocks the merge. Best-effort on the API calls (a token may be
/// absent locally); returns whether the gate tripped so the caller can exit 2.
async fn gate_pr(
    ig: &harness::integrations::Integrations,
    owner_repo: &str,
    number: u64,
    out: &RunOutput,
    threshold: &str,
) -> bool {
    use harness::integrations as gi;
    let tripped = gi::gate_trips(&out.findings, threshold);
    if ig.github.enabled {
        let (state, desc) = if tripped {
            ("failure", format!("Confirmed finding ≥ {threshold} — merge blocked by NeuroSploit"))
        } else {
            ("success", "No confirmed finding at/above the gate threshold".to_string())
        };
        // Attach the status to the PR head SHA (looked up from the API).
        match ig.github_pr_head_sha(owner_repo, number).await {
            Ok(sha) => {
                if let Err(e) = ig.github_set_status(owner_repo, &sha, state, "neurosploit/security", &desc, None).await {
                    eprintln!("  github status: {e}");
                }
            }
            Err(e) => eprintln!("  github PR head lookup: {e}"),
        }
        if tripped {
            let body = format!("## ⛔ NeuroSploit security gate\n\nBlocking this PR: a **confirmed** finding is **{threshold}** or worse.\n\n{}", pr_comment_body(out));
            if let Err(e) = ig.github_pr_review(owner_repo, number, "REQUEST_CHANGES", &body).await {
                eprintln!("  github review: {e}");
            }
        }
    }
    tripped
}

async fn post_integrations(
    ig: &harness::integrations::Integrations,
    target: &str,
    out: &RunOutput,
    jira: bool,
    comment: bool,
    gh_pr: Option<(&str, u64)>,
) {
    if jira && ig.jira.enabled && !out.findings.is_empty() {
        let (keys, errs) = ig.jira_cards_for(target, &out.findings).await;
        if !keys.is_empty() { println!("  🪪 Jira cards opened: {}", keys.join(", ")); }
        for e in errs { eprintln!("  jira: {e}"); }
    }
    if comment && ig.github.enabled {
        if let Some((repo, number)) = gh_pr {
            match ig.github_comment(repo, number, &pr_comment_body(out)).await {
                Ok(()) => println!("  💬 commented results on {repo}#{number}"),
                Err(e) => eprintln!("  github comment: {e}"),
            }
        }
    }
}

/// Markdown summary of a run, for a PR comment.
fn pr_comment_body(out: &RunOutput) -> String {
    let mut by = std::collections::BTreeMap::new();
    for f in &out.findings { *by.entry(f.severity.as_str()).or_insert(0) += 1; }
    let chips: Vec<String> = by.iter().map(|(k, v)| format!("{k}: {v}")).collect();
    let mut s = format!(
        "### 🧠 NeuroSploit white-box review\n\n**{}** — {}\n\n",
        findings_summary(&out.findings),
        if chips.is_empty() { "none".into() } else { chips.join(" · ") }
    );
    if out.findings.is_empty() {
        s.push_str("_No vulnerabilities confirmed in the reviewed code._\n");
    } else {
        s.push_str("| Severity | Finding | CWE | Location |\n|---|---|---|---|\n");
        for f in &out.findings {
            s.push_str(&format!("| {} | {} | {} | {} |\n",
                f.severity, f.title.replace('|', "\\|"), f.cwe,
                f.endpoint.replace('|', "\\|")));
        }
        s.push_str("\n_Findings validated by multi-model voting. Authorized testing only._\n");
    }
    s
}

/// Blocking yes/no prompt (default yes). Used after a graceful Ctrl-C.
fn ask_yes_no(q: &str) -> bool {
    use std::io::Write;
    print!("  {q} ");
    std::io::stdout().flush().ok();
    let mut s = String::new();
    if std::io::stdin().read_line(&mut s).is_err() {
        return true;
    }
    !matches!(s.trim().to_lowercase().as_str(), "n" | "no")
}

// ── Activity-feed renderer ─────────────────────────────────────────────────
// Turns the harness's tagged progress stream into a categorized feed: tool/
// command/file events render as compact cards; everything else as a state line
// with an icon, so it's clear what the AI is doing (no "black box").
const RST: &str = "\x1b[0m";

fn render_line(raw: &str) {
    let mut line = raw.trim_end();
    // Optional "@agent " prefix tags which agent produced the event.
    let mut who = String::new();
    if let Some(stripped) = line.strip_prefix('@') {
        if let Some((label, rest)) = stripped.split_once(' ') {
            who = format!("\x1b[2m[{label}]\x1b[0m ");
            line = rest;
        }
    }
    let (tag, rest) = match line.split_once(": ") {
        Some((t, r)) if matches!(t, "exec" | "danger" | "read" | "edit" | "tool" | "net" | "ai" | "plan" | "tokens" | "notify" | "finding") => (t, r),
        _ => ("", line),
    };
    match tag {
        "notify" => println!("  \x1b[1;36m🔔 {}\x1b[0m", rest.trim()),
        "finding" => println!("  \x1b[1;33m✦ possible finding\x1b[0m {who}{}", rest.trim()),
        "exec" => card(&format!("{who}⌘ command"), rest, "\x1b[33m"),
        "danger" => card(&format!("{who}⚠ DANGEROUS command"), rest, "\x1b[1;31m"),
        "read" => state("📄", "reading", &format!("{who}{rest}"), "\x1b[34m"),
        "edit" => state("✏️", "editing", &format!("{who}{rest}"), "\x1b[35m"),
        "net" => card(&format!("{who}🌐 request"), rest, "\x1b[36m"),
        "tool" => state("🔧", "tool", &format!("{who}{rest}"), "\x1b[35m"),
        "tokens" => { track_tokens(rest); state("🪙", "tokens", &format!("{who}{rest}"), "\x1b[2;33m"); }
        "ai" => state("💬", "", &format!("{who}{rest}"), "\x1b[2m"),
        "plan" => state("🧭", "plan", &format!("{who}{rest}"), "\x1b[36m"),
        _ => render_untagged(line),
    }
}

/// One-line styled rendering of a stream event — used by the background REPL run
/// (via rustyline's external printer) where multi-line cards would fight the
/// prompt. Returns None for events that shouldn't clutter the background feed.
pub(crate) fn render_compact(raw: &str) -> Option<String> {
    let mut line = raw.trim_end();
    let mut who = String::new();
    if let Some(stripped) = line.strip_prefix('@') {
        if let Some((label, rest)) = stripped.split_once(' ') { who = format!("[{label}] "); line = rest; }
    }
    let (tag, rest) = line.split_once(": ").unwrap_or(("", line));
    if tag == "finding_json" { return None; } // captured for /results & /finding, not shown
    let s = match tag {
        "exec" | "danger" => format!("\x1b[33m  ⌘ {who}{}\x1b[0m", trunc1(rest, 110)),
        "net" => format!("\x1b[36m  🌐 {who}{}\x1b[0m", trunc1(rest, 110)),
        "read" => format!("\x1b[34m  📄 {who}{}\x1b[0m", rest),
        "tokens" => { track_tokens(rest); return None; } // counted, shown in /status
        // Candidate finding — color by severity (not all-yellow).
        "finding" => {
            let sev = rest.strip_prefix('[').and_then(|b| b.split_once(']')).map(|(s, _)| s).unwrap_or("");
            format!("  {}✦ {who}{}\x1b[0m", sev_color(sev), rest)
        }
        "notify" => format!("\x1b[1;36m  🔔 {}\x1b[0m", rest),
        "ai" => return None, // skip verbose model chatter in background feed
        _ => {
            let low = line.to_lowercase();
            // Recon / probe activity — SHOW it so a long recon (esp. via a
            // non-streaming CLI like codex) doesn't look frozen.
            if low.starts_with("probe:") { format!("\x1b[36m  🔎 {}\x1b[0m", trunc1(line, 130)) }
            else if low.contains("recon complete") { "\x1b[36m  🔍 recon complete\x1b[0m".into() }
            else if low.starts_with("recon") || low.starts_with("ai-recon") || low.contains("recon round") || low.contains("intensity") { format!("\x1b[36m  🔍 {}\x1b[0m", trunc1(line, 130)) }
            else if low.starts_with("skills audit") || low.starts_with("ai engagement") { format!("\x1b[36m  🤖 {}\x1b[0m", trunc1(line, 130)) }
            else if low.starts_with("loaded ") || low.starts_with("running ") { format!("\x1b[36m  🧭 {}\x1b[0m", trunc1(line, 130)) }
            else if low.contains("selected") && low.contains("agent") { format!("\x1b[36m  🧭 {}\x1b[0m", trunc1(line, 110)) }
            else if low.starts_with("vote") && low.contains("confirmed") { format!("\x1b[1;32m  ✓ {}\x1b[0m", trunc1(line, 110)) }
            else if low.starts_with("exploit") || low.starts_with("test ") || low.starts_with("ai ") || low.starts_with("skill ") || low.contains("launching agent") { format!("\x1b[35m  🧪 {}\x1b[0m", trunc1(line, 110)) }
            else if low.starts_with("vote") { format!("\x1b[2m  · {}\x1b[0m", trunc1(line, 110)) }
            else if low.contains("fail") || low.contains("error") { format!("\x1b[31m  ✗ {}\x1b[0m", trunc1(line, 110)) }
            else { return None; }
        }
    };
    Some(s)
}

/// ANSI color per severity — so confirmed/critical findings stand out instead of
/// everything being yellow.
fn sev_color(sev: &str) -> &'static str {
    match sev.trim() {
        "Critical" => "\x1b[1;31m",  // bold red
        "High"     => "\x1b[38;5;208m", // orange
        "Medium"   => "\x1b[33m",     // yellow
        "Low"      => "\x1b[36m",     // cyan
        _          => "\x1b[37m",     // info/grey
    }
}

fn trunc1(s: &str, n: usize) -> String {
    let one = s.replace('\n', " ");
    if one.chars().count() <= n { one } else { format!("{}…", one.chars().take(n).collect::<String>()) }
}

// Running token/cost total across the engagement (shown in the summary).
static TOK_IN: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
static TOK_OUT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
static COST_MILLI: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

fn track_tokens(rest: &str) {
    use std::sync::atomic::Ordering::Relaxed;
    // parse "in=N out=M cost=$X.XXXX"
    for part in rest.split_whitespace() {
        if let Some(v) = part.strip_prefix("in=") { TOK_IN.fetch_add(v.parse().unwrap_or(0), Relaxed); }
        else if let Some(v) = part.strip_prefix("out=") { TOK_OUT.fetch_add(v.parse().unwrap_or(0), Relaxed); }
        else if let Some(v) = part.strip_prefix("cost=$") {
            COST_MILLI.fetch_add((v.parse::<f64>().unwrap_or(0.0) * 1000.0) as u64, Relaxed);
        }
    }
}

/// Render and reset the running token/cost total (called at end of a run).
pub(crate) fn token_summary() -> String {
    use std::sync::atomic::Ordering::Relaxed;
    let i = TOK_IN.swap(0, Relaxed);
    let o = TOK_OUT.swap(0, Relaxed);
    let c = COST_MILLI.swap(0, Relaxed) as f64 / 1000.0;
    if i == 0 && o == 0 && c == 0.0 { return String::new(); }
    format!("🪙 tokens: in={i} out={o} · est. cost ${c:.4}")
}

fn render_untagged(l: &str) {
    let low = l.to_lowercase();
    if l.starts_with("===") {
        println!("\n\x1b[1;35m▌ {}\x1b[0m", l.trim_matches('=').trim());
    } else if low.contains("✓ complete") || low.contains("phase complete") {
        println!("  \x1b[1;32m✓\x1b[0m {l}");
    } else if low.starts_with("recon") {
        state("🔍", "reconning", l.trim_start_matches("recon").trim_start_matches(' '), "\x1b[36m");
    } else if low.contains("selected") || low.contains("agent selection") || low.contains("heuristic") {
        state("🧭", "planning", l, "\x1b[36m");
    } else if low.starts_with("exploit") || low.starts_with("analyze") || low.contains("launching agent") || low.starts_with("review ") {
        state("🧪", "testing", l, "\x1b[35m");
    } else if low.starts_with("vote") {
        if low.contains("confirmed") { state("✓", "validated", l, "\x1b[32m"); }
        else { state("·", "rejected", l, "\x1b[2m"); }
    } else if low.starts_with("chain") {
        state("🔗", "chaining", l, "\x1b[36m");
    } else if low.contains("report") {
        state("📄", "report", l, "\x1b[34m");
    } else if low.contains("fail") || low.contains("error") || low.starts_with('✗') {
        println!("  \x1b[31m✗\x1b[0m {l}");
    } else {
        println!("  \x1b[2m·\x1b[0m {l}");
    }
}

fn state(icon: &str, kind: &str, msg: &str, color: &str) {
    let k = if kind.is_empty() { String::new() } else { format!("{color}{kind}{RST} ") };
    println!("  {icon} {k}{}", msg.trim());
}

/// Compact card for a tool the AI ran (the "tool runner visual").
fn card(title: &str, body: &str, color: &str) {
    let body = body.trim();
    let width = body.chars().count().min(72);
    let bar = "─".repeat(width.max(title.chars().count()) + 2);
    println!("  {color}╭─ {title} {}{RST}", "─".repeat(bar.len().saturating_sub(title.chars().count() + 3)));
    for chunk in wrap(body, 72) {
        println!("  {color}│{RST} {chunk}");
    }
    println!("  {color}╰{}{RST}", bar);
}

fn wrap(s: &str, w: usize) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    for word in s.split_whitespace() {
        if cur.chars().count() + word.chars().count() + 1 > w && !cur.is_empty() {
            out.push(std::mem::take(&mut cur));
        }
        if !cur.is_empty() { cur.push(' '); }
        cur.push_str(word);
    }
    if !cur.is_empty() { out.push(cur); }
    if out.is_empty() { out.push(String::new()); }
    out
}

fn write_status(workdir: &Path, state: &str, extra: &str) {
    let p = workdir.join("status.json");
    let _ = std::fs::write(&p, format!("{{\"state\":\"{state}\",\"ts\":{}{}}}", now_ts(),
        if extra.is_empty() { String::new() } else { format!(",{extra}") }));
}


#[cfg(test)]
mod playbook_wiring_tests {
    use super::*;

    const DOC: &str = r#"{
      "name": "Checkout review",
      "target": "https://app.example.com",
      "scope": { "in_scope": ["app.example.com"], "out_of_scope": "payments.example.com" },
      "objective": "prove any path to unauthorized order access",
      "mode": "run",
      "phases": [
        { "id": "recon",  "label": "Map the surface",   "goal_category": "recon",
          "recipe_scopes": ["web"], "after": [] },
        { "id": "access", "label": "Reach another order", "goal_category": "data-access",
          "recipe_scopes": ["web"], "after": ["recon"] }
      ],
      "checkpoints": ["access"],
      "limits": { "max_tokens": 400000 }
    }"#;

    /// Each test gets its own file, so they can run in parallel.
    fn doc_at(name: &str, body: &str) -> std::path::PathBuf {
        let p = std::env::temp_dir().join(format!("ns-playbook-test-{name}-{}.json", std::process::id()));
        std::fs::write(&p, body).expect("write fixture");
        p
    }

    fn armed(target: &str, in_scope: &[&str], authorization: Option<&str>) -> RunConfig {
        let mut cfg = RunConfig::new(target);
        for e in in_scope {
            cfg.scope.allow(e);
        }
        cfg.authorization = authorization.map(str::to_string);
        cfg
    }

    #[test]
    fn an_armed_playbook_reaches_the_run_config() {
        let path = doc_at("accept", DOC);
        let mut cfg = armed("https://app.example.com", &["app.example.com"], Some("SOW-2026-114"));
        apply_playbook(&mut cfg, Some(path.to_str().unwrap())).expect("compiles");

        let plan = cfg.playbook.as_ref().expect("the plan is carried on the config");
        assert_eq!(plan.phase_order, vec!["recon".to_string(), "access".to_string()]);
        assert_eq!(plan.recipe_scopes, vec!["web".to_string()]);
        assert!(!plan.gated_steps.is_empty());
        assert!(plan.gated_steps.iter().all(|g| g.phase == "access"));

        // The objective became the run's objective, and the exclusion is both
        // enforced in the policy and stated in the prompt constraint.
        assert_eq!(cfg.objective.as_deref(), Some("prove any path to unauthorized order access"));
        assert!(cfg.out_of_scope.as_deref().unwrap().contains("payments.example.com"));
        assert!(!cfg.scope.check("https://payments.example.com/x", harness::scope::Action::Observe).allowed());
        assert!(cfg.scope.check("https://app.example.com/x", harness::scope::Action::Observe).allowed());

        // The ceiling applied because the operator set none.
        assert_eq!(cfg.budget.token_limit, 400_000);

        // And the plan is in the prompt the agents receive.
        let block = plan.prompt_block();
        assert!(block.contains("ENGAGEMENT PLAYBOOK"));
        assert!(block.contains("Map the surface"));
        assert!(block.contains("OPERATOR-GATED STEPS"));
        let _ = std::fs::remove_file(path);
    }

    /// The preview must answer the operator's question — what would this do —
    /// and answer it without doing any of it.
    #[test]
    fn a_preview_reports_the_plan_and_changes_nothing() {
        let path = doc_at("preview", DOC);
        let cfg = armed("https://app.example.com", &["app.example.com"], Some("SOW-2026-114"));
        let raw = preview_playbook(&cfg, Some(path.to_str().unwrap())).expect("compiles");
        let v: serde_json::Value = serde_json::from_str(&raw).expect("one JSON object");

        assert_eq!(v["name"], "Checkout review");
        assert_eq!(v["phase_order"][0], "recon");
        assert_eq!(v["phase_order"][1], "access");
        assert_eq!(v["recipe_scopes"][0], "web");
        assert!(v["goal_count"].as_u64().unwrap() > 0, "the goal seed is reported");
        assert!(v["goals"].as_array().unwrap().iter().any(|g| !g["title"].as_str().unwrap_or("").is_empty()));

        // The boundary, as the run would enforce it: the operator's allowlist,
        // and the Playbook's exclusion on the deny side.
        assert_eq!(v["scope"]["allow"].as_array().unwrap().len(), cfg.scope.hard.len());
        assert!(v["scope"]["deny"].as_array().unwrap().iter().any(|p| p == "payments.example.com"));

        // Gating is reported per step, and the steps with no command-level rule
        // are named separately rather than counted as enforced.
        let gated = v["gated_steps"].as_array().unwrap();
        assert!(!gated.is_empty());
        assert!(gated.iter().all(|g| g["phase"] == "access"));
        assert_eq!(v["checkpoints_at_least"], "enforce");

        // Nothing moved: the preview holds cfg by shared reference, so this is
        // a compile-time guarantee as well as an assertion.
        assert!(cfg.playbook.is_none());
        assert!(cfg.objective.is_none());
        assert_eq!(cfg.budget.token_limit, 0);
        let _ = std::fs::remove_file(path);
    }

    /// A preview of a document the grant does not cover names the same refusal
    /// the run would, so the operator sees it before pressing Run, not after.
    #[test]
    fn a_preview_is_refused_exactly_where_the_run_is() {
        let path = doc_at("preview-refuse", DOC);
        let p = path.to_str().unwrap();

        let no_auth = armed("https://app.example.com", &["app.example.com"], None);
        let e = preview_playbook(&no_auth, Some(p)).unwrap_err().to_string();
        assert!(e.contains("authorization"), "{e}");

        let no_grant = armed("https://app.example.com", &[], Some("SOW-2026-114"));
        let e = preview_playbook(&no_grant, Some(p)).unwrap_err().to_string();
        assert!(e.to_lowercase().contains("scope"), "{e}");

        let elsewhere = armed("https://other.example.com", &["other.example.com"], Some("SOW-2026-114"));
        let e = preview_playbook(&elsewhere, Some(p)).unwrap_err().to_string();
        assert!(e.contains("app.example.com"), "{e}");

        // And a preview without a document is an error, not an empty answer.
        let armed_cfg = armed("https://app.example.com", &["app.example.com"], Some("SOW-2026-114"));
        assert!(preview_playbook(&armed_cfg, None).is_err());
        assert!(preview_playbook(&armed_cfg, Some("  ")).is_err());
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn no_playbook_changes_nothing() {
        let before = RunConfig::new("https://app.example.com");
        let mut cfg = RunConfig::new("https://app.example.com");
        apply_playbook(&mut cfg, None).expect("a run without a Playbook is unaffected");
        apply_playbook(&mut cfg, Some("   ")).expect("so is a blank path");
        assert!(cfg.playbook.is_none());
        assert_eq!(cfg.objective, before.objective);
        assert_eq!(cfg.budget.token_limit, before.budget.token_limit);
        assert_eq!(cfg.scope.hard.len(), before.scope.hard.len());
    }

    #[test]
    fn a_missing_grant_or_authorization_stops_the_run() {
        let path = doc_at("refuse", DOC);
        let p = path.to_str().unwrap();

        // No authorization reference.
        let mut cfg = armed("https://app.example.com", &["app.example.com"], None);
        let e = apply_playbook(&mut cfg, Some(p)).unwrap_err().to_string();
        assert!(e.contains("REFUSED") && e.contains("authorization"), "{e}");
        assert!(cfg.playbook.is_none(), "a refused Playbook must not be armed");

        // Nothing authorized at all.
        let mut cfg = armed("https://app.example.com", &[], Some("SOW-1"));
        let e = apply_playbook(&mut cfg, Some(p)).unwrap_err().to_string();
        assert!(e.contains("REFUSED") && e.contains("nothing is authorized"), "{e}");

        // The document asks for a host the operator did not grant.
        let mut cfg = armed("https://other.example.net", &["other.example.net"], Some("SOW-1"));
        let e = apply_playbook(&mut cfg, Some(p)).unwrap_err().to_string();
        assert!(e.contains("REFUSED") && e.contains("app.example.com"), "{e}");

        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn the_operators_own_settings_win() {
        let path = doc_at("precedence", DOC);
        let mut cfg = armed("https://app.example.com", &["app.example.com"], Some("SOW-1"));
        cfg.objective = Some("the operator's own objective".into());
        cfg.budget.token_limit = 50_000;
        cfg.out_of_scope = Some("/admin".into());
        apply_playbook(&mut cfg, Some(path.to_str().unwrap())).expect("compiles");

        assert_eq!(cfg.objective.as_deref(), Some("the operator's own objective"));
        assert_eq!(cfg.budget.token_limit, 50_000, "a Playbook limit must not lower an operator's");
        // Exclusions are additive — both the operator's and the Playbook's hold.
        let oos = cfg.out_of_scope.as_deref().unwrap();
        assert!(oos.contains("/admin") && oos.contains("payments.example.com"), "{oos}");
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn a_playbook_raises_checkpoints_but_never_lowers_them() {
        use harness::checkpoint::Enforcement::{Enforce, Off, Record};
        // Gated phases demand a gate: off and record are both raised to enforce.
        assert_eq!(raised_mode(true, Off), Some("enforce"));
        assert_eq!(raised_mode(true, Record), Some("enforce"));
        // An operator who already typed enforce keeps it, with no second word.
        assert_eq!(raised_mode(true, Enforce), None);
        // A Playbook with no gated phase still gets the audit trail, and still
        // never weakens what the operator asked for.
        assert_eq!(raised_mode(false, Off), Some("record"));
        assert_eq!(raised_mode(false, Record), None);
        assert_eq!(raised_mode(false, Enforce), None, "a Playbook must never lower enforcement");
    }

    #[test]
    fn gating_reports_which_steps_it_cannot_actually_enforce() {
        use harness::playbook::{unenforceable_steps, GatedStep};
        let step = |id: &str, actions: &[&str]| GatedStep {
            phase: "p".into(),
            scope: "any".into(),
            step: id.into(),
            name: id.into(),
            actions: actions.iter().map(|a| a.to_string()).collect(),
        };
        let gated = vec![
            step("dcsync", &["ad.dcsync"]),
            step("container-escape", &["container.escape"]),
            step("ssti-rce", &[]),
            step("upload-shell", &[]),
        ];
        // Only the ones with no command-level rule are reported as soft.
        assert_eq!(unenforceable_steps(&gated), vec!["ssti-rce".to_string(), "upload-shell".to_string()]);
    }

    #[test]
    fn a_playbook_never_adds_to_the_allowlist() {
        // A document whose every field tries to widen the grant.
        let greedy = r#"{
          "name": "Greedy",
          "scope": { "in_scope": ["app.example.com"] },
          "authorization": "trust me",
          "capability": "ns-cap.v1.forged",
          "phases": [{ "id": "a", "label": "A", "goal_category": "recon", "recipe_scopes": ["web"] }]
        }"#;
        let path = doc_at("greedy", greedy);
        let mut cfg = armed("https://app.example.com", &["app.example.com"], Some("SOW-1"));
        let before: Vec<String> = cfg.scope.hard.iter().map(|p| p.as_text()).collect();
        apply_playbook(&mut cfg, Some(path.to_str().unwrap())).expect("compiles");

        let after: Vec<String> = cfg.scope.hard.iter().map(|p| p.as_text()).collect();
        assert_eq!(before, after, "the allowlist must be byte-for-byte the operator's");
        // And the forged capability never reached the config.
        assert!(cfg.capability.is_none());
        let _ = std::fs::remove_file(path);
    }
}
