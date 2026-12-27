use serde::{Deserialize, Serialize};

/// A validated (or candidate) security finding.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Finding {
    pub id: String,
    pub agent: String,
    pub title: String,
    pub severity: String,
    #[serde(default)]
    pub cwe: String,
    #[serde(default)]
    pub cvss: String,
    #[serde(default)]
    pub endpoint: String,
    #[serde(default)]
    pub payload: String,
    #[serde(default)]
    pub evidence: String,
    #[serde(default)]
    pub impact: String,
    #[serde(default)]
    pub remediation: String,
    #[serde(default)]
    pub confidence: f64,
    #[serde(default)]
    pub validated: bool,
    /// Per-model vote summary, e.g. "3/4 confirmed".
    #[serde(default)]
    pub votes: String,
    // --- attack-graph / kill-chain mapping (best-effort, optional) ---
    /// OWASP Top 10 category, e.g. "A03:2021-Injection".
    #[serde(default)]
    pub owasp: String,
    /// MITRE ATT&CK technique id, e.g. "T1190".
    #[serde(default)]
    pub mitre: String,
    /// Kill-chain stage: recon|initial-access|execution|privesc|lateral|exfil|impact.
    #[serde(default)]
    pub stage: String,
    /// Exploitability: trivial|moderate|hard.
    #[serde(default)]
    pub exploitability: String,
    /// Business impact, one line.
    #[serde(default)]
    pub business_impact: String,
    /// IDs of findings this one chains from (attack-path edges).
    #[serde(default)]
    pub chains_from: Vec<String>,
    /// Auth context in which this was proven: "authenticated" | "unauthenticated"
    /// | "" (unknown). Lets a report distinguish pre- and post-login findings —
    /// important in grey/black-box where the agent self-registered to test.
    #[serde(default)]
    pub auth_context: String,
    /// The test account/role used to prove this finding (e.g. "user1 · nrsplt_x@example.test"
    /// or "admin"). Empty when the finding needed no account.
    #[serde(default)]
    pub account: String,
    /// A credential generated during the run (password/token) for a created test
    /// account. Captured here transiently, moved to the run's vault, and MASKED in
    /// the human report. Only set on "test account created" capability findings.
    #[serde(default)]
    pub secret: String,
    /// Human-in-the-loop triage state: "confirmed" (passed vote + grounding +
    /// refute), "needs-review" (uncertain — partial vote, ungrounded, or refuted:
    /// KEPT and flagged for a human instead of silently dropped), or "" (unset).
    #[serde(default)]
    pub review_status: String,
    /// Why it needs review, when `review_status == "needs-review"` (e.g.
    /// "below vote quorum", "no receipt", "failed adversarial refute").
    #[serde(default)]
    pub review_reason: String,
    /// Proof screenshots for this finding, as paths RELATIVE to the run workdir
    /// (e.g. "evidence/<finding-id>-1.png"). Populated by the evidence-collection
    /// pass, which resolves whatever the agent captured and copies it under the
    /// run's `evidence/` dir with a deterministic, finding-correlated name so the
    /// report can embed each image next to its vulnerability.
    #[serde(default)]
    pub screenshots: Vec<String>,
    /// Exactly where the problem is: the parameter, field, header, flow step or
    /// `file:line` — not just the URL. "POST /api/orders, field `role` in the
    /// JSON body" is actionable; an endpoint alone sends the reader hunting.
    #[serde(default)]
    pub location: String,
    /// Literal, ordered commands that reproduce the finding from a clean shell.
    /// A reader must be able to paste them one by one — this is the difference
    /// between a report that can be verified and one that has to be believed.
    #[serde(default)]
    pub repro_steps: Vec<String>,
    /// The finding decomposed into separable claims (mechanic vs impact) with
    /// an evidence ledger behind each. When present, `crate::claims` decides
    /// the outcome in code instead of a judge reading prose.
    #[serde(default)]
    pub claims: Option<crate::claims::ClaimSet>,
    /// When this step was proven, as epoch seconds. An attack path is a
    /// sequence in time as much as in dependency: two findings that chain are
    /// ordered by when each was demonstrated, and a report that draws the
    /// path without the clock cannot say which step opened the next one.
    /// Zero means unknown, and the path falls back to dependency order.
    #[serde(default)]
    pub observed_at: u64,
    /// Structured artifacts for the deterministic validation engine: the
    /// baseline/attack pair, repeats, markers, identity pair. Agents that
    /// follow the evidence contract emit this alongside the finding, and
    /// `crate::validation` judges the class from it without consulting a model.
    #[serde(default)]
    pub evidence_data: Option<crate::validation::Evidence>,

    // --- SAST / whitebox quality fields ---

    /// "sast" | "dast" | "manual" | "hybrid" — how the finding was detected.
    #[serde(default)]
    pub finding_type: String,
    /// Validation depth reached: "source-detection" (L1), "ai-consensus" (L2),
    /// "control-verification" (L3), "runtime-validation" (L4), "impact-confirmed" (L5).
    #[serde(default)]
    pub validation_level: String,
    /// How the issue was found: "static-analysis" | "pattern-match" |
    /// "dataflow-trace" | "dependency-scan" | "manual-review".
    #[serde(default)]
    pub detection_method: String,
    /// Source file + line where the vulnerable code lives (SAST). Distinct from
    /// `endpoint` which is the HTTP endpoint affected at runtime.
    #[serde(default)]
    pub source_file: String,
    /// The HTTP endpoint affected by this vulnerability (may differ from
    /// `endpoint` which agents historically overloaded for both source files
    /// and HTTP paths). When set, the report uses this for "Affected Endpoint"
    /// and `source_file` for "Source Location".
    #[serde(default)]
    pub affected_endpoint: String,
    /// "source-code" | "http-response" | "log-output" | "configuration" — what
    /// kind of evidence backs this finding.
    #[serde(default)]
    pub evidence_type: String,
    /// Security preconditions checked and their results, e.g. for CSRF:
    /// "SameSite=Lax (checked), no CSRF middleware (checked), CORS permissive (not checked)".
    #[serde(default)]
    pub preconditions_checked: String,
    /// Quality-gate flags on the PoC script this finding cites, e.g.
    /// `unconditional-success:flag (poc.py:12)`. See `poc_gate`.
    #[serde(default)]
    pub poc_flags: Vec<String>,
}

impl Default for Finding {
    fn default() -> Self {
        Finding {
            id: String::new(),
            agent: String::new(),
            title: String::new(),
            severity: "Info".into(),
            cwe: String::new(),
            cvss: String::new(),
            endpoint: String::new(),
            payload: String::new(),
            evidence: String::new(),
            impact: String::new(),
            remediation: String::new(),
            confidence: 0.0,
            validated: false,
            votes: String::new(),
            owasp: String::new(),
            mitre: String::new(),
            stage: String::new(),
            exploitability: String::new(),
            business_impact: String::new(),
            chains_from: Vec::new(),
            auth_context: String::new(),
            account: String::new(),
            secret: String::new(),
            review_status: String::new(),
            review_reason: String::new(),
            screenshots: Vec::new(),
            location: String::new(),
            repro_steps: Vec::new(),
            claims: None,
            evidence_data: None,
            observed_at: 0,
            finding_type: String::new(),
            validation_level: String::new(),
            detection_method: String::new(),
            source_file: String::new(),
            affected_endpoint: String::new(),
            evidence_type: String::new(),
            preconditions_checked: String::new(),
            poc_flags: Vec::new(),
        }
    }
}

/// How much of what the agents found is allowed to reach the report.
///
/// The harness runs two different kinds of check on a candidate finding, and
/// they do not deserve the same authority:
///
/// - **deterministic gates** ([`crate::gates`]) replay the request and measure
///   the answer. "The response carries HSTS" disproves "HSTS is missing". That
///   is a fact, and it is never overridden by this setting.
/// - **the adversarial vote** ([`crate::pool::vote_detail`]) is a panel of
///   models reading prose and giving an opinion. It is tuned to reject, so a
///   real finding it does not care for looks exactly like a false positive.
///
/// This dial governs the second one, and how much of what survives it is
/// reported rather than filed away as a lead.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ValidationMode {
    /// Only what the panel confirmed is reported. Everything else — including
    /// candidates kept explicitly for a human to look at — becomes a lead.
    Strict,
    /// Confirmed findings are reported as confirmed, and candidates the gates
    /// kept for a human are reported flagged `needs-review`. Only what was
    /// rejected becomes a lead.
    #[default]
    Normal,
    /// No adversarial vote at all. Every candidate is reported with the
    /// severity its agent assigned, flagged `unvalidated`. The deterministic
    /// gates still run, unless [`RunConfig::skip_gates`] (`--no-gates`) turns
    /// them off too: short of that, a claim measured to be false on the wire
    /// stays out.
    Off,
}

impl ValidationMode {
    /// Parse a CLI / env spelling. Unknown input is `None`, never a silent
    /// default — a typo must not quietly change what the run reports.
    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "strict" => Some(Self::Strict),
            "normal" | "default" | "on" => Some(Self::Normal),
            "off" | "none" | "skip" => Some(Self::Off),
            _ => None,
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Strict => "strict",
            Self::Normal => "normal",
            Self::Off => "off",
        }
    }
}

/// Configuration for a single engagement run.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RunConfig {
    pub target: String,
    /// Model references in `provider:model` form. The first is primary; the
    /// rest are failover candidates and also the voting panel.
    pub models: Vec<String>,
    /// Number of models that cross-check each candidate finding.
    #[serde(default = "default_vote")]
    pub vote_n: usize,
    /// Max concurrent model calls.
    #[serde(default = "default_concurrency")]
    pub concurrency: usize,
    /// Cap on specialist agents to run (0 = all).
    #[serde(default)]
    pub max_agents: usize,
    /// Offline mode: exercise the full pipeline without calling any model API.
    #[serde(default)]
    pub offline: bool,
    /// Use local agentic CLI subscriptions (Claude Code / Codex / Grok) instead
    /// of HTTP API keys.
    #[serde(default)]
    pub subscription: bool,
    /// Directory to persist run artifacts (recon/exploit/findings json+md).
    #[serde(default)]
    pub workdir: Option<String>,
    /// Path to the RL reward state file.
    #[serde(default)]
    pub rl_path: Option<String>,
    /// Verbose: log each agent as it launches, recon snippet, and votes.
    #[serde(default)]
    pub verbose: bool,
    /// Free-text instructions from the operator that steer agent selection and
    /// execution (e.g. "focus on injection and broken access control").
    #[serde(default)]
    pub instructions: Option<String>,
    /// Engagement objective / rules-of-engagement context: WHY this test is run
    /// and WHAT matters (e.g. "pre-launch review of the checkout flow; prove any
    /// path to unauthorized order access"). Prepended to prompts as high-priority
    /// context so agents understand the goal, not just the surface.
    #[serde(default)]
    pub objective: Option<String>,
    /// Explicit out-of-scope exclusions the agents MUST NOT touch (e.g. hosts,
    /// paths, techniques, or actions). Rendered as a hard constraint in every
    /// recon/exploit prompt. Optional; empty means "nothing excluded".
    #[serde(default)]
    pub out_of_scope: Option<String>,
    /// Authentication material to use against the target so agents test as an
    /// authenticated user (e.g. "Authorization: Bearer <jwt>" or "Cookie: session=...").
    #[serde(default)]
    pub auth: Option<String>,
    /// Greybox: a source repository to review alongside the live `target` URL.
    #[serde(default)]
    pub repo: Option<String>,
    /// Path to the `--creds` YAML, kept alongside the free-text summary folded
    /// into `instructions` so deterministic code (kernel recon over SSH, a
    /// Windows binary harvest) can load the structured credential instead of
    /// re-parsing it out of prompt text.
    #[serde(default)]
    pub creds_path: Option<String>,
    /// Explicit agent allowlist. When non-empty, the pipeline runs exactly these
    /// agents (skipping recon-based selection) — used by the category picker.
    #[serde(default)]
    pub pinned: Vec<String>,
    /// Engagement profile (`network` · `ad` · `web` · `cloud:<provider>`): which
    /// agents belong to this kind of test. Empty = no restriction. See `profile`.
    #[serde(default)]
    pub profile: Option<String>,
    /// Attack-chaining depth: how many post-exploitation pivot rounds to run
    /// from confirmed findings (0 disables chaining). Each round expands the
    /// newest footholds in new directions, carrying discovered loot forward.
    #[serde(default = "default_chain_depth")]
    pub chain_depth: usize,
    /// Optional local intercepting proxy (Burp/ZAP), e.g. http://127.0.0.1:8080.
    /// When set, agents route HTTP through it so the operator can inspect/replay
    /// traffic in Burp Suite.
    #[serde(default)]
    pub proxy: Option<String>,
    /// Custom User-Agent for identifying NeuroSploit traffic (attribution).
    /// Defaults to the NeuroSploit UA when unset.
    #[serde(default)]
    pub user_agent: Option<String>,
    /// Recon intensity (1=quick, 2=standard, 3=deep, 4=exhaustive). Higher =
    /// more recon rounds, more active enumeration, and auto-installing tools.
    #[serde(default = "default_recon")]
    pub recon_intensity: usize,
    /// Vulnerability-research mode: hunt for NOVEL, CVE-reportable issues in a
    /// source repo — research known CVEs/advisories to de-duplicate, do
    /// patch-diff variant analysis (incomplete-fix bypasses, sibling sinks),
    /// and gate strictly on novelty. Steers whitebox/greybox.
    #[serde(default)]
    pub research: bool,
    /// Operator-declared authorization reference (e.g. a bug-bounty program URL
    /// like https://hackerone.com/zoom-private). Recorded in the audit trail
    /// and added to the rules-of-engagement context so the engagement is framed
    /// as the authorized test it is. Does NOT widen scope — the grant still
    /// comes from the target/scope-file/capability.
    #[serde(default)]
    pub authorization: Option<String>,
    /// Opt-in: when the app requires email confirmation to register, allow the
    /// agent to use a free disposable-inbox API (mail.tm) to read the code/link.
    /// Off by default. Account creation is still capped by the safety guardrail.
    #[serde(default)]
    pub temp_email: bool,
    /// Directory for the credential vault (created test-account secrets). Set by
    /// the app to `<cwd>/.neurosploit/vault`; falls back to the run workdir.
    #[serde(default)]
    pub vault_dir: Option<String>,
    /// Authorization boundary and guardrails. Empty `hard` means "derive from
    /// the target" (see `pipeline::effective_scope`) — an engagement is never
    /// implicitly authorized against anything but what it was pointed at.
    #[serde(default)]
    pub scope: crate::scope::ScopePolicy,
    /// A signed capability token (`ns-cap.v1.…`). When present it is verified
    /// before the run starts and becomes the CEILING on scope: local config can
    /// narrow it, never widen it. A token that fails verification stops the
    /// run — a broken grant is not a grant.
    #[serde(default)]
    pub capability: Option<String>,
    /// Engagement policy: risk ceilings, reasoning rules, proof requirements.
    #[serde(default)]
    pub policy: crate::policy::EngagementPolicy,
    /// Egress route (`direct`, `socks5://…`, `openvpn:…`, `ssh://user@host`,
    /// `cloudflared://host:port`). An internal target with no transport is
    /// refused rather than tested against whatever network this host is on.
    #[serde(default)]
    pub transport: Option<String>,
    /// Pivot proxy mode: `auto` (detect unreachable subnets, set up tunnels via
    /// compromised hosts), `off` (disabled), or `host:domain:user:pass` to
    /// register a specific pivot host manually.
    #[serde(default)]
    pub pivot_proxy: Option<String>,
    /// Out-of-band interaction domain (a wildcard pointed at our listeners).
    /// Without it the blind classes — SSRF, XXE, blind RCE — cannot be proven,
    /// only suspected.
    #[serde(default)]
    pub oob_domain: Option<String>,
    /// Where the OOB HTTP listener binds.
    #[serde(default)]
    pub oob_http: Option<String>,
    /// Where the OOB DNS listener binds, when the DNS channel is delegated.
    #[serde(default)]
    pub oob_dns: Option<String>,
    /// Inbound SMS for OTP and rate-limit work: `twilio:<sid>:<token>:<number>`
    /// or `webhook:<url>:<number>`.
    #[serde(default)]
    pub sms: Option<String>,
    /// Intercepting proxy for the run: `burp`·`caido`·`zap`·`mitmproxy`·`own`·
    /// `own+burp`·`http://host:port`. Empty = direct. Both the harness and the
    /// agents' child commands route through it.
    #[serde(default)]
    pub intercept: Option<String>,
    /// Run agent commands inside a container instead of on the host. `""` uses
    /// the default Kali image; a value overrides the image. None = host.
    #[serde(default)]
    pub sandbox: Option<String>,
    /// Re-run each finding's PoC after validation and demote any that no longer
    /// reproduce. Off by default (adds requests); the web/CLI can turn it on.
    #[serde(default)]
    pub revalidate_poc: bool,
    /// Compliance frameworks to map findings onto in the report:
    /// `pci-dss`·`hipaa`·`soc2`.
    #[serde(default)]
    pub compliance: Vec<String>,
    /// Authorization matrix engine: `on`|`off`|`auto` (auto = run when
    /// `creds_file` loads >=2 identities across >=2 privilege tiers).
    #[serde(default)]
    pub authz_matrix: Option<String>,
    /// Path to a `creds.yaml` carrying the multi-identity block the matrix
    /// engine sweeps (admin/readonly/tenant/anonymous + sample values).
    #[serde(default)]
    pub creds_file: Option<String>,
    /// Neo4j endpoint for the attack graph (bolt:// or http(s)://). Falls back
    /// to `NEO4J_URI`. Credentials only from `NEO4J_USER`/`NEO4J_PASSWORD`.
    #[serde(default)]
    pub neo4j: Option<String>,
    /// How much compute to spend and where. Defaults to unlimited, which is the
    /// behaviour that existed before budgets — an operator who asks for nothing
    /// gets the full run.
    #[serde(default)]
    pub budget: crate::budget::Budget,
    /// Path to an API collection (Postman / OpenAPI / HAR, JSON) whose endpoints
    /// are imported as known in-scope surface and injected into every agent so
    /// they are tested directly, in addition to what recon discovers.
    #[serde(default)]
    pub api_collection: Option<String>,
    /// Paths to reference methodology files (.md) injected into every agent
    /// prompt as supplementary material. Agents use these as additional
    /// testing guidance alongside their own specialist playbook.
    #[serde(default)]
    pub reference_prompts: Vec<String>,
    /// Agent autonomy level: "cautious" (default safety, minimal installs),
    /// "standard" (balanced), "aggressive" (install tools freely, creative
    /// lateral testing, deeper chaining, longer timeouts), "full" (maximum
    /// autonomy — no guardrails on tool installs, research, creative attacks).
    #[serde(default = "default_autonomy")]
    pub autonomy: String,
    /// Opt-in: use the event-driven reactive engine instead of the default
    /// phased pipeline. The planner wakes on graph changes and workers claim
    /// intents from a shared queue. Experimental — the phased pipeline remains
    /// the default and the most tested path.
    #[serde(default)]
    pub reactive: bool,
    /// MCP tool profile: `web`, `mobile-android`, `mobile-ios`, `binary`, `burp`,
    /// `cobaltstrike`, `infra`, `ad`, `cloud`, `kali`, `nmap`, `full`.
    /// When set, the matching MCP server and tool allowlist are auto-configured.
    #[serde(default)]
    pub mcp_profile: Option<String>,
    /// Stealth / OPSEC mode: slower, quieter, living-off-the-land. Lowers recon
    /// intensity, injects an OPSEC directive into every agent, and prefers native
    /// tooling over noisy uploads — without dropping test coverage.
    #[serde(default)]
    pub stealth: bool,
    /// How hard the false-positive filter is allowed to cut. See
    /// [`ValidationMode`]; `Normal` by default.
    #[serde(default)]
    pub validation: ValidationMode,
    /// Skip the deterministic wire-first gates entirely (`--no-gates`).
    ///
    /// [`ValidationMode`] governs the models' *opinion*; this governs the
    /// *measurement*. With it set the harness never re-issues the request, so
    /// nothing is ever disproved on the wire and every candidate reaches the
    /// report carrying the agent's own word. Findings that skipped measurement
    /// are stamped `validation_level = "ungated"` so a reader can tell them
    /// from findings a probe actually confirmed. Off by default; opt in only
    /// when the re-probe itself is the problem (rate limits, a fragile target,
    /// a one-shot exploit that must not be replayed).
    #[serde(default)]
    pub skip_gates: bool,
    /// Route the planner / strategist role to a specific model (e.g. a second
    /// provider proposing alternative approaches), while executor and validator
    /// use the rest of the pool. Empty → the primary model plans.
    #[serde(default)]
    pub planner_model: Option<String>,
    /// Engagement identifier for grouping runs across the same test. Stamped
    /// into every run's metadata and Neo4j nodes so separate engagements with
    /// overlapping IPs never mix.
    #[serde(default)]
    pub engagement: Option<String>,
    /// The compiled Playbook plan, when the run was armed with one.
    ///
    /// Context only. Scope and authorization were already applied to `scope`
    /// and `authorization` by the compiler; this is the inert record of the
    /// plan, injected into agent prompts and written into the run's artifacts.
    /// Nothing downstream consults it to decide whether a packet may be sent.
    #[serde(default)]
    pub playbook: Option<crate::playbook::PlanSummary>,
}

fn default_autonomy() -> String {
    "standard".to_string()
}

fn default_vote() -> usize {
    3
}

fn default_recon() -> usize {
    3
}

fn default_chain_depth() -> usize {
    2
}
fn default_concurrency() -> usize {
    8
}

impl RunConfig {
    pub fn new(target: impl Into<String>) -> Self {
        RunConfig {
            target: target.into(),
            models: vec!["anthropic:claude-opus-4-8".into()],
            vote_n: 3,
            concurrency: 8,
            max_agents: 0,
            offline: false,
            subscription: false,
            workdir: None,
            rl_path: None,
            verbose: false,
            instructions: None,
            objective: None,
            out_of_scope: None,
            auth: None,
            repo: None,
            creds_path: None,
            pinned: Vec::new(),
            profile: None,
            chain_depth: 2,
            research: false,
            authorization: None,
            proxy: None,
            user_agent: None,
            recon_intensity: 3,
            temp_email: false,
            vault_dir: None,
            scope: Default::default(),
            capability: None,
            policy: Default::default(),
            budget: Default::default(),
            transport: None,
            pivot_proxy: None,
            oob_domain: None,
            oob_http: None,
            oob_dns: None,
            sms: None,
            intercept: None,
            sandbox: None,
            revalidate_poc: false,
            compliance: Vec::new(),
            authz_matrix: None,
            creds_file: None,
            neo4j: None,
            api_collection: None,
            reference_prompts: Vec::new(),
            autonomy: default_autonomy(),
            reactive: false,
            mcp_profile: None,
            stealth: false,
            validation: ValidationMode::Normal,
            skip_gates: false,
            planner_model: None,
            engagement: None,
            playbook: None,
        }
    }
}
