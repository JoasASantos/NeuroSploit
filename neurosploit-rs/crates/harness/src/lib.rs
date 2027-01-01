//! NeuroSploit v4.6.0 harness — a robust multi-model runtime for the
//! markdown-driven autonomous pentest engine.
//!
//! The harness loads the `agents_md/` library, drives a *pool* of LLM models
//! (any OpenAI-compatible provider) with concurrency + provider failover, runs
//! the specialist agents in parallel, then validates every candidate finding by
//! **N-model voting** before scoring and reporting.

pub mod activity;
pub mod ad_evidence;
pub mod ad_recipe;
pub mod adaptive;
pub mod agents;
pub mod assurance;
pub mod authz_matrix;
pub mod attack_graph;
pub mod attack_path;
pub mod audit;
pub mod autoconfig;
pub mod belief;
pub mod gates;
pub mod hostcmd;
pub mod browser;
pub mod browser_capture;
pub mod budget;
pub mod cache;
pub mod campaign;
pub mod coverage;
pub mod capability;
pub mod c2;
pub mod c2_reuse;
pub mod cloud_evidence;
pub mod chain;
pub mod checkpoint;
pub mod collect;
pub mod economy;
pub mod evasion;
pub mod exfil;
pub mod phish;
pub mod claims;
pub mod cold_digest;
pub mod collection;
pub mod compliance;
pub mod constraints;
pub mod context;
pub mod intent_queue;
pub mod retest;
pub mod wrapup;
pub mod creds;
pub mod cve_lookup;
pub mod cvss;
pub mod deliverables;
pub mod dual_build;
pub mod exploration_graph;
pub mod graph_memory;
pub mod graph_reasoning;
pub mod grounding;
pub mod hygiene;
pub mod impact_chain;
pub mod improve;
pub mod inbox;
pub mod ingest;
pub mod integrations;
pub mod integrity;
pub mod internal;
pub mod json_extract;
pub mod jobqueue;
pub mod knowledge;
// --- v5 phase 2 ---
pub mod llm_pool;
pub mod knowledge_graph;
pub mod limits;
pub mod logship;
pub mod mcp_client;
pub mod mcp_hot_reload;
pub mod mcp_profiles;
pub mod memory;
pub mod model_quality;
pub mod policy;
pub mod poc;
pub mod pomdp;
pub mod proxy;
pub mod prosecutor;
pub mod reactive;
pub mod reactive_bridge;
pub mod recipe;
pub mod re_evidence;
pub mod redact;
pub mod repro;
pub mod request_analyzer;
pub mod provenance;
pub mod models;
pub mod neo4j_exploration;
pub mod neo4j_managed;
pub mod netguard;
pub mod noise_governor;
pub mod noise_profile;
pub mod oob;
pub mod pipeline;
pub mod planner;
pub mod planner_loop;
pub mod pool;
pub mod probe;
pub mod replay;
pub mod report;
pub mod resilience;
pub mod rl;
pub mod sandbox;
pub mod sarif;
pub mod skill;
pub mod scope;
pub mod state;
pub mod taint;
pub mod teamboard;
pub mod recon_compact;
pub mod provider_detect;
pub mod profile;
pub mod artifact;
pub mod re_tools;
pub mod re_integration;
pub mod poc_gate;
pub mod codeindex;
pub mod credtest;
pub mod custom_providers;
pub mod kernel_recon;
pub mod winbin_harvest;
pub mod agentic_tools;
pub mod privesc;
pub mod svc_probe;
pub mod jwt_probe;
pub mod nday_restore;
pub mod deep_sast;
pub mod disclosure;
pub mod dns_probe;
pub mod finding_dedup;
pub mod hypothesis;
pub mod ssl_probe;
pub mod graphql_probe;
pub mod cloud_probe;
pub mod browser_handoff;
pub mod chisel_pivot;
pub mod goals;
pub mod keystore;
pub mod playbook;
pub mod threat_actors;
pub mod toolbox;
pub mod traces;
pub mod traffic_record;
pub mod traffic_store;
pub mod transport;
pub mod pivot;
pub mod types;
pub mod usage;
pub mod typesafe;
pub mod typesafe_agent;
pub mod tunnel;
pub mod uncertainty;
pub mod validation;
pub mod waf;
pub mod wire;
pub mod wire_facts;
pub mod vision;

pub use agents::{Agent, Library};
pub use mcp_hot_reload::{McpReloader, add_server as mcp_add_server, remove_server as mcp_remove_server};
pub use models::{
    cli_binary_for, ensure_playwright_mcp, installed_cli_backends, mcp_supported, provider_for,
    providers, write_mcp_config, ChatClient, ModelRef, Provider,
};
pub use pipeline::{run_container, run_greybox, run_host, run_mobile, run_whitebox, RunOutput};
pub use pipeline::run;
pub use reactive_bridge::run_reactive;
pub use knowledge_graph::{EdgeKind, KnowledgeGraph, NodeKind};
pub use memory::{Memory, Query as MemoryQuery, Tier as MemoryTier};
pub use logship::{push_run, ship as ship_logs, Config as LogShipConfig, LogEvent, PushReport};
pub use limits::{clip as clip_output, env_cap};
pub use tunnel::TunnelConfig;
pub use pool::{ModelPool, Task};
pub use audit::{AuditLog, AuditRecord, KillReason, KillSwitch};
pub use capability::{Capability, TokenError};
pub use browser::{BrowserProbe, BrowserResult};
pub use budget::{Budget, Effort, Governor, Mode as BudgetMode, Order as BudgetOrder, Phase as BudgetPhase};
pub use chain::{AttackPath, Capability as ChainCapability, Link};
pub use attack_path::{Artifact, AttackPathGraph, Domain as AttackDomain, Impact as AttackImpact, NodeKind as PathNodeKind, Path as KillPath};
pub use claims::{Claim, ClaimSet, ClaimStatus, Decision, EvidenceLedger};
pub use policy::{Act, ActionKind, BlastRadius, EngagementPolicy, Environment, Protocol, Risk, RiskDecision, SafetyPolicy};
pub use prosecutor::{ProsecutorVerdict, PROSECUTOR_SYS};
pub use replay::{ReplayEngine, ReqSpec};
pub use scope::{Action as ScopeAction, Decision as ScopeDecision, ScopePolicy};
pub use types::{Finding, RunConfig};
pub use uncertainty::{assess as assess_uncertainty, Assessment, Gap, Rounds};
pub use validation::{judge as judge_finding, CweValidator, Evidence, Verdict};
pub use adaptive::{AdaptiveEngine, AdaptivePayload, Encoding, Outcome, PayloadRecord};
pub use request_analyzer::{analyze as analyze_response, diff as diff_responses, ResponseAnalysis, ResponseDiff};
pub use exploration_graph::{AssetGraph, AssetKind, DualGraph, ExplorationGraph, ExplorationKind};
pub use planner::{Planner, PlannerConfig, PlannerIntent, IntentAction, TodoList, Negotiator, AgentBid, AgentProfile, NegotiationResult};
pub use noise_governor::{NoiseGovernor, GovernorConfig, RequestDecision, GovernorStats};


/// Download bytes over HTTPS with a bounded timeout. Used by the app to fetch
/// the pinned agent library when it is not present next to the binary.
pub async fn fetch_bytes(url: &str, timeout_secs: u64) -> anyhow::Result<Vec<u8>> {
    let b = reqwest::Client::new()
        .get(url)
        .header("user-agent", "neurosploit")
        .timeout(std::time::Duration::from_secs(timeout_secs))
        .send().await?
        .error_for_status()?
        .bytes().await?;
    Ok(b.to_vec())
}
