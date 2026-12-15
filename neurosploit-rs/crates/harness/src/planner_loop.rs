//! Planner/Worker architecture for intent-driven autonomous exploration.
//!
//! Opt-in via `NEUROSPLOIT_PLANNER=1`. When enabled, the pipeline delegates
//! exploitation to a planning loop:
//!
//! 1. **Planner** reads the exploration graph (recon, findings, assets, facts)
//!    and emits 1–5 `ExplorationIntent`s — concrete investigation directions.
//! 2. **Workers** claim intents, execute them (via skills or generic prompts),
//!    and write results (findings, facts, assets) back into the graph.
//! 3. The planner re-reads the enriched graph and emits follow-up intents.
//! 4. Loop until: no new intents, budget exhausted, or max rounds reached.

use std::collections::HashSet;
use std::sync::Arc;
use tokio::sync::{mpsc::Sender, Mutex};
use futures::stream::{self, StreamExt};
use serde::{Deserialize, Serialize};

use crate::types::Finding;
use crate::pool::{ModelPool, Task};

/// Whether the planner loop is enabled (env gate).
pub fn enabled() -> bool {
    std::env::var("NEUROSPLOIT_PLANNER")
        .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
        .unwrap_or(false)
}

fn max_rounds() -> u32 {
    std::env::var("NEUROSPLOIT_PLANNER_ROUNDS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(5)
        .min(12)
}

fn max_intents_per_round() -> usize {
    std::env::var("NEUROSPLOIT_PLANNER_INTENTS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(5)
        .min(10)
}

// ─── Data types ──────────────────────────────────────────────────────────────

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum IntentStatus {
    Pending,
    Running,
    Done,
    Failed,
}

impl Default for IntentStatus {
    fn default() -> Self { Self::Pending }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct IntentResult {
    pub findings: Vec<Finding>,
    pub facts: Vec<String>,
    pub assets: Vec<Asset>,
    pub raw_text: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ExplorationIntent {
    pub id: String,
    pub goal: String,
    pub strategy: String,
    #[serde(default)]
    pub skill_hint: Option<String>,
    #[serde(default = "default_priority")]
    pub priority: f32,
    #[serde(default)]
    pub depends_on: Vec<String>,
    #[serde(default)]
    pub status: IntentStatus,
    #[serde(skip)]
    pub result: Option<IntentResult>,
}

fn default_priority() -> f32 { 0.5 }

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Asset {
    pub kind: String,
    pub value: String,
    #[serde(default)]
    pub source_intent: String,
}

// ─── Exploration graph (shared mutable state) ────────────────────────────────

#[derive(Default)]
pub struct ExplorationGraph {
    intents: Vec<ExplorationIntent>,
    pub facts: Vec<String>,
    pub assets: Vec<Asset>,
    pub closed_hypotheses: HashSet<String>,
    total_findings: usize,
}

impl ExplorationGraph {
    pub fn new() -> Self { Self::default() }

    pub fn add_intent(&mut self, intent: ExplorationIntent) {
        self.intents.push(intent);
    }

    pub fn add_intents(&mut self, intents: Vec<ExplorationIntent>) {
        self.intents.extend(intents);
    }

    /// Claim the next pending intent whose dependencies are all done.
    pub fn claim_next(&mut self) -> Option<usize> {
        let done_ids: HashSet<String> = self.intents.iter()
            .filter(|i| i.status == IntentStatus::Done)
            .map(|i| i.id.clone())
            .collect();

        for idx in 0..self.intents.len() {
            if self.intents[idx].status == IntentStatus::Pending
                && self.intents[idx].depends_on.iter().all(|d| done_ids.contains(d))
            {
                self.intents[idx].status = IntentStatus::Running;
                return Some(idx);
            }
        }
        None
    }

    /// Complete an intent with results.
    pub fn complete(&mut self, idx: usize, result: IntentResult) {
        if let Some(intent) = self.intents.get_mut(idx) {
            self.total_findings += result.findings.len();
            self.facts.extend(result.facts.clone());
            self.assets.extend(result.assets.clone());
            intent.status = IntentStatus::Done;
            intent.result = Some(result);
        }
    }

    /// Mark an intent as failed.
    pub fn fail(&mut self, idx: usize) {
        if let Some(intent) = self.intents.get_mut(idx) {
            intent.status = IntentStatus::Failed;
        }
    }

    pub fn add_fact(&mut self, fact: String) {
        if !self.facts.contains(&fact) {
            self.facts.push(fact);
        }
    }

    pub fn add_asset(&mut self, asset: Asset) {
        self.assets.push(asset);
    }

    pub fn close_hypothesis(&mut self, h: String) {
        self.closed_hypotheses.insert(h);
    }

    pub fn open_intents(&self) -> usize {
        self.intents.iter().filter(|i| i.status == IntentStatus::Pending).count()
    }

    pub fn all_findings(&self) -> Vec<Finding> {
        self.intents.iter()
            .filter_map(|i| i.result.as_ref())
            .flat_map(|r| r.findings.clone())
            .collect()
    }

    /// Compact summary for the planner prompt.
    pub fn summary(&self) -> String {
        let mut s = String::new();

        // Completed intents and their results
        let done: Vec<&ExplorationIntent> = self.intents.iter()
            .filter(|i| i.status == IntentStatus::Done)
            .collect();
        if !done.is_empty() {
            s.push_str(&format!("COMPLETED INVESTIGATIONS ({}):\n", done.len()));
            for i in &done {
                let finding_count = i.result.as_ref().map(|r| r.findings.len()).unwrap_or(0);
                s.push_str(&format!("  - [{}] {} → {} finding(s)\n", i.id, i.goal, finding_count));
                if let Some(ref r) = i.result {
                    for fact in &r.facts {
                        s.push_str(&format!("    fact: {}\n", fact));
                    }
                    for f in &r.findings {
                        s.push_str(&format!("    finding: [{}] {} @ {}\n", f.severity, f.title, f.endpoint));
                    }
                }
            }
        }

        // Failed intents
        let failed: Vec<&ExplorationIntent> = self.intents.iter()
            .filter(|i| i.status == IntentStatus::Failed)
            .collect();
        if !failed.is_empty() {
            s.push_str(&format!("FAILED INVESTIGATIONS ({}):\n", failed.len()));
            for i in &failed {
                s.push_str(&format!("  - [{}] {} (strategy: {})\n", i.id, i.goal, i.strategy));
            }
        }

        // Pending intents still in queue
        let pending = self.open_intents();
        if pending > 0 {
            s.push_str(&format!("PENDING: {} intent(s) still queued\n", pending));
        }

        // Assets discovered
        if !self.assets.is_empty() {
            s.push_str(&format!("DISCOVERED ASSETS ({}):\n", self.assets.len()));
            for a in self.assets.iter().take(30) {
                s.push_str(&format!("  - [{}] {}\n", a.kind, a.value));
            }
        }

        // Closed hypotheses
        if !self.closed_hypotheses.is_empty() {
            s.push_str(&format!("CLOSED HYPOTHESES (do NOT revisit): {}\n",
                self.closed_hypotheses.iter().take(20).cloned().collect::<Vec<_>>().join(", ")));
        }

        s.push_str(&format!("TOTAL FINDINGS SO FAR: {}\n", self.total_findings));
        s
    }
}

type SharedGraph = Arc<Mutex<ExplorationGraph>>;

// ─── Planner ─────────────────────────────────────────────────────────────────

const PLANNER_SYS: &str = "\
You are the PLANNER of an autonomous penetration testing system. Your role is to \
read the current exploration state (recon data, completed investigations, discovered \
assets, findings so far) and decide the NEXT investigation directions.\n\n\
You emit 1-5 ExplorationIntents — concrete, actionable investigation tasks for \
worker agents. Each intent has:\n\
- id: short unique slug (e.g. \"sqli-login\", \"ssrf-internal\", \"cred-reuse-admin\")\n\
- goal: what to achieve (e.g. \"Test login form for SQL injection\")\n\
- strategy: how to approach it (e.g. \"Use time-based blind SQLi with SLEEP payloads\")\n\
- skill_hint: optional skill name from the catalog that best matches\n\
- priority: 0.0-1.0 (1.0 = highest)\n\
- depends_on: list of intent IDs that must complete first (empty = can start now)\n\n\
RULES:\n\
- Do NOT repeat investigations that are already DONE or CLOSED.\n\
- CHAIN findings: if a credential was found, emit an intent to USE it.\n\
- ESCALATE: if a low-severity issue was found, emit an intent to chain it higher.\n\
- ADAPT: if an approach FAILED, suggest a different strategy, not the same one.\n\
- PRIORITIZE: high-impact paths first (RCE > data leak > info disclosure).\n\
- Be SPECIFIC: \"Test /api/users for IDOR\" not \"Look for vulnerabilities\".\n\
- When nothing promising remains, return an EMPTY array [] to end exploration.\n\n\
Reply with ONLY a JSON array of intents. No prose.";

/// Ask the planner LLM to emit the next batch of intents.
async fn plan_round(
    pool: &ModelPool,
    graph: &SharedGraph,
    recon: &str,
    target: &str,
    round: u32,
    tx: &Sender<String>,
) -> Vec<ExplorationIntent> {
    let graph_summary = graph.lock().await.summary();
    let user = format!(
        "TARGET: {target}\nROUND: {round}\n\nRECON DATA:\n{recon}\n\n\
         EXPLORATION STATE:\n{graph_summary}\n\n\
         Emit 1-{max} investigation intents as a JSON array, or [] if done.",
        target = target,
        round = round,
        recon = crate::limits::head(recon, 6000),
        graph_summary = graph_summary,
        max = max_intents_per_round(),
    );

    match pool.complete_routed(Task::Recon, "planner", PLANNER_SYS, &user).await {
        Ok((_model, text)) => parse_intents(&text, round),
        Err(e) => {
            let _ = tx.send(format!("🧭 planner round {round} failed: {e}")).await;
            vec![]
        }
    }
}

/// Parse intents from the planner's JSON response.
fn parse_intents(text: &str, round: u32) -> Vec<ExplorationIntent> {
    // Find the JSON array in the response
    let trimmed = text.trim();
    let json_str = if let Some(start) = trimmed.find('[') {
        if let Some(end) = trimmed.rfind(']') {
            &trimmed[start..=end]
        } else {
            return vec![];
        }
    } else {
        return vec![];
    };

    match serde_json::from_str::<Vec<ExplorationIntent>>(json_str) {
        Ok(mut intents) => {
            // Sanitize and limit
            intents.truncate(max_intents_per_round());
            for (i, intent) in intents.iter_mut().enumerate() {
                if intent.id.is_empty() {
                    intent.id = format!("r{round}-{i}");
                }
                intent.priority = intent.priority.clamp(0.0, 1.0);
                intent.status = IntentStatus::Pending;
                intent.result = None;
            }
            intents
        }
        Err(_) => {
            // Try to extract individual objects
            let mut intents = Vec::new();
            for (byte_offset, _) in json_str.match_indices('{') {
                let rest = &json_str[byte_offset..];
                if let Some(end) = find_closing_brace(rest) {
                    let obj_str = &rest[..=end];
                    if let Ok(mut intent) = serde_json::from_str::<ExplorationIntent>(obj_str) {
                        if intent.id.is_empty() {
                            intent.id = format!("r{round}-{}", intents.len());
                        }
                        intent.status = IntentStatus::Pending;
                        intent.result = None;
                        intents.push(intent);
                    }
                }
                if intents.len() >= max_intents_per_round() { break; }
            }
            intents
        }
    }
}

fn find_closing_brace(s: &str) -> Option<usize> {
    let mut depth = 0i32;
    let mut in_string = false;
    let mut prev_backslash = false;
    for (i, ch) in s.char_indices() {
        if in_string {
            if ch == '"' && !prev_backslash { in_string = false; }
            prev_backslash = ch == '\\' && !prev_backslash;
            continue;
        }
        match ch {
            '"' => in_string = true,
            '{' => depth += 1,
            '}' => { depth -= 1; if depth == 0 { return Some(i); } }
            _ => {}
        }
        prev_backslash = false;
    }
    None
}

// ─── Workers ─────────────────────────────────────────────────────────────────

const WORKER_SYS: &str = "\
You are a penetration testing WORKER executing a specific investigation intent. \
You have been assigned ONE task. Execute it thoroughly with real tool commands, \
prove each finding with evidence, and report what you discovered.\n\n\
AFTER exploitation, also report:\n\
1. FACTS: things you learned (e.g. \"backend is Django 4.2\", \"WAF blocks UNION SELECT\")\n\
2. ASSETS: things you discovered (credentials, internal hosts, API keys, tokens, endpoints)\n\
3. FINDINGS: confirmed vulnerabilities with evidence\n\n\
Reply with a JSON object: {\n\
  \"facts\": [\"fact1\", \"fact2\"],\n\
  \"assets\": [{\"kind\": \"credential\", \"value\": \"admin:password123\"}, ...],\n\
  \"findings\": [{standard finding fields}]\n\
}";

/// Execute a single intent as a worker.
async fn execute_intent(
    pool: &ModelPool,
    intent: &ExplorationIntent,
    target: &str,
    recon: &str,
    shared_block: &str,
    tx: &Sender<String>,
    workdir: Option<&str>,
) -> IntentResult {
    let user = format!(
        "AUTHORIZED engagement — explicit permission to test {target}.\n\n\
         {shared_block}\n\n\
         YOUR ASSIGNED TASK:\n\
         Goal: {goal}\n\
         Strategy: {strategy}\n\
         {skill_hint}\n\n\
         CONTEXT (recon summary):\n{recon}\n\n\
         Execute this investigation. Reply with a JSON object containing \
         \"facts\" (array of strings), \"assets\" (array of {{kind, value}}), \
         and \"findings\" (array of standard finding objects). All arrays may be empty.",
        target = target,
        shared_block = shared_block,
        goal = intent.goal,
        strategy = intent.strategy,
        skill_hint = intent.skill_hint.as_ref()
            .map(|s| format!("Suggested skill: {s}"))
            .unwrap_or_default(),
        recon = crate::limits::head(recon, 4000),
    );

    let label = format!("worker:{}", intent.id);
    match pool.complete_routed(Task::Exploit, &label, WORKER_SYS, &user).await {
        Ok((_model, text)) => {
            crate::traces::record(workdir, &label, &text);
            parse_worker_result(&text, &intent.id)
        }
        Err(e) => {
            let _ = tx.send(format!("  ✗ worker {} failed: {e}", intent.id)).await;
            IntentResult::default()
        }
    }
}

/// Parse the worker's structured JSON response.
fn parse_worker_result(text: &str, intent_id: &str) -> IntentResult {
    let mut result = IntentResult {
        raw_text: text.to_string(),
        ..Default::default()
    };

    // Try to parse the full structured response
    if let Some(start) = text.find('{') {
        let rest = &text[start..];
        if let Some(end) = find_closing_brace(rest) {
            let obj = &rest[..=end];
            if let Ok(parsed) = serde_json::from_str::<serde_json::Value>(obj) {
                // Extract facts
                if let Some(facts) = parsed.get("facts").and_then(|v| v.as_array()) {
                    for f in facts {
                        if let Some(s) = f.as_str() {
                            result.facts.push(s.to_string());
                        }
                    }
                }
                // Extract assets
                if let Some(assets) = parsed.get("assets").and_then(|v| v.as_array()) {
                    for a in assets {
                        let kind = a.get("kind").and_then(|v| v.as_str()).unwrap_or("unknown").to_string();
                        let value = a.get("value").and_then(|v| v.as_str()).unwrap_or("").to_string();
                        if !value.is_empty() {
                            result.assets.push(Asset {
                                kind,
                                value,
                                source_intent: intent_id.to_string(),
                            });
                        }
                    }
                }
                // Extract findings — delegate to existing parser
                if let Some(findings) = parsed.get("findings") {
                    let findings_text = serde_json::to_string(findings).unwrap_or_default();
                    result.findings = crate::pipeline::extract_findings(&findings_text, intent_id);
                }
            }
        }
    }

    // Fallback: also try to extract findings from the full text
    if result.findings.is_empty() {
        result.findings = crate::pipeline::extract_findings(text, intent_id);
    }

    // Prefix finding IDs with the intent
    for f in result.findings.iter_mut() {
        if !f.id.starts_with(&format!("{intent_id}-")) {
            f.id = format!("{intent_id}-{}", f.id);
        }
    }

    result
}

// ─── Main loop ───────────────────────────────────────────────────────────────

/// Configuration for the planner-driven run.
pub struct PlannerConfig<'a> {
    pub target: &'a str,
    pub recon: &'a str,
    pub shared_block: &'a str,
    pub concurrency: usize,
    pub workdir: Option<&'a str>,
}

/// Run the full planner→worker loop. Returns all findings collected.
pub async fn planner_driven_run(
    pool: &ModelPool,
    cfg: &PlannerConfig<'_>,
    initial_findings: &[Finding],
    tx: &Sender<String>,
) -> Vec<Finding> {
    let graph = Arc::new(Mutex::new(ExplorationGraph::new()));

    // Seed the graph with initial findings as completed work
    if !initial_findings.is_empty() {
        let mut g = graph.lock().await;
        g.add_intent(ExplorationIntent {
            id: "initial-wave".into(),
            goal: "Initial agent exploitation wave".into(),
            strategy: "Flat parallel agent execution".into(),
            skill_hint: None,
            priority: 1.0,
            depends_on: vec![],
            status: IntentStatus::Done,
            result: Some(IntentResult {
                findings: initial_findings.to_vec(),
                facts: vec![],
                assets: vec![],
                raw_text: String::new(),
            }),
        });
        g.total_findings = initial_findings.len();
        // Extract assets from initial findings
        for f in initial_findings {
            if !f.account.is_empty() && !f.secret.is_empty() {
                g.add_asset(Asset {
                    kind: "credential".into(),
                    value: format!("{}:{}", f.account, f.secret),
                    source_intent: "initial-wave".into(),
                });
            }
        }
    }

    let max = max_rounds();
    let mut all_findings: Vec<Finding> = Vec::new();
    let mut round = 1u32;

    let _ = tx.send(format!("🧭 planner loop: starting (max {max} rounds, {} initial finding(s))",
        initial_findings.len())).await;

    loop {
        if round > max {
            let _ = tx.send(format!("🧭 planner: max rounds ({max}) reached — stopping")).await;
            break;
        }
        if pool.stop_exploiting() {
            let _ = tx.send("🧭 planner: pool stopped — exiting".into()).await;
            break;
        }
        if crate::budget::cost_ledger().wrap_up_mode() {
            let _ = tx.send("🧭 planner: budget wrap-up mode — stopping new intents".into()).await;
            break;
        }

        // 1. Planner emits intents
        let _ = tx.send(format!("🧭 planner round {round}: analyzing exploration state...")).await;
        let new_intents = plan_round(pool, &graph, cfg.recon, cfg.target, round, tx).await;

        if new_intents.is_empty() {
            let _ = tx.send(format!("🧭 planner round {round}: no new intents — exploration complete")).await;
            break;
        }

        let intent_names: Vec<String> = new_intents.iter()
            .map(|i| format!("{}({})", i.id, i.goal.chars().take(40).collect::<String>()))
            .collect();
        let _ = tx.send(format!("🧭 planner round {round}: {} intent(s) — {}",
            new_intents.len(), intent_names.join(", "))).await;

        // Add to graph
        {
            let mut g = graph.lock().await;
            g.add_intents(new_intents);
        }

        // 2. Workers execute all claimable intents
        let mut round_findings: Vec<Finding> = Vec::new();
        loop {
            // Claim a batch of intents
            let mut batch: Vec<(usize, ExplorationIntent)> = Vec::new();
            {
                let mut g = graph.lock().await;
                while batch.len() < cfg.concurrency {
                    if let Some(idx) = g.claim_next() {
                        batch.push((idx, g.intents[idx].clone()));
                    } else {
                        break;
                    }
                }
            }
            if batch.is_empty() { break; }

            let _ = tx.send(format!("  ⚡ dispatching {} worker(s)", batch.len())).await;

            // Run workers in parallel
            let results: Vec<(usize, IntentResult)> = stream::iter(batch)
                .map(|(idx, intent)| {
                    let txc = tx.clone();
                    async move {
                        let _ = txc.send(format!("  ▶ worker {}: {}", intent.id, intent.goal)).await;
                        let result = execute_intent(
                            pool, &intent, cfg.target, cfg.recon,
                            cfg.shared_block, &txc, cfg.workdir,
                        ).await;
                        let _ = txc.send(format!("  ✓ worker {}: {} finding(s), {} fact(s), {} asset(s)",
                            intent.id, result.findings.len(), result.facts.len(), result.assets.len())).await;
                        (idx, result)
                    }
                })
                .buffer_unordered(cfg.concurrency.min(4))
                .collect()
                .await;

            // Write results back to graph
            {
                let mut g = graph.lock().await;
                for (idx, result) in results {
                    round_findings.extend(result.findings.clone());
                    // Log findings
                    for f in &result.findings {
                        let _ = tx.send(format!("finding: [{}] {} @ {}", f.severity, f.title, f.endpoint)).await;
                        if let Ok(j) = serde_json::to_string(f) {
                            let _ = tx.send(format!("finding_json: {j}")).await;
                        }
                    }
                    if result.findings.is_empty() && result.facts.is_empty() && result.assets.is_empty() {
                        g.fail(idx);
                    } else {
                        g.complete(idx, result);
                    }
                }
            }
        }

        if round_findings.is_empty() {
            let _ = tx.send(format!("🧭 planner round {round}: workers found nothing new")).await;
        } else {
            let _ = tx.send(format!("🧭 planner round {round}: {} new finding(s)", round_findings.len())).await;
        }
        all_findings.extend(round_findings);
        round += 1;
    }

    let total = all_findings.len();
    let graph_state = graph.lock().await;
    let _ = tx.send(format!(
        "🧭 planner loop complete: {} finding(s), {} fact(s), {} asset(s) across {} round(s)",
        total, graph_state.facts.len(), graph_state.assets.len(), round - 1
    )).await;

    // Persist graph summary
    if let Some(wd) = cfg.workdir {
        let path = std::path::Path::new(wd).join("planner_graph.json");
        let summary = graph_state.summary();
        let _ = std::fs::write(&path, summary);
    }

    all_findings
}

// ─── Tests ───────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_intents_from_clean_json() {
        let text = r#"[
            {"id": "sqli-1", "goal": "Test login for SQLi", "strategy": "time-based blind", "priority": 0.9},
            {"id": "xss-1", "goal": "Test search for XSS", "strategy": "reflected payloads", "priority": 0.7}
        ]"#;
        let intents = parse_intents(text, 1);
        assert_eq!(intents.len(), 2);
        assert_eq!(intents[0].id, "sqli-1");
        assert_eq!(intents[0].priority, 0.9);
        assert_eq!(intents[1].id, "xss-1");
        assert!(intents.iter().all(|i| i.status == IntentStatus::Pending));
    }

    #[test]
    fn parse_intents_with_prose_wrapper() {
        let text = "Here are the next investigation directions:\n\n```json\n[\n{\"id\": \"test\", \"goal\": \"g\", \"strategy\": \"s\"}\n]\n```";
        let intents = parse_intents(text, 2);
        assert_eq!(intents.len(), 1);
        assert_eq!(intents[0].id, "test");
    }

    #[test]
    fn parse_intents_empty_array() {
        let text = "[]";
        assert!(parse_intents(text, 1).is_empty());
    }

    #[test]
    fn graph_claim_respects_dependencies() {
        let mut g = ExplorationGraph::new();
        g.add_intent(ExplorationIntent {
            id: "a".into(), goal: "first".into(), strategy: "s".into(),
            skill_hint: None, priority: 1.0, depends_on: vec![],
            status: IntentStatus::Pending, result: None,
        });
        g.add_intent(ExplorationIntent {
            id: "b".into(), goal: "depends on a".into(), strategy: "s".into(),
            skill_hint: None, priority: 1.0, depends_on: vec!["a".into()],
            status: IntentStatus::Pending, result: None,
        });

        // Should claim "a" first (no deps)
        let idx = g.claim_next().unwrap();
        assert_eq!(g.intents[idx].id, "a");

        // "b" should not be claimable yet (depends on "a" which is Running, not Done)
        assert!(g.claim_next().is_none());

        // Complete "a"
        g.complete(idx, IntentResult::default());

        // Now "b" should be claimable
        let idx2 = g.claim_next().unwrap();
        assert_eq!(g.intents[idx2].id, "b");
    }

    #[test]
    fn graph_summary_includes_key_sections() {
        let mut g = ExplorationGraph::new();
        g.add_intent(ExplorationIntent {
            id: "done-1".into(), goal: "Test XSS".into(), strategy: "reflected".into(),
            skill_hint: None, priority: 1.0, depends_on: vec![],
            status: IntentStatus::Done, result: Some(IntentResult {
                findings: vec![], facts: vec!["Backend is Express.js".into()],
                assets: vec![Asset { kind: "endpoint".into(), value: "/api/search".into(), source_intent: "done-1".into() }],
                raw_text: String::new(),
            }),
        });
        g.total_findings = 0;
        g.facts = vec!["Backend is Express.js".into()];
        g.assets = vec![Asset { kind: "endpoint".into(), value: "/api/search".into(), source_intent: "done-1".into() }];
        g.closed_hypotheses.insert("blind SQLi on login".into());

        let s = g.summary();
        assert!(s.contains("COMPLETED INVESTIGATIONS"));
        assert!(s.contains("Test XSS"));
        assert!(s.contains("DISCOVERED ASSETS"));
        assert!(s.contains("/api/search"));
        assert!(s.contains("CLOSED HYPOTHESES"));
        assert!(s.contains("blind SQLi on login"));
    }

    #[test]
    fn worker_result_parsing() {
        let text = r#"{"facts": ["WAF detected: Cloudflare"], "assets": [{"kind": "credential", "value": "admin:pass123"}], "findings": [{"id": "1", "title": "SQLi", "severity": "critical", "cwe": "89", "endpoint": "/login", "payload": "' OR 1=1--", "evidence": "HTTP 200 with admin panel", "impact": "auth bypass", "remediation": "parameterize", "confidence": 0.95}]}"#;
        let result = parse_worker_result(text, "sqli-1");
        assert_eq!(result.facts.len(), 1);
        assert_eq!(result.facts[0], "WAF detected: Cloudflare");
        assert_eq!(result.assets.len(), 1);
        assert_eq!(result.assets[0].kind, "credential");
        assert!(!result.findings.is_empty());
    }
}
