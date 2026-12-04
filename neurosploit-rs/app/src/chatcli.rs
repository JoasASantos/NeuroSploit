//! Conversational access to the engagement.
//!
//! The REPL is a slash-command console and `run` is a whole engagement. Neither
//! answers "what did we actually find on this target, and what should I look at
//! next" — the question an operator asks most and currently answers by reading
//! JSON out of `runs/`.
//!
//! This streams a completion with the engagement's own records available as
//! context, so an answer can cite a real finding rather than describe the class
//! of thing it might be. The web console drives it; the shape is a JSON message
//! on stdin and JSON lines on stdout, so neither side parses prose.

use harness::models::ModelRef;
use harness::pool::{ModelPool, Task};
use serde::{Deserialize, Serialize};
use std::io::Write;
use std::path::Path;

#[derive(Debug, Deserialize)]
pub struct ChatRequest {
    /// The operator's message.
    pub message: String,
    /// Prior turns, oldest first. Roles are "user" and "assistant".
    #[serde(default)]
    pub history: Vec<ChatTurn>,
    /// Engagement records the operator referenced with `@`.
    #[serde(default)]
    pub refs: Vec<ChatRef>,
    /// `provider:model`. Empty picks whatever the pool would.
    #[serde(default)]
    pub model: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChatTurn {
    pub role: String,
    pub content: String,
}

/// A reference the operator attached, resolved from disk before the model sees
/// it. `kind` is one of: run, finding, target.
#[derive(Debug, Clone, Deserialize)]
pub struct ChatRef {
    pub kind: String,
    pub id: String,
}

#[derive(Debug, Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
enum Event<'a> {
    /// Which model answered, so the console can show it.
    Model { label: String },
    /// What the `@` references resolved to, so an operator can see that a
    /// reference landed — a silently unresolved one would read as the model
    /// simply not knowing.
    Context { resolved: Vec<String>, missing: Vec<String> },
    Text { text: &'a str },
    Usage { input: u64, output: u64, usd: f64 },
    Error { message: String },
    Done,
}

fn emit(e: &Event<'_>) {
    if let Ok(s) = serde_json::to_string(e) {
        println!("{s}");
        let _ = std::io::stdout().flush();
    }
}

const SYSTEM: &str = "\
You are NeuroSploit's engagement assistant, talking to the operator running the test.

You have the engagement's own records. Answer from them. When you state a \
finding, name it and say which run it came from; when the records do not cover \
something, say so rather than describing what such a finding usually looks like.

Be concise and concrete. The operator is a penetration tester: skip the \
definitions, skip the warnings about testing only with authorization — they are \
running an authorized engagement and the scope is already enforced elsewhere.

When asked what to do next, prefer a specific next action against a specific \
endpoint or host over a checklist.";

/// Read one run's summary, trimmed to what is worth spending context on.
fn run_context(base: &Path, id: &str) -> Option<String> {
    let dir = base.join("runs").join(id);
    let findings_path = dir.join("findings.json");
    let raw = std::fs::read_to_string(&findings_path).ok()?;
    let findings: Vec<serde_json::Value> = serde_json::from_str(&raw).ok()?;

    let mut out = format!("## Run {id}\n");
    if let Ok(meta) = std::fs::read_to_string(dir.join("summary.json")) {
        if let Ok(v) = serde_json::from_str::<serde_json::Value>(&meta) {
            if let Some(t) = v.get("target").and_then(|x| x.as_str()) {
                out.push_str(&format!("target: {t}\n"));
            }
        }
    }
    out.push_str(&format!("{} finding(s)\n", findings.len()));

    for f in findings.iter().take(40) {
        let g = |k: &str| f.get(k).and_then(|v| v.as_str()).unwrap_or("");
        out.push_str(&format!(
            "\n- [{}] {}\n  endpoint: {}\n  cwe: {}\n  evidence: {}\n",
            g("severity"), g("title"), g("endpoint"), g("cwe"),
            g("evidence").chars().take(400).collect::<String>().replace('\n', " "),
        ));
    }
    if findings.len() > 40 {
        out.push_str(&format!("\n({} more finding(s) not shown)\n", findings.len() - 40));
    }
    Some(out)
}

/// Every finding across every run whose title or target matches, so "@finding
/// sqli" reaches the ones that exist rather than the ones a model recalls.
fn finding_context(base: &Path, query: &str) -> Option<String> {
    let q = query.to_ascii_lowercase();
    let runs = std::fs::read_dir(base.join("runs")).ok()?;
    let mut hits = Vec::new();

    for entry in runs.flatten() {
        let id = entry.file_name().to_string_lossy().to_string();
        let Ok(raw) = std::fs::read_to_string(entry.path().join("findings.json")) else { continue };
        let Ok(findings) = serde_json::from_str::<Vec<serde_json::Value>>(&raw) else { continue };
        for f in findings {
            let g = |k: &str| f.get(k).and_then(|v| v.as_str()).unwrap_or("").to_string();
            let hay = format!("{} {} {}", g("title"), g("endpoint"), g("cwe")).to_ascii_lowercase();
            if hay.contains(&q) {
                hits.push(format!(
                    "- [{}] {} ({})\n  endpoint: {}\n  run: {id}\n  evidence: {}",
                    g("severity"), g("title"), g("cwe"), g("endpoint"),
                    g("evidence").chars().take(300).collect::<String>().replace('\n', " "),
                ));
            }
            if hits.len() >= 25 { break; }
        }
        if hits.len() >= 25 { break; }
    }

    if hits.is_empty() {
        return None;
    }
    Some(format!("## Findings matching \"{query}\"\n{}\n", hits.join("\n")))
}

/// Every run against a target, newest first.
fn target_context(base: &Path, target: &str) -> Option<String> {
    let t = target.to_ascii_lowercase();
    let runs = std::fs::read_dir(base.join("runs")).ok()?;
    let mut lines = Vec::new();

    for entry in runs.flatten() {
        let id = entry.file_name().to_string_lossy().to_string();
        if !id.to_ascii_lowercase().contains(&t.replace(['.', ':', '/'], "_")) {
            continue;
        }
        let n = std::fs::read_to_string(entry.path().join("findings.json"))
            .ok()
            .and_then(|r| serde_json::from_str::<Vec<serde_json::Value>>(&r).ok())
            .map(|v| v.len())
            .unwrap_or(0);
        lines.push(format!("- {id}: {n} finding(s)"));
    }

    if lines.is_empty() {
        return None;
    }
    lines.sort();
    lines.reverse();
    Some(format!("## Runs against {target}\n{}\n", lines.join("\n")))
}

pub async fn handle(base: &Path) -> anyhow::Result<()> {
    let mut raw = String::new();
    std::io::Read::read_to_string(&mut std::io::stdin(), &mut raw)?;
    let req: ChatRequest = serde_json::from_str(&raw)
        .map_err(|e| anyhow::anyhow!("malformed request: {e}"))?;

    // Resolve references first: an unresolved one must be visible, not silently
    // absent from the prompt.
    let mut blocks = Vec::new();
    let mut resolved = Vec::new();
    let mut missing = Vec::new();
    for r in &req.refs {
        let got = match r.kind.as_str() {
            "run" => run_context(base, &r.id),
            "finding" => finding_context(base, &r.id),
            "target" => target_context(base, &r.id),
            _ => None,
        };
        match got {
            Some(b) => { blocks.push(b); resolved.push(format!("{}:{}", r.kind, r.id)); }
            None => missing.push(format!("{}:{}", r.kind, r.id)),
        }
    }
    emit(&Event::Context { resolved, missing });

    let models: Vec<ModelRef> = if req.model.trim().is_empty() {
        Vec::new()
    } else {
        vec![ModelRef::parse(req.model.trim())]
    };
    let pool = ModelPool::new(models, 1);

    let mut user = String::new();
    if !blocks.is_empty() {
        user.push_str("# Engagement records\n\n");
        user.push_str(&blocks.join("\n---\n"));
        user.push_str("\n\n");
    }
    if !req.history.is_empty() {
        user.push_str("# Conversation so far\n\n");
        for t in req.history.iter().rev().take(20).rev() {
            let who = if t.role == "assistant" { "Assistant" } else { "Operator" };
            user.push_str(&format!("{who}: {}\n\n", t.content));
        }
    }
    user.push_str("# Operator's message\n\n");
    user.push_str(&req.message);

    match pool.complete_routed(Task::Default, "chat", SYSTEM, &user).await {
        Ok((m, text)) => {
            emit(&Event::Model { label: m.label() });
            emit(&Event::Text { text: &text });
            let led = harness::budget::cost_ledger();
            emit(&Event::Usage {
                input: (user.len() / 4) as u64,
                output: (text.len() / 4) as u64,
                usd: led.total_usd(),
            });
            emit(&Event::Done);
        }
        Err(e) => {
            emit(&Event::Error { message: e.to_string() });
            emit(&Event::Done);
        }
    }
    Ok(())
}
