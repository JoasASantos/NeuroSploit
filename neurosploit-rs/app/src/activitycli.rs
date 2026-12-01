//! `neurosploit activity …` — step-level worker activity store.
//!
//! Workers query each other's execution steps (Artex-style process-level
//! information exchange) without reading the whole transcript:
//! `list` (intents), `search` (keyword across tool/args/output), `get` (one
//! intent's steps, optionally specific step ids).

use clap::Subcommand;
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::time::SystemTime;

#[derive(Subcommand)]
pub enum ActivityCmd {
    /// List the run's intents and their step/worker summary (newest first).
    List {
        /// Run directory or run id under ./runs (default: newest run).
        #[arg(long)]
        run: Option<String>,
        #[arg(long, default_value_t = 50)]
        limit: usize,
        #[arg(long)]
        json: bool,
    },
    /// Search every worker's steps for a keyword (tool / command / output).
    Search {
        #[arg(long)]
        run: Option<String>,
        #[arg(long)]
        q: String,
        /// Skip this worker's own steps (the caller's name).
        #[arg(long)]
        exclude: Option<String>,
        #[arg(long, default_value_t = 50)]
        limit: usize,
        #[arg(long)]
        json: bool,
    },
    /// Full steps for one intent (optionally only specific step ids).
    Get {
        #[arg(long)]
        run: Option<String>,
        #[arg(long)]
        intent: String,
        /// Restrict to these step ids (repeatable). Empty = all.
        #[arg(long = "step")]
        steps: Vec<String>,
        #[arg(long)]
        json: bool,
    },
}

fn resolve_run(spec: Option<&str>) -> Option<String> {
    if let Some(s) = spec {
        let p = PathBuf::from(s);
        if p.is_dir() {
            return Some(p.display().to_string());
        }
        for base in ["runs", ".neurosploit/runs"] {
            let q = Path::new(base).join(s);
            if q.is_dir() {
                return Some(q.display().to_string());
            }
        }
        return None;
    }
    latest_run()
}

fn latest_run() -> Option<String> {
    let rd = std::fs::read_dir("runs").ok()?;
    let mut best: Option<(SystemTime, String)> = None;
    for e in rd.flatten() {
        let p = e.path();
        if !p.is_dir() {
            continue;
        }
        let name = e.file_name().to_string_lossy().to_string();
        if !name.starts_with("ns-") {
            continue;
        }
        let Ok(md) = e.metadata() else { continue };
        let Ok(m) = md.modified() else { continue };
        if best.as_ref().map(|(t, _)| m > *t).unwrap_or(true) {
            best = Some((m, p.display().to_string()));
        }
    }
    best.map(|(_, p)| p)
}

pub async fn handle_activity(cmd: ActivityCmd) -> anyhow::Result<()> {
    let out: Value = match cmd {
        ActivityCmd::List { run, limit, .. } => {
            let wd = resolve_run(run.as_deref());
            let all = harness::activity::list(wd.as_deref());
            let total = all.len();
            let intents: Vec<_> = all.into_iter().take(limit).collect();
            json!({ "run": wd, "total": total, "intents": intents })
        }
        ActivityCmd::Search {
            run, q, exclude, limit, ..
        } => {
            let wd = resolve_run(run.as_deref());
            let hits = harness::activity::search(wd.as_deref(), &q, exclude.as_deref(), limit);
            json!({ "run": wd, "query": q, "hits": hits })
        }
        ActivityCmd::Get {
            run, intent, steps, ..
        } => {
            let wd = resolve_run(run.as_deref());
            let steps = harness::activity::get(wd.as_deref(), &intent, Some(&steps));
            json!({ "run": wd, "intent": intent, "steps": steps })
        }
    };
    println!(
        "{}",
        serde_json::to_string_pretty(&out).unwrap_or_else(|_| "{}".into())
    );
    Ok(())
}
