//! `neurosploit ad …` — AD evidence and dependency-gated chain planning.
//!
//! `classify` turns a saved tool output into typed AD receipts (deterministic).
//! `plan` reads a run's graph facts (plus any `--fact`) and prints the next AD
//! steps whose prerequisite facts are satisfied — the fact-gated AD chain.

use clap::Subcommand;
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::time::SystemTime;

#[derive(Subcommand)]
pub enum AdCmd {
    /// Show the next AD chain steps whose prerequisite facts already exist.
    Plan {
        /// Run directory or run id under ./runs (default: newest run).
        #[arg(long)]
        run: Option<String>,
        /// Extra fact(s) to consider, e.g. `ad:smbadmin:CORP\\a@10.0.0.5`.
        #[arg(long = "fact")]
        facts: Vec<String>,
        #[arg(long)]
        json: bool,
    },
    /// Classify a tool output file/text into AD receipts.
    Classify {
        /// Tool/catalog id, e.g. netexec, impacket-secretsdump, certipy.
        #[arg(long)]
        tool: String,
        /// Read the output from a file.
        #[arg(long)]
        file: Option<String>,
        /// Or pass the output inline.
        #[arg(long)]
        text: Option<String>,
        #[arg(long)]
        json: bool,
    },
}

fn resolve_run(spec: Option<&str>) -> Option<PathBuf> {
    if let Some(s) = spec {
        let p = PathBuf::from(s);
        if p.is_dir() {
            return Some(p);
        }
        for base in ["runs", ".neurosploit/runs"] {
            let q = Path::new(base).join(s);
            if q.is_dir() {
                return Some(q);
            }
        }
        return None;
    }
    let rd = std::fs::read_dir("runs").ok()?;
    let mut best: Option<(SystemTime, PathBuf)> = None;
    for e in rd.flatten() {
        let p = e.path();
        if !p.is_dir() {
            continue;
        }
        if !e.file_name().to_string_lossy().starts_with("ns-") {
            continue;
        }
        let Ok(md) = e.metadata() else { continue };
        let Ok(m) = md.modified() else { continue };
        if best.as_ref().map(|(t, _)| m > *t).unwrap_or(true) {
            best = Some((m, p));
        }
    }
    best.map(|(_, p)| p)
}

/// AD facts already in the run's exploration graph.
fn facts_from_run(dir: &Path) -> Vec<String> {
    let mut out = Vec::new();
    if let Ok(s) = std::fs::read_to_string(dir.join("graphs").join("reactive-state.json")) {
        if let Ok(v) = serde_json::from_str::<Value>(&s) {
            if let Some(nodes) = v.pointer("/graph/exploration/nodes").and_then(|x| x.as_array()) {
                for n in nodes {
                    if let Some(c) = n.get("content").and_then(|x| x.as_str()) {
                        if c.starts_with("ad:") {
                            out.push(c.to_string());
                        }
                    }
                }
            }
        }
    }
    out
}

pub async fn handle_ad(cmd: AdCmd) -> anyhow::Result<()> {
    let out: Value = match cmd {
        AdCmd::Plan { run, facts, .. } => {
            let dir = resolve_run(run.as_deref());
            let mut all: Vec<String> = Vec::new();
            if let Some(d) = &dir {
                all.extend(facts_from_run(d));
            }
            all.extend(facts);
            all.sort();
            all.dedup();
            let steps = harness::ad_recipe::plan(&all);
            json!({
                "run": dir.map(|d| d.display().to_string()),
                "facts": all,
                "next_steps": steps,
            })
        }
        AdCmd::Classify {
            tool, file, text, ..
        } => {
            let body = if let Some(t) = text {
                t
            } else if let Some(f) = file {
                std::fs::read_to_string(&f).map_err(|e| anyhow::anyhow!("{f}: {e}"))?
            } else {
                String::new()
            };
            let receipts = harness::ad_evidence::classify(&tool, &body);
            let facts: Vec<String> = receipts.iter().map(|r| r.fact()).collect();
            json!({ "tool": tool, "receipts": receipts, "facts": facts })
        }
    };
    println!(
        "{}",
        serde_json::to_string_pretty(&out).unwrap_or_else(|_| "{}".into())
    );
    Ok(())
}
