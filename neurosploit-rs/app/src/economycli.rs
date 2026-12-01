//! `neurosploit economy …` command surface.
//!
//! Drives the credential/artifact economy: harvested secrets (JS/source/config)
//! and phishing captures, redacted listing, on-demand secret retrieval, and
//! `creds.yaml` export so the harness reuses them for authenticated testing.

use clap::Subcommand;
use serde_json::{json, Value};
use std::path::PathBuf;

#[derive(Subcommand)]
pub enum EconomyCmd {
    /// List artifacts (secrets redacted).
    List {
        #[arg(long, default_value_t = 100)]
        limit: usize,
        #[arg(long)]
        json: bool,
    },
    /// Show counts by kind/source and whether the economy is enabled.
    Status {
        #[arg(long)]
        json: bool,
    },
    /// Harvest secrets from a file or directory (JS / source / config).
    Harvest {
        #[arg(long)]
        file: String,
        #[arg(long, default_value = "source")]
        source: String,
        #[arg(long, default_value = "")]
        host: String,
        #[arg(long)]
        json: bool,
    },
    /// Print raw secret material for one artifact (local operator only).
    Secret {
        #[arg(long)]
        id: String,
        #[arg(long)]
        json: bool,
    },
    /// Export reusable cookies/tokens/keys to a creds.yaml.
    Export {
        #[arg(long)]
        path: Option<String>,
        #[arg(long)]
        json: bool,
    },
    /// Print the redacted reuse context that is injected into agent prompts.
    Reuse {
        #[arg(long)]
        json: bool,
    },
}

pub async fn handle_economy(cmd: EconomyCmd) -> anyhow::Result<()> {
    let out: Value = match cmd {
        EconomyCmd::List { limit, .. } => Ok(harness::economy::list(limit).await),
        EconomyCmd::Status { .. } => Ok(harness::economy::summary().await),
        EconomyCmd::Harvest {
            file, source, host, ..
        } => harness::economy::harvest_path(std::path::Path::new(&file), &source, &host)
            .await
            .map(|n| json!({ "ok": true, "imported": n, "path": file })),
        EconomyCmd::Secret { id, .. } => harness::economy::secret(&id).await,
        EconomyCmd::Export { path, .. } => {
            let p = path
                .map(PathBuf::from)
                .unwrap_or_else(|| harness::economy::economy_dir().join("creds.yaml"));
            harness::economy::export_creds_yaml(&p)
                .await
                .map(|n| json!({ "ok": true, "written": n, "path": p.display().to_string() }))
        }
        EconomyCmd::Reuse { .. } => Ok(json!({ "context": harness::economy::context().await })),
    }
    .map_err(|e: String| anyhow::anyhow!(e))?;

    println!(
        "{}",
        serde_json::to_string_pretty(&out).unwrap_or_else(|_| "{}".into())
    );
    Ok(())
}
