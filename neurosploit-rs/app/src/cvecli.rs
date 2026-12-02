//! `neurosploit cve …` — fingerprint → CVE lookup (offline index + NVD).

use clap::Subcommand;
use serde_json::{json, Value};

#[derive(Subcommand)]
pub enum CveCmd {
    /// Look up CVEs for an exact product+version.
    Lookup {
        #[arg(long)]
        product: String,
        #[arg(long)]
        version: String,
        /// Also query the NVD 2.0 API (needs network).
        #[arg(long)]
        online: bool,
        #[arg(long, default_value_t = 20)]
        timeout: u64,
        #[arg(long)]
        json: bool,
    },
    /// Extract fingerprints from a banner/header/nmap file or text, then look up CVEs.
    Fingerprint {
        #[arg(long)]
        file: Option<String>,
        #[arg(long)]
        text: Option<String>,
        #[arg(long)]
        online: bool,
        #[arg(long, default_value_t = 20)]
        timeout: u64,
        #[arg(long)]
        json: bool,
    },
}

pub async fn handle_cve(cmd: CveCmd) -> anyhow::Result<()> {
    let out: Value = match cmd {
        CveCmd::Lookup {
            product,
            version,
            online,
            timeout,
            ..
        } => {
            let fps = vec![harness::cve_lookup::Fingerprint {
                product: product.to_ascii_lowercase(),
                version,
                source: "cli".into(),
            }];
            let hits = harness::cve_lookup::lookup(&fps, online, timeout).await;
            json!({ "fingerprints": fps, "hits": hits, "online": online })
        }
        CveCmd::Fingerprint {
            file,
            text,
            online,
            timeout,
            ..
        } => {
            let body = if let Some(t) = text {
                t
            } else if let Some(f) = file {
                std::fs::read_to_string(&f).map_err(|e| anyhow::anyhow!("{f}: {e}"))?
            } else {
                String::new()
            };
            let fps = harness::cve_lookup::extract(&body);
            let hits = harness::cve_lookup::lookup(&fps, online, timeout).await;
            json!({ "fingerprints": fps, "hits": hits, "online": online })
        }
    };
    println!(
        "{}",
        serde_json::to_string_pretty(&out).unwrap_or_else(|_| "{}".into())
    );
    Ok(())
}
