//! `neurosploit checkpoint …` — inspect the high-impact action gate.

use clap::Subcommand;
use serde_json::{json, Value};

#[derive(Subcommand)]
pub enum CheckpointCmd {
    /// Classify a tool/action and show the gate decision under the current mode.
    Classify {
        /// Catalog tool id, e.g. impacket-secretsdump / certipy / nmap.
        #[arg(long)]
        tool: String,
        /// Args / command as the agent would pass them (may start with `-`).
        #[arg(long, default_value = "", allow_hyphen_values = true)]
        args: String,
        #[arg(long)]
        json: bool,
    },
}

pub async fn handle_checkpoint(cmd: CheckpointCmd) -> anyhow::Result<()> {
    let out: Value = match cmd {
        CheckpointCmd::Classify { tool, args, .. } => {
            let verdict = harness::checkpoint::classify(&tool, &args);
            let decision = harness::checkpoint::gate(&tool, &args);
            let mode = format!("{:?}", harness::checkpoint::Enforcement::from_env());
            json!({ "tool": tool, "args": args, "mode": mode, "verdict": verdict, "decision": decision })
        }
    };
    println!(
        "{}",
        serde_json::to_string_pretty(&out).unwrap_or_else(|_| "{}".into())
    );
    Ok(())
}
