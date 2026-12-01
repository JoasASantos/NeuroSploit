//! `neurosploit c2x …` — external C2 session reuse (Sliver/Havoc/Mythic/CS).
//!
//! Import an exported session list, list what is known, and pick the best
//! existing session for a target so chain steps reuse footholds.

use clap::Subcommand;
use serde_json::{json, Value};

#[derive(Subcommand)]
pub enum C2xCmd {
    /// Import an exported session list from an external C2 (Sliver/Havoc/Mythic/CS).
    Import {
        /// sliver | havoc | mythic | cobaltstrike
        #[arg(long)]
        kind: String,
        /// Path to the exported JSON (array, or .sessions/.callbacks/.demons/.data).
        #[arg(long)]
        file: String,
        #[arg(long)]
        json: bool,
    },
    /// List imported external sessions.
    List {
        #[arg(long)]
        json: bool,
    },
    /// Pick the best existing session for a target (IP / host / user).
    Reuse {
        #[arg(long)]
        target: String,
        #[arg(long)]
        json: bool,
    },
    /// Discover sessions from any stdio MCP C2 server (Sliver/Havoc/Mythic/
    /// Adaptix or a custom `--command`) and import them.
    Sync {
        /// Built-in C2 profile: sliver | havoc | mythic | adaptix.
        #[arg(long)]
        profile: Option<String>,
        /// Arbitrary stdio MCP command (overrides --profile).
        #[arg(long)]
        command: Option<String>,
        /// Arg for --command (repeatable).
        #[arg(long = "arg")]
        args: Vec<String>,
        /// Env KEY=VAL for --command (repeatable).
        #[arg(long = "env")]
        env: Vec<String>,
        /// Session kind label (defaults to the profile name).
        #[arg(long)]
        kind: Option<String>,
        /// Explicit session-listing tool (default: auto-detect).
        #[arg(long)]
        tool: Option<String>,
        #[arg(long, default_value_t = 60)]
        timeout: u64,
        #[arg(long)]
        json: bool,
    },
    /// Print the redacted reuse prompt block injected into agent prompts.
    Context {
        #[arg(long)]
        json: bool,
    },
}

fn env_pairs(pairs: &[String]) -> Vec<(String, String)> {
    pairs
        .iter()
        .filter_map(|kv| kv.split_once('='))
        .map(|(k, v)| (k.trim().to_string(), harness::mcp_client::expand_vars(v.trim())))
        .filter(|(k, _)| !k.is_empty())
        .collect()
}

/// Resolve a profile to its stdio MCP command/args/env from mcp_profiles.
fn profile_stdio(name: &str) -> Option<(String, Vec<String>, Vec<(String, String)>)> {
    use harness::mcp_profiles::{profile, Profile};
    let p = match name.to_ascii_lowercase().as_str() {
        "sliver" | "sliverc2" => Profile::SliverC2,
        "havoc" | "havocc2" => Profile::HavocC2,
        "mythic" | "mythicc2" => Profile::MythicC2,
        "adaptix" | "adaptixc2" => Profile::AdaptixC2,
        _ => return None,
    };
    let cfg = profile(&p).config;
    let command = cfg.get("command").and_then(|x| x.as_str())?.to_string();
    let args = cfg
        .get("args")
        .and_then(|x| x.as_array())
        .map(|a| {
            a.iter()
                .filter_map(|v| v.as_str())
                .map(harness::mcp_client::expand_vars)
                .collect()
        })
        .unwrap_or_default();
    let env = cfg
        .get("env")
        .and_then(|x| x.as_object())
        .map(|o| {
            o.iter()
                .map(|(k, v)| {
                    (
                        k.clone(),
                        harness::mcp_client::expand_vars(v.as_str().unwrap_or("")),
                    )
                })
                .collect()
        })
        .unwrap_or_default();
    Some((command, args, env))
}

pub async fn handle_c2x(cmd: C2xCmd) -> anyhow::Result<()> {
    let out: Value = match cmd {
        C2xCmd::Import { kind, file, .. } => {
            let body = std::fs::read_to_string(&file).map_err(|e| anyhow::anyhow!("{file}: {e}"))?;
            let all = harness::c2_reuse::import(&kind, &body).map_err(|e| anyhow::anyhow!(e))?;
            json!({ "ok": true, "imported_kind": kind, "total": all.len(), "sessions": all })
        }
        C2xCmd::List { .. } => {
            let all = harness::c2_reuse::load();
            json!({ "total": all.len(), "sessions": all })
        }
        C2xCmd::Reuse { target, .. } => {
            let all = harness::c2_reuse::load();
            match harness::c2_reuse::select(&all, &target) {
                Some(s) => json!({ "ok": true, "target": target, "session": s }),
                None => json!({ "ok": false, "target": target, "error": "no existing session matches this target" }),
            }
        }
        C2xCmd::Sync {
            profile,
            command,
            args,
            env,
            kind,
            tool,
            timeout,
            ..
        } => {
            let (cmd, arglist, envlist, kind) = if let Some(c) =
                command.as_deref().map(str::trim).filter(|c| !c.is_empty())
            {
                (
                    c.to_string(),
                    args.clone(),
                    env_pairs(&env),
                    kind.clone().unwrap_or_else(|| "custom".to_string()),
                )
            } else if let Some(p) = profile.as_deref() {
                match profile_stdio(p) {
                    Some((cmd, mut a, e)) => {
                        a.extend(args.iter().cloned());
                        (
                            cmd,
                            a,
                            e,
                            kind.clone().unwrap_or_else(|| p.to_string()),
                        )
                    }
                    None => {
                        return Err(anyhow::anyhow!(
                            "unknown/incompatible profile '{p}' — use --command for a custom stdio MCP server (Cobalt Strike is HTTP: export its sessions and use `c2x import`)"
                        ))
                    }
                }
            } else {
                return Err(anyhow::anyhow!(
                    "pass --profile <sliver|havoc|mythic|adaptix> or --command <stdio-mcp>"
                ));
            };
            let report =
                harness::c2_reuse::sync_stdio(&cmd, &arglist, &envlist, &kind, tool.as_deref(), timeout)
                    .await
                    .map_err(|e| anyhow::anyhow!(e))?;
            json!({ "ok": true, "sync": report, "total": harness::c2_reuse::load().len() })
        }
        C2xCmd::Context { .. } => json!({ "context": harness::c2_reuse::context() }),
    };
    println!(
        "{}",
        serde_json::to_string_pretty(&out).unwrap_or_else(|_| "{}".into())
    );
    Ok(())
}
