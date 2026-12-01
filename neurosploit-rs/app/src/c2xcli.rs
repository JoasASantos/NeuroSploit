//! `neurosploit c2x …` — external C2 session reuse (any MCP, not just ours).
//!
//! Import an exported session list, or sync directly from any MCP C2 server
//! (stdio or HTTP): Sliver/Havoc/Mythic/Adaptix/Cobalt Strike or a custom
//! `--command`/`--http` server. Then pick and task the best existing session.

use clap::Subcommand;
use serde_json::{json, Value};

#[derive(Subcommand)]
pub enum C2xCmd {
    /// Import an exported session list from an external C2.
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
    /// Discover sessions from any MCP C2 server (stdio or HTTP) and import them.
    Sync {
        /// Built-in C2 profile: sliver | havoc | mythic | adaptix | cobaltstrike.
        #[arg(long)]
        profile: Option<String>,
        /// Arbitrary stdio MCP command (overrides --profile).
        #[arg(long)]
        command: Option<String>,
        #[arg(long = "arg")]
        args: Vec<String>,
        #[arg(long = "env")]
        env: Vec<String>,
        /// HTTP MCP endpoint (Streamable HTTP), e.g. Cobalt Strike.
        #[arg(long)]
        http: Option<String>,
        /// HTTP header `Key: Value` (repeatable) for --http.
        #[arg(long = "header")]
        headers: Vec<String>,
        #[arg(long)]
        kind: Option<String>,
        #[arg(long)]
        tool: Option<String>,
        #[arg(long, default_value_t = 60)]
        timeout: u64,
        #[arg(long)]
        json: bool,
    },
    /// Execute a command through the best existing session (auto-task a reused
    /// foothold). High-impact commands are gated by the operator checkpoint.
    Task {
        /// Target IP / host / user to match an existing session.
        #[arg(long)]
        target: String,
        /// Shell command to run on the target.
        #[arg(long, allow_hyphen_values = true)]
        cmd: String,
        /// Built-in C2 profile: sliver | havoc | mythic | adaptix | cobaltstrike.
        #[arg(long)]
        profile: Option<String>,
        /// Arbitrary stdio MCP command (overrides --profile).
        #[arg(long)]
        mcp: Option<String>,
        #[arg(long = "mcp-arg")]
        mcp_args: Vec<String>,
        #[arg(long = "mcp-env")]
        mcp_env: Vec<String>,
        /// HTTP MCP endpoint (Streamable HTTP), e.g. Cobalt Strike.
        #[arg(long)]
        http: Option<String>,
        #[arg(long = "header")]
        headers: Vec<String>,
        #[arg(long)]
        kind: Option<String>,
        /// Explicit exec tool (default: auto-detect).
        #[arg(long)]
        tool: Option<String>,
        #[arg(long, default_value_t = 120)]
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

fn header_pairs(pairs: &[String]) -> Vec<(String, String)> {
    pairs
        .iter()
        .filter_map(|h| h.split_once(':'))
        .map(|(k, v)| (k.trim().to_string(), v.trim().to_string()))
        .filter(|(k, _)| !k.is_empty())
        .collect()
}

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
        .map(|a| a.iter().filter_map(|v| v.as_str()).map(harness::mcp_client::expand_vars).collect())
        .unwrap_or_default();
    let env = cfg
        .get("env")
        .and_then(|x| x.as_object())
        .map(|o| {
            o.iter()
                .map(|(k, v)| (k.clone(), harness::mcp_client::expand_vars(v.as_str().unwrap_or(""))))
                .collect()
        })
        .unwrap_or_default();
    Some((command, args, env))
}

fn profile_http(name: &str) -> Option<String> {
    use harness::mcp_profiles::{profile, Profile};
    match name.to_ascii_lowercase().as_str() {
        "cobaltstrike" | "cobalt" | "cs" => {
            let cfg = profile(&Profile::CobaltStrike).config;
            cfg.get("url").and_then(|x| x.as_str()).map(|s| s.to_string())
        }
        _ => None,
    }
}

enum Tx {
    Stdio {
        cmd: String,
        args: Vec<String>,
        env: Vec<(String, String)>,
        kind: String,
    },
    Http {
        url: String,
        headers: Vec<(String, String)>,
        kind: String,
    },
}

#[allow(clippy::too_many_arguments)]
fn resolve(
    profile: Option<&str>,
    stdio_cmd: Option<&str>,
    args: &[String],
    env: &[String],
    http: Option<&str>,
    headers: &[String],
    kind: Option<&str>,
) -> Result<Tx, String> {
    if let Some(url) = http.map(str::trim).filter(|u| !u.is_empty()) {
        return Ok(Tx::Http {
            url: url.to_string(),
            headers: header_pairs(headers),
            kind: kind.map(|s| s.to_string()).unwrap_or_else(|| "http".into()),
        });
    }
    if let Some(c) = stdio_cmd.map(str::trim).filter(|c| !c.is_empty()) {
        return Ok(Tx::Stdio {
            cmd: c.to_string(),
            args: args.to_vec(),
            env: env_pairs(env),
            kind: kind.map(|s| s.to_string()).unwrap_or_else(|| "custom".into()),
        });
    }
    if let Some(p) = profile {
        if let Some((cmd, mut a, e)) = profile_stdio(p) {
            a.extend(args.iter().cloned());
            return Ok(Tx::Stdio {
                cmd,
                args: a,
                env: e,
                kind: kind.map(|s| s.to_string()).unwrap_or_else(|| p.to_string()),
            });
        }
        if let Some(url) = profile_http(p) {
            return Ok(Tx::Http {
                url,
                headers: header_pairs(headers),
                kind: kind.map(|s| s.to_string()).unwrap_or_else(|| "cobaltstrike".into()),
            });
        }
        return Err(format!(
            "unknown/incompatible profile '{p}' — use --command/--mcp (stdio MCP) or --http <url>"
        ));
    }
    Err("pass --profile, --command/--mcp <stdio-mcp>, or --http <url>".into())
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
            http,
            headers,
            kind,
            tool,
            timeout,
            ..
        } => {
            let tx = resolve(
                profile.as_deref(),
                command.as_deref(),
                &args,
                &env,
                http.as_deref(),
                &headers,
                kind.as_deref(),
            ).map_err(|e| anyhow::anyhow!(e))?;
            let report = match tx {
                Tx::Stdio { cmd, args, env, kind } => {
                    harness::c2_reuse::sync_stdio(&cmd, &args, &env, &kind, tool.as_deref(), timeout).await
                }
                Tx::Http { url, headers, kind } => {
                    harness::c2_reuse::sync_http(&url, &headers, &kind, tool.as_deref(), timeout).await
                }
            }
            .map_err(|e| anyhow::anyhow!(e))?;
            json!({ "ok": true, "sync": report, "total": harness::c2_reuse::load().len() })
        }
        C2xCmd::Task {
            target,
            cmd,
            profile,
            mcp,
            mcp_args,
            mcp_env,
            http,
            headers,
            kind,
            tool,
            timeout,
            ..
        } => {
            let tx = resolve(
                profile.as_deref(),
                mcp.as_deref(),
                &mcp_args,
                &mcp_env,
                http.as_deref(),
                &headers,
                kind.as_deref(),
            ).map_err(|e| anyhow::anyhow!(e))?;
            let report = match tx {
                Tx::Stdio { cmd: mcmd, args, env, kind } => {
                    harness::c2_reuse::task_stdio(
                        &mcmd, &args, &env, &kind, &target, &cmd, tool.as_deref(), timeout,
                    )
                    .await
                }
                Tx::Http { url, headers, kind } => {
                    harness::c2_reuse::task_http(
                        &url, &headers, &kind, &target, &cmd, tool.as_deref(), timeout,
                    )
                    .await
                }
            }
            .map_err(|e| anyhow::anyhow!(e))?;
            json!({ "ok": true, "task": report })
        }
        C2xCmd::Context { .. } => json!({ "context": harness::c2_reuse::context() }),
    };
    println!(
        "{}",
        serde_json::to_string_pretty(&out).unwrap_or_else(|_| "{}".into())
    );
    Ok(())
}
