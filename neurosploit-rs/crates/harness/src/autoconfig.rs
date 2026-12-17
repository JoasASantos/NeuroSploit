//! Auto-configuration: turn on the capabilities the backend can detect, with a
//! graceful fallback.
//!
//! The rule: an option is auto-enabled only when we can observe the thing it
//! needs (a provider key, installed tools, a configured MCP file). If a
//! detection fails, the historical behaviour is kept — an auto decision never
//! makes a run fail. **Safety/authorization options are never touched here**
//! (C2, phishing, scope, capability token, checkpoints, persistence, lateral
//! movement, public targets). Safe operational defaults (PoC re-validation,
//! attribution evasion, an already-present sandbox image) are enabled here and
//! each has a `NEUROSPLOIT_NO_*` opt-out.
//!
//! Disable everything with `--no-auto` / `NEUROSPLOIT_NO_AUTO=1`.

use crate::types::RunConfig;

pub fn enabled() -> bool {
    !matches!(
        std::env::var("NEUROSPLOIT_NO_AUTO").ok().as_deref(),
        Some("1") | Some("true")
    )
}

fn which(bin: &str) -> bool {
    std::env::var_os("PATH")
        .map(|p| std::env::split_paths(&p).any(|d| d.join(bin).is_file()))
        .unwrap_or(false)
}

fn env_set(key: &str) -> bool {
    std::env::var(key)
        .ok()
        .map(|v| !v.trim().is_empty() && v != "0" && v != "false")
        .unwrap_or(false)
}

fn env_present(key: &str) -> bool {
    std::env::var_os(key).is_some()
}

/// Set an env default without overriding anything the operator set (even `0`).
fn set_env_default(key: &str, val: &str, label: &str) {
    if env_present(key) {
        return;
    }
    std::env::set_var(key, val);
    eprintln!("  [auto] {label}");
}

/// A container runtime with the default Kali image already present. Auto-config
/// never pulls (that can be gigabytes) — a missing image stays an explicit
/// `--sandbox` choice.
pub fn sandbox_ready() -> Option<&'static str> {
    for rt in ["docker", "podman"] {
        if !which(rt) {
            continue;
        }
        let ok = std::process::Command::new(rt)
            .args(["image", "inspect", "kalilinux/kali-rolling"])
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
        if ok {
            return Some(rt);
        }
    }
    None
}

/// Parse `NEUROSPLOIT_AUTO_MODEL` (comma list) — pure, unit-tested.
pub fn parse_model_list(s: &str) -> Vec<String> {
    s.split(',')
        .map(|x| x.trim().to_string())
        .filter(|x| !x.is_empty())
        .collect()
}

fn known_model(provider: &str) -> Option<&'static str> {
    match provider {
        "deepseek" => Some("deepseek-chat"),
        "openai" => Some("gpt-4o"),
        "orcarouter" => Some("orcarouter/auto"),
        "bf16" => Some("bf16/auto"),
        "nodecode" => Some("nodecode-cyber-v1"),
        _ => None,
    }
}

/// Candidates for the first available API-key providers (max 3, for failover).
pub fn pick_models() -> Vec<String> {
    if let Ok(list) = std::env::var("NEUROSPLOIT_AUTO_MODEL") {
        let v = parse_model_list(&list);
        if !v.is_empty() {
            return v;
        }
    }
    let priority = [
        "anthropic",
        "openai",
        "deepseek",
        "gemini",
        "xai",
        "mistral",
        "qwen",
        "groq",
        "together",
        "openrouter",
        "orcarouter",
        "aimlapi",
        "bf16",
        "opencode",
        "nous",
        "azure",
        "bedrock",
        "venice",
        "nodecode",
        "zai",
    ];
    let mut out = Vec::new();
    for p in crate::models::providers() {
        if !priority.contains(&p.key) {
            continue;
        }
        let has_key = env_set(p.env_key) || (p.key == "gemini" && env_set("GOOGLE_API_KEY"));
        if !has_key {
            continue;
        }
        let model = known_model(p.key)
            .map(|m| m.to_string())
            .or_else(|| p.models.first().map(|m| (*m).to_string()))
            .unwrap_or_default();
        if !model.is_empty() {
            out.push(format!("{}:{}", p.key, model));
        }
        if out.len() >= 3 {
            break;
        }
    }
    out
}

pub fn tools_available() -> bool {
    // Real pentest tooling or standard HTTP/scripting runners — agentic_tools
    // and the toolbox also work with curl/python3 when specialized scanners
    // are not installed.
    [
        "nmap", "rustscan", "nuclei", "httpx", "ffuf", "netexec", "nxc", "curl", "python3",
    ]
    .iter()
    .any(|b| which(b))
}

pub fn mcp_configured() -> bool {
    if env_set("NEUROSPLOIT_MCP_SERVERS") {
        return true;
    }
    let path = std::env::current_dir()
        .unwrap_or_else(|_| std::path::PathBuf::from("."))
        .join("mcp.servers.json");
    let Ok(raw) = std::fs::read_to_string(&path) else {
        return false;
    };
    let Ok(v) = serde_json::from_str::<serde_json::Value>(&raw) else {
        return false;
    };
    let obj = v
        .get("mcpServers")
        .and_then(|x| x.as_object())
        .or_else(|| v.as_object());
    obj.map(|o| !o.is_empty()).unwrap_or(false)
}

fn set_env_once(key: &str, val: &str, label: &str) {
    // An explicitly-set value (including "0") always wins over auto-config.
    if env_present(key) {
        return;
    }
    std::env::set_var(key, val);
    eprintln!("  [auto] {label} enabled");
}

/// Early, process-wide auto env (tools/economy). Runs before the engagement
/// config is built so the credential-economy export and agent doctrine see it.
pub fn apply_early() {
    if !enabled() {
        return;
    }
    if tools_available() {
        set_env_once("NEUROSPLOIT_TOOLS", "1", "toolbox doctrine");
    }
    set_env_once("NEUROSPLOIT_AGENT_TOOLS", "1", "agent tool loop");
    set_env_once("NEUROSPLOIT_ECONOMY", "1", "credential economy");
    set_env_once("NEUROSPLOIT_CHECKPOINTS", "record", "audit checkpoints (record)");
}

/// Apply auto decisions to a run, in place. Best-effort: any failed detection
/// leaves the run exactly as the operator configured it.
pub fn apply(cfg: &mut RunConfig, mcp: &mut bool, reactive_default: bool) {
    if !enabled() {
        return;
    }
    // Default to the autonomous reactive engine (planner → workers → graph).
    // `NEUROSPLOIT_NO_REACTIVE=1` or `--no-auto-config` keeps the phased pipeline.
    if reactive_default && !cfg.reactive && !env_set("NEUROSPLOIT_NO_REACTIVE") {
        cfg.reactive = true;
        eprintln!(
            "  [auto] reactive engine enabled (set NEUROSPLOIT_NO_REACTIVE=1 or --no-auto-config for the phased pipeline)"
        );
    }
    if cfg.models.is_empty() {
        let models = pick_models();
        if !models.is_empty() {
            eprintln!("  [auto] model: {}", models.join(", "));
            cfg.models = models;
        }
    }
    if !*mcp && mcp_configured() {
        *mcp = true;
        eprintln!("  [auto] MCP servers enabled (mcp.servers.json)");
    }
    if tools_available() {
        set_env_once("NEUROSPLOIT_TOOLS", "1", "toolbox doctrine");
    }
    set_env_once("NEUROSPLOIT_AGENT_TOOLS", "1", "agent tool loop");
    if cfg.reactive {
        set_env_once("NEUROSPLOIT_WORKER_TOOLS", "1", "worker tool loop");
    }
    set_env_once("NEUROSPLOIT_ECONOMY", "1", "credential economy");
    set_env_once("NEUROSPLOIT_CHECKPOINTS", "record", "audit checkpoints (record)");

    // Safe operational defaults — these never change authorization and never
    // mutate the target: re-check each PoC, drop the attribution header, and
    // isolate agent commands in an already-present Kali image.
    if !env_present("NEUROSPLOIT_NO_REVALIDATE") {
        cfg.revalidate_poc = true;
        eprintln!("  [auto] PoC re-validation enabled (disable: NEUROSPLOIT_NO_REVALIDATE=1)");
    }
    if !env_present("NEUROSPLOIT_NO_EVASION") {
        set_env_default(
            "NEUROSPLOIT_EVASION",
            "1",
            "OPSEC evasion enabled — scan header dropped (disable: NEUROSPLOIT_NO_EVASION=1)",
        );
    }
    if cfg.sandbox.is_none() && !env_present("NEUROSPLOIT_NO_SANDBOX") {
        if let Some(rt) = sandbox_ready() {
            cfg.sandbox = Some(String::new());
            eprintln!("  [auto] sandbox enabled ({rt}: kalilinux/kali-rolling already present)");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn model_list_parsing() {
        assert_eq!(
            parse_model_list("a:b, c:d ,"),
            vec!["a:b".to_string(), "c:d".to_string()]
        );
        assert!(parse_model_list(" , ").is_empty());
    }

    #[test]
    fn no_auto_env_disables() {
        std::env::set_var("NEUROSPLOIT_NO_AUTO", "1");
        assert!(!enabled());
        std::env::remove_var("NEUROSPLOIT_NO_AUTO");
        assert!(enabled());
    }
}
