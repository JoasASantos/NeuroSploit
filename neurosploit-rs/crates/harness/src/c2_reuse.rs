//! External C2 session reuse (Sliver / Havoc / Mythic / Cobalt Strike).
//!
//! A complete red-team agent should reuse the footholds it already has — not
//! re-establish or re-spawn a session per intent. This module imports an
//! exported session list from an external C2, normalizes the common fields,
//! persists it under `.neurosploit/c2/external-sessions.json` (0600), and gives
//! the agent a way to pick the best existing session for a target so chain
//! steps can task it instead of starting from zero.
//!
//! It is deliberately tolerant of export shapes (`[...]`, `.sessions`,
//! `.callbacks`, `.demons`, `.data`) because each C2 names fields differently.

use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::io::Write;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExternalSession {
    pub id: String,
    /// sliver | havoc | mythic | cobaltstrike
    pub kind: String,
    pub host: String,
    pub user: String,
    pub os: String,
    pub arch: String,
    pub internal_ip: String,
    /// Milliseconds since epoch (0 = unknown).
    pub last_seen: i64,
    pub alive: bool,
    pub note: String,
}

pub fn dir() -> PathBuf {
    if let Ok(p) = std::env::var("NEUROSPLOIT_C2_DIR") {
        if !p.trim().is_empty() {
            return PathBuf::from(p);
        }
    }
    std::env::current_dir()
        .unwrap_or_else(|_| PathBuf::from("."))
        .join(".neurosploit")
        .join("c2")
}

fn file() -> PathBuf {
    dir().join("external-sessions.json")
}

pub fn load() -> Vec<ExternalSession> {
    std::fs::read_to_string(file())
        .ok()
        .and_then(|s| serde_json::from_str::<Vec<ExternalSession>>(&s).ok())
        .unwrap_or_default()
}

fn write_private(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let tmp = path.with_extension("tmp");
    {
        let mut f = std::fs::File::create(&tmp)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = f.set_permissions(std::fs::Permissions::from_mode(0o600));
        }
        f.write_all(bytes)?;
        f.flush()?;
    }
    if path.exists() {
        let _ = std::fs::remove_file(path);
    }
    std::fs::rename(&tmp, path)
}

fn save(sessions: &[ExternalSession]) -> Result<(), String> {
    let bytes = serde_json::to_vec_pretty(sessions).map_err(|e| e.to_string())?;
    write_private(&file(), &bytes).map_err(|e| format!("could not write {}: {e}", file().display()))
}

fn normalize_kind(kind: &str) -> String {
    match kind.to_ascii_lowercase().as_str() {
        "sliver" | "sliverc2" => "sliver",
        "havoc" | "havocc2" => "havoc",
        "mythic" | "mythicc2" => "mythic",
        "cobaltstrike" | "cobalt" | "cs" | "cobalt_strike" => "cobaltstrike",
        other => other,
    }
    .to_string()
}

fn field<'a>(o: &'a Value, keys: &[&str]) -> Option<&'a Value> {
    for k in keys {
        if let Some(v) = o.get(*k) {
            if !v.is_null() {
                return Some(v);
            }
        }
    }
    None
}

fn sfield(o: &Value, keys: &[&str]) -> String {
    field(o, keys)
        .map(|v| match v {
            Value::String(s) => s.clone(),
            other => other.to_string(),
        })
        .unwrap_or_default()
        .trim_matches('"')
        .to_string()
}

fn ts_to_ms(v: &Value) -> i64 {
    let n = match v {
        Value::Number(x) => x.as_i64().or_else(|| x.as_u64().map(|u| u as i64)).unwrap_or(0),
        Value::String(s) => s.trim().parse::<i64>().unwrap_or(0),
        _ => 0,
    };
    if n > 1_000_000_000_000 {
        n // already ms
    } else if n > 1_000_000_000 {
        n * 1000 // seconds → ms
    } else {
        0
    }
}

/// Parse an exported session list from any supported C2 into normalized
/// [`ExternalSession`]s. Tolerant of array vs object wrappers and field aliases.
pub fn parse_export(kind: &str, json: &str) -> Result<Vec<ExternalSession>, String> {
    let v: Value = serde_json::from_str(json).map_err(|e| format!("invalid JSON: {e}"))?;
    let arr: Vec<Value> = if let Some(a) = v.as_array() {
        a.clone()
    } else if let Some(a) = ["sessions", "data", "callbacks", "demons", "beacons", "items"]
        .iter()
        .find_map(|k| v.get(*k).and_then(|x| x.as_array()))
    {
        a.clone()
    } else {
        return Err(
            "no session array found (expected a JSON array or one of .sessions/.data/.callbacks/.demons/.beacons/.items)"
                .into(),
        );
    };
    let kind = normalize_kind(kind);
    let mut out = Vec::new();
    for o in arr {
        if !o.is_object() {
            continue;
        }
        let id = sfield(&o, &["id", "ID", "session_id", "SessionID", "sid", "uuid", "UUID", "callback_id"]);
        let host = sfield(&o, &["host", "hostname", "Hostname", "Host", "computer", "Computer", "target", "Name"]);
        let user = sfield(&o, &["user", "username", "Username", "User", "owner", "Owner", "user_name"]);
        let os = sfield(&o, &["os", "OS", "platform", "Platform", "operating_system"]);
        let arch = sfield(&o, &["arch", "Arch", "architecture", "Architecture"]);
        let ip = sfield(&o, &["internal_ip", "InternalIP", "ip", "IP", "internal", "remote_address", "RemoteAddress", "host_ip", "ExternalIP"]);
        let last_seen = field(
            &o,
            &["last_seen", "lastSeen", "last_checkin", "LastCheckin", "last_seen_at", "LastSeen", "updated_at", "UpdatedAt", "last_checkin_at"],
        )
        .map(ts_to_ms)
        .unwrap_or(0);
        let alive = field(&o, &["alive", "Alive", "active", "Active", "is_alive", "IsAlive"])
            .and_then(|x| x.as_bool())
            .unwrap_or(true);
        let note = sfield(&o, &["note", "description", "comment", "process", "Process", "listener"]);
        let id = if id.is_empty() {
            format!("{kind}-{}", out.len())
        } else {
            id
        };
        out.push(ExternalSession {
            id,
            kind: kind.clone(),
            host,
            user,
            os,
            arch,
            internal_ip: ip,
            last_seen,
            alive,
            note,
        });
    }
    Ok(out)
}

fn merge(mut all: Vec<ExternalSession>, parsed: Vec<ExternalSession>) -> Vec<ExternalSession> {
    for s in parsed {
        if let Some(slot) = all.iter_mut().find(|x| x.kind == s.kind && x.id == s.id) {
            *slot = s;
        } else {
            all.push(s);
        }
    }
    all
}

/// Merge parsed sessions into the persisted set, de-duplicated by (kind, id).
/// Returns the merged set.
pub fn import(kind: &str, json: &str) -> Result<Vec<ExternalSession>, String> {
    let parsed = parse_export(kind, json)?;
    let all = merge(load(), parsed);
    save(&all)?;
    Ok(all)
}

/// Pick the best existing session for a target (IP / host / user): exact match
/// first, then substring; alive before dead, then most-recently-seen.
pub fn select<'a>(sessions: &'a [ExternalSession], target: &str) -> Option<&'a ExternalSession> {
    let t = target.trim().to_ascii_lowercase();
    if t.is_empty() {
        return None;
    }
    let mut cands: Vec<&ExternalSession> = sessions
        .iter()
        .filter(|s| {
            let h = s.host.to_ascii_lowercase();
            let ip = s.internal_ip.to_ascii_lowercase();
            let u = s.user.to_ascii_lowercase();
            (!ip.is_empty() && (ip == t || ip.contains(&t)))
                || (!h.is_empty() && (h == t || h.contains(&t)))
                || (!u.is_empty() && u == t)
        })
        .collect();
    cands.sort_by(|a, b| b.alive.cmp(&a.alive).then(b.last_seen.cmp(&a.last_seen)));
    cands.into_iter().next()
}

/// Preferred session-listing tools per C2 (from `mcp_profiles::tool_allowlist`).
pub fn session_tools_for(kind: &str) -> &'static [&'static str] {
    match normalize_kind(kind).as_str() {
        "sliver" => &["sliver_sessions", "sliver_beacons", "sliver_hosts"],
        "havoc" => &["havoc_demons"],
        "mythic" => &["mythic_callbacks"],
        "adaptix" => &["get_live_beacons"],
        "cobaltstrike" => &["cs_list_beacons"],
        _ => &[],
    }
}

/// Pick a session-listing tool from any MCP server's `tools/list`: prefer the
/// known per-C2 name, else match a name that looks like it lists sessions.
pub fn find_session_tool(kind: &str, names: &[String]) -> Option<String> {
    for pref in session_tools_for(kind) {
        if names.iter().any(|n| n.as_str() == *pref) {
            return Some((*pref).to_string());
        }
    }
    let good = ["session", "beacon", "demon", "callback", "agent"];
    let bad = [
        "kill", "stop", "start", "create", "upload", "download", "delete", "rm", "remove",
        "task", "file", "screenshot", "cred", "listener", "payload", "shell", "execute",
        "inject", "sleep", "token",
    ];
    names
        .iter()
        .find(|n| {
            let l = n.to_ascii_lowercase();
            good.iter().any(|g| l.contains(g)) && !bad.iter().any(|b| l.contains(b))
        })
        .cloned()
}

/// Pull text out of an MCP `tools/call` result (`content[].text`,
/// `structuredContent`, or a bare `text`).
pub fn extract_tool_text(result: &Value) -> String {
    if let Some(arr) = result.get("content").and_then(|x| x.as_array()) {
        let mut s = String::new();
        for p in arr {
            if let Some(t) = p.get("text").and_then(|x| x.as_str()) {
                if !s.is_empty() {
                    s.push('\n');
                }
                s.push_str(t);
            }
        }
        if !s.trim().is_empty() {
            return s;
        }
    }
    if let Some(st) = result.get("structuredContent") {
        return st.to_string();
    }
    if let Some(t) = result.get("text").and_then(|x| x.as_str()) {
        return t.to_string();
    }
    result.to_string()
}

#[derive(Debug, Clone, Serialize)]
pub struct SyncReport {
    pub kind: String,
    pub tool: String,
    pub fetched: usize,
    pub total: usize,
}

/// Discover C2 sessions from any stdio MCP server: initialize, list tools,
/// pick the session tool (or `tool` override), call it, normalize and persist.
pub async fn sync_stdio(
    command: &str,
    args: &[String],
    env: &[(String, String)],
    kind: &str,
    tool: Option<&str>,
    timeout_secs: u64,
) -> Result<SyncReport, String> {
    use std::time::Duration;
    let to = Duration::from_secs(timeout_secs.max(1));
    let mut c = crate::mcp_client::McpStdio::spawn(command, args, env).await?;
    if let Err(e) = c.initialize(to).await {
        c.kill();
        return Err(e);
    }
    let tools = match c.tools_list(to).await {
        Ok(t) => t,
        Err(e) => {
            c.kill();
            return Err(e);
        }
    };
    let names: Vec<String> = tools
        .iter()
        .filter_map(|t| t.get("name").and_then(|x| x.as_str()).map(|s| s.to_string()))
        .collect();
    let chosen = match tool.map(str::trim).filter(|t| !t.is_empty()) {
        Some(t) => t.to_string(),
        None => match find_session_tool(kind, &names) {
            Some(t) => t,
            None => {
                let avail = names.join(", ");
                c.kill();
                return Err(format!(
                    "no session-listing tool found on the MCP server (available: {avail}); pass --tool <name>"
                ));
            }
        },
    };
    let res = match c.call_tool(&chosen, serde_json::json!({}), to).await {
        Ok(r) => r,
        Err(e) => {
            c.kill();
            return Err(e);
        }
    };
    c.kill();
    let text = extract_tool_text(&res);
    let parsed = parse_export(kind, &text)
        .map_err(|e| format!("could not parse `{chosen}` output: {e}"))?;
    let fetched = parsed.len();
    let all = merge(load(), parsed);
    save(&all)?;
    Ok(SyncReport {
        kind: normalize_kind(kind),
        tool: chosen,
        fetched,
        total: all.len(),
    })
}

/// Redacted prompt block: existing footholds a chain step can reuse.
pub fn context() -> String {
    let sessions = load();
    if sessions.is_empty() {
        return String::new();
    }
    let rows: Vec<String> = sessions
        .iter()
        .filter(|s| s.alive)
        .take(12)
        .map(|s| {
            format!(
                "- [{}] id={} host={} ip={} user={} os={} last_seen={}",
                s.kind,
                s.id,
                if s.host.is_empty() { "?" } else { &s.host },
                if s.internal_ip.is_empty() { "?" } else { &s.internal_ip },
                if s.user.is_empty() { "?" } else { &s.user },
                if s.os.is_empty() { "?" } else { &s.os },
                s.last_seen,
            )
        })
        .collect();
    if rows.is_empty() {
        return String::new();
    }
    format!(
        "\n\nEXISTING C2 SESSIONS (reuse these footholds instead of re-establishing):\n{}\n\
Pick a session for a host with `neurosploit c2x reuse --target <host|ip>` and task it through its C2 client; \
prefer an alive session whose last_seen is recent.\n",
        rows.join("\n")
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_sliver_style_array() {
        let json = r#"[
            {"ID":"abc123","Hostname":"WEB01","Username":"CORP\\svc","OS":"windows","Arch":"amd64","InternalIP":"10.0.1.20","LastCheckin":1700000000,"Alive":true},
            {"ID":"def456","Hostname":"DC01","Username":"CORP\\admin","OS":"windows","InternalIP":"10.0.2.5","Alive":true}
        ]"#;
        let s = parse_export("sliver", json).unwrap();
        assert_eq!(s.len(), 2);
        assert_eq!(s[0].id, "abc123");
        assert_eq!(s[0].host, "WEB01");
        assert_eq!(s[0].internal_ip, "10.0.1.20");
        assert!(s[0].last_seen > 1_600_000_000_000);
    }

    #[test]
    fn parses_mythic_callbacks_wrapper() {
        let json = r#"{"callbacks":[{"id":7,"host":"linux-db","user":"root","ip":"10.9.0.4","os":"linux","active":true}]}"#;
        let s = parse_export("mythic", json).unwrap();
        assert_eq!(s.len(), 1);
        assert_eq!(s[0].kind, "mythic");
        assert_eq!(s[0].internal_ip, "10.9.0.4");
    }

    #[test]
    fn selection_prefers_exact_alive_recent() {
        let sessions = vec![
            ExternalSession { id: "1".into(), kind: "sliver".into(), host: "WEB01".into(), user: "a".into(), os: "windows".into(), arch: "".into(), internal_ip: "10.0.1.20".into(), last_seen: 100, alive: false, note: "".into() },
            ExternalSession { id: "2".into(), kind: "sliver".into(), host: "WEB01".into(), user: "a".into(), os: "windows".into(), arch: "".into(), internal_ip: "10.0.1.20".into(), last_seen: 200, alive: true, note: "".into() },
            ExternalSession { id: "3".into(), kind: "sliver".into(), host: "WEB02".into(), user: "a".into(), os: "windows".into(), arch: "".into(), internal_ip: "10.0.1.21".into(), last_seen: 300, alive: true, note: "".into() },
        ];
        assert_eq!(select(&sessions, "10.0.1.20").unwrap().id, "2");
        assert_eq!(select(&sessions, "web02").unwrap().id, "3");
        assert!(select(&sessions, "10.9.9.9").is_none());
    }

    #[test]
    fn picks_the_session_tool_for_a_c2() {
        let names: Vec<String> = ["sliver_version", "sliver_sessions", "sliver_kill_session"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        assert_eq!(find_session_tool("sliver", &names).as_deref(), Some("sliver_sessions"));
        // Unknown server: pattern-match a name that lists agents.
        let generic: Vec<String> = ["list_agents", "kill_agent", "upload_file"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        assert_eq!(find_session_tool("custom", &generic).as_deref(), Some("list_agents"));
        // Nothing that lists sessions.
        let none: Vec<String> = ["exec", "sleep"].iter().map(|s| s.to_string()).collect();
        assert!(find_session_tool("custom", &none).is_none());
    }

    #[test]
    fn extracts_text_from_mcp_tool_result() {
        let v = serde_json::json!({"content":[{"type":"text","text":"[{\"id\":\"1\"}]"}]});
        assert!(extract_tool_text(&v).contains("\"id\""));
        let s = serde_json::json!({"structuredContent":{"a":1}});
        assert!(extract_tool_text(&s).contains("\"a\""));
    }

    #[test]
    fn merge_dedupes_by_kind_and_id() {
        let a = parse_export("sliver", r#"[{"id":"x","host":"h1","ip":"10.0.0.1"}]"#).unwrap();
        let b = parse_export(
            "sliver",
            r#"[{"id":"x","host":"h1-updated","ip":"10.0.0.1"},{"id":"y","host":"h2","ip":"10.0.0.2"}]"#,
        )
        .unwrap();
        let all = merge(a, b);
        assert_eq!(all.len(), 2);
        assert_eq!(all.iter().find(|s| s.id == "x").unwrap().host, "h1-updated");
    }
}
