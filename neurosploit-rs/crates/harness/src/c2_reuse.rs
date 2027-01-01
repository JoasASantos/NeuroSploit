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

/// An ISO-8601 timestamp as epoch milliseconds, or 0 if it is not one.
///
/// Hand-rolled because the crate graph has no date library and this needs exactly one shape:
/// `YYYY-MM-DD` then `T` or a space, then `HH:MM:SS`, then an optional fraction and an optional zone.
/// A timestamp with no zone is read as UTC, which is what every C2 in the catalogue sends.
fn iso8601_to_ms(t: &str) -> i64 {
    let b = t.as_bytes();
    if b.len() < 19 || b[4] != b'-' || b[7] != b'-' || (b[10] != b'T' && b[10] != b' ') || b[13] != b':' || b[16] != b':' {
        return 0;
    }
    // 0 on anything unparseable: the caller's contract is "epoch ms, or 0 if this is not a timestamp".
    let num = |a: usize, z: usize| -> i64 { t.get(a..z).and_then(|x| x.parse::<i64>().ok()).unwrap_or(-1) };
    let (y, mo, d) = (num(0, 4), num(5, 7), num(8, 10));
    let (h, mi, sec) = (num(11, 13), num(14, 16), num(17, 19));
    if [y, mo, d, h, mi, sec].iter().any(|n| *n < 0) {
        return 0;
    }
    if !(1970..=3000).contains(&y) || !(1..=12).contains(&mo) || !(1..=31).contains(&d) || h > 23 || mi > 59 || sec > 60 {
        return 0;
    }
    // Days since the epoch, by the civil-from-days algorithm (Howard Hinnant's, which is exact and
    // needs no table): shift the year so that March is month 1 and leap days land at the end.
    let y2 = y - i64::from(mo <= 2);
    let era = if y2 >= 0 { y2 } else { y2 - 399 } / 400;
    let yoe = y2 - era * 400;
    let mp = (mo + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;

    let mut ms = (days * 86_400 + h * 3600 + mi * 60 + sec) * 1000;

    // A fraction of a second, to milliseconds.
    let rest = &t[19..];
    let rest = if let Some(frac) = rest.strip_prefix('.') {
        let digits: String = frac.chars().take_while(|c| c.is_ascii_digit()).collect();
        let millis: i64 = format!("{:0<3}", &digits[..digits.len().min(3)]).parse().unwrap_or(0);
        ms += millis;
        &rest[1 + digits.len()..]
    } else {
        rest
    };

    // An offset means the clock shown is that far ahead of UTC, so subtract it to get UTC.
    let zone = rest.trim();
    if !zone.is_empty() && zone != "Z" && zone != "z" {
        let sign = match zone.as_bytes()[0] {
            b'+' => 1,
            b'-' => -1,
            _ => 0,
        };
        if sign != 0 && zone.len() >= 3 {
            let body = &zone[1..];
            let (oh, om) = match body.split_once(':') {
                Some((a, b)) => (a.parse::<i64>().unwrap_or(0), b.parse::<i64>().unwrap_or(0)),
                None if body.len() >= 4 => (body[..2].parse().unwrap_or(0), body[2..4].parse().unwrap_or(0)),
                None => (body.parse::<i64>().unwrap_or(0), 0),
            };
            ms -= sign * (oh * 3600 + om * 60) * 1000;
        }
    }
    ms
}

fn ts_to_ms(v: &Value) -> i64 {
    let n = match v {
        Value::Number(x) => x.as_i64().or_else(|| x.as_u64().map(|u| u as i64)).unwrap_or(0),
        Value::String(s) => {
            let t = s.trim();
            // An epoch number as a string, or a date. Nukerat answers with ISO-8601, and parsing only
            // numbers made every session's `last_seen` zero — which reads as "never checked in" and
            // then, because `alive` defaults to true, as a live session that has not been seen since
            // the epoch. Wrong in the direction that matters.
            t.parse::<i64>().unwrap_or_else(|_| iso8601_to_ms(t))
        }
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
        // Which field is *the* identifier differs by C2, and taking the wrong one is not a cosmetic
        // mistake: Nukerat's `id` is the database's primary key while every one of its tools takes the
        // `tag`, so a session listed by id could be listed and never tasked.
        let id = if kind == "nukerat" {
            let tag = sfield(&o, &["tag", "host_tag", "Tag"]);
            if tag.is_empty() { sfield(&o, &["id", "ID"]) } else { tag }
        } else {
            sfield(&o, &["id", "ID", "session_id", "SessionID", "sid", "uuid", "UUID", "callback_id"])
        };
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
        "nukerat" => &["nukerat_list_sessions", "nukerat_list_hosts"],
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

async fn sync_with(
    t: &mut crate::mcp_client::McpTransport,
    kind: &str,
    tool: Option<&str>,
    to: std::time::Duration,
) -> Result<SyncReport, String> {
    t.initialize(to).await?;
    let tools = t.tools_list(to).await?;
    let names: Vec<String> = tools
        .iter()
        .filter_map(|x| x.get("name").and_then(|v| v.as_str()).map(|s| s.to_string()))
        .collect();
    let chosen = match tool.map(str::trim).filter(|x| !x.is_empty()) {
        Some(x) => x.to_string(),
        None => find_session_tool(kind, &names).ok_or_else(|| {
            format!(
                "no session-listing tool found (available: {}); pass --tool <name>",
                names.join(", ")
            )
        })?,
    };
    let res = t.call_tool(&chosen, serde_json::json!({}), to).await?;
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

/// Discover sessions via a stdio MCP C2 server.
pub async fn sync_stdio(
    command: &str,
    args: &[String],
    env: &[(String, String)],
    kind: &str,
    tool: Option<&str>,
    timeout_secs: u64,
) -> Result<SyncReport, String> {
    let to = std::time::Duration::from_secs(timeout_secs.max(1));
    let mut t = crate::mcp_client::McpTransport::Stdio(
        crate::mcp_client::McpStdio::spawn(command, args, env).await?,
    );
    let r = sync_with(&mut t, kind, tool, to).await;
    t.kill();
    r
}

/// Discover sessions via an HTTP (Streamable HTTP) MCP server — e.g. Cobalt Strike.
pub async fn sync_http(
    url: &str,
    headers: &[(String, String)],
    kind: &str,
    tool: Option<&str>,
    timeout_secs: u64,
) -> Result<SyncReport, String> {
    let to = std::time::Duration::from_secs(timeout_secs.max(1));
    let mut t = crate::mcp_client::McpTransport::Http(crate::mcp_client::McpHttp::new(
        url,
        headers.to_vec(),
    ));
    sync_with(&mut t, kind, tool, to).await
}

/// Preferred command-execution tools per C2.
pub fn exec_tools_for(kind: &str) -> &'static [&'static str] {
    match normalize_kind(kind).as_str() {
        "sliver" => &["sliver_execute", "sliver_shell"],
        "havoc" => &["havoc_demon_shell"],
        "mythic" => &["mythic_shell"],
        "adaptix" => &["powershell", "execute_assembly", "execute_bof"],
        "cobaltstrike" => &["cs_execute_command"],
        "nukerat" => &["nukerat_terminal_command"],
        _ => &[],
    }
}

/// Pick an exec tool from an MCP server's tool names (per-C2 preferred, then a
/// name that looks like command/shell execution).
pub fn find_exec_tool(kind: &str, names: &[String]) -> Option<String> {
    for pref in exec_tools_for(kind) {
        if names.iter().any(|n| n.as_str() == *pref) {
            return Some((*pref).to_string());
        }
    }
    let good = ["exec", "shell", "command", "powershell"];
    let bad = [
        "list", "kill", "stop", "start", "upload", "download", "file", "screenshot", "sleep",
        "token", "jobs", "bof", "assembly", "inject", "note", "history",
    ];
    names
        .iter()
        .find(|n| {
            let l = n.to_ascii_lowercase();
            good.iter().any(|g| l.contains(g)) && !bad.iter().any(|b| l.contains(b))
        })
        .cloned()
}

/// Build a tool-call argument object from an exec tool's `inputSchema`, mapping
/// the session id and command into whatever property names the schema declares.
pub fn build_tool_args(schema: &Value, session_id: &str, command: &str) -> Value {
    let mut obj = serde_json::Map::new();
    let (mut sid_set, mut cmd_set) = (false, false);
    if let Some(props) = schema.get("properties").and_then(|x| x.as_object()) {
        for key in props.keys() {
            let l = key.to_ascii_lowercase();
            let is_sid = l == "session_id"
                || l == "session"
                || l == "beacon_id"
                || l == "demon_id"
                || l == "callback_id"
                || l == "agent_id"
                || l == "id"
                // A C2 that identifies a session by a tag rather than an id declares `host_tag`, and
                // nothing above matches it — so the call went out with no session at all and the
                // server rejected every task.
                || l == "host_tag"
                || l == "tag"
                || ((l.ends_with("_id") || l.ends_with("_tag"))
                    && ["session", "beacon", "demon", "callback", "agent", "host"]
                        .iter()
                        .any(|k| l.contains(k)));
            let is_cmd = l == "command"
                || l == "cmd"
                || l == "script"
                || l == "shell"
                || l == "args"
                || l == "command_line"
                || l == "payload";
            if !sid_set && is_sid {
                obj.insert(key.clone(), serde_json::json!(session_id));
                sid_set = true;
            } else if !cmd_set && is_cmd {
                obj.insert(key.clone(), serde_json::json!(command));
                cmd_set = true;
            }
        }
    }
    if !sid_set {
        obj.insert("session_id".into(), serde_json::json!(session_id));
    }
    if !cmd_set {
        obj.insert("command".into(), serde_json::json!(command));
    }
    Value::Object(obj)
}

#[derive(Debug, Clone, Serialize)]
pub struct TaskReport {
    pub kind: String,
    pub session_id: String,
    pub tool: String,
    pub output: String,
}

async fn task_with(
    t: &mut crate::mcp_client::McpTransport,
    kind: &str,
    target: &str,
    command: &str,
    tool: Option<&str>,
    to: std::time::Duration,
) -> Result<TaskReport, String> {
    let sessions = load();
    let s = select(&sessions, target)
        .ok_or_else(|| {
            format!("no existing external C2 session matches '{target}' (run `c2x sync`/`c2x import` first)")
        })?
        .clone();
    // Same high-impact policy as the worker loop: destructive/lateral commands
    // are blocked or recorded before they reach the C2.
    match crate::checkpoint::gate("remote-exec", command) {
        crate::checkpoint::GateDecision::Block(v) => {
            return Err(format!("blocked by operator checkpoint: {} (id={})", v.reason, v.id));
        }
        crate::checkpoint::GateDecision::Record(v) => {
            crate::activity::record_step(
                "checkpoint",
                &format!("c2x task {command}"),
                &format!("record:{}", v.id),
                0,
                true,
            );
        }
        crate::checkpoint::GateDecision::Allow => {}
    }
    t.initialize(to).await?;
    let tools = t.tools_list(to).await?;
    let names: Vec<String> = tools
        .iter()
        .filter_map(|x| x.get("name").and_then(|v| v.as_str()).map(|s| s.to_string()))
        .collect();
    let chosen = match tool.map(str::trim).filter(|x| !x.is_empty()) {
        Some(x) => x.to_string(),
        None => find_exec_tool(kind, &names).ok_or_else(|| {
            format!(
                "no exec tool found on the C2 MCP (available: {}); pass --tool <name>",
                names.join(", ")
            )
        })?,
    };
    let schema = tools
        .iter()
        .find(|x| x.get("name").and_then(|v| v.as_str()) == Some(chosen.as_str()))
        .and_then(|x| x.get("inputSchema"))
        .cloned()
        .unwrap_or(Value::Null);
    let args = build_tool_args(&schema, &s.id, command);
    let res = t.call_tool(&chosen, args, to).await?;
    let output = extract_tool_text(&res);
    crate::activity::record_step(
        "c2",
        &format!("{} {} :: {}", s.kind, s.host, command),
        &output,
        0,
        true,
    );
    Ok(TaskReport {
        kind: normalize_kind(kind),
        session_id: s.id,
        tool: chosen,
        output,
    })
}

/// Execute a command through the best existing session via a stdio C2 MCP.
#[allow(clippy::too_many_arguments)]
pub async fn task_stdio(
    command: &str,
    args: &[String],
    env: &[(String, String)],
    kind: &str,
    target: &str,
    shell_command: &str,
    tool: Option<&str>,
    timeout_secs: u64,
) -> Result<TaskReport, String> {
    let to = std::time::Duration::from_secs(timeout_secs.max(1));
    let mut t = crate::mcp_client::McpTransport::Stdio(
        crate::mcp_client::McpStdio::spawn(command, args, env).await?,
    );
    let r = task_with(&mut t, kind, target, shell_command, tool, to).await;
    t.kill();
    r
}

/// Execute a command through the best existing session via an HTTP C2 MCP.
#[allow(clippy::too_many_arguments)]
pub async fn task_http(
    url: &str,
    headers: &[(String, String)],
    kind: &str,
    target: &str,
    shell_command: &str,
    tool: Option<&str>,
    timeout_secs: u64,
) -> Result<TaskReport, String> {
    let to = std::time::Duration::from_secs(timeout_secs.max(1));
    let mut t = crate::mcp_client::McpTransport::Http(crate::mcp_client::McpHttp::new(
        url,
        headers.to_vec(),
    ));
    task_with(&mut t, kind, target, shell_command, tool, to).await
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
    fn builds_exec_args_from_schema() {
        let schema = serde_json::json!({
            "properties": {"beacon_id": {"type": "string"}, "command_line": {"type": "string"}, "other": {}}
        });
        let a = build_tool_args(&schema, "s1", "whoami");
        assert_eq!(a["beacon_id"], "s1");
        assert_eq!(a["command_line"], "whoami");
        assert!(a.get("other").is_none());
        // No schema → heuristic keys.
        let a2 = build_tool_args(&Value::Null, "s2", "id");
        assert_eq!(a2["session_id"], "s2");
        assert_eq!(a2["command"], "id");
    }

    #[test]
    fn picks_exec_tool_per_c2() {
        let names: Vec<String> = ["sliver_sessions", "sliver_execute"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        assert_eq!(find_exec_tool("sliver", &names).as_deref(), Some("sliver_execute"));
        let custom: Vec<String> = ["list_targets", "run_shell"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        assert_eq!(find_exec_tool("custom", &custom).as_deref(), Some("run_shell"));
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

#[cfg(test)]
mod nukerat_tests {
    use super::*;

    #[test]
    fn iso8601_becomes_epoch_milliseconds() {
        // The shape a C2 actually sends. Zero here meant "never seen", which with `alive` defaulting
        // to true read as a live session last heard from in 1970.
        assert_eq!(iso8601_to_ms("2026-01-01T00:00:00Z"), 1_767_225_600_000);
        assert_eq!(iso8601_to_ms("2026-01-01 00:00:00"), 1_767_225_600_000, "a space instead of T");
        assert_eq!(iso8601_to_ms("2026-01-01T00:00:00.250Z"), 1_767_225_600_250);
        assert_eq!(iso8601_to_ms("2026-01-01T02:00:00+02:00"), 1_767_225_600_000, "an offset is removed, not added");
        assert_eq!(iso8601_to_ms("2025-12-31T22:00:00-0200"), 1_767_225_600_000);
    }

    #[test]
    fn what_is_not_a_timestamp_is_zero() {
        for s in ["", "soon", "2026-13-01T00:00:00Z", "2026-01-01", "not a date at all"] {
            assert_eq!(iso8601_to_ms(s), 0, "{s}");
        }
    }

    #[test]
    fn a_numeric_timestamp_still_works() {
        assert_eq!(ts_to_ms(&serde_json::json!(1_767_225_600_i64)), 1_767_225_600_000);
        assert_eq!(ts_to_ms(&serde_json::json!(1_767_225_600_000_i64)), 1_767_225_600_000);
        assert_eq!(ts_to_ms(&serde_json::json!("1767225600")), 1_767_225_600_000);
        assert_eq!(ts_to_ms(&serde_json::json!("2026-01-01T00:00:00Z")), 1_767_225_600_000);
    }

    #[test]
    fn a_session_is_identified_by_what_its_tools_accept() {
        // Nukerat lists `id` as the database key and `tag` as the thing every tool takes. Taking the
        // id meant a session could be listed and never tasked.
        let json = r#"{"sessions":[{"id":7,"tag":"WIN-DEV-01","host":"win-dev","last_seen":"2026-01-01T00:00:00Z"}]}"#;
        let out = parse_export("nukerat", json).expect("parsed");
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].id, "WIN-DEV-01");
        assert_eq!(out[0].last_seen, 1_767_225_600_000);

        // Every other C2 keeps the id it always used.
        let other = parse_export("sliver", r#"[{"id":"abc-123","host":"h"}]"#).expect("parsed");
        assert_eq!(other[0].id, "abc-123");
    }

    #[test]
    fn a_tool_that_wants_host_tag_is_given_the_session() {
        let schema = serde_json::json!({
            "properties": { "host_tag": { "type": "string" }, "command": { "type": "string" } }
        });
        let args = build_tool_args(&schema, "WIN-DEV-01", "whoami");
        assert_eq!(args["host_tag"], "WIN-DEV-01", "the session went nowhere before this");
        assert_eq!(args["command"], "whoami");
        assert!(args.get("session_id").is_none(), "no invented argument beside the one the schema declares");
    }

    #[test]
    fn the_known_names_are_preferred_over_the_heuristics() {
        let names: Vec<String> = ["nukerat_list_sessions", "nukerat_terminal_command", "nukerat_screenshot"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        assert_eq!(find_session_tool("nukerat", &names).as_deref(), Some("nukerat_list_sessions"));
        assert_eq!(find_exec_tool("nukerat", &names).as_deref(), Some("nukerat_terminal_command"));
    }
}
