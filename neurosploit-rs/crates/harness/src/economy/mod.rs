//! Credential / artifact economy.
//!
//! A single, redacted, auditable vault for reusable material discovered during
//! an authorized engagement — passwords, session cookies and bearer tokens from
//! a phishing capture, and API keys / secrets scraped from JavaScript, source
//! and config files. The harness folds it back into the run:
//!  * the chain prompt receives a redacted artifact list and retrieves a secret
//!    on demand via `neurosploit economy secret --id <id>`;
//!  * `loot_lines()` feeds the attack-path graph (`cred:` / `token:` / `key:`);
//!  * `export_creds_yaml()` turns cookies/tokens/keys into a `creds.yaml` so the
//!    existing authenticated-testing + authz-matrix engines reuse them.
//!
//! Secrets live only in `<economy_dir>/state.json` (0600) and are redacted in
//! `safe()` / prompt context / API output.

mod store;
mod types;

pub use types::{Artifact, ArtifactInput, EconomyState, Event};

use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::time::{SystemTime, UNIX_EPOCH};

use regex::Regex;
use serde_json::{json, Value};

pub(crate) const STATE_VERSION: u32 = 1;
pub(crate) const EVENT_CAP: usize = 1000;
pub(crate) const ARTIFACT_CAP: usize = 2000;

pub fn economy_dir() -> PathBuf {
    if let Ok(p) = std::env::var("NEUROSPLOIT_ECONOMY_DIR") {
        if !p.trim().is_empty() {
            return PathBuf::from(p);
        }
    }
    std::env::current_dir()
        .unwrap_or_else(|_| PathBuf::from("."))
        .join(".neurosploit")
        .join("economy")
}

pub(crate) fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

pub(crate) fn new_id(prefix: &str) -> String {
    use std::sync::atomic::{AtomicU64, Ordering};
    static ID_SEQ: AtomicU64 = AtomicU64::new(1);
    let n = ID_SEQ.fetch_add(1, Ordering::Relaxed);
    let t = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    format!("{prefix}_{t:x}{n:x}")
}

fn enabled_env() -> bool {
    std::env::var("NEUROSPLOIT_ECONOMY").ok().as_deref() == Some("1")
}

// ---------------------------------------------------------------------------
// Recording
// ---------------------------------------------------------------------------

pub async fn record(input: ArtifactInput) -> Result<Artifact, String> {
    if input.secret.trim().is_empty() {
        return Err("refusing to record an empty secret".into());
    }
    let _g = store::lock().lock().await;
    let dir = economy_dir();
    let mut state = store::load(&dir);
    if let Some(existing) = state.artifacts.iter().find(|a| {
        a.kind == input.kind && a.secret == input.secret && a.host == input.host
    }) {
        return Ok(existing.clone());
    }
    let art = Artifact {
        id: new_id("art"),
        kind: if input.kind.is_empty() { "credential".into() } else { input.kind },
        source: if input.source.is_empty() { "manual".into() } else { input.source },
        host: input.host,
        username: input.username,
        secret: input.secret,
        note: input.note,
        origin: input.origin,
        created_at: now_ms(),
    };
    state.artifacts.push(art.clone());
    if state.artifacts.len() > ARTIFACT_CAP {
        let drop = state.artifacts.len() - ARTIFACT_CAP;
        state.artifacts.drain(0..drop);
    }
    types::push_event(
        &mut state,
        "info",
        "economy.record",
        format!(
            "{} artifact from {} on {}",
            art.kind,
            art.source,
            if art.host.is_empty() { "?" } else { art.host.as_str() }
        ),
        json!({ "kind": art.kind, "source": art.source, "origin": art.origin }),
    );
    store::save(&dir, &state).map_err(|e| format!("could not persist economy: {e}"))?;
    store::audit(
        &dir,
        "economy.record",
        json!({ "id": art.id, "kind": art.kind, "source": art.source, "host": art.host, "origin": art.origin }),
    );
    Ok(art)
}

/// Record a phishing capture's password and session cookies as reusable
/// artifacts. Called automatically by the phish manager.
pub async fn record_from_phish(
    campaign: &str,
    host: &str,
    username: &str,
    password: &str,
    cookies: &str,
) -> usize {
    let mut n = 0;
    if !password.trim().is_empty() {
        let _ = record(ArtifactInput {
            kind: "credential".into(),
            source: "phish".into(),
            host: host.into(),
            username: username.into(),
            secret: password.into(),
            note: format!("phish capture ({campaign})"),
            origin: campaign.into(),
        })
        .await;
        n += 1;
    }
    if !cookies.trim().is_empty() {
        let _ = record(ArtifactInput {
            kind: "cookie".into(),
            source: "phish".into(),
            host: host.into(),
            username: username.into(),
            secret: cookies.into(),
            note: format!("session cookies ({campaign})"),
            origin: campaign.into(),
        })
        .await;
        n += 1;
    }
    n
}

// ---------------------------------------------------------------------------
// Harvesting secrets from JS / source / config
// ---------------------------------------------------------------------------

fn fixed_patterns() -> &'static Vec<(Regex, &'static str, &'static str)> {
    static P: OnceLock<Vec<(Regex, &'static str, &'static str)>> = OnceLock::new();
    P.get_or_init(|| {
        let defs: Vec<(&str, &'static str, &'static str)> = vec![
            (r"AKIA[0-9A-Z]{16}", "apikey", "aws_access_key_id"),
            (r"AIza[0-9A-Za-z_\-]{35}", "apikey", "google_api_key"),
            (r"gh[pousr]_[A-Za-z0-9]{36,}", "token", "github_token"),
            (r"xox[baprs]-[A-Za-z0-9\-]{10,}", "token", "slack_token"),
            (r"sk_live_[0-9A-Za-z]{20,}", "token", "stripe_secret_key"),
            (r"eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}", "token", "jwt"),
        ];
        defs.into_iter()
            .filter_map(|(re, kind, note)| Regex::new(re).ok().map(|r| (r, kind, note)))
            .collect()
    })
}

fn generic_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r#"(?i)(api[_-]?key|apikey|secret[_-]?key|client[_-]?secret|access[_-]?token|auth[_-]?token|refresh[_-]?token|token|password|passwd|pwd)\s*[:=]\s*["']([^"']{6,200})["']"#,
        )
        .expect("generic secret regex")
    })
}

fn classify_keyword(kw: &str) -> &'static str {
    let k = kw.to_ascii_lowercase();
    if k.contains("pass") || k.contains("pwd") {
        "credential"
    } else if k.contains("key") {
        "apikey"
    } else {
        "token"
    }
}

fn looks_placeholder(v: &str) -> bool {
    let l = v.to_ascii_lowercase();
    [
        "changeme", "example", "your_", "your-", "placeholder", "xxxx", "<", ">",
        "${", "{{", "process.env", "undefined", "null", "redacted", "***", "dummy",
    ]
    .iter()
    .any(|p| l.contains(p))
}

/// Extract candidate secrets from a blob of text (JS bundle, source file, config).
/// Returns de-duplicated [`ArtifactInput`]s with `source = "source"`.
pub fn harvest_text(provenance: &str, text: &str) -> Vec<ArtifactInput> {
    let mut out: Vec<ArtifactInput> = Vec::new();
    let mut seen: std::collections::HashSet<String> = std::collections::HashSet::new();
    let mut push = |kind: &str, secret: &str, note: &str, origin_off: Option<usize>| {
        let sec = secret.trim().trim_matches(|c: char| c == '"' || c == '\'');
        if sec.len() < 6 || looks_placeholder(sec) || !seen.insert(sec.to_string()) {
            return;
        }
        let origin = match origin_off {
            Some(off) => format!("{provenance}:{}", line_of(text, off)),
            None => provenance.to_string(),
        };
        out.push(ArtifactInput {
            kind: kind.into(),
            source: "source".into(),
            host: String::new(),
            username: String::new(),
            secret: sec.to_string(),
            note: note.into(),
            origin,
        });
    };

    for (re, kind, note) in fixed_patterns() {
        for m in re.find_iter(text).take(200) {
            push(kind, m.as_str(), note, Some(m.start()));
        }
    }
    for caps in generic_re().captures_iter(text).take(200) {
        let (Some(kw), Some(val)) = (caps.get(1), caps.get(2)) else { continue };
        let kind = classify_keyword(kw.as_str());
        push(kind, val.as_str(), &format!("{} assignment", kw.as_str().to_ascii_lowercase()), Some(val.start()));
    }
    drop(push);
    out
}

fn line_of(text: &str, offset: usize) -> usize {
    text.as_bytes()[..offset.min(text.len())]
        .iter()
        .filter(|b| **b == b'\n')
        .count()
        + 1
}

fn interesting_ext(ext: &str) -> bool {
    matches!(
        ext.to_ascii_lowercase().as_str(),
        "js" | "mjs" | "cjs" | "jsx" | "ts" | "tsx" | "map" | "json" | "html" | "htm"
            | "vue" | "svelte" | "php" | "env" | "yaml" | "yml" | "xml" | "txt" | "config" | "ini"
    )
}

/// Harvest a single file or (recursively) a directory. Returns the number of new
/// artifacts recorded.
pub async fn harvest_path(path: &Path, source: &str, host: &str) -> Result<usize, String> {
    if !path.exists() {
        return Err(format!("no such path: {}", path.display()));
    }
    let mut imported = 0usize;
    if path.is_file() {
        imported += harvest_one(path, source, host).await;
        return Ok(imported);
    }
    for entry in walkdir::WalkDir::new(path).into_iter().filter_map(|e| e.ok()) {
        if !entry.file_type().is_file() {
            continue;
        }
        let p = entry.path();
        let ext = p.extension().and_then(|e| e.to_str()).unwrap_or("");
        if !interesting_ext(ext) {
            continue;
        }
        imported += harvest_one(p, source, host).await;
    }
    Ok(imported)
}

async fn harvest_one(path: &Path, source: &str, host: &str) -> usize {
    let Ok(meta) = std::fs::metadata(path) else { return 0 };
    if meta.len() > 4 * 1024 * 1024 {
        return 0;
    }
    let Ok(text) = std::fs::read_to_string(path) else { return 0 };
    let found = harvest_text(&path.display().to_string(), &text);
    let mut n = 0;
    for mut input in found {
        input.host = host.to_string();
        input.source = if source.is_empty() { "source".into() } else { source.into() };
        if record(input).await.is_ok() {
            n += 1;
        }
    }
    n
}

// ---------------------------------------------------------------------------
// Views / reuse
// ---------------------------------------------------------------------------

pub async fn list(limit: usize) -> Value {
    let _g = store::lock().lock().await;
    let state = store::load(&economy_dir());
    let n = limit.clamp(1, ARTIFACT_CAP);
    let start = state.artifacts.len().saturating_sub(n);
    json!({
        "artifacts": state.artifacts[start..].iter().map(|a| a.safe()).collect::<Vec<_>>(),
        "total": state.artifacts.len(),
    })
}

pub async fn summary() -> Value {
    let _g = store::lock().lock().await;
    let state = store::load(&economy_dir());
    let mut by_kind: std::collections::BTreeMap<String, usize> = Default::default();
    let mut by_source: std::collections::BTreeMap<String, usize> = Default::default();
    for a in &state.artifacts {
        *by_kind.entry(a.kind.clone()).or_default() += 1;
        *by_source.entry(a.source.clone()).or_default() += 1;
    }
    json!({
        "enabled": enabled_env(),
        "dir": economy_dir().display().to_string(),
        "total": state.artifacts.len(),
        "by_kind": by_kind,
        "by_source": by_source,
        "reusable_for_creds": state.artifacts.iter().filter(|a| exportable(a)).count(),
    })
}

pub async fn secret(id: &str) -> Result<Value, String> {
    let _g = store::lock().lock().await;
    let state = store::load(&economy_dir());
    let a = state
        .artifacts
        .iter()
        .find(|a| a.id == id)
        .ok_or_else(|| format!("no such artifact: {id}"))?;
    Ok(json!({
        "id": a.id, "kind": a.kind, "source": a.source, "host": a.host,
        "username": a.username, "secret": a.secret, "origin": a.origin,
    }))
}

fn exportable(a: &Artifact) -> bool {
    matches!(a.kind.as_str(), "cookie" | "token" | "apikey")
}

/// Redacted, prompt-safe list of artifacts the agents can retrieve on demand.
pub async fn context() -> String {
    if !enabled_env() {
        return String::new();
    }
    let _g = store::lock().lock().await;
    let state = store::load(&economy_dir());
    let items: Vec<String> = state
        .artifacts
        .iter()
        .filter(|a| a.kind != "credential" || !a.username.is_empty())
        .rev()
        .take(25)
        .map(|a| {
            format!(
                "- [{}] id={} host={} user={} source={} origin={}",
                a.kind,
                a.id,
                if a.host.is_empty() { "?" } else { a.host.as_str() },
                if a.username.is_empty() { "—" } else { a.username.as_str() },
                a.source,
                a.origin,
            )
        })
        .collect();
    if items.is_empty() {
        return String::new();
    }
    format!(
        "\n\nCREDENTIAL ECONOMY (reuse discovered artifacts — secrets are kept in the local vault, not in this prompt):\n{}\n\
Retrieve a secret when you need it: `neurosploit economy secret --id <id> --json` (local only). \
Validate each artifact with ONE scoped request before relying on it; never use outside scope. \
Captured session cookies/tokens can be replayed as the victim; harvested API keys should be probed against their host.\n",
        items.join("\n")
    )
}

/// `loot` lines (no secrets) the attack-path graph folds in.
pub fn loot_lines() -> Vec<String> {
    if !enabled_env() {
        return Vec::new();
    }
    let state = store::load(&economy_dir());
    let mut out = Vec::new();
    for a in &state.artifacts {
        let host = if a.host.is_empty() { "?" } else { a.host.as_str() };
        let who = if a.username.is_empty() { "?" } else { a.username.as_str() };
        match a.kind.as_str() {
            "credential" => out.push(format!("cred:{who}@{host}")),
            "cookie" | "token" => out.push(format!("token:{who}@{host}")),
            "apikey" => out.push(format!("key:{host}")),
            "hash" => out.push(format!("hash:{who}@{host}")),
            _ => {}
        }
    }
    out
}

pub async fn export_creds_yaml(path: &Path) -> Result<usize, String> {
    let _g = store::lock().lock().await;
    let state = store::load(&economy_dir());
    let mut out = String::from(
        "# generated by neurosploit economy — authorized reuse only. Secrets are 0600.\n",
    );
    let mut n = 0usize;
    for (i, a) in state.artifacts.iter().filter(|a| exportable(a)).enumerate() {
        let name = format!("eco{i}");
        match a.kind.as_str() {
            "cookie" => {
                out.push_str(&format!(
                    "{name}:\n  cookie: {}\n  tier: high\n",
                    yaml_quote(&a.secret)
                ));
                n += 1;
            }
            "token" => {
                out.push_str(&format!(
                    "{name}:\n  header: {}\n  tier: high\n",
                    yaml_quote(&format!("Authorization: Bearer {}", a.secret))
                ));
                n += 1;
            }
            "apikey" => {
                out.push_str(&format!(
                    "{name}:\n  header: {}\n  tier: high\n",
                    yaml_quote(&format!("X-Api-Key: {}", a.secret))
                ));
                n += 1;
            }
            _ => {}
        }
    }
    if n == 0 {
        return Ok(0);
    }
    store::write_private(path, out.as_bytes()).map_err(|e| format!("could not write {}: {e}", path.display()))?;
    Ok(n)
}

/// Write the default `<economy_dir>/creds.yaml` when there is reusable material.
pub async fn export_creds_default() -> Option<String> {
    let path = store::default_creds_path(&economy_dir());
    match export_creds_yaml(&path).await {
        Ok(n) if n > 0 => Some(path.display().to_string()),
        _ => None,
    }
}

fn yaml_quote(s: &str) -> String {
    format!("\"{}\"", s.replace('\\', "\\\\").replace('"', "\\\""))
}

pub fn doctrine() -> &'static str {
    "CREDENTIAL ECONOMY (authorized reuse): the harness keeps a local vault of \
credentials/tokens/keys discovered during this engagement (phishing captures and \
secrets harvested from JavaScript/source/config). When you find a secret in a JS \
bundle, source file or config, register it: `neurosploit economy harvest --file <path> --host <host> --json`. \
List the vault with `neurosploit economy list --json`; retrieve a value only when you \
need it via `neurosploit economy secret --id <id> --json`. Validate every artifact with \
ONE scoped request before relying on it (replay a captured cookie as the victim, probe a \
harvested key against its host), record the receipt, and never use an artifact outside scope."
}
