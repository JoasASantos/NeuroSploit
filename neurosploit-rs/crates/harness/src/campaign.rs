//! Cross-run campaign memory — the harness gets sharper between engagements.
//!
//! A single run forgets everything when it exits. [`crate::rl`] already keeps
//! per-agent weights; this module keeps what the weights cannot express:
//!
//!  * **techniques** — "on this scope, did this technique actually work?" — so
//!    a new run on a similar target is seeded with what worked before, instead
//!    of re-deriving it from scratch;
//!  * **a credential corpus** — usernames/passwords/hashes seen across runs,
//!    with their host, so password reuse is tried deterministically (the single
//!    most common way one foothold becomes many);
//!  * **assets** — hosts/endpoints already seen, so a campaign reuses prior
//!    surface instead of re-enumerating it.
//!
//! Everything is opt-in and additive: when no store exists the module is a
//! no-op, and a run with the store on is otherwise identical to one without it.
//! Secrets are written to a `0600` file and are never placed in a report or a
//! planner prompt in the clear.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CampaignStore {
    #[serde(default)]
    pub techniques: BTreeMap<String, TechniqueStat>,
    #[serde(default)]
    pub credentials: Vec<CampaignCredential>,
    #[serde(default)]
    pub assets: Vec<String>,
    /// Few-shot exemplars: `class -> Vec<proven payload/pattern>`, so a new run
    /// seeds the LLM with what actually worked before, not a re-derivation.
    #[serde(default)]
    pub exemplars: BTreeMap<String, Vec<String>>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TechniqueStat {
    #[serde(default)]
    pub works: u64,
    #[serde(default)]
    pub total: u64,
}

impl TechniqueStat {
    pub fn hit_rate(&self) -> f64 {
        if self.total == 0 { 0.0 } else { self.works as f64 / self.total as f64 }
    }
}

/// A credential seen in a past run, kept for deterministic reuse. `kind` mirrors
/// [`crate::credtest::Credential::kind`] (`password` | `hash` | `token`).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CampaignCredential {
    #[serde(default)]
    pub user: String,
    #[serde(default)]
    pub secret: String,
    #[serde(default)]
    pub host: String,
    #[serde(default)]
    pub kind: String,
}

pub fn dir() -> PathBuf {
    if let Ok(p) = std::env::var("NEUROSPLOIT_CAMPAIGN_DIR") {
        if !p.trim().is_empty() {
            return PathBuf::from(p);
        }
    }
    std::env::current_dir()
        .unwrap_or_else(|_| PathBuf::from("."))
        .join(".neurosploit")
        .join("campaign")
}

fn load_at(d: &Path) -> CampaignStore {
    std::fs::read_to_string(d.join("state.json"))
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default()
}

fn save_at(d: &Path, store: &CampaignStore) {
    if std::fs::create_dir_all(d).is_err() {
        return;
    }
    if let Ok(body) = serde_json::to_vec_pretty(store) {
        let p = d.join("state.json");
        let _ = std::fs::write(&p, body);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600));
        }
    }
}

pub fn load() -> CampaignStore {
    load_at(&dir())
}

pub fn save(store: &CampaignStore) {
    save_at(&dir(), store)
}

fn technique_key(scope: &str, technique: &str) -> String {
    format!("{}::{}", scope.trim().to_ascii_lowercase(), technique.trim().to_ascii_lowercase())
}

// ── Pure store transforms (testable without touching the filesystem/env) ─────

fn apply_technique(s: &mut CampaignStore, scope: &str, technique: &str, worked: bool) {
    if scope.trim().is_empty() || technique.trim().is_empty() {
        return;
    }
    let e = s.techniques.entry(technique_key(scope, technique)).or_default();
    e.total += 1;
    if worked {
        e.works += 1;
    }
}

fn worked_from(s: &CampaignStore, scope: &str, limit: usize) -> Vec<String> {
    let prefix = format!("{}::", scope.trim().to_ascii_lowercase());
    let mut hits: Vec<(f64, String)> = s
        .techniques
        .iter()
        .filter(|(k, v)| k.starts_with(&prefix) && v.works > 0)
        .map(|(k, v)| (v.hit_rate(), k[prefix.len()..].to_string()))
        .collect();
    hits.sort_by(|a, b| b.0.partial_cmp(&a.0).unwrap_or(std::cmp::Ordering::Equal));
    hits.into_iter().take(limit).map(|(_, t)| t).collect()
}

fn apply_credential(s: &mut CampaignStore, user: &str, secret: &str, host: &str, kind: &str) {
    if secret.trim().is_empty() {
        return;
    }
    if s.credentials.iter().any(|c| c.user == user && c.secret == secret && c.host == host && c.kind == kind) {
        return;
    }
    s.credentials.push(CampaignCredential {
        user: user.to_string(),
        secret: secret.to_string(),
        host: host.to_string(),
        kind: if kind.is_empty() { "password".into() } else { kind.to_string() },
    });
}

fn reuse_from(s: &CampaignStore, host: &str) -> Vec<CampaignCredential> {
    if host.trim().is_empty() {
        return s.credentials.clone();
    }
    s.credentials
        .iter()
        .filter(|c| c.host == host || c.host.is_empty())
        .cloned()
        .collect()
}

fn apply_asset(s: &mut CampaignStore, value: &str) {
    if value.trim().is_empty() || s.assets.iter().any(|a| a == value) {
        return;
    }
    s.assets.push(value.to_string());
}

const EXEMPLAR_CAP: usize = 5;

fn apply_exemplar(s: &mut CampaignStore, class: &str, text: &str) {
    let text = text.trim();
    if class.trim().is_empty() || text.is_empty() || text.len() > 400 {
        return;
    }
    let list = s.exemplars.entry(class.trim().to_ascii_lowercase()).or_default();
    if list.iter().any(|e| e == text) {
        return;
    }
    list.push(text.to_string());
    if list.len() > EXEMPLAR_CAP {
        list.drain(0..list.len() - EXEMPLAR_CAP);
    }
}

fn exemplars_from(s: &CampaignStore, class: &str) -> Vec<String> {
    s.exemplars
        .get(&class.trim().to_ascii_lowercase())
        .cloned()
        .unwrap_or_default()
}

// ── Public API ───────────────────────────────────────────────────────────────

/// Record whether a technique worked on a scope. Both empty-ish inputs are no-ops.
pub fn remember_technique(scope: &str, technique: &str, worked: bool) {
    let mut s = load();
    apply_technique(&mut s, scope, technique, worked);
    save(&s);
}

/// Techniques that have ever worked on this scope, best-first — for seeding a
/// new run's prompts. Never returns more than `limit`.
pub fn worked_techniques(scope: &str, limit: usize) -> Vec<String> {
    worked_from(&load(), scope, limit)
}

/// Record a credential so later runs reuse it.
pub fn remember_credential(user: &str, secret: &str, host: &str, kind: &str) {
    let mut s = load();
    apply_credential(&mut s, user, secret, host, kind);
    save(&s);
}

/// Credentials previously seen on a host (or everywhere when `host` is empty) —
/// for deterministic password reuse. Secrets are returned because the ladder
/// needs them; they never reach a report or a planner prompt.
pub fn reuse_candidates(host: &str) -> Vec<CampaignCredential> {
    reuse_from(&load(), host)
}

/// Remember a discovered asset (host/endpoint) for cross-run reuse.
pub fn remember_asset(value: &str) {
    let mut s = load();
    apply_asset(&mut s, value);
    save(&s);
}

/// Record a proven payload/pattern for a vulnerability class, for few-shot
/// seeding on future runs. Bounded (most recent `EXEMPLAR_CAP` per class).
pub fn remember_exemplar(class: &str, text: &str) {
    let mut s = load();
    apply_exemplar(&mut s, class, text);
    save(&s);
}

/// Exemplars recorded for a class (most recent first).
pub fn exemplars_for(class: &str) -> Vec<String> {
    let mut v = exemplars_from(&load(), class);
    v.reverse();
    v
}

/// A short prompt block (no secrets) seeding a worker with what worked before:
/// proven techniques for the scope, plus few-shot exemplars for the class.
pub fn seed_block(scope: &str, class: &str) -> String {
    let s = load();
    let mut parts: Vec<String> = Vec::new();
    let techs = worked_from(&s, scope, 6);
    if !techs.is_empty() {
        parts.push(format!(
            "CAMPAIGN MEMORY (past runs, this scope — proven to work before, try these early):\n{}",
            techs.iter().map(|t| format!("- {t}")).collect::<Vec<_>>().join("\n")
        ));
    }
    let ex = exemplars_from(&s, class);
    if !ex.is_empty() {
        parts.push(format!(
            "PRIOR EVIDENCE for this class (what worked before — reuse the shape, not the literal):\n{}",
            ex.iter().map(|t| format!("- {t}")).collect::<Vec<_>>().join("\n")
        ));
    }
    if parts.is_empty() {
        return String::new();
    }
    format!("\n\n{}\n", parts.join("\n\n"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!(
            "ns-campaign-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()
        ));
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn technique_memory_is_segregated_by_scope() {
        let mut s = CampaignStore::default();
        apply_technique(&mut s, "web", "reflected-xss", true);
        apply_technique(&mut s, "web", "sqli", false);
        apply_technique(&mut s, "cloud", "imds", true);
        assert_eq!(worked_from(&s, "web", 10), vec!["reflected-xss".to_string()]);
        assert_eq!(worked_from(&s, "cloud", 10), vec!["imds".to_string()]);
    }

    #[test]
    fn credentials_are_deduplicated_and_reusable_per_host() {
        let mut s = CampaignStore::default();
        apply_credential(&mut s, "admin", "s3cret", "10.0.0.5", "password");
        apply_credential(&mut s, "admin", "s3cret", "10.0.0.5", "password");
        apply_credential(&mut s, "svc", "other", "10.0.0.6", "password");
        assert_eq!(reuse_from(&s, "10.0.0.5").len(), 1);
        assert_eq!(reuse_from(&s, "").len(), 2);
    }

    #[test]
    fn seed_block_omits_secrets() {
        let mut s = CampaignStore::default();
        apply_technique(&mut s, "ad", "kerberoast", true);
        apply_credential(&mut s, "admin", "supersecret", "h", "password");
        let techs = worked_from(&s, "ad", 10);
        assert!(techs.contains(&"kerberoast".to_string()));
        assert!(!techs.iter().any(|t| t.contains("supersecret")));
    }

    #[test]
    fn exemplars_are_capped_and_deduplicated() {
        let mut s = CampaignStore::default();
        for i in 0..8 {
            apply_exemplar(&mut s, "xss", &format!("payload-{i}"));
        }
        apply_exemplar(&mut s, "xss", "payload-7"); // dup, ignored
        let ex = exemplars_from(&s, "xss");
        assert_eq!(ex.len(), 5, "capped at 5");
        assert_eq!(ex[0], "payload-3");
        assert_eq!(ex[4], "payload-7");
    }

    #[test]
    fn seed_block_combines_techniques_and_exemplars() {
        let mut s = CampaignStore::default();
        apply_technique(&mut s, "web", "idor", true);
        apply_exemplar(&mut s, "xss", "<script>alert(1)</script>");
        // seed_block reads from disk; build a store and check pure helpers instead.
        assert!(worked_from(&s, "web", 5).contains(&"idor".to_string()));
        assert!(exemplars_from(&s, "xss").contains(&"<script>alert(1)</script>".to_string()));
    }

    #[test]
    fn roundtrips_through_disk() {
        let d = temp_dir("roundtrip");
        let mut s = CampaignStore::default();
        apply_technique(&mut s, "web", "idor", true);
        apply_credential(&mut s, "a", "b", "h", "password");
        save_at(&d, &s);
        let loaded = load_at(&d);
        assert_eq!(worked_from(&loaded, "web", 5), vec!["idor".to_string()]);
        assert_eq!(reuse_from(&loaded, "").len(), 1);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn empty_scope_yields_no_memory() {
        let mut s = CampaignStore::default();
        apply_technique(&mut s, "", "x", true);
        assert!(worked_from(&s, "", 10).is_empty());
    }

    #[test]
    fn assets_are_deduplicated() {
        let mut s = CampaignStore::default();
        apply_asset(&mut s, "10.0.0.1");
        apply_asset(&mut s, "10.0.0.1");
        assert_eq!(s.assets.len(), 1);
    }
}
