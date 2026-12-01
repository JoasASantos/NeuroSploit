//! Phishing / Adversary-in-the-Middle (Evilginx) engagement module.
//!
//! Opt-in, auditable phishing for **authorized red-team engagements**. It
//! mirrors the C2 safety model:
//!  * disabled by default; enabling requires an authorization reference;
//!  * a target brand domain must be explicitly allow-listed (or `--allow-public`);
//!  * the phishing domain that serves lures must be operator-owned / allow-listed;
//!  * capturing credentials needs its own opt-in;
//!  * every mutation is appended to `<dir>/audit.jsonl`;
//!  * state and generated phishlets are written with 0600 permissions and
//!    secrets are redacted in API/`safe()` projections.
//!
//! The CLI, MCP and web console all drive the same `PhishManager`, so there is
//! exactly one implementation of phishlet generation, Evilginx lifecycle and
//! capture ingestion.

mod manager;
mod store;
mod templates;
mod types;

pub use manager::PhishManager;
pub use types::{Campaign, Capture, Event, PhishPolicy, PhishState, Phishlet};

use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

pub(crate) const STATE_VERSION: u32 = 1;
pub(crate) const EVENT_CAP: usize = 1000;
pub(crate) const CAPTURE_CAP: usize = 5000;
pub(crate) const OUTPUT_CAP: usize = 64 * 1024;

static ID_SEQ: AtomicU64 = AtomicU64::new(1);

/// Root directory for phishing state. Mirrors the console's `.neurosploit/`
/// layout; override with `NEUROSPLOIT_PHISH_DIR`.
pub fn phish_dir() -> PathBuf {
    if let Ok(p) = std::env::var("NEUROSPLOIT_PHISH_DIR") {
        if !p.trim().is_empty() {
            return PathBuf::from(p);
        }
    }
    std::env::current_dir()
        .unwrap_or_else(|_| PathBuf::from("."))
        .join(".neurosploit")
        .join("phish")
}

pub(crate) fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

pub(crate) fn new_id(prefix: &str) -> String {
    let n = ID_SEQ.fetch_add(1, Ordering::Relaxed);
    let t = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    format!("{prefix}_{t:x}{n:x}")
}

pub(crate) fn clip(s: String) -> String {
    crate::limits::clip(
        &s,
        crate::limits::env_cap("NEUROSPLOIT_PHISH_OUTPUT_CAP", OUTPUT_CAP),
    )
}

/// Enable the phishing module for a `run --phish`, preserving any existing
/// allow-lists / opt-ins. Fails closed without an authorization reference.
pub async fn bootstrap(authorization: &str, allow_capture: bool) -> Result<PhishPolicy, String> {
    if authorization.trim().is_empty() {
        return Err(
            "--phish requires an authorization reference: --phish-authorization \"SOW/ticket/URL\""
                .into(),
        );
    }
    let mgr = PhishManager::open(phish_dir())
        .await
        .map_err(|e| e.to_string())?;
    let out = mgr.ensure_enabled(authorization, allow_capture).await?;
    let policy = out
        .get("policy")
        .cloned()
        .ok_or_else(|| "phish bootstrap returned no policy".to_string())?;
    serde_json::from_value(policy).map_err(|e| e.to_string())
}

/// Phishing doctrine a caller can inject into agent prompts when the module is
/// enabled, so the model plans with the same guardrails the manager enforces.
pub fn doctrine() -> &'static str {
    "PHISHING / AiTM (authorized engagement, opt-in): a local NeuroSploit \
phishing manager (Evilginx) is available for this run. Use it only against brands \
and domains you are explicitly authorized to simulate, and only from a lure domain \
the client owns.\n\
  • Inspect: `neurosploit phish status --json`.\n\
  • Create a phishlet (requires the target brand in the allow-list): \
`neurosploit phish phishlet create --name <n> --target-domain <login.example.com> --template generic --json`.\n\
  • Create a lure: `neurosploit phish campaign create --name <n> --phishlet <n> --hostname <lure.example.com> --json`.\n\
  • Lifecycle: `neurosploit phish install|setup|start|stop --json`.\n\
  • Captures (only if enabled): `neurosploit phish capture list|sync --json`.\n\
Rules: never target brands/people outside the signed scope; prefer test accounts; \
never run this without written authorization. The web console drives the same verbs."
}
