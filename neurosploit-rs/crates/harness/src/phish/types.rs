use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use super::{now_ms, EVENT_CAP, STATE_VERSION};

/// Operator authorization and guardrails. Persisted so every restarted
/// session enforces the same boundary.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PhishPolicy {
    pub enabled: bool,
    /// Free-text reference to the engagement authorization (SOW / ticket /
    /// bug-bounty URL). Required to enable.
    pub authorized_by: String,
    /// Target brand domains the operator is authorized to impersonate
    /// (e.g. `login.microsoftonline.com`, `*.corp.example`).
    pub allowed_domains: Vec<String>,
    /// Domains the operator controls and may serve lures from
    /// (e.g. `*.phish-lab.example`).
    pub phishing_domains: Vec<String>,
    /// Explicit opt-in for target/phishing domains outside the allow-lists.
    pub allow_public: bool,
    /// Explicit opt-in: captured credentials may be persisted.
    pub allow_capture: bool,
    /// Public IP/host Evilginx advertises in lures.
    pub server_ip: String,
    pub max_campaigns: usize,
}

impl Default for PhishPolicy {
    fn default() -> Self {
        Self {
            enabled: false,
            authorized_by: String::new(),
            allowed_domains: Vec::new(),
            phishing_domains: Vec::new(),
            allow_public: false,
            allow_capture: false,
            server_ip: String::new(),
            max_campaigns: 8,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Phishlet {
    pub id: String,
    pub name: String,
    /// Brand domain being impersonated.
    pub target_domain: String,
    /// Template used to render the phishlet.
    pub template: String,
    /// Absolute path to the generated `.yaml`.
    pub path: String,
    pub deployed: bool,
    pub created_at: i64,
    pub note: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Campaign {
    pub id: String,
    pub name: String,
    pub phishlet: String,
    /// Operator-owned domain served by Evilginx.
    pub hostname: String,
    pub redirect_url: String,
    pub lure_url: String,
    /// `draft` | `active` | `stopped`
    pub status: String,
    pub created_at: i64,
    pub note: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Capture {
    pub id: String,
    pub ts: i64,
    pub campaign: String,
    pub phishlet: String,
    pub hostname: String,
    pub username: String,
    /// Secret — never returned by `safe()`.
    pub password: String,
    /// Secret — never returned by `safe()`.
    pub cookies: String,
    pub client_ip: String,
    pub user_agent: String,
    pub source: String,
}

impl Capture {
    /// Public projection: identifiers only, secrets redacted.
    pub fn safe(&self) -> Value {
        json!({
            "id": self.id,
            "ts": self.ts,
            "campaign": self.campaign,
            "phishlet": self.phishlet,
            "hostname": self.hostname,
            "username": self.username,
            "password_set": !self.password.is_empty(),
            "cookie_count": cookie_count(&self.cookies),
            "client_ip": self.client_ip,
            "user_agent": self.user_agent,
            "source": self.source,
        })
    }
}

fn cookie_count(cookies: &str) -> usize {
    let c = cookies.trim();
    if c.is_empty() {
        return 0;
    }
    if let Ok(v) = serde_json::from_str::<Value>(c) {
        if let Some(o) = v.as_object() {
            return o.len();
        }
        if let Some(a) = v.as_array() {
            return a.len();
        }
    }
    c.split(';').filter(|s| !s.trim().is_empty()).count()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Event {
    pub ts: i64,
    pub level: String,
    pub kind: String,
    pub message: String,
    pub data: Value,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PhishState {
    pub version: u32,
    pub policy: PhishPolicy,
    pub phishlets: Vec<Phishlet>,
    pub campaigns: Vec<Campaign>,
    pub captures: Vec<Capture>,
    pub events: Vec<Event>,
}

impl Default for PhishState {
    fn default() -> Self {
        Self {
            version: STATE_VERSION,
            policy: PhishPolicy::default(),
            phishlets: Vec::new(),
            campaigns: Vec::new(),
            captures: Vec::new(),
            events: Vec::new(),
        }
    }
}

pub fn push_event(
    state: &mut PhishState,
    level: &str,
    kind: &str,
    message: impl Into<String>,
    data: Value,
) {
    state.events.push(Event {
        ts: now_ms(),
        level: level.into(),
        kind: kind.into(),
        message: message.into(),
        data,
    });
    if state.events.len() > EVENT_CAP {
        let drop = state.events.len() - EVENT_CAP;
        state.events.drain(0..drop);
    }
}
