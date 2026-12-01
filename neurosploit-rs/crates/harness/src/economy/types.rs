use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use super::{now_ms, EVENT_CAP, STATE_VERSION};

/// A reusable credential/artifact discovered during an authorized engagement.
/// The raw `secret` is never returned by `safe()`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Artifact {
    pub id: String,
    /// credential | cookie | token | apikey | cert | hash
    pub kind: String,
    /// phish | js | source | sast | manual | c2
    pub source: String,
    pub host: String,
    pub username: String,
    /// Secret material — stored 0600, redacted everywhere except `secret()`.
    pub secret: String,
    pub note: String,
    /// Provenance: file:line, capture id, URL, etc.
    pub origin: String,
    pub created_at: i64,
}

impl Artifact {
    pub fn safe(&self) -> Value {
        json!({
            "id": self.id,
            "kind": self.kind,
            "source": self.source,
            "host": self.host,
            "username": self.username,
            "secret_set": !self.secret.is_empty(),
            "hint": hint(&self.secret),
            "note": self.note,
            "origin": self.origin,
            "created_at": self.created_at,
        })
    }
}

/// Short, non-reversible-enough display hint (first 3 / last 2 chars).
fn hint(secret: &str) -> String {
    let s = secret.trim();
    let n = s.chars().count();
    if n <= 6 {
        return "***".into();
    }
    let head: String = s.chars().take(3).collect();
    let tail: String = s.chars().rev().take(2).collect::<String>().chars().rev().collect();
    format!("{head}…{tail}")
}

#[derive(Debug, Clone, Default)]
pub struct ArtifactInput {
    pub kind: String,
    pub source: String,
    pub host: String,
    pub username: String,
    pub secret: String,
    pub note: String,
    pub origin: String,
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
pub struct EconomyState {
    pub version: u32,
    pub artifacts: Vec<Artifact>,
    pub events: Vec<Event>,
}

impl Default for EconomyState {
    fn default() -> Self {
        Self {
            version: STATE_VERSION,
            artifacts: Vec::new(),
            events: Vec::new(),
        }
    }
}

pub fn push_event(
    state: &mut EconomyState,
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
