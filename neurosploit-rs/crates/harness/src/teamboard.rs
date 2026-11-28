//! Shared intel board for the parallel exploit wave.
//!
//! Exploit agents run concurrently and each used to see only the recon and its
//! own task, so a credential or lead found by one never reached the others until
//! the chain phase — after validation. A single-pass test therefore could not
//! chain. The board closes that gap: an agent publishes its candidates the
//! moment it finishes, and every agent that launches afterwards reads them in
//! its prompt.
//!
//! Entries are *unvalidated candidates*. They steer where to look and which
//! credentials to try; the prompt tells the reader to re-prove anything it
//! relies on, and the board never produces findings, so a false positive here
//! cannot reach the report without passing validation.

use crate::types::Finding;
use std::sync::Mutex;

const MAX_ENTRIES: usize = 30;
const MAX_EVIDENCE: usize = 280;

#[derive(Debug, Clone)]
struct Entry {
    id: String,
    agent: String,
    severity: String,
    title: String,
    endpoint: String,
    location: String,
    evidence: String,
    account: String,
    secret: String,
    confidence: f64,
}

#[derive(Default)]
pub struct TeamBoard {
    entries: Mutex<Vec<Entry>>,
}

pub fn enabled() -> bool {
    std::env::var("NEUROSPLOIT_TEAMBOARD").map(|v| !v.trim().eq_ignore_ascii_case("off")).unwrap_or(true)
}

fn sev_rank(s: &str) -> u8 {
    match s.to_ascii_lowercase().as_str() {
        "critical" => 4,
        "high" => 3,
        "medium" => 2,
        "low" => 1,
        _ => 0,
    }
}

fn brief(s: &str, n: usize) -> String {
    let flat: String = s.split_whitespace().collect::<Vec<_>>().join(" ");
    if flat.chars().count() <= n { flat } else { format!("{}…", flat.chars().take(n).collect::<String>()) }
}

impl TeamBoard {
    pub fn new() -> Self {
        Self::default()
    }

    /// Publish an agent's candidates. Duplicates (same endpoint + title) are dropped.
    pub fn post(&self, agent: &str, findings: &[Finding]) {
        if findings.is_empty() {
            return;
        }
        let Ok(mut g) = self.entries.lock() else { return };
        for f in findings {
            let dup = g.iter().any(|e| {
                e.endpoint.eq_ignore_ascii_case(&f.endpoint) && e.title.eq_ignore_ascii_case(&f.title)
            });
            if dup {
                continue;
            }
            g.push(Entry {
                id: f.id.clone(),
                agent: agent.to_string(),
                severity: f.severity.clone(),
                title: f.title.clone(),
                endpoint: f.endpoint.clone(),
                location: f.location.clone(),
                evidence: brief(&f.evidence, MAX_EVIDENCE),
                account: f.account.clone(),
                secret: f.secret.clone(),
                confidence: f.confidence,
            });
        }
    }

    pub fn len(&self) -> usize {
        self.entries.lock().map(|g| g.len()).unwrap_or(0)
    }

    /// The prompt block for `reader`: what the OTHER agents have reported so far.
    /// Empty when there is nothing to share.
    pub fn render(&self, reader: &str) -> String {
        let Ok(g) = self.entries.lock() else { return String::new() };
        let mut rows: Vec<&Entry> = g.iter().filter(|e| e.agent != reader).collect();
        if rows.is_empty() {
            return String::new();
        }
        // Credentials first (they unlock the most), then by severity.
        rows.sort_by(|a, b| {
            let ka = (!a.secret.is_empty() as u8, sev_rank(&a.severity));
            let kb = (!b.secret.is_empty() as u8, sev_rank(&b.severity));
            kb.cmp(&ka)
        });
        rows.truncate(MAX_ENTRIES);
        let mut s = String::from(
            "TEAM INTEL — leads other agents have reported so far in THIS run. They are UNVERIFIED candidates that have not passed validation. \
             Use them to choose targets, to reuse accounts/credentials/tokens against other endpoints, and to chain (a credential, session or internal URL one agent found may be exactly what your technique needs). \
             Re-prove anything you rely on yourself, and never report another agent's lead as your own finding — report only what YOU demonstrate, including any new impact you reach by building on a lead. When you DO build on a lead, cite its id in `chains_from` so the link is recorded.\n",
        );
        for e in rows {
            s.push_str(&format!("- id={} [{}] {} @ {}", e.id, e.severity, e.title, e.endpoint));
            if !e.location.is_empty() {
                s.push_str(&format!(" ({})", e.location));
            }
            s.push_str(&format!(" — by {}, confidence {:.2}", e.agent, e.confidence));
            if !e.account.is_empty() || !e.secret.is_empty() {
                s.push_str(&format!("\n    credential: account={} secret={}", e.account, e.secret));
            }
            if !e.evidence.is_empty() {
                s.push_str(&format!("\n    evidence: {}", e.evidence));
            }
            s.push('\n');
        }
        s.push('\n');
        s
    }
}

/// Agents that tend to produce material other agents consume (exposed config,
/// credentials, account enumeration, auth) go first, so intel exists early in
/// the wave. Stable, so everything else keeps its selected order.
pub fn discovery_first(names: &mut [crate::agents::Agent]) {
    const KEYS: [&str; 12] = [
        "registration", "account", "disclos", "exposed", "secret", "credential",
        "default", "enumer", "config", "auth", "login", "session",
    ];
    let rank = |n: &str| -> u8 {
        let l = n.to_ascii_lowercase();
        if KEYS.iter().any(|k| l.contains(k)) { 0 } else { 1 }
    };
    names.sort_by_key(|a| rank(&a.name));
}

#[cfg(test)]
mod tests {
    use super::*;

    fn f(title: &str, ep: &str, sev: &str) -> Finding {
        Finding { title: title.into(), endpoint: ep.into(), severity: sev.into(), ..Default::default() }
    }

    #[test]
    fn empty_board_renders_nothing() {
        assert!(TeamBoard::new().render("a").is_empty());
    }

    #[test]
    fn reader_does_not_see_its_own_posts() {
        let b = TeamBoard::new();
        b.post("sqli", &[f("SQLi", "/x", "High")]);
        assert!(b.render("sqli").is_empty());
        assert!(b.render("xss").contains("SQLi"));
    }

    #[test]
    fn duplicates_are_dropped() {
        let b = TeamBoard::new();
        b.post("a", &[f("SQLi", "/x", "High")]);
        b.post("b", &[f("sqli", "/X", "High")]);
        assert_eq!(b.len(), 1);
    }

    #[test]
    fn ids_are_shown_so_a_finding_can_cite_the_lead_it_built_on() {
        let b = TeamBoard::new();
        let mut x = f("Exposed .env", "/.env", "High");
        x.id = "misconfig-env".into();
        b.post("misconfig", &[x]);
        assert!(b.render("other").contains("id=misconfig-env"));
    }

    #[test]
    fn credentials_sort_first_and_are_included() {
        let b = TeamBoard::new();
        let mut c = f("Test account created", "/register", "Low");
        c.account = "qa1".into();
        c.secret = "P@ss-1".into();
        b.post("signup", &[f("Info leak", "/a", "Critical"), c]);
        let r = b.render("other");
        assert!(r.find("account=qa1 secret=P@ss-1").unwrap() < r.find("Info leak").unwrap());
        assert!(r.contains("UNVERIFIED"));
    }
}
