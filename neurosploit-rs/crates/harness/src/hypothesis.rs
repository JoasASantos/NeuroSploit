use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum HypothesisState {
    Open,
    Investigating,
    Confirmed,
    Disproved,
    Stale,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Confidence {
    Speculative,
    Plausible,
    Likely,
    Certain,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Hypothesis {
    pub id: String,
    pub statement: String,
    pub state: HypothesisState,
    pub confidence: Confidence,
    pub source: String,
    pub evidence_for: Vec<String>,
    pub evidence_against: Vec<String>,
    pub related_findings: Vec<String>,
    pub related_assets: Vec<String>,
    pub skill_attempts: Vec<SkillAttempt>,
    pub created_at: u64,
    pub updated_at: u64,
    pub ttl_rounds: u32,
    pub rounds_alive: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SkillAttempt {
    pub skill_name: String,
    pub round: u32,
    pub outcome: AttemptOutcome,
    pub notes: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum AttemptOutcome {
    Success,
    Failure,
    Partial,
    Blocked,
    NeedsRetry,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct HypothesisTracker {
    hypotheses: Vec<Hypothesis>,
    index: HashMap<String, usize>,
    next_id: u32,
}

impl HypothesisTracker {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn add(&mut self, statement: &str, source: &str, confidence: Confidence) -> String {
        let id = format!("hyp-{:04}", self.next_id);
        self.next_id += 1;
        let now = epoch_secs();
        let h = Hypothesis {
            id: id.clone(),
            statement: statement.to_string(),
            state: HypothesisState::Open,
            confidence,
            source: source.to_string(),
            evidence_for: Vec::new(),
            evidence_against: Vec::new(),
            related_findings: Vec::new(),
            related_assets: Vec::new(),
            skill_attempts: Vec::new(),
            created_at: now,
            updated_at: now,
            ttl_rounds: 5,
            rounds_alive: 0,
        };
        let idx = self.hypotheses.len();
        self.index.insert(id.clone(), idx);
        self.hypotheses.push(h);
        id
    }

    pub fn add_evidence_for(&mut self, id: &str, evidence: &str) {
        if let Some(&idx) = self.index.get(id) {
            let h = &mut self.hypotheses[idx];
            h.evidence_for.push(evidence.to_string());
            h.updated_at = epoch_secs();
            h.confidence = match (h.confidence, h.evidence_for.len()) {
                (Confidence::Speculative, n) if n >= 2 => Confidence::Plausible,
                (Confidence::Plausible, n) if n >= 4 => Confidence::Likely,
                (Confidence::Likely, n) if n >= 6 => Confidence::Certain,
                (c, _) => c,
            };
        }
    }

    pub fn add_evidence_against(&mut self, id: &str, evidence: &str) {
        if let Some(&idx) = self.index.get(id) {
            let h = &mut self.hypotheses[idx];
            h.evidence_against.push(evidence.to_string());
            h.updated_at = epoch_secs();
            if h.evidence_against.len() >= 3 && h.evidence_for.is_empty() {
                h.state = HypothesisState::Disproved;
            }
        }
    }

    pub fn confirm(&mut self, id: &str, finding_id: &str) {
        if let Some(&idx) = self.index.get(id) {
            let h = &mut self.hypotheses[idx];
            h.state = HypothesisState::Confirmed;
            h.confidence = Confidence::Certain;
            h.related_findings.push(finding_id.to_string());
            h.updated_at = epoch_secs();
        }
    }

    pub fn disprove(&mut self, id: &str, reason: &str) {
        if let Some(&idx) = self.index.get(id) {
            let h = &mut self.hypotheses[idx];
            h.state = HypothesisState::Disproved;
            h.evidence_against.push(reason.to_string());
            h.updated_at = epoch_secs();
        }
    }

    pub fn record_attempt(&mut self, id: &str, skill: &str, round: u32, outcome: AttemptOutcome, notes: &str) {
        if let Some(&idx) = self.index.get(id) {
            let h = &mut self.hypotheses[idx];
            h.skill_attempts.push(SkillAttempt {
                skill_name: skill.to_string(),
                round,
                outcome,
                notes: notes.to_string(),
            });
            if h.state == HypothesisState::Open {
                h.state = HypothesisState::Investigating;
            }
            h.updated_at = epoch_secs();
        }
    }

    pub fn tick_round(&mut self) {
        for h in &mut self.hypotheses {
            if h.state == HypothesisState::Open || h.state == HypothesisState::Investigating {
                h.rounds_alive += 1;
                if h.rounds_alive >= h.ttl_rounds && h.evidence_for.is_empty() {
                    h.state = HypothesisState::Stale;
                }
            }
        }
    }

    pub fn open_hypotheses(&self) -> Vec<&Hypothesis> {
        self.hypotheses.iter()
            .filter(|h| h.state == HypothesisState::Open || h.state == HypothesisState::Investigating)
            .collect()
    }

    pub fn confirmed(&self) -> Vec<&Hypothesis> {
        self.hypotheses.iter()
            .filter(|h| h.state == HypothesisState::Confirmed)
            .collect()
    }

    pub fn all(&self) -> &[Hypothesis] {
        &self.hypotheses
    }

    pub fn get(&self, id: &str) -> Option<&Hypothesis> {
        self.index.get(id).map(|&idx| &self.hypotheses[idx])
    }

    pub fn planner_summary(&self) -> String {
        let open = self.open_hypotheses();
        if open.is_empty() {
            return "No open hypotheses.".to_string();
        }
        let mut s = format!("{} open investigation(s):\n", open.len());
        for h in open.iter().take(10) {
            let attempts = h.skill_attempts.len();
            let evidence = h.evidence_for.len();
            s.push_str(&format!(
                "  [{:?}] {} (confidence: {:?}, {} attempts, {} supporting evidence)\n",
                h.state, h.statement, h.confidence, attempts, evidence
            ));
        }
        if open.len() > 10 {
            s.push_str(&format!("  ... and {} more\n", open.len() - 10));
        }
        s
    }

    pub fn generate_from_recon(recon: &str) -> Vec<(String, Confidence)> {
        let mut hypotheses = Vec::new();
        let recon_lower = recon.to_lowercase();

        if recon_lower.contains("php") || recon_lower.contains("x-powered-by: php") {
            hypotheses.push(("PHP application may be vulnerable to type juggling or deserialization attacks".to_string(), Confidence::Plausible));
        }
        if recon_lower.contains("java") || recon_lower.contains("tomcat") || recon_lower.contains("spring") {
            hypotheses.push(("Java application may be vulnerable to JNDI injection or deserialization".to_string(), Confidence::Plausible));
        }
        if recon_lower.contains("aspnet") || recon_lower.contains("asp.net") || recon_lower.contains(".aspx") {
            hypotheses.push(("ASP.NET application may be vulnerable to ViewState deserialization or padding oracle".to_string(), Confidence::Plausible));
        }
        if recon_lower.contains("wordpress") {
            hypotheses.push(("WordPress installation may have vulnerable plugins or exposed xmlrpc.php".to_string(), Confidence::Likely));
        }
        if recon_lower.contains("graphql") {
            hypotheses.push(("GraphQL endpoint may allow introspection and batch query abuse".to_string(), Confidence::Likely));
        }
        if recon_lower.contains("jwt") || recon_lower.contains("bearer") {
            hypotheses.push(("JWT tokens may use weak algorithms (none/HS256 with weak secret)".to_string(), Confidence::Plausible));
        }
        if recon_lower.contains("cors") || recon_lower.contains("access-control-allow-origin") {
            hypotheses.push(("CORS configuration may allow unauthorized cross-origin access".to_string(), Confidence::Plausible));
        }
        if recon_lower.contains("s3") || recon_lower.contains("amazonaws.com") {
            hypotheses.push(("S3 buckets may be misconfigured with public read/write access".to_string(), Confidence::Plausible));
        }
        if recon_lower.contains("firebase") {
            hypotheses.push(("Firebase database may have misconfigured security rules".to_string(), Confidence::Plausible));
        }
        if recon_lower.contains("debug") || recon_lower.contains("stack trace") || recon_lower.contains("traceback") {
            hypotheses.push(("Debug mode is enabled — may leak sensitive information and allow code execution".to_string(), Confidence::Likely));
        }
        if recon_lower.contains(".git") || recon_lower.contains("/.svn") {
            hypotheses.push(("Version control directory exposed — source code leak and credential extraction possible".to_string(), Confidence::Likely));
        }
        if recon_lower.contains("admin") || recon_lower.contains("dashboard") || recon_lower.contains("panel") {
            hypotheses.push(("Admin panel may be accessible with default or weak credentials".to_string(), Confidence::Speculative));
        }
        if recon_lower.contains("api") && (recon_lower.contains("v1") || recon_lower.contains("v2")) {
            hypotheses.push(("API may have broken authentication or excessive data exposure (BOLA/IDOR)".to_string(), Confidence::Plausible));
        }
        if recon_lower.contains("upload") || recon_lower.contains("multipart") {
            hypotheses.push(("File upload functionality may allow unrestricted file types leading to RCE".to_string(), Confidence::Plausible));
        }
        if recon_lower.contains("ldap") || recon_lower.contains("active directory") || recon_lower.contains("kerberos") {
            hypotheses.push(("Active Directory environment may be vulnerable to Kerberoasting, AS-REP roasting, or relay attacks".to_string(), Confidence::Plausible));
        }
        if recon_lower.contains("smb") || recon_lower.contains("445") || recon_lower.contains("139") {
            hypotheses.push(("SMB service may allow null session enumeration or relay attacks".to_string(), Confidence::Plausible));
        }
        if recon_lower.contains("redis") || recon_lower.contains("6379") {
            hypotheses.push(("Redis may be unauthenticated — data extraction or RCE via SLAVEOF/MODULE".to_string(), Confidence::Likely));
        }
        if recon_lower.contains("mongodb") || recon_lower.contains("27017") {
            hypotheses.push(("MongoDB may allow unauthenticated access to databases".to_string(), Confidence::Plausible));
        }
        if recon_lower.contains("elasticsearch") || recon_lower.contains("9200") {
            hypotheses.push(("Elasticsearch may expose sensitive indices without authentication".to_string(), Confidence::Plausible));
        }
        if recon_lower.contains("docker") || recon_lower.contains("2375") || recon_lower.contains("2376") {
            hypotheses.push(("Docker API may be exposed — container escape or host takeover possible".to_string(), Confidence::Likely));
        }
        if recon_lower.contains("kubernetes") || recon_lower.contains("k8s") || recon_lower.contains("6443") {
            hypotheses.push(("Kubernetes API may be accessible — RBAC misconfig or container escape".to_string(), Confidence::Plausible));
        }
        if recon_lower.contains(".env") || recon_lower.contains("config.") || recon_lower.contains("application.properties") {
            hypotheses.push(("Configuration files may be publicly accessible with database credentials or API keys".to_string(), Confidence::Likely));
        }

        hypotheses
    }

    pub fn save(&self, path: &std::path::Path) -> std::io::Result<()> {
        let json = serde_json::to_string_pretty(&self.hypotheses)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::Other, e))?;
        std::fs::write(path, json)
    }

    pub fn load(path: &std::path::Path) -> std::io::Result<Self> {
        let json = std::fs::read_to_string(path)?;
        let hypotheses: Vec<Hypothesis> = serde_json::from_str(&json)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::Other, e))?;
        let mut index = HashMap::new();
        let mut max_id: u32 = 0;
        for (i, h) in hypotheses.iter().enumerate() {
            index.insert(h.id.clone(), i);
            if let Some(n) = h.id.strip_prefix("hyp-").and_then(|s| s.parse::<u32>().ok()) {
                max_id = max_id.max(n);
            }
        }
        Ok(Self { hypotheses, index, next_id: max_id + 1 })
    }
}

pub type SharedHypothesisTracker = Arc<Mutex<HypothesisTracker>>;

pub fn shared_tracker() -> SharedHypothesisTracker {
    Arc::new(Mutex::new(HypothesisTracker::new()))
}

fn epoch_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lifecycle() {
        let mut tracker = HypothesisTracker::new();
        let id = tracker.add("Target may have SQLi in /api/users", "recon", Confidence::Speculative);
        assert_eq!(tracker.open_hypotheses().len(), 1);

        tracker.add_evidence_for(&id, "Parameter id reflects in SQL error");
        tracker.add_evidence_for(&id, "UNION SELECT returns extra columns");
        assert_eq!(tracker.get(&id).unwrap().confidence, Confidence::Plausible);

        tracker.confirm(&id, "finding-001");
        assert_eq!(tracker.get(&id).unwrap().state, HypothesisState::Confirmed);
        assert_eq!(tracker.open_hypotheses().len(), 0);
        assert_eq!(tracker.confirmed().len(), 1);
    }

    #[test]
    fn stale_after_ttl() {
        let mut tracker = HypothesisTracker::new();
        let id = tracker.add("Weak TLS config", "recon", Confidence::Speculative);
        for _ in 0..5 {
            tracker.tick_round();
        }
        assert_eq!(tracker.get(&id).unwrap().state, HypothesisState::Stale);
        assert_eq!(tracker.open_hypotheses().len(), 0);
    }

    #[test]
    fn disprove() {
        let mut tracker = HypothesisTracker::new();
        let id = tracker.add("SSRF via image proxy", "recon", Confidence::Plausible);
        tracker.disprove(&id, "Proxy only accepts whitelisted URLs");
        assert_eq!(tracker.get(&id).unwrap().state, HypothesisState::Disproved);
    }

    #[test]
    fn generate_from_recon_php() {
        let recon = "Server: Apache\nX-Powered-By: PHP/8.1\nWordPress 6.4";
        let hyps = HypothesisTracker::generate_from_recon(recon);
        assert!(hyps.len() >= 2);
        assert!(hyps.iter().any(|(s, _)| s.contains("PHP")));
        assert!(hyps.iter().any(|(s, _)| s.contains("WordPress")));
    }
}
