//! Skill-based exploration engine.
//!
//! Each markdown file in `agents_md/` is a **skill** — a methodology the LLM
//! follows to explore one attack surface.  Today the pipeline fires every
//! selected agent once and stops.  This module adds:
//!
//! 1. **Skill metadata** — parsed from an optional YAML frontmatter block at
//!    the top of each `.md` file.  When absent the skill still works (backward
//!    compatible), it just won't be auto-triggered by findings.
//!
//! 2. **SkillRouter** — given the current recon context + findings so far,
//!    scores every skill and returns the ones worth running next.
//!
//! 3. **Autonomous exploration loop** — the pipeline calls `explore()` which
//!    keeps running skills until no new confirmed findings appear or a budget
//!    (rounds / tokens / time) is exhausted.
//!
//! ```text
//!   recon ──→ SkillRouter ──→ [sqli, xss, ssrf]
//!                                │
//!                                ├─ sqli finds creds ──→ triggers [lateral_movement, priv_esc]
//!                                ├─ xss finds stored XSS ──→ triggers [session_hijack, phishing]
//!                                └─ ssrf finds cloud metadata ──→ triggers [cloud_infra, imds]
//!                                            │
//!                                            └─ loop until exhausted or budget spent
//! ```

use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::path::Path;

/// A skill's frontmatter metadata, parsed from the YAML block.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SkillMeta {
    /// Recon signals that make this skill relevant (e.g., "php", "graphql",
    /// "jwt", "upload", "api").  Matched case-insensitively against recon text.
    #[serde(default)]
    pub triggers: Vec<String>,

    /// CWE ids this skill targets.
    #[serde(default)]
    pub cwe: Vec<String>,

    /// Skills to run when THIS skill produces a confirmed finding.
    /// E.g., `sql_injection` chains to `credential_access_linux_windows`.
    #[serde(default)]
    pub chains: Vec<String>,

    /// Capability requirements: "sandbox", "network", "smb", "docker".
    #[serde(default)]
    pub requires: Vec<String>,

    /// Priority boost (0-100). Skills with higher priority run first when
    /// multiple are equally triggered.
    #[serde(default)]
    pub priority: i32,

    /// Maximum rounds this skill should run per exploration session.
    #[serde(default = "default_max_rounds")]
    pub max_rounds: u32,

    /// Category for grouping: vuln, infra, cloud, mobile, chain, recon.
    #[serde(default)]
    pub category: String,

    /// Capabilities this skill can act on, as produced by an earlier finding:
    /// "credential", "secret", "internal_host", "endpoint", "source_read",
    /// "rce", "session", "cloud_token", "admin_access".
    ///
    /// Declared `chains` are a fixed graph: skill A names skill B. That only
    /// carries escalation paths somebody wrote down. A credential recovered by
    /// any skill at all should reach every skill that knows what to do with a
    /// credential, whether or not an edge was declared between those two.
    #[serde(default)]
    pub consumes: Vec<String>,

    /// Engagement modes this skill applies to: "web", "whitebox", "greybox",
    /// "host", "container", "mobile", "ai".
    ///
    /// Empty means every mode, which is what the 91 skills written before this
    /// field existed rely on. It matters because the catalogue is not scoped by
    /// mode — `load_catalog` loads all ten category directories whatever the
    /// engagement is — so without this a source-review skill triggering on
    /// "sql" would fire during a black-box web run against a target with no
    /// source code to read.
    #[serde(default)]
    pub modes: Vec<String>,
}

fn default_max_rounds() -> u32 { 2 }

/// Hand-written so it agrees with the serde defaults above.
///
/// A derived Default would give `max_rounds: 0`, and the key-value frontmatter
/// parser starts from `Default::default()` and fills in only the keys the file
/// names. A skill whose frontmatter omitted `max_rounds` would therefore load
/// with 0, and `route` drops any skill whose runs so far have reached its
/// max_rounds — so it would be silently unroutable, with nothing to show why.
impl Default for SkillMeta {
    fn default() -> Self {
        Self {
            triggers: Vec::new(),
            cwe: Vec::new(),
            chains: Vec::new(),
            requires: Vec::new(),
            priority: 0,
            max_rounds: default_max_rounds(),
            category: String::new(),
            consumes: Vec::new(),
            modes: Vec::new(),
        }
    }
}

/// A loaded skill — the markdown methodology + its metadata.
#[derive(Debug, Clone, Serialize)]
pub struct Skill {
    pub name: String,
    pub title: String,
    pub cwe: String,
    pub category: String,
    pub meta: SkillMeta,
    #[serde(skip)]
    pub system: String,
    #[serde(skip)]
    pub user: String,
}

impl Skill {
    /// Convert to the legacy Agent struct for backward compatibility with
    /// the existing pipeline code.
    pub fn to_agent(&self) -> crate::agents::Agent {
        crate::agents::Agent {
            name: self.name.clone(),
            title: self.title.clone(),
            cwe: self.cwe.clone(),
            kind: self.category.clone(),
            system: self.system.clone(),
            user: self.user.clone(),
        }
    }
}

/// The loaded skill catalog.
#[derive(Default)]
pub struct SkillCatalog {
    pub skills: Vec<Skill>,
    by_name: HashMap<String, usize>,
    chain_map: HashMap<String, Vec<String>>,
}

impl SkillCatalog {
    pub fn get(&self, name: &str) -> Option<&Skill> {
        self.by_name.get(name).map(|i| &self.skills[*i])
    }

    pub fn total(&self) -> usize {
        self.skills.len()
    }

    /// Skills that should fire when `source_skill` produces a finding.
    pub fn chains_for(&self, source_skill: &str) -> Vec<&Skill> {
        self.chain_map.get(source_skill)
            .map(|names| names.iter().filter_map(|n| self.get(n)).collect())
            .unwrap_or_default()
    }
}

/// Load all skills from `<base>/agents_md/` — walks every subdirectory.
pub fn load_catalog(base: &Path) -> SkillCatalog {
    let root = base.join("agents_md");
    let categories = ["vulns", "infra", "cloud", "mobile", "meta", "recon", "code", "chains", "ai", "container"];
    let mut skills = Vec::new();

    for cat in &categories {
        let dir = root.join(cat);
        if !dir.is_dir() { continue; }
        for entry in walkdir::WalkDir::new(&dir).max_depth(1).into_iter().flatten() {
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) != Some("md") { continue; }
            if let Some(skill) = parse_skill(path, cat) {
                skills.push(skill);
            }
        }
    }

    skills.sort_by(|a, b| b.meta.priority.cmp(&a.meta.priority).then(a.name.cmp(&b.name)));

    // A few skills exist under the same name in two category directories, e.g.
    // llm_system_prompt_leak in both vulns/ and ai/. Both landed in `skills`,
    // so the router could pick the same skill twice, while `by_name` — built by
    // collect() — resolved to whichever came last and shadowed the other. That
    // left the copy carrying the frontmatter unreachable through `get()` even
    // though `chain_map` had been built from it.
    //
    // Keep the richer copy: the one that declares routing metadata, falling
    // back to the higher priority. `skills` is already sorted by descending
    // priority, so the first copy of a name wins ties.
    {
        let mut best: HashMap<String, usize> = HashMap::new();
        for (i, s) in skills.iter().enumerate() {
            let richer = |s: &Skill| (!s.meta.triggers.is_empty() || !s.meta.chains.is_empty()) as u8;
            match best.get(&s.name) {
                Some(&j) if richer(&skills[j]) >= richer(s) => {}
                _ => { best.insert(s.name.clone(), i); }
            }
        }
        let mut keep: Vec<usize> = best.into_values().collect();
        keep.sort_unstable();
        let mut kept = Vec::with_capacity(keep.len());
        for (i, s) in skills.into_iter().enumerate() {
            if keep.binary_search(&i).is_ok() { kept.push(s); }
        }
        skills = kept;
    }

    let by_name: HashMap<String, usize> = skills.iter().enumerate()
        .map(|(i, s)| (s.name.clone(), i))
        .collect();

    let chain_map: HashMap<String, Vec<String>> = skills.iter()
        .filter(|s| !s.meta.chains.is_empty())
        .map(|s| (s.name.clone(), s.meta.chains.clone()))
        .collect();

    SkillCatalog { skills, by_name, chain_map }
}

fn parse_skill(path: &Path, category: &str) -> Option<Skill> {
    let text = std::fs::read_to_string(path).ok()?;
    let name = path.file_stem()?.to_str()?.to_string();

    let (meta, body) = parse_frontmatter(&text);
    let title = extract_title(&body).unwrap_or_else(|| name.clone());
    let cwe = extract_cwe(&body);
    let system = extract_section(&body, "System Prompt");
    let user = extract_section(&body, "User Prompt");

    let mut skill_meta = meta;
    if skill_meta.category.is_empty() {
        skill_meta.category = category.to_string();
    }
    if skill_meta.cwe.is_empty() && !cwe.is_empty() {
        skill_meta.cwe = vec![cwe.clone()];
    }

    Some(Skill {
        name,
        title,
        cwe,
        category: skill_meta.category.clone(),
        meta: skill_meta,
        system,
        user,
    })
}

/// Parse frontmatter from the markdown.  Accepts two formats:
///
/// **JSON5** (preferred — already a dependency):
/// ```text
/// ---json5
/// { triggers: ["php", "mysql"], chains: ["cred_extraction"], priority: 10 }
/// ---
/// ```
///
/// **Simple key-value** (no extra dependency, quick to write):
/// ```text
/// ---
/// triggers: php, mysql
/// chains: cred_extraction
/// priority: 10
/// ---
/// ```
fn parse_frontmatter(text: &str) -> (SkillMeta, String) {
    if !text.starts_with("---") {
        return (SkillMeta::default(), text.to_string());
    }
    let first_line_end = text.find('\n').unwrap_or(text.len());
    let tag = text[3..first_line_end].trim();
    let after_first = &text[first_line_end + 1..];
    let Some(end) = after_first.find("\n---") else {
        return (SkillMeta::default(), text.to_string());
    };
    let front = &after_first[..end];
    let body = &after_first[end + 4..];

    if tag == "json5" || front.trim_start().starts_with('{') {
        match json5::from_str::<SkillMeta>(front) {
            Ok(meta) => return (meta, body.to_string()),
            Err(_) => {}
        }
    }

    // Simple key-value parser (no extra dependency needed).
    let mut meta = SkillMeta::default();
    for line in front.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') { continue; }
        let Some((key, val)) = line.split_once(':') else { continue };
        let key = key.trim();
        let val = val.trim();
        let list: Vec<String> = val.split(',').map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect();
        match key {
            "triggers" => meta.triggers = list,
            "chains" => meta.chains = list,
            "cwe" => meta.cwe = list,
            "requires" => meta.requires = list,
            "priority" => meta.priority = val.parse().unwrap_or(0),
            "max_rounds" => meta.max_rounds = val.parse().unwrap_or(2),
            "category" => meta.category = val.to_string(),
            "modes" => meta.modes = list,
            "consumes" => meta.consumes = list,
            _ => {}
        }
    }
    (meta, body.to_string())
}

fn extract_title(text: &str) -> Option<String> {
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("# ") && !trimmed.starts_with("## ") {
            return Some(trimmed[2..].trim().to_string());
        }
    }
    None
}

fn extract_cwe(text: &str) -> String {
    let re = regex::Regex::new(r"CWE-\d+").unwrap();
    re.find(text).map(|m| m.as_str().to_string()).unwrap_or_default()
}

fn extract_section(text: &str, header: &str) -> String {
    let pattern = format!("## {header}");
    let Some(start) = text.find(&pattern) else { return String::new() };
    let after = &text[start + pattern.len()..];
    let body_start = after.find('\n').map(|i| i + 1).unwrap_or(0);
    let body = &after[body_start..];
    if let Some(next_section) = body.find("\n## ") {
        body[..next_section].trim().to_string()
    } else {
        body.trim().to_string()
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Skill Router — decides which skills to run based on context
// ─────────────────────────────────────────────────────────────────────────────

/// Context the router uses to score skills.
pub struct ExplorationContext {
    /// What the findings so far have yielded. The caller supplies this so a
    /// model's reading of the findings can be unioned in alongside the
    /// keyword deriver; leave it empty and `route` derives it itself.
    pub capabilities: HashSet<String>,

    /// Engagement mode, matched against each skill's `modes`. Empty matches
    /// every skill, which keeps older callers working.
    pub mode: String,
    pub recon: String,
    pub findings: Vec<crate::types::Finding>,
    pub skills_ran: HashSet<String>,
    pub round: u32,
}

/// A scored skill ready for execution.
#[derive(Debug, Clone)]
pub struct ScoredSkill {
    pub skill: Skill,
    pub score: f64,
    pub reason: String,
}

/// Score every skill against the current context and return the top `limit`
/// worth running, highest score first.
pub fn route(catalog: &SkillCatalog, ctx: &ExplorationContext, limit: usize) -> Vec<ScoredSkill> {
    let recon_lower = ctx.recon.to_ascii_lowercase();
    // What the findings so far have yielded, independent of which skill found
    // it or whether an edge was declared to anything. The caller may have
    // already widened this with a model's reading; fall back to deriving it.
    let derived;
    let available: &HashSet<String> = if ctx.capabilities.is_empty() {
        derived = capabilities_from(&ctx.findings);
        &derived
    } else {
        &ctx.capabilities
    };

    let mut scored: Vec<ScoredSkill> = catalog.skills.iter()
        .filter_map(|skill| {
            // Mode scoping. A skill that names its modes runs only in those;
            // one that names none runs anywhere.
            if !ctx.mode.is_empty()
                && !skill.meta.modes.is_empty()
                && !skill.meta.modes.iter().any(|m| m.eq_ignore_ascii_case(&ctx.mode))
            {
                return None;
            }

            let runs_so_far = ctx.skills_ran.iter()
                .filter(|r| r.as_str() == skill.name)
                .count() as u32;
            if runs_so_far >= skill.meta.max_rounds {
                return None;
            }

            let mut score = 0.0f64;
            let mut reasons = Vec::new();

            // 1. Recon trigger match
            let trigger_hits: Vec<&String> = skill.meta.triggers.iter()
                .filter(|t| recon_lower.contains(&t.to_ascii_lowercase()))
                .collect();
            if !trigger_hits.is_empty() {
                score += 10.0 * trigger_hits.len() as f64;
                reasons.push(format!("recon:{}", trigger_hits.iter().map(|t| t.as_str()).collect::<Vec<_>>().join("+")));
            }

            // 2. Finding-triggered chains: a previous skill's finding chains to this one
            for f in &ctx.findings {
                if let Some(chains) = catalog.chain_map.get(&f.agent) {
                    if chains.contains(&skill.name) && !ctx.skills_ran.contains(&skill.name) {
                        score += 25.0;
                        reasons.push(format!("chain:{}", f.agent));
                    }
                }
                // CWE-based chain: finding's CWE is in a different skill's trigger CWEs
                if !f.cwe.is_empty() && skill.meta.cwe.iter().any(|c| c == &f.cwe) {
                    score += 5.0;
                }
            }

            // 3. Capability chaining. A declared `chains` edge is one author's
            //    guess at what follows what; this covers the rest. Weighted at
            //    20 so a single consumed capability clears the score >= 15 gate
            //    that next_round applies past the first round — the point is
            //    that an unforeseen path can start a round on its own.
            if !skill.meta.consumes.is_empty() {
                let met: Vec<&str> = skill.meta.consumes.iter()
                    .filter(|c| available.contains(c.as_str()))
                    .map(|c| c.as_str())
                    .collect();
                if !met.is_empty() {
                    score += 20.0 * met.len() as f64;
                    reasons.push(format!("yields:{}", met.join("+")));
                }
            }

            // 4. Priority boost — a tiebreaker among skills that already
            //    matched, as the field documents ("run first when multiple are
            //    equally triggered"), not a score of its own. Adding it
            //    unconditionally let any skill at priority >= 30 clear the
            //    score >= 15 gate on an empty recon, crowding out the skills
            //    the recon actually pointed at.
            if score > 0.0 {
                score += skill.meta.priority as f64 * 0.5;
            }

            // 5. Penalty for already-ran skills (diminishing returns)
            if runs_so_far > 0 {
                score *= 0.3_f64.powi(runs_so_far as i32);
            }

            // 6. First round: skills with no specific triggers still get a base score
            //    so they participate in the initial sweep (backward compat)
            if ctx.round == 0 && skill.meta.triggers.is_empty() && score < 1.0 {
                score = 1.0;
                reasons.push("initial-sweep".into());
            }

            if score > 0.0 {
                Some(ScoredSkill {
                    skill: skill.clone(),
                    score,
                    reason: reasons.join(", "),
                })
            } else {
                None
            }
        })
        .collect();

    scored.sort_by(|a, b| b.score.partial_cmp(&a.score).unwrap_or(std::cmp::Ordering::Equal));
    scored.truncate(limit);
    scored
}

// ─────────────────────────────────────────────────────────────────────────────
// Exploration loop — autonomous multi-round skill execution
// ─────────────────────────────────────────────────────────────────────────────

/// Budget for the autonomous exploration loop.
#[derive(Debug, Clone)]
pub struct ExplorationBudget {
    pub max_rounds: u32,
    pub max_skills_per_round: usize,
    pub max_total_skills: usize,
}

impl Default for ExplorationBudget {
    fn default() -> Self {
        ExplorationBudget {
            max_rounds: 5,
            max_skills_per_round: 8,
            max_total_skills: 30,
        }
    }
}

/// Result of one exploration round.
#[derive(Debug, Clone, Serialize)]
pub struct RoundResult {
    pub round: u32,
    pub skills_ran: Vec<String>,
    pub new_findings: usize,
    pub total_findings: usize,
    pub chained_skills: Vec<String>,
}

/// The full exploration result.
#[derive(Debug, Clone, Serialize)]
pub struct ExplorationResult {
    pub rounds: Vec<RoundResult>,
    pub total_skills_ran: usize,
    pub stop_reason: String,
}

impl ExplorationResult {
    pub fn new() -> Self {
        ExplorationResult { rounds: Vec::new(), total_skills_ran: 0, stop_reason: String::new() }
    }
}

/// Decide what to run next based on current findings.
/// Returns the skills to chain into, or empty if exploration should stop.
/// Pick the next round's skills.
///
/// `skills_ran` is the dedup set: every agent already run, including the ones
/// the main selection phase ran before exploration started. `explored` counts
/// only the skills this loop itself launched, and is what `max_total_skills`
/// budgets — measuring the budget against `skills_ran` would refuse to explore
/// at all on any engagement whose opening selection was larger than the budget,
/// which is most of them.
pub fn next_round(
    catalog: &SkillCatalog,
    all_findings: &[crate::types::Finding],
    skills_ran: &HashSet<String>,
    explored: usize,
    capabilities: &HashSet<String>,
    mode: &str,
    recon: &str,
    round: u32,
    budget: &ExplorationBudget,
) -> Vec<ScoredSkill> {
    // `round` is 1-based, so `max_rounds: 3` must allow rounds 1, 2 and 3.
    if round > budget.max_rounds {
        return Vec::new();
    }
    if explored >= budget.max_total_skills {
        return Vec::new();
    }

    let ctx = ExplorationContext {
        capabilities: capabilities.clone(),
        mode: mode.to_string(),
        recon: recon.to_string(),
        findings: all_findings.to_vec(),
        skills_ran: skills_ran.clone(),
        round,
    };

    let mut next = route(catalog, &ctx, budget.max_skills_per_round);

    // Only continue if there are chain-triggered skills or it's the first round
    if round > 0 {
        next.retain(|s| s.reason.contains("chain:") || s.score >= 15.0);
    }

    // Don't exceed total budget
    let remaining = budget.max_total_skills.saturating_sub(explored);
    next.truncate(remaining);

    next
}

// ─────────────────────────────────────────────────────────────────────────────
// Finding intelligence extraction — mine actionable insumos from findings
// ─────────────────────────────────────────────────────────────────────────────

/// Actionable intelligence extracted from a set of findings.
#[derive(Debug, Clone, Default, Serialize)]
pub struct FindingIntel {
    pub credentials: Vec<(String, String)>,
    pub new_endpoints: Vec<String>,
    pub secrets: Vec<String>,
    pub technologies: Vec<String>,
    pub internal_hosts: Vec<String>,
}

impl FindingIntel {
    pub fn is_empty(&self) -> bool {
        self.credentials.is_empty() && self.new_endpoints.is_empty()
            && self.secrets.is_empty() && self.internal_hosts.is_empty()
    }

    pub fn summary(&self) -> String {
        let mut parts = Vec::new();
        if !self.credentials.is_empty() { parts.push(format!("{} cred(s)", self.credentials.len())); }
        if !self.new_endpoints.is_empty() { parts.push(format!("{} endpoint(s)", self.new_endpoints.len())); }
        if !self.secrets.is_empty() { parts.push(format!("{} secret(s)", self.secrets.len())); }
        if !self.internal_hosts.is_empty() { parts.push(format!("{} host(s)", self.internal_hosts.len())); }
        if parts.is_empty() { "no actionable intel".into() } else { parts.join(", ") }
    }

    pub fn to_recon_context(&self) -> String {
        let mut ctx = String::new();
        if !self.credentials.is_empty() {
            ctx.push_str("\n\nDISCOVERED CREDENTIALS (from exploitation):\n");
            for (user, hint) in &self.credentials {
                ctx.push_str(&format!("  - user: {user} ({hint})\n"));
            }
        }
        if !self.new_endpoints.is_empty() {
            ctx.push_str("\n\nDISCOVERED ENDPOINTS (from exploitation):\n");
            for ep in &self.new_endpoints {
                ctx.push_str(&format!("  - {ep}\n"));
            }
        }
        if !self.secrets.is_empty() {
            ctx.push_str("\n\nDISCOVERED SECRETS (from exploitation):\n");
            for s in &self.secrets {
                ctx.push_str(&format!("  - {s}\n"));
            }
        }
        if !self.internal_hosts.is_empty() {
            ctx.push_str("\n\nDISCOVERED INTERNAL HOSTS (from exploitation):\n");
            for h in &self.internal_hosts {
                ctx.push_str(&format!("  - {h}\n"));
            }
        }
        ctx
    }
}

/// Extract actionable intelligence from a set of findings.
pub fn extract_intel(findings: &[crate::types::Finding]) -> FindingIntel {
    let mut intel = FindingIntel::default();

    for f in findings {
        let evidence_lower = f.evidence.to_ascii_lowercase();
        let title_lower = f.title.to_ascii_lowercase();

        // Extract credentials from findings
        if !f.secret.is_empty() && !f.account.is_empty() {
            intel.credentials.push((f.account.clone(), format!("from {}", f.agent)));
        }
        if title_lower.contains("credential") || title_lower.contains("password")
            || title_lower.contains("default cred") || title_lower.contains("weak password")
        {
            if !f.account.is_empty() {
                intel.credentials.push((f.account.clone(), format!("from {}: {}", f.agent, f.title)));
            }
        }

        // Extract new endpoints from findings
        if !f.endpoint.is_empty() && f.endpoint.starts_with("http") {
            let ep = f.endpoint.trim().to_string();
            if !intel.new_endpoints.contains(&ep) {
                intel.new_endpoints.push(ep);
            }
        }

        // Extract secrets/tokens/API keys from evidence
        if evidence_lower.contains("api_key") || evidence_lower.contains("apikey")
            || evidence_lower.contains("secret_key") || evidence_lower.contains("access_token")
            || evidence_lower.contains("bearer ") || evidence_lower.contains("authorization:")
        {
            let snippet: String = f.evidence.chars().take(200).collect();
            intel.secrets.push(format!("from {}: {}", f.agent, snippet));
        }

        // Extract internal hosts from evidence (IP addresses, internal URLs)
        let ip_re = regex::Regex::new(r"\b(?:10|172\.(?:1[6-9]|2\d|3[01])|192\.168)\.\d{1,3}\.\d{1,3}\b").unwrap();
        for cap in ip_re.find_iter(&f.evidence) {
            let ip = cap.as_str().to_string();
            if !intel.internal_hosts.contains(&ip) {
                intel.internal_hosts.push(ip);
            }
        }
    }

    intel.credentials.dedup();
    intel.new_endpoints.dedup();
    intel
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    fn test_skill(name: &str, triggers: Vec<&str>, chains: Vec<&str>) -> Skill {
        Skill {
            name: name.into(),
            title: name.into(),
            cwe: String::new(),
            category: "vuln".into(),
            meta: SkillMeta {
                triggers: triggers.into_iter().map(|s| s.to_string()).collect(),
                chains: chains.into_iter().map(|s| s.to_string()).collect(),
                priority: 0,
                max_rounds: 2,
                category: "vuln".into(),
                ..Default::default()
            },
            system: String::new(),
            user: String::new(),
        }
    }

    fn build_catalog(skills: Vec<Skill>) -> SkillCatalog {
        let by_name: HashMap<String, usize> = skills.iter().enumerate()
            .map(|(i, s)| (s.name.clone(), i))
            .collect();
        let chain_map: HashMap<String, Vec<String>> = skills.iter()
            .filter(|s| !s.meta.chains.is_empty())
            .map(|s| (s.name.clone(), s.meta.chains.clone()))
            .collect();
        SkillCatalog { skills, by_name, chain_map }
    }

    #[test]
    fn trigger_match_scores_higher() {
        let catalog = build_catalog(vec![
            test_skill("sqli", vec!["sql", "database", "mysql"], vec![]),
            test_skill("xss", vec!["javascript", "html", "dom"], vec![]),
            test_skill("ssrf", vec!["api", "curl", "fetch"], vec![]),
        ]);
        let ctx = ExplorationContext {
            capabilities: HashSet::new(),
            mode: String::new(),
            recon: "MySQL database detected on port 3306, PHP application".into(),
            findings: vec![],
            skills_ran: HashSet::new(),
            round: 0,
        };
        let scored = route(&catalog, &ctx, 10);
        assert!(!scored.is_empty());
        assert_eq!(scored[0].skill.name, "sqli", "sqli should score highest with MySQL in recon");
    }

    #[test]
    fn chain_triggers_next_skill() {
        let catalog = build_catalog(vec![
            test_skill("sqli", vec!["sql"], vec!["cred_extraction"]),
            test_skill("cred_extraction", vec![], vec!["lateral_movement"]),
            test_skill("lateral_movement", vec![], vec![]),
        ]);

        let finding = crate::types::Finding {
            agent: "sqli".into(),
            title: "SQL Injection in login".into(),
            severity: "Critical".into(),
            cwe: "CWE-89".into(),
            validated: true,
            review_status: "confirmed".into(),
            ..Default::default()
        };

        let ctx = ExplorationContext {
            capabilities: HashSet::new(),
            mode: String::new(),
            recon: String::new(),
            findings: vec![finding],
            skills_ran: ["sqli"].iter().map(|s| s.to_string()).collect(),
            round: 1,
        };
        let scored = route(&catalog, &ctx, 10);
        assert!(scored.iter().any(|s| s.skill.name == "cred_extraction"),
            "cred_extraction should be triggered by sqli finding chain");
    }

    #[test]
    fn max_rounds_respected() {
        let catalog = build_catalog(vec![
            test_skill("xss", vec!["html"], vec![]),
        ]);
        let mut ran = HashSet::new();
        ran.insert("xss".to_string());
        ran.insert("xss".to_string()); // duplicate won't increase count in HashSet

        // `round` is 1-based: max_rounds = 1 permits round 1 and refuses round 2.
        let budget = ExplorationBudget { max_rounds: 1, ..Default::default() };
        let next = next_round(&catalog, &[], &ran, 0, &HashSet::new(), "", "html page", 2, &budget);
        assert!(next.is_empty(), "should stop after max_rounds");
    }

    #[test]
    fn frontmatter_simple_kv() {
        let text = "---\ntriggers: php, mysql\nchains: cred_extraction\npriority: 10\n---\n# SQL Injection\n## User Prompt\nTest {target}\n## System Prompt\nYou are a specialist.";
        let (meta, body) = parse_frontmatter(text);
        assert_eq!(meta.triggers, vec!["php", "mysql"]);
        assert_eq!(meta.chains, vec!["cred_extraction"]);
        assert_eq!(meta.priority, 10);
        assert!(body.contains("# SQL Injection"));
    }

    #[test]
    fn frontmatter_json5() {
        let text = "---json5\n{ triggers: [\"php\", \"mysql\"], chains: [\"cred_extraction\"], priority: 10 }\n---\n# SQL Injection";
        let (meta, body) = parse_frontmatter(text);
        assert_eq!(meta.triggers, vec!["php", "mysql"]);
        assert_eq!(meta.chains, vec!["cred_extraction"]);
        assert_eq!(meta.priority, 10);
        assert!(body.contains("# SQL Injection"));
    }

    #[test]
    fn backward_compat_no_frontmatter() {
        let text = "# XSS\n## User Prompt\nTest\n## System Prompt\nSpecialist.";
        let (meta, body) = parse_frontmatter(text);
        assert!(meta.triggers.is_empty());
        assert!(body.contains("# XSS"));
    }

    #[test]
    fn initial_sweep_includes_all() {
        let catalog = build_catalog(vec![
            test_skill("sqli", vec![], vec![]),
            test_skill("xss", vec![], vec![]),
        ]);
        let ctx = ExplorationContext {
            capabilities: HashSet::new(),
            mode: String::new(),
            recon: "some target".into(),
            findings: vec![],
            skills_ran: HashSet::new(),
            round: 0,
        };
        let scored = route(&catalog, &ctx, 10);
        assert_eq!(scored.len(), 2, "first round should include all skills even without triggers");
    }
}

#[cfg(test)]
mod loop_reality_tests {
    use super::*;

    /// Build a catalogue in memory the way `load_catalog` builds it from disk.
    fn catalog_of(skills: Vec<Skill>) -> SkillCatalog {
        let by_name = skills.iter().enumerate().map(|(i, s)| (s.name.clone(), i)).collect();
        let chain_map = skills.iter()
            .filter(|s| !s.meta.chains.is_empty())
            .map(|s| (s.name.clone(), s.meta.chains.clone()))
            .collect();
        SkillCatalog { skills, by_name, chain_map }
    }

    /// Mirrors what the exploration loop actually does: skills carry no
    /// frontmatter (none of the 530 shipped agents do) and the loop starts at
    /// round 1, not 0. The initial-sweep fallback in `route` is gated on
    /// round == 0, so it never fires here.
    #[test]
    fn no_frontmatter_at_round_one_routes_nothing() {
        let skills: Vec<Skill> = ["sql_injection", "xss_reflected", "ssrf_basic"]
            .iter()
            .map(|n| Skill {
                name: n.to_string(),
                title: n.to_string(),
                cwe: String::new(),
                category: "vuln".into(),
                meta: SkillMeta::default(),
                system: String::new(),
                user: String::new(),
            })
            .collect();
        let catalog = catalog_of(skills);

        let ctx = ExplorationContext {
            capabilities: HashSet::new(),
            mode: String::new(),
            recon: "nginx php mysql /login /api/users".into(),
            findings: Vec::new(),
            skills_ran: HashSet::new(),
            round: 1,
        };

        let picked = route(&catalog, &ctx, 5);
        assert!(
            picked.is_empty(),
            "expected nothing routable without frontmatter at round 1, got {:?}",
            picked.iter().map(|s| (&s.skill.name, s.score)).collect::<Vec<_>>()
        );
    }

    /// The same catalogue with triggers routes immediately.
    #[test]
    fn triggers_make_the_same_catalogue_routable() {
        let mut meta = SkillMeta::default();
        meta.triggers = vec!["php".into(), "mysql".into()];
        meta.priority = 20;
        meta.max_rounds = 2;

        let catalog = catalog_of(vec![Skill {
            name: "sql_injection".into(),
            title: "SQL Injection".into(),
            cwe: "CWE-89".into(),
            category: "vuln".into(),
            meta,
            system: String::new(),
            user: String::new(),
        }]);

        let ctx = ExplorationContext {
            capabilities: HashSet::new(),
            mode: String::new(),
            recon: "nginx php mysql /login".into(),
            findings: Vec::new(),
            skills_ran: HashSet::new(),
            round: 1,
        };

        let picked = route(&catalog, &ctx, 5);
        assert_eq!(picked.len(), 1);
        // two trigger hits (20) + priority 20 * 0.5 (10) = 30, over the 15 gate
        assert!(picked[0].score >= 15.0, "score {} below the round>0 gate", picked[0].score);
    }
}

#[cfg(test)]
mod shipped_catalog_tests {
    use super::*;

    fn repo_root() -> std::path::PathBuf {
        // crates/harness -> crates -> neurosploit-rs -> repo root
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .ancestors().nth(3).unwrap().to_path_buf()
    }

    /// The shipped catalogue must route at round 1, where the exploration loop
    /// actually starts. Before frontmatter existed this returned nothing, so
    /// the loop broke on its first iteration and never ran a round.
    #[test]
    fn shipped_catalogue_routes_at_round_one() {
        let catalog = load_catalog(&repo_root());
        assert!(catalog.total() > 100, "catalogue did not load: {}", catalog.total());

        let ctx = ExplorationContext {
            capabilities: HashSet::new(),
            mode: String::new(),
            recon: "nginx 1.18 php 7.4 mysql wordpress /wp-admin /api/users?id=1 \
                    swagger jwt bearer eyJ upload multipart url=https://x"
                .into(),
            findings: Vec::new(),
            skills_ran: HashSet::new(),
            round: 1,
        };

        let picked = route(&catalog, &ctx, 10);
        assert!(!picked.is_empty(), "nothing routed at round 1");

        // next_round's gate for any round past the first.
        let over_gate = picked.iter().filter(|s| s.score >= 15.0).count();
        assert!(over_gate >= 5, "only {over_gate} skill(s) clear the score>=15 gate");
    }

    /// A confirmed finding must pull its chained skills in, which is what makes
    /// the loop continue past the round that produced the finding.
    #[test]
    fn a_finding_chains_into_followup_skills() {
        let catalog = load_catalog(&repo_root());

        let mut f = crate::types::Finding::default();
        f.agent = "ssrf".into();
        f.id = "ssrf-1".into();
        f.severity = "High".into();

        let ctx = ExplorationContext {
            capabilities: HashSet::new(),
            mode: String::new(),
            recon: "api gateway".into(),
            findings: vec![f],
            skills_ran: ["ssrf".to_string()].into_iter().collect(),
            round: 2,
        };

        let picked = route(&catalog, &ctx, 10);
        let chained: Vec<&str> = picked.iter()
            .filter(|s| s.reason.contains("chain:"))
            .map(|s| s.skill.name.as_str())
            .collect();

        assert!(
            chained.contains(&"cloud_metadata_exposure"),
            "ssrf did not chain into cloud_metadata_exposure; chained: {chained:?}"
        );
    }

    /// Every chain target must name a skill that exists, or the edge is dead.
    #[test]
    fn no_chain_points_at_a_missing_skill() {
        let catalog = load_catalog(&repo_root());
        let names: HashSet<&str> = catalog.skills.iter().map(|s| s.name.as_str()).collect();

        let mut dangling = Vec::new();
        for s in &catalog.skills {
            for c in &s.meta.chains {
                if !names.contains(c.as_str()) {
                    dangling.push(format!("{} -> {}", s.name, c));
                }
            }
        }
        assert!(dangling.is_empty(), "dangling chain edges: {dangling:?}");
    }
}


#[cfg(test)]
mod budget_tests {
    use super::*;

    fn triggered(name: &str) -> Skill {
        let mut meta = SkillMeta::default();
        meta.triggers = vec!["php".into()];
        meta.priority = 20;
        meta.max_rounds = 2;
        Skill {
            name: name.into(), title: name.into(), cwe: String::new(),
            category: "vuln".into(), meta, system: String::new(), user: String::new(),
        }
    }

    fn catalog_of(skills: Vec<Skill>) -> SkillCatalog {
        let by_name = skills.iter().enumerate().map(|(i, s)| (s.name.clone(), i)).collect();
        let chain_map = skills.iter()
            .filter(|s| !s.meta.chains.is_empty())
            .map(|s| (s.name.clone(), s.meta.chains.clone()))
            .collect();
        SkillCatalog { skills, by_name, chain_map }
    }

    /// The opening selection runs its own agents before exploration starts, and
    /// they seed skills_ran for dedup. They must not spend the exploration
    /// budget: 41% of recorded engagements opened with 20 or more agents, and
    /// at max_total_skills = 20 that refused to explore at all.
    #[test]
    fn a_large_opening_selection_does_not_exhaust_the_budget() {
        let catalog = catalog_of(vec![triggered("sqli_error"), triggered("lfi")]);
        let budget = ExplorationBudget {
            max_rounds: 3, max_skills_per_round: 5, max_total_skills: 20,
        };

        // 40 agents already ran in the selection phase.
        let skills_ran: HashSet<String> = (0..40).map(|i| format!("opening_agent_{i}")).collect();

        let picked = next_round(&catalog, &[], &skills_ran, 0, &HashSet::new(), "", "php mysql", 1, &budget);
        assert!(!picked.is_empty(), "exploration refused after a 40-agent opening selection");
    }

    /// Once the loop itself has spent the budget, it stops.
    #[test]
    fn the_budget_still_stops_the_loop() {
        let catalog = catalog_of(vec![triggered("sqli_error")]);
        let budget = ExplorationBudget {
            max_rounds: 3, max_skills_per_round: 5, max_total_skills: 20,
        };
        let picked = next_round(&catalog, &[], &HashSet::new(), 20, &HashSet::new(), "", "php", 1, &budget);
        assert!(picked.is_empty(), "budget of 20 did not stop the loop at 20 explored");
    }

    /// `round` is 1-based, so max_rounds: 3 has to permit rounds 1, 2 and 3.
    #[test]
    fn max_rounds_three_allows_three_rounds() {
        let catalog = catalog_of(vec![triggered("sqli_error")]);
        let budget = ExplorationBudget {
            max_rounds: 3, max_skills_per_round: 5, max_total_skills: 20,
        };
        for round in 1..=3 {
            assert!(
                !next_round(&catalog, &[], &HashSet::new(), 0, &HashSet::new(), "", "php", round, &budget).is_empty(),
                "round {round} refused with max_rounds = 3",
            );
        }
        assert!(
            next_round(&catalog, &[], &HashSet::new(), 0, &HashSet::new(), "", "php", 4, &budget).is_empty(),
            "round 4 ran with max_rounds = 3",
        );
    }
}

#[cfg(test)]
mod mode_scoping_tests {
    use super::*;

    fn repo_root() -> std::path::PathBuf {
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .ancestors().nth(3).unwrap().to_path_buf()
    }

    fn pick(mode: &str, recon: &str, limit: usize) -> Vec<(String, f64)> {
        let catalog = load_catalog(&repo_root());
        let ctx = ExplorationContext {
            capabilities: HashSet::new(),
            mode: mode.into(), recon: recon.into(),
            findings: Vec::new(), skills_ran: HashSet::new(), round: 1,
        };
        route(&catalog, &ctx, limit).into_iter()
            .map(|s| (s.skill.name, s.score)).collect()
    }

    /// The catalogue is not scoped by mode — load_catalog loads every category
    /// whatever the engagement is. Source-review skills trigger on terms a web
    /// recon contains ("sql", "redirect", "cookie"), so without mode scoping a
    /// black-box web run would launch them against a target with no source.
    #[test]
    fn a_web_run_never_picks_source_review_skills() {
        let recon = "nginx php mysql sql query redirect cookie session \
                     template render upload jwt cors xml";
        let leaked: Vec<String> = pick("web", recon, 40).into_iter()
            .filter(|(n, _)| n.starts_with("code_") || n.starts_with("research_"))
            .map(|(n, sc)| format!("{n} ({sc})"))
            .collect();
        assert!(leaked.is_empty(), "source-review skills leaked into a web run: {leaked:?}");
    }

    /// And the same recon in whitebox must reach them.
    #[test]
    fn a_whitebox_run_does_pick_source_review_skills() {
        let recon = "repository package.json requirements.txt sql query \
                     exec subprocess jwt secret eval";
        let picked = pick("whitebox", recon, 25);
        let code = picked.iter().filter(|(n, _)| n.starts_with("code_")).count();
        assert!(code >= 3, "whitebox reached only {code} source-review skill(s): {picked:?}");
    }

    /// AD skills must not fire on a web engagement.
    #[test]
    fn a_web_run_never_picks_active_directory_skills() {
        let recon = "nginx 443 ldap kerberos smb domain tls apache";
        let leaked: Vec<String> = pick("web", recon, 40).into_iter()
            .filter(|(n, _)| n.starts_with("ad_") || n.starts_with("linux_") || n.starts_with("windows_"))
            .map(|(n, sc)| format!("{n} ({sc})"))
            .collect();
        assert!(leaked.is_empty(), "host skills leaked into a web run: {leaked:?}");
    }

    #[test]
    fn a_host_run_does_pick_active_directory_skills() {
        let recon = "445 smb 389 ldap kerberos 88 domain controller windows";
        let picked = pick("host", recon, 25);
        let ad = picked.iter().filter(|(n, _)| n.starts_with("ad_")).count();
        assert!(ad >= 3, "host run reached only {ad} AD skill(s): {picked:?}");
    }

    /// No trigger may be so generic it matches an essentially empty recon.
    /// A skill that fires on everything crowds out the ones that matter.
    #[test]
    fn no_skill_fires_on_a_near_empty_recon() {
        let catalog = load_catalog(&repo_root());
        for mode in ["web", "whitebox", "host", "container", "mobile"] {
            let ctx = ExplorationContext {
                capabilities: HashSet::new(),
                mode: mode.into(),
                recon: "the quick brown fox".into(),
                findings: Vec::new(), skills_ran: HashSet::new(), round: 1,
            };
            let noisy: Vec<String> = route(&catalog, &ctx, 50).into_iter()
                .filter(|s| s.score >= 15.0)
                .map(|s| s.skill.name)
                .collect();
            assert!(noisy.is_empty(), "{mode}: fired on meaningless recon: {noisy:?}");
        }
    }

    /// Every chain edge in the shipped catalogue must resolve.
    #[test]
    fn every_chain_edge_still_resolves() {
        let catalog = load_catalog(&repo_root());
        let names: HashSet<&str> = catalog.skills.iter().map(|s| s.name.as_str()).collect();
        let dangling: Vec<String> = catalog.skills.iter()
            .flat_map(|s| s.meta.chains.iter().map(move |c| (s.name.clone(), c.clone())))
            .filter(|(_, c)| !names.contains(c.as_str()))
            .map(|(s, c)| format!("{s} -> {c}"))
            .collect();
        assert!(dangling.is_empty(), "dangling chain edges: {dangling:?}");
    }
}



#[cfg(test)]
mod dedup_tests {
    use super::*;

    fn repo_root() -> std::path::PathBuf {
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .ancestors().nth(3).unwrap().to_path_buf()
    }

    /// Three skills ship under the same name in two category directories.
    /// Both copies used to reach the catalogue, so the router could pick the
    /// same skill twice and `get()` resolved to whichever collect() kept.
    #[test]
    fn the_catalogue_holds_each_name_once() {
        let catalog = load_catalog(&repo_root());
        let mut seen: HashMap<&str, usize> = HashMap::new();
        for s in &catalog.skills {
            *seen.entry(s.name.as_str()).or_default() += 1;
        }
        let dupes: Vec<(&str, usize)> = seen.into_iter().filter(|(_, n)| *n > 1).collect();
        assert!(dupes.is_empty(), "duplicate names in the catalogue: {dupes:?}");
    }

    /// And the copy kept must be the one carrying the routing metadata.
    #[test]
    fn dedup_keeps_the_copy_with_frontmatter() {
        let catalog = load_catalog(&repo_root());
        let s = catalog.get("llm_system_prompt_leak")
            .expect("llm_system_prompt_leak missing from the catalogue");
        assert!(
            !s.meta.triggers.is_empty(),
            "dedup kept the bare copy: category={} triggers={:?}",
            s.category, s.meta.triggers,
        );
    }
}

#[cfg(test)]
mod coverage_tests {
    use super::*;

    fn repo_root() -> std::path::PathBuf {
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .ancestors().nth(3).unwrap().to_path_buf()
    }

    /// meta/ holds orchestration roles and pipeline utilities — reporter,
    /// severity_assessor, false_positive_filter, the role_* personas — and
    /// chains/ holds recipes that `attack_chain` consumes on its own path.
    /// Neither should be selectable by the exploration loop: triggers on
    /// meta/ would have it launch the reporter as an exploitation agent, and
    /// triggers on chains/ would fire the same recipe down two paths.
    ///
    /// They are excluded today by having no triggers, so they score 0. This
    /// pins that, because adding triggers to them looks like progress.
    #[test]
    fn orchestration_and_chain_recipes_are_not_routable() {
        let catalog = load_catalog(&repo_root());
        let routable: Vec<&str> = catalog.skills.iter()
            .filter(|s| matches!(s.category.as_str(), "meta" | "chains"))
            .filter(|s| !s.meta.triggers.is_empty())
            .map(|s| s.name.as_str())
            .collect();
        assert!(
            routable.is_empty(),
            "meta/chains skills given triggers, so recon can now select them: {routable:?}",
        );
    }

    /// Every skill that is routable at all must declare the modes it belongs
    /// to, or it fires in every engagement. The 91 skills written before the
    /// modes field existed are web-surface ones that legitimately apply
    /// anywhere, so this allows an explicit empty only for those categories.
    #[test]
    fn mode_specific_categories_declare_their_modes() {
        let catalog = load_catalog(&repo_root());
        let unscoped: Vec<&str> = catalog.skills.iter()
            .filter(|s| matches!(s.category.as_str(), "code" | "infra" | "mobile" | "container"))
            .filter(|s| !s.meta.triggers.is_empty() && s.meta.modes.is_empty())
            .map(|s| s.name.as_str())
            .collect();
        assert!(
            unscoped.is_empty(),
            "these fire in every engagement because they name no modes: {unscoped:?}",
        );
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Capability chaining — what a finding yields, rather than what it was named
// ─────────────────────────────────────────────────────────────────────────────

/// The closed vocabulary of things a finding can hand to the next skill.
///
/// Kept small and fixed on purpose: a skill declaring `consumes: credential`
/// has to mean the same thing as every other skill declaring it, or the
/// matching is noise. `capabilities_from` is the only place these are minted.
pub const CAPABILITIES: &[&str] = &[
    "credential", "secret", "internal_host", "endpoint",
    "source_read", "rce", "session", "cloud_token", "admin_access",
];

/// What a set of findings has actually yielded.
///
/// Read from each finding's own fields and prose rather than from its agent's
/// name, so a credential counts the same whether `default_credentials` or
/// `sqli_union` turned it up. This is what lets the loop chain past the edges
/// anybody declared.
/// Whether a finding reports something the tester GOT, as opposed to a
/// weakness they observed.
///
/// Seven of the nine capabilities assert possession — a credential held, a
/// shell obtained, files read. Keyword matching alone cannot tell "RCE via the
/// cmd parameter" from "the cmd parameter is vulnerable to command injection",
/// and minting `rce` off the second sends privilege-escalation skills after a
/// shell nobody has.
///
/// Two-sided, because hedged language and real achievement co-occur constantly
/// — a confirmed finding's impact paragraph is usually written in "could
/// allow" terms. An explicit achievement verb settles it; failing that, a
/// hedge blocks. A finding marked validated has been corroborated elsewhere in
/// the pipeline, so it passes regardless.
fn reports_an_achievement(f: &crate::types::Finding, text: &str) -> bool {
    if f.validated {
        return true;
    }

    const ACHIEVED: &[&str] = &[
        "achieved", "confirmed", "obtained", "recovered", "dumped", "extracted",
        "executed", "retrieved", "exfiltrated", "logged in", "authenticated as",
        "returned", "we now have", "gained", "successfully",
    ];
    if ACHIEVED.iter().any(|k| text.contains(k)) {
        return true;
    }

    const HEDGED: &[&str] = &[
        "vulnerable to", "susceptible", "potential", "possible", "may allow",
        "could allow", "would allow", "can lead to", "appears to", "risk of",
        "might", "if exploited", "an attacker could", "an attacker may",
    ];
    !HEDGED.iter().any(|k| text.contains(k))
}

pub fn capabilities_from(findings: &[crate::types::Finding]) -> HashSet<String> {
    let mut caps = HashSet::new();

    for f in findings {
        let text = format!("{} {} {}", f.title, f.impact, f.evidence).to_ascii_lowercase();
        // Most capabilities assert the tester now HOLDS something, so a
        // finding that only reports the weakness must not mint them. See
        // `reports_an_achievement`.
        let achieved = reports_an_achievement(f, &text);

        if achieved && !f.account.is_empty() && !f.secret.is_empty() {
            caps.insert("credential".to_string());
        }
        if achieved
            && ["credential", "password", "login as", "valid account", "authenticated as"]
                .iter().any(|k| text.contains(k))
        {
            caps.insert("credential".to_string());
        }

        if achieved
            && (!f.secret.is_empty()
                || ["api key", "api_key", "apikey", "access_token", "secret key", "private key"]
                    .iter().any(|k| text.contains(k)))
        {
            caps.insert("secret".to_string());
        }

        if achieved
            && ["aws_access_key", "akia", "aws_secret", "service account key", "sas token",
                "gcp credential", "azure credential"].iter().any(|k| text.contains(k))
        {
            caps.insert("cloud_token".to_string());
            caps.insert("secret".to_string());
        }

        if RFC1918.find(&f.evidence).is_some() {
            caps.insert("internal_host".to_string());
        }

        if f.endpoint.starts_with("http") {
            caps.insert("endpoint".to_string());
        }

        if achieved
            && ["file read", "arbitrary read", "source disclosure", "source code",
                "read /etc", "local file inclusion", "path traversal", "directory traversal"]
                .iter().any(|k| text.contains(k))
        {
            caps.insert("source_read".to_string());
        }

        if achieved
            && ["remote code execution", "command execution", "code execution", "rce",
                "shell", "reverse shell", "arbitrary command"]
                .iter().any(|k| text.contains(k))
        {
            caps.insert("rce".to_string());
        }

        if achieved
            && (["session", "account takeover", "impersonate", "hijack"]
                .iter().any(|k| text.contains(k))
                || !f.auth_context.is_empty())
        {
            caps.insert("session".to_string());
        }

        if achieved
            && ["admin", "administrator", "privilege escalation", "root access",
                "domain admin", "superuser"].iter().any(|k| text.contains(k))
        {
            caps.insert("admin_access".to_string());
        }
    }

    caps
}

static RFC1918: std::sync::LazyLock<regex::Regex> = std::sync::LazyLock::new(|| {
    regex::Regex::new(r"\b(?:10|172\.(?:1[6-9]|2\d|3[01])|192\.168)\.\d{1,3}\.\d{1,3}\b").unwrap()
});

#[cfg(test)]
mod capability_tests {
    use super::*;

    fn repo_root() -> std::path::PathBuf {
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .ancestors().nth(3).unwrap().to_path_buf()
    }

    fn finding(agent: &str, title: &str, evidence: &str) -> crate::types::Finding {
        let mut f = crate::types::Finding::default();
        f.agent = agent.into();
        f.id = format!("{agent}-1");
        f.title = title.into();
        f.severity = "High".into();
        f.evidence = evidence.into();
        f
    }

    fn routed(mode: &str, recon: &str, findings: Vec<crate::types::Finding>) -> Vec<(String, f64, String)> {
        let catalog = load_catalog(&repo_root());
        let skills_ran = findings.iter().map(|f| f.agent.clone()).collect();
        let ctx = ExplorationContext {
            capabilities: HashSet::new(),
            mode: mode.into(), recon: recon.into(), findings, skills_ran, round: 2,
        };
        route(&catalog, &ctx, 15).into_iter()
            .map(|s| (s.skill.name, s.score, s.reason)).collect()
    }

    /// The point of capability chaining: a credential recovered by a skill that
    /// declares no chains at all must still reach the skills that know what to
    /// do with one. `timing_side_channel_auth` names no edge to anything.
    #[test]
    fn a_credential_chains_without_any_declared_edge() {
        let f = finding(
            "timing_side_channel_auth",
            "Valid account enumerated via response timing",
            "login as svc_backup succeeded with password Winter2024",
        );
        let picked = routed("host", "445 smb domain", vec![f]);
        let by_capability: Vec<&(String, f64, String)> = picked.iter()
            .filter(|(_, _, r)| r.contains("yields:"))
            .collect();
        assert!(
            !by_capability.is_empty(),
            "a recovered credential reached nothing by capability: {picked:?}",
        );
        let names: Vec<&str> = by_capability.iter().map(|(n, _, _)| n.as_str()).collect();
        assert!(
            names.iter().any(|n| n.starts_with("ad_") || *n == "privilege_escalation"),
            "credential did not reach a credential-consuming skill: {names:?}",
        );
    }

    /// An internal host disclosed in evidence must pull in the skills that
    /// scan one, whoever found it.
    #[test]
    fn an_internal_host_chains_without_any_declared_edge() {
        let f = finding(
            "improper_error_handling",
            "Stack trace discloses internal topology",
            "java.net.ConnectException: connection refused to 10.42.7.19:5432",
        );
        let picked = routed("host", "nginx", vec![f]);
        let names: Vec<&str> = picked.iter()
            .filter(|(_, _, r)| r.contains("yields:internal_host"))
            .map(|(n, _, _)| n.as_str())
            .collect();
        assert!(!names.is_empty(), "an internal host reached nothing: {picked:?}");
    }

    /// Capability matches must clear the gate next_round applies past round 1,
    /// or an unforeseen path can never start a round of its own.
    #[test]
    fn a_capability_match_clears_the_round_gate() {
        let f = finding(
            "lfi",
            "Arbitrary file read via template parameter",
            "contents of /etc/passwd returned",
        );
        let picked = routed("web", "php nginx", vec![f]);
        let over: Vec<&(String, f64, String)> = picked.iter()
            .filter(|(_, sc, r)| *sc >= 15.0 && r.contains("yields:"))
            .collect();
        assert!(!over.is_empty(), "no capability match cleared the gate: {picked:?}");
    }

    /// With no findings there are no capabilities, so this must not disturb
    /// the anti-flooding guarantee.
    #[test]
    fn no_findings_yields_no_capabilities() {
        assert!(capabilities_from(&[]).is_empty());
    }

    /// Every capability a skill declares must be one the deriver can mint,
    /// or it is a line that can never match.
    #[test]
    fn declared_capabilities_are_all_real() {
        let catalog = load_catalog(&repo_root());
        let known: HashSet<&str> = CAPABILITIES.iter().copied().collect();
        let unknown: Vec<String> = catalog.skills.iter()
            .flat_map(|s| s.meta.consumes.iter().map(move |c| (s.name.clone(), c.clone())))
            .filter(|(_, c)| !known.contains(c.as_str()))
            .map(|(s, c)| format!("{s} -> {c}"))
            .collect();
        assert!(unknown.is_empty(), "capabilities nothing can produce: {unknown:?}");
    }
}


/// The capability vocabulary, as the model is shown it.
fn capability_menu() -> String {
    [
        ("credential",    "a username and password, hash or ticket that can now be used"),
        ("secret",        "an API key, token or private key recovered"),
        ("cloud_token",   "credentials for AWS, GCP or Azure specifically"),
        ("internal_host", "an internal address or hostname that was not previously reachable"),
        ("endpoint",      "an application endpoint or route not previously known"),
        ("source_read",   "the ability to read files or source off the target"),
        ("rce",           "command or code execution on the target"),
        ("session",       "a session, cookie or account the tester can now act as"),
        ("admin_access",  "administrative or privileged access"),
    ]
    .iter()
    .map(|(k, d)| format!("  {k} — {d}"))
    .collect::<Vec<_>>()
    .join("\n")
}

const CAPABILITY_SYS: &str = "\
You read penetration-test findings and report only what the tester can now DO \
that they could not before.

Reply with a JSON array of capability names, drawn only from the list given. \
Reply [] if the findings establish none of them.

Judge what was actually achieved, not what a finding warns is possible. A report \
that a parameter is vulnerable to command injection is not `rce`; a command whose \
output is in the evidence is. A note that passwords are stored weakly is not \
`credential`; a password the tester now holds is.";

/// Ask a model what the findings yielded, as a second reader alongside
/// `capabilities_from`.
///
/// The keyword deriver only knows the words it was written with: it misses a
/// credential described in unfamiliar phrasing, and it will mint `rce` from a
/// finding that merely discusses command execution. A model reads the prose.
///
/// Returns only names from [`CAPABILITIES`] — anything else the model says is
/// dropped — and an error leaves the caller with the keyword result, so this
/// can only widen what was already found, never narrow or break it.
pub async fn capabilities_via_model(
    pool: &crate::pool::ModelPool,
    findings: &[crate::types::Finding],
) -> Result<HashSet<String>, String> {
    if findings.is_empty() {
        return Ok(HashSet::new());
    }

    let digest: String = findings.iter()
        .take(25)
        .map(|f| {
            let evidence: String = f.evidence.chars().take(600).collect();
            format!(
                "- [{}] {}\n  impact: {}\n  evidence: {}",
                f.severity, f.title,
                f.impact.chars().take(200).collect::<String>(),
                evidence.replace('\n', " "),
            )
        })
        .collect::<Vec<_>>()
        .join("\n");

    let user = format!(
        "CAPABILITIES:\n{}\n\nFINDINGS:\n{digest}\n\nJSON array only.",
        capability_menu(),
    );

    let (_m, text) = pool
        .complete_routed(crate::pool::Task::Validate, "capability-read", CAPABILITY_SYS, &user)
        .await
        .map_err(|e| e.to_string())?;

    let known: HashSet<&str> = CAPABILITIES.iter().copied().collect();
    Ok(crate::pipeline::parse_string_array(&text)
        .into_iter()
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| known.contains(s.as_str()))
        .collect())
}

#[cfg(test)]
mod capability_read_tests {
    use super::*;

    /// Whatever a model replies, only names from the closed vocabulary may
    /// reach the router. The parse is shared with `capabilities_via_model`;
    /// this pins the filter that guards it.
    #[test]
    fn only_known_capabilities_survive_the_filter() {
        let known: HashSet<&str> = CAPABILITIES.iter().copied().collect();
        let reply = r#"["credential", "RCE", "shell_access", "domain_admin", "secret", ""]"#;
        let got: HashSet<String> = crate::pipeline::parse_string_array(reply)
            .into_iter()
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| known.contains(s.as_str()))
            .collect();

        assert!(got.contains("credential"));
        assert!(got.contains("rce"), "lowercasing should admit RCE");
        assert!(got.contains("secret"));
        assert!(!got.contains("shell_access"), "invented capability admitted");
        assert!(!got.contains("domain_admin"), "invented capability admitted");
        assert_eq!(got.len(), 3);
    }

    /// A model reply that parses to nothing must leave the keyword result
    /// untouched rather than clearing it.
    #[test]
    fn an_unusable_reply_cannot_narrow_the_keyword_result() {
        let mut f = crate::types::Finding::default();
        f.agent = "sqli_union".into();
        f.title = "Dumped the users table".into();
        f.impact = "Recovered credentials for the admin account".into();
        let keyword = capabilities_from(std::slice::from_ref(&f));
        assert!(keyword.contains("credential"), "fixture should derive a credential");

        let known: HashSet<&str> = CAPABILITIES.iter().copied().collect();
        let from_model: HashSet<String> = crate::pipeline::parse_string_array("I cannot help with that")
            .into_iter()
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| known.contains(s.as_str()))
            .collect();

        let mut merged = keyword.clone();
        merged.extend(from_model);
        assert!(merged.contains("credential"));
        assert!(merged.len() >= keyword.len(), "the union narrowed the keyword result");
    }

    /// The router must use what the caller supplies rather than re-deriving,
    /// or anything the model added is discarded on the way in.
    #[test]
    fn route_uses_the_capabilities_it_is_given() {
        let mut meta = SkillMeta::default();
        meta.consumes = vec!["rce".into()];
        let catalog = {
            let skills = vec![Skill {
                name: "linux_priv_esc".into(), title: "x".into(), cwe: String::new(),
                category: "infra".into(), meta, system: String::new(), user: String::new(),
            }];
            let by_name = skills.iter().enumerate().map(|(i, s)| (s.name.clone(), i)).collect();
            SkillCatalog { skills, by_name, chain_map: HashMap::new() }
        };

        // A finding whose words establish nothing the keyword deriver knows.
        let mut f = crate::types::Finding::default();
        f.agent = "obscure".into();
        f.title = "Operator-supplied payload returned the expected marker".into();

        assert!(
            !capabilities_from(std::slice::from_ref(&f)).contains("rce"),
            "fixture must not be derivable by keyword, or the test proves nothing",
        );

        let ctx = ExplorationContext {
            capabilities: ["rce".to_string()].into_iter().collect(),
            mode: String::new(),
            recon: String::new(),
            findings: vec![f],
            skills_ran: HashSet::new(),
            round: 2,
        };

        let picked = route(&catalog, &ctx, 5);
        assert_eq!(picked.len(), 1, "supplied capability did not reach the router");
        assert!(picked[0].reason.contains("yields:rce"));
        assert!(picked[0].score >= 15.0, "score {} below the round gate", picked[0].score);
    }
}

#[cfg(test)]
mod default_tests {
    use super::*;

    /// The key-value frontmatter parser starts from `SkillMeta::default()` and
    /// fills in only the keys a file names. A derived Default gives
    /// `max_rounds: 0`, and `route` drops any skill that has reached its
    /// max_rounds — so a skill whose frontmatter omitted the key would be
    /// silently unroutable.
    #[test]
    fn frontmatter_without_max_rounds_is_still_routable() {
        let text = "---\ntriggers: php\npriority: 20\n---\n# X\n";
        let (meta, _body) = parse_frontmatter(text);
        assert_eq!(meta.max_rounds, 2, "omitted max_rounds did not take the documented default");

        let catalog = {
            let skills = vec![Skill {
                name: "x".into(), title: "X".into(), cwe: String::new(),
                category: "vuln".into(), meta, system: String::new(), user: String::new(),
            }];
            let by_name = skills.iter().enumerate().map(|(i, s)| (s.name.clone(), i)).collect();
            SkillCatalog { skills, by_name, chain_map: HashMap::new() }
        };
        let ctx = ExplorationContext {
            capabilities: HashSet::new(), mode: String::new(),
            recon: "php nginx".into(), findings: Vec::new(),
            skills_ran: HashSet::new(), round: 1,
        };
        assert_eq!(route(&catalog, &ctx, 5).len(), 1, "skill was dropped before scoring");
    }

    /// The two defaults must not drift apart again.
    #[test]
    fn the_struct_default_matches_the_serde_default() {
        assert_eq!(SkillMeta::default().max_rounds, default_max_rounds());
    }
}

#[cfg(test)]
mod overmint_tests {
    use super::*;

    fn f(title: &str, impact: &str, evidence: &str) -> crate::types::Finding {
        let mut f = crate::types::Finding::default();
        f.agent = "a".into();
        f.title = title.into();
        f.impact = impact.into();
        f.evidence = evidence.into();
        f
    }

    /// The bug: a finding that reports a parameter is vulnerable to command
    /// injection minted `rce`, which sends privilege-escalation and container-
    /// escape skills after a shell nobody has.
    #[test]
    fn a_reported_weakness_does_not_mint_rce() {
        let caps = capabilities_from(&[f(
            "Parameter `cmd` is vulnerable to command injection",
            "An attacker could execute arbitrary commands on the host",
            "the payload `;id` produced a 500 response",
        )]);
        assert!(!caps.contains("rce"), "a reported weakness minted rce: {caps:?}");
    }

    /// And the finding it must not stop minting.
    #[test]
    fn a_demonstrated_shell_still_mints_rce() {
        let caps = capabilities_from(&[f(
            "Remote code execution via `cmd` parameter",
            "Full compromise of the application host",
            "executed `id`, returned: uid=33(www-data) gid=33(www-data)",
        )]);
        assert!(caps.contains("rce"), "a demonstrated shell minted nothing: {caps:?}");
    }

    /// Hedged impact prose is normal on a confirmed finding, so an explicit
    /// achievement verb has to outweigh it.
    #[test]
    fn an_achievement_verb_outweighs_hedged_impact() {
        let caps = capabilities_from(&[f(
            "Credentials recovered from the users table",
            "An attacker could impersonate any account and may escalate to admin",
            "recovered admin:Winter2024 from the dump",
        )]);
        assert!(caps.contains("credential"), "hedged impact suppressed a real credential: {caps:?}");
    }

    /// A finding corroborated elsewhere in the pipeline passes however it reads.
    #[test]
    fn a_validated_finding_is_taken_at_its_word() {
        let mut v = f(
            "Parameter is vulnerable to remote code execution",
            "An attacker could run arbitrary commands",
            "",
        );
        // Hedged throughout and carrying no achievement verb, so it is minted
        // only because the pipeline marked it validated.
        assert!(
            !capabilities_from(std::slice::from_ref(&v)).contains("rce"),
            "fixture must be blocked when unvalidated, or the test proves nothing",
        );
        v.validated = true;
        assert!(capabilities_from(&[v]).contains("rce"));
    }

    /// Disclosure capabilities state what was revealed, not what was seized,
    /// so hedging must not gate them.
    #[test]
    fn disclosure_capabilities_are_not_gated_by_hedging() {
        let caps = capabilities_from(&[f(
            "Verbose error may disclose internal topology",
            "An attacker could map the internal network",
            "connection refused to 10.42.7.19:5432",
        )]);
        assert!(
            caps.contains("internal_host"),
            "hedging suppressed a disclosed host, which was observed not claimed: {caps:?}",
        );
    }
}

#[cfg(test)]
mod loop_progression_tests {
    use super::*;

    fn repo_root() -> std::path::PathBuf {
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .ancestors().nth(3).unwrap().to_path_buf()
    }

    fn finding(agent: &str, title: &str, impact: &str, evidence: &str) -> crate::types::Finding {
        let mut f = crate::types::Finding::default();
        f.agent = agent.into();
        f.id = format!("{agent}-f");
        f.severity = "High".into();
        f.title = title.into();
        f.impact = impact.into();
        f.evidence = evidence.into();
        f
    }

    /// Drive the real catalogue through the loop the way `exploration_loop`
    /// does: start at round 1, route, record what ran, feed back findings, go
    /// again under the same budget and gates.
    ///
    /// Every test so far has checked a single call to `route`. This checks the
    /// thing the loop is for — that it keeps going, picks something different
    /// each round, and stops where it is told. The findings are synthetic, so
    /// this proves the machinery advances, not that the selections pay off.
    fn walk(mode: &str, recon: &str, produce: impl Fn(u32, &[ScoredSkill]) -> Vec<crate::types::Finding>)
        -> Vec<Vec<String>>
    {
        let catalog = load_catalog(&repo_root());
        let budget = ExplorationBudget {
            max_rounds: 3, max_skills_per_round: 5, max_total_skills: 20,
        };

        let mut skills_ran: HashSet<String> = HashSet::new();
        let mut findings: Vec<crate::types::Finding> = Vec::new();
        let mut explored = 0usize;
        let mut rounds: Vec<Vec<String>> = Vec::new();
        let mut round = 1u32;

        loop {
            let caps = capabilities_from(&findings);
            let picked = next_round(
                &catalog, &findings, &skills_ran, explored, &caps, mode, recon, round, &budget,
            );
            if picked.is_empty() {
                break;
            }
            rounds.push(picked.iter().map(|s| s.skill.name.clone()).collect());

            findings.extend(produce(round, &picked));
            for s in &picked {
                skills_ran.insert(s.skill.name.clone());
                explored += 1;
            }
            round += 1;
        }
        rounds
    }

    #[test]
    fn the_loop_runs_several_rounds_and_does_not_repeat_itself() {
        let rounds = walk(
            "web",
            "nginx php mysql wordpress /api/users?id=1 jwt bearer eyJ upload .map",
            |round, picked| {
                // Each round yields one finding from its highest-scoring skill,
                // phrased as an achievement so it mints capabilities.
                vec![finding(
                    &picked[0].skill.name,
                    &format!("Round {round}: exploitation confirmed"),
                    "Recovered credentials for an application account",
                    "dumped admin:hunter2 from the users table; backend at 10.0.4.12",
                )]
            },
        );

        assert!(
            rounds.len() >= 2,
            "the loop stopped after {} round(s): {rounds:?}",
            rounds.len(),
        );

        // A round that reruns the previous round's picks is not progress.
        for w in rounds.windows(2) {
            let (a, b) = (&w[0], &w[1]);
            assert!(
                b.iter().any(|s| !a.contains(s)),
                "a round repeated the one before it: {a:?} then {b:?}",
            );
        }
    }

    /// A round that finds nothing mints no capabilities, so the loop should
    /// wind down rather than keep paying for skills on the same stale recon.
    #[test]
    fn rounds_that_find_nothing_do_not_keep_the_loop_alive_forever() {
        let rounds = walk("web", "nginx php mysql /login", |_round, _picked| Vec::new());
        assert!(
            rounds.len() <= 3,
            "ran {} rounds on findings that never appeared: {rounds:?}",
            rounds.len(),
        );
    }

    /// max_rounds is the ceiling whatever the findings do.
    #[test]
    fn the_round_ceiling_holds_under_a_productive_run() {
        let rounds = walk(
            "host",
            "445 smb 389 ldap kerberos 88 domain controller windows",
            |round, picked| {
                vec![finding(
                    &picked[0].skill.name,
                    &format!("Round {round}: domain foothold"),
                    "Obtained administrative access",
                    "recovered DOMAIN\\svc_sql:Summer2024; dumped NTDS.dit; host 10.10.1.7",
                )]
            },
        );
        assert!(rounds.len() <= 3, "exceeded max_rounds: {} rounds", rounds.len());
    }
}

