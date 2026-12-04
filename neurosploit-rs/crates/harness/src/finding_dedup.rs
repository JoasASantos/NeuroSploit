use crate::types::Finding;
use std::collections::HashMap;

pub struct DedupResult {
    pub unique: Vec<Finding>,
    pub duplicates: Vec<(Finding, usize)>,
}

pub fn dedup_findings(findings: Vec<Finding>, threshold: f64) -> DedupResult {
    if findings.is_empty() {
        return DedupResult { unique: Vec::new(), duplicates: Vec::new() };
    }
    let threshold = threshold.clamp(0.0, 1.0);
    let mut unique: Vec<Finding> = Vec::new();
    let mut duplicates: Vec<(Finding, usize)> = Vec::new();

    for f in findings {
        let sig = finding_signature(&f);
        let mut best_match: Option<(usize, f64)> = None;
        for (i, u) in unique.iter().enumerate() {
            let u_sig = finding_signature(u);
            let sim = similarity(&sig, &u_sig);
            if sim > threshold {
                if best_match.map(|(_, s)| sim > s).unwrap_or(true) {
                    best_match = Some((i, sim));
                }
            }
        }
        if let Some((idx, _)) = best_match {
            if f.severity_rank() > unique[idx].severity_rank()
                || (f.severity_rank() == unique[idx].severity_rank()
                    && f.evidence.len() > unique[idx].evidence.len())
            {
                let old = std::mem::replace(&mut unique[idx], f);
                duplicates.push((old, idx));
            } else {
                duplicates.push((f, idx));
            }
        } else {
            unique.push(f);
        }
    }
    DedupResult { unique, duplicates }
}

struct FindingSig {
    vuln_type: String,
    endpoint: String,
    param: String,
    tokens: HashMap<String, u32>,
}

fn finding_signature(f: &Finding) -> FindingSig {
    let combined = format!(
        "{} {} {} {}",
        f.title, f.impact, f.endpoint, f.evidence
    );
    let tokens = tokenize(&combined);
    let param = extract_param(&f.endpoint, &f.evidence);
    FindingSig {
        vuln_type: f.title.split_whitespace().take(3).collect::<Vec<_>>().join(" ").to_lowercase(),
        endpoint: normalize_endpoint(&f.endpoint),
        param,
        tokens,
    }
}

fn normalize_endpoint(ep: &str) -> String {
    let s = ep.trim().to_lowercase();
    let s = s.split('?').next().unwrap_or(&s);
    let s = s.split('#').next().unwrap_or(s);
    s.trim_end_matches('/').to_string()
}

fn extract_param(endpoint: &str, evidence: &str) -> String {
    if let Some(q) = endpoint.split('?').nth(1) {
        if let Some(first) = q.split('&').next() {
            if let Some((k, _)) = first.split_once('=') {
                return k.to_lowercase();
            }
        }
    }
    for line in evidence.lines() {
        let l = line.trim().to_lowercase();
        if l.contains("parameter") || l.contains("param:") {
            let words: Vec<&str> = l.split_whitespace().collect();
            if let Some(i) = words.iter().position(|w| w.contains("param")) {
                if let Some(val) = words.get(i + 1) {
                    return val.trim_matches(|c: char| !c.is_alphanumeric()).to_string();
                }
            }
        }
    }
    String::new()
}

fn tokenize(text: &str) -> HashMap<String, u32> {
    let mut freq = HashMap::new();
    for word in text.split(|c: char| !c.is_alphanumeric() && c != '-' && c != '_') {
        let w = word.to_lowercase();
        if w.len() >= 2 {
            *freq.entry(w).or_insert(0) += 1;
        }
    }
    freq
}

fn similarity(a: &FindingSig, b: &FindingSig) -> f64 {
    let mut score = 0.0;
    let mut weight = 0.0;

    // Same vuln type: strong signal
    weight += 3.0;
    if a.vuln_type == b.vuln_type {
        score += 3.0;
    } else if jaccard_tokens(&a.vuln_type, &b.vuln_type) > 0.5 {
        score += 1.5;
    }

    // Same endpoint: strong signal
    weight += 3.0;
    if a.endpoint == b.endpoint {
        score += 3.0;
    } else if a.endpoint.starts_with(&b.endpoint) || b.endpoint.starts_with(&a.endpoint) {
        score += 2.0;
    }

    // Same parameter: moderate signal
    weight += 2.0;
    if !a.param.is_empty() && a.param == b.param {
        score += 2.0;
    } else if a.param.is_empty() && b.param.is_empty() {
        score += 0.5;
    }

    // BM25-style token overlap
    weight += 2.0;
    let bm25 = bm25_similarity(&a.tokens, &b.tokens);
    score += 2.0 * bm25;

    if weight == 0.0 { 0.0 } else { score / weight }
}

fn jaccard_tokens(a: &str, b: &str) -> f64 {
    let a_set: std::collections::HashSet<&str> = a.split_whitespace().collect();
    let b_set: std::collections::HashSet<&str> = b.split_whitespace().collect();
    let intersection = a_set.intersection(&b_set).count() as f64;
    let union = a_set.union(&b_set).count() as f64;
    if union == 0.0 { 0.0 } else { intersection / union }
}

fn bm25_similarity(a: &HashMap<String, u32>, b: &HashMap<String, u32>) -> f64 {
    if a.is_empty() || b.is_empty() {
        return 0.0;
    }
    let a_len: f64 = a.values().map(|v| *v as f64).sum();
    let b_len: f64 = b.values().map(|v| *v as f64).sum();
    let avg_len = (a_len + b_len) / 2.0;
    let k1: f64 = 1.2;
    let b_param: f64 = 0.75;
    let all_terms: std::collections::HashSet<&String> = a.keys().chain(b.keys()).collect();

    let mut score: f64 = 0.0;
    let mut max_score: f64 = 0.0;
    for term in &all_terms {
        let tf_a = *a.get(*term).unwrap_or(&0) as f64;
        let tf_b = *b.get(*term).unwrap_or(&0) as f64;
        let df = if a.contains_key(*term) { 1.0 } else { 0.0 }
            + if b.contains_key(*term) { 1.0 } else { 0.0 };
        let idf = ((2.0_f64 - df + 0.5) / (df + 0.5) + 1.0).ln().max(0.0);
        let norm_a = (tf_a * (k1 + 1.0)) / (tf_a + k1 * (1.0 - b_param + b_param * a_len / avg_len));
        let norm_b = (tf_b * (k1 + 1.0)) / (tf_b + k1 * (1.0 - b_param + b_param * b_len / avg_len));
        score += idf * norm_a.min(norm_b);
        max_score += idf * norm_a.max(norm_b);
    }
    if max_score == 0.0 { 0.0_f64 } else { (score / max_score).clamp(0.0, 1.0) }
}

impl Finding {
    pub fn severity_rank(&self) -> u8 {
        match self.severity.to_lowercase().as_str() {
            "critical" => 4,
            "high" => 3,
            "medium" => 2,
            "low" => 1,
            "info" | "informational" => 0,
            _ => 1,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_finding(title: &str, endpoint: &str, severity: &str) -> Finding {
        Finding {
            title: title.to_string(),
            endpoint: endpoint.to_string(),
            severity: severity.to_string(),
            impact: format!("Impact of {title}"),
            evidence: format!("Evidence for {title} at {endpoint}"),
            ..Default::default()
        }
    }

    #[test]
    fn exact_duplicates_merged() {
        let findings = vec![
            make_finding("XSS Reflected", "https://app.example.com/search?q=test", "High"),
            make_finding("XSS Reflected", "https://app.example.com/search?q=test", "High"),
        ];
        let result = dedup_findings(findings, 0.6);
        assert_eq!(result.unique.len(), 1);
        assert_eq!(result.duplicates.len(), 1);
    }

    #[test]
    fn different_vulns_kept() {
        let findings = vec![
            make_finding("SQL Injection", "https://app.example.com/api/users", "Critical"),
            make_finding("XSS Reflected", "https://app.example.com/search", "High"),
        ];
        let result = dedup_findings(findings, 0.6);
        assert_eq!(result.unique.len(), 2);
        assert!(result.duplicates.is_empty());
    }

    #[test]
    fn higher_severity_kept() {
        let findings = vec![
            make_finding("XSS Reflected", "https://app.example.com/search?q=test", "Medium"),
            make_finding("XSS Reflected", "https://app.example.com/search?q=test", "High"),
        ];
        let result = dedup_findings(findings, 0.6);
        assert_eq!(result.unique.len(), 1);
        assert_eq!(result.unique[0].severity, "High");
    }

    #[test]
    fn registrable_domain_basic() {
        assert_eq!(crate::scope::registrable_domain("api.example.com"), "example.com");
        assert_eq!(crate::scope::registrable_domain("example.com"), "example.com");
    }
}
