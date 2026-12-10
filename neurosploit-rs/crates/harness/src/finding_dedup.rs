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


// --- Free-text findings -----------------------------------------------------
//
// `dedup_findings` above compares structured findings: it leans on `endpoint`,
// `param` and `impact`. Findings from the reactive engine are a sentence a
// worker wrote, with those fields empty, so that comparison barely bites —
// against run `ns-1796789239` it collapsed 16 findings to 15. Those 16 were
// really 8: five workers each requested `/api`, each saw `location:
// http://127.0.0.1:8000/api/`, and each wrote it up in its own words.
//
// The key below is deliberately *semantic* rather than a similarity threshold.
// Two findings are the same when they name the same **artifacts** (the IP:port,
// the paths, the non-default ports they cite) and the same **mechanism** (the
// security noun: spf, dmarc, hsts, rsa, loopback, injection…). A threshold
// tuned on sixteen samples from one target would not survive the next target,
// and when it slipped it would merge two real findings — which destroys work
// silently. A key that must agree on both evidence and mechanism fails the
// other way: it leaves duplicates alone rather than inventing a merge.

use std::collections::{BTreeMap, BTreeSet};

/// The security nouns that tell two weaknesses on one host apart. Without
/// these, "no SPF record", "DNSSEC not enabled" and "HSTS not set" share every
/// artifact — one hostname — and would collapse into a single finding.
const MECHANISMS: &[&str] = &[
    "spf", "dmarc", "dkim", "dnssec", "hsts", "csp", "unsafe-inline", "cors",
    "rsa", "cipher", "certificate", "loopback", "traversal", "injection",
    "xss", "csrf", "ssrf", "idor", "deserializ", "sitemap", "robots",
    "disclos", "redirect", "upload", "credential", "session", "cookie",
];

/// The mechanisms a finding *claims*, with the speculative impact trailer cut.
///
/// Every finding the reporting contract produces ends in what an attacker
/// would gain, and that sentence names other security nouns: "forge
/// **session**s", "**redirect** visitors", "enabling **phishing**". Reading
/// the whole title made two write-ups of one weakness differ by whichever
/// consequences each author happened to list — run ns-1796842667 reported the
/// same loopback disclosure twice because one wording added "redirect".
///
/// Artifacts stay read from the full text: an IP or a port is concrete
/// wherever it appears.
fn evidence_text(lower: &str) -> &str {
    // Shape, not a phrase list. A first draft matched literal openers and
    // ns-1796842667 walked straight past one: "so an **on-path** attacker".
    // The reporting contract requires every finding to say what an attacker
    // gains, so "attacker" marks where the impact begins; the clause it sits
    // in starts at the previous separator.
    let Some(at) = lower.find("attacker") else { return lower };
    let cut = lower[..at]
        .rfind([';', ',', '—', '–', '.', '('])
        .unwrap_or(0);
    let head = lower[..cut].trim_end();
    // A title that opens on the attacker ("attacker-controlled redirect in /go")
    // would cut to nothing and make every such finding signature-identical.
    // Too little left to be evidence: keep the whole thing.
    if head.len() < 24 {
        return lower;
    }
    head
}

/// Mechanisms that name an absent *control*, as opposed to an attack class.
///
/// Absorption below folds a finding into a broader one that already covers it.
/// That is right for missing controls — "no SPF and no DMARC" plainly contains
/// "no SPF" — and wrong for attack classes: a CSP that permits inline script
/// mentions xss, but a reflected XSS is a separate finding, not a detail of the
/// header. Only control-shaped claims may be absorbed.
const CONTROL_MECHANISMS: &[&str] = &[
    "spf", "dmarc", "dkim", "dnssec", "hsts", "csp", "unsafe-inline", "cors",
    "rsa", "cipher", "certificate",
];

/// What a finding points at, and what it says about it.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Signature {
    pub artifacts: BTreeSet<String>,
    pub mechanisms: BTreeSet<String>,
}

fn ipv4(lower: &str) -> BTreeSet<String> {
    static RE: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
    let re = RE.get_or_init(|| regex::Regex::new(r"\b\d{1,3}(?:\.\d{1,3}){3}(?::\d+)?").unwrap());
    re.find_iter(lower).map(|m| m.as_str().to_string()).collect()
}

fn paths(lower: &str) -> BTreeSet<String> {
    let b = lower.as_bytes();
    let mut out = BTreeSet::new();
    let mut i = 0usize;
    while i < b.len() {
        if b[i] != b'/' {
            i += 1;
            continue;
        }
        // The "//" of a scheme: step over BOTH slashes. Stepping over one
        // left the second starting a "path" of `/127.0.0.1`, so the same
        // address written as a bare IP and as a URL did not match.
        if b.get(i + 1) == Some(&b'/') {
            i += 2;
            continue;
        }
        // A slash joined to a word is not a path boundary.
        if i > 0 && (b[i - 1].is_ascii_alphanumeric() || b[i - 1] == b'.') {
            i += 1;
            continue;
        }
        let start = i;
        i += 1;
        while i < b.len() && (b[i].is_ascii_alphanumeric() || matches!(b[i], b'/' | b'.' | b'_' | b'-')) {
            i += 1;
        }
        // `/api` and `/api/` are one path.
        let p = lower[start..i].trim_end_matches('/');
        // `/cdn-cgi/...` is Cloudflare furniture, on every response.
        if p.len() > 1 && !p.starts_with("/cdn-cgi") {
            out.insert(p.to_string());
        }
    }
    out
}

fn ports(lower: &str) -> BTreeSet<String> {
    let b = lower.as_bytes();
    let mut out = BTreeSet::new();
    for (i, _) in lower.match_indices(':') {
        let digits: String = lower[i + 1..].chars().take_while(|c| c.is_ascii_digit()).collect();
        // 80 and 443 are on every web target and say nothing about which
        // finding this is.
        if (2..=5).contains(&digits.len())
            && !matches!(digits.as_str(), "80" | "443")
            && b.get(i + 1 + digits.len()).map(|c| !c.is_ascii_alphanumeric()).unwrap_or(true)
        {
            out.insert(format!(":{digits}"));
        }
    }
    out
}

/// The evidence and mechanism a free-text finding names.
pub fn signature(text: &str) -> Signature {
    let lower = text.to_ascii_lowercase();
    let mut artifacts = ipv4(&lower);
    // "127.0.0.1" next to "127.0.0.1:8000" is one artifact written twice. Keep
    // the qualified form so two reports of one host:port agree.
    for q in artifacts.iter().filter(|a| a.contains(':')).cloned().collect::<Vec<_>>() {
        if let Some((ip, _)) = q.split_once(':') {
            artifacts.remove(ip);
        }
    }
    artifacts.extend(paths(&lower));
    artifacts.extend(ports(&lower));
    let claim = evidence_text(&lower);
    let mechanisms = MECHANISMS.iter().filter(|m| claim.contains(**m)).map(|m| m.to_string()).collect();
    Signature { artifacts, mechanisms }
}

/// Collapse free-text findings that share a signature, keeping the best-
/// evidenced wording.
///
/// The exploration graph keeps every node — provenance is not lost, and the
/// planner still sees that five intents each proved this. Only the report stops
/// counting one weakness several times. A collapsed finding says how many
/// workers reported it independently, which is corroboration worth showing.
pub fn collapse_by_evidence(findings: Vec<Finding>) -> Vec<Finding> {
    let mut order: Vec<Signature> = Vec::new();
    let mut groups: BTreeMap<Signature, Vec<Finding>> = BTreeMap::new();
    for f in findings {
        let sig = signature(&f.title);
        if !groups.contains_key(&sig) {
            order.push(sig.clone());
        }
        groups.entry(sig).or_default().push(f);
    }

    // One weakness can also be written as part of a broader one: a run reports
    // "no SPF and no DMARC", then "no SPF", then "no DMARC" — two weaknesses,
    // three entries. Equality of signatures cannot see that, because
    // {spf, dmarc} is simply a different key from {spf}.
    //
    // Fold a group into one that strictly contains it, but only when the two
    // point at the same artifacts and the narrower claim is about a missing
    // control. "CSP allows inline script" mentions xss and would otherwise
    // swallow a real reflected XSS; an attack class is never a detail of
    // another finding.
    let absorbs = |wide: &Signature, narrow: &Signature| -> bool {
        wide.artifacts == narrow.artifacts
            && !narrow.mechanisms.is_empty()
            && narrow.mechanisms.len() < wide.mechanisms.len()
            && narrow.mechanisms.is_subset(&wide.mechanisms)
            && narrow
                .mechanisms
                .iter()
                .all(|m| CONTROL_MECHANISMS.contains(&m.as_str()))
    };

    // Widest first, so a chain settles on the broadest claim in one pass.
    let mut by_width: Vec<usize> = (0..order.len()).collect();
    by_width.sort_by_key(|&i| std::cmp::Reverse(order[i].mechanisms.len()));
    let mut target: Vec<usize> = (0..order.len()).collect();
    for &n in &by_width {
        for &w in &by_width {
            if w != n && target[w] == w && absorbs(&order[w], &order[n]) {
                target[n] = w;
                break;
            }
        }
    }

    let mut merged: BTreeMap<usize, Vec<Finding>> = BTreeMap::new();
    for (i, sig) in order.iter().enumerate() {
        if let Some(g) = groups.remove(sig) {
            merged.entry(target[i]).or_default().extend(g);
        }
    }

    (0..order.len())
        .filter(|i| target[*i] == *i)
        .filter_map(|i| {
            let group = merged.remove(&i)?;
            let n = group.len();
            // The longest write-up carries the most evidence.
            let mut best = group.iter().max_by_key(|f| f.title.len())?.clone();
            if n > 1 {
                best.validated = group.iter().any(|f| f.validated);
                let sep = if best.evidence.trim().is_empty() { "" } else { "; " };
                best.evidence = format!(
                    "{}{sep}reported independently by {n} workers",
                    best.evidence.trim()
                );
            }
            Some(best)
        })
        .collect()
}

/// Pinned to the 16 findings run `ns-1796789239` published against the
/// authorised target. They were really 8.
#[cfg(test)]
mod run8_collapse_tests {
    use super::{collapse_by_evidence, signature};
    use crate::types::Finding;

    fn f(title: &str) -> Finding {
        Finding { title: title.into(), severity: "info".into(), ..Default::default() }
    }

    // Verbatim titles from that run's report.json.
    const TITLES: &[&str] = &[
        "Internal address disclosure — `GET https://www.evidelo.com.br/api` returns `HTTP/2 307` with `location: http://127.0.0.1:8000/api/`, revealing that the API backend is bound to loopback port 8000 behind the edge",
        "Weak TLS key — the deterministic probe reports RSA 256-bit keys on `www.evidelo.com.br:443` and `:8443`",
        "Email spoofing exposure — no SPF and no DMARC record for `www.evidelo.com.br`",
        "https://www.evidelo.com.br/api/` returns `HTTP/2 307` with `location: http://127.0.0.1:8000/api/` — internal address disclosure: the edge leaks the backend loopback host and port (127.0.0.1:8000)",
        "TLS on `www.evidelo.com.br:443` and `:8443` presents an RSA 256-bit key — weak TLS key material",
        "no SPF record for `www.evidelo.com.br` — email spoofing",
        "no DMARC record for `www.evidelo.com.br` — email spoofing/domain impersonation",
        "DNSSEC not enabled for `www.evidelo.com.br` — DNS spoofing/cache poisoning",
        "HSTS not set on `www.evidelo.com.br:8443` — SSL-stripping/downgrade possible",
        "No SPF and no DMARC record for `www.evidelo.com.br` (deterministic probe: `dns:no-spf`, `dns:no-dmarc`)",
        "CSP delivered on `/` allows inline script (`content-security-policy: ... script-src 'self' 'unsafe-inline' ...`)",
        "Internal address disclosure — `GET https://www.evidelo.com.br/api` returns `HTTP/2 307` with `location: http://127.0.0.1:8000/api/`, leaking the loopback backend address and internal service port (8000) behind Cloudflare/Caddy",
        "Internal address disclosure — `GET https://www.evidelo.com.br/api` returns `HTTP/2 307` with `location: http://127.0.0.1:8000/api/`, leaking the backend service's loopback address and port (127.0.0.1:8000) to any unauthenticated client",
        "Email spoofing — deterministic DNS probe shows no SPF record and no DMARC record for www.evidelo.com.br",
        "Weak TLS key — deterministic probe reports RSA 256-bit keys on www.evidelo.com.br:443 and :8443 (below the 2048-bit minimum)",
        "Internal address disclosure — `GET https://www.evidelo.com.br/api` returns `HTTP/2 307` with `location: http://127.0.0.1:8000/api/`, exposing the loopback address and port of the backend application server",
    ];

    #[test]
    fn the_sixteen_were_six() {
        let out = collapse_by_evidence(TITLES.iter().map(|t| f(t)).collect());
        // Pinned at eight when signatures only matched by equality. Two of
        // those eight were splits, not weaknesses: the loopback disclosure
        // broke in two over the word "redirect" in one author's impact clause,
        // and "no SPF and no DMARC" sat beside "no SPF" and "no DMARC".
        // Reading mechanisms from the claim rather than the impact fixed the
        // first; absorbing a control-shaped subset fixed the second.
        //
        // The six are the six distinct weaknesses that run found: loopback
        // disclosure, weak TLS key, mail spoofing, DNSSEC, HSTS, CSP.
        assert_eq!(out.len(), 6, "collapsed to: {:#?}", out.iter().map(|f| &f.title[..50.min(f.title.len())]).collect::<Vec<_>>());
        let titles: Vec<&str> = out.iter().map(|f| f.title.as_str()).collect();
        for want in ["127.0.0.1:8000", "RSA 256", "DNSSEC", "HSTS", "inline script"] {
            assert!(titles.iter().any(|t| t.contains(want)), "lost the {want} finding");
        }
        assert!(
            titles.iter().any(|t| {
                let l = t.to_ascii_lowercase();
                l.contains("spf") && l.contains("dmarc")
            }),
            "mail spoofing must survive as the broader claim, not a narrower one"
        );
    }

    /// The absorption must not reach across artifacts, and must not swallow an
    /// attack class. A CSP that permits inline script names xss; a reflected
    /// XSS is its own finding.
    #[test]
    fn a_real_xss_is_not_a_detail_of_the_csp_header() {
        let out = collapse_by_evidence(vec![
            f("CSP delivered on `/` allows inline script (script-src 'self' 'unsafe-inline')"),
            f("Reflected XSS: the value of `q` is echoed into the page unescaped"),
        ]);
        assert_eq!(out.len(), 2, "the XSS was folded into the CSP header finding");
    }

    /// Same mechanisms, different host:port — two services, two findings.
    #[test]
    fn absorption_does_not_cross_artifacts() {
        let out = collapse_by_evidence(vec![
            f("Weak TLS key and certificate on `host:8443` — RSA 256 bits"),
            f("Weak TLS key on `host:9443` — RSA 256 bits"),
        ]);
        assert_eq!(out.len(), 2, "two ports became one finding");
    }

    #[test]
    fn the_five_reports_of_one_redirect_become_one() {
        let out = collapse_by_evidence(TITLES.iter().map(|t| f(t)).collect());
        let loopback: Vec<&Finding> = out.iter().filter(|f| f.title.contains("127.0.0.1:8000")).collect();
        assert_eq!(loopback.len(), 1, "still {} copies of the loopback redirect", loopback.len());
        assert!(
            loopback[0].evidence.contains("5 workers"),
            "corroboration not recorded: {:?}",
            loopback[0].evidence
        );
    }

    #[test]
    fn distinct_weaknesses_on_one_host_are_not_merged() {
        // These share their only artifact — the hostname — and differ solely in
        // the mechanism. Merging them would delete three real findings.
        let distinct = [
            "no SPF record for `www.evidelo.com.br` — email spoofing",
            "DNSSEC not enabled for `www.evidelo.com.br` — DNS spoofing",
            "HSTS not set on `www.evidelo.com.br:8443` — SSL-stripping",
            "CSP delivered on `/` allows inline script",
        ];
        let out = collapse_by_evidence(distinct.iter().map(|t| f(t)).collect());
        assert_eq!(out.len(), 4, "distinct weaknesses merged: {out:#?}");
    }

    #[test]
    fn one_injection_point_is_not_merged_with_another() {
        // Same mechanism, different artifact: two bugs, not one.
        let two = [
            "SQL injection in the id parameter of /buscar",
            "SQL injection in the q parameter of /comparar",
        ];
        let out = collapse_by_evidence(two.iter().map(|t| f(t)).collect());
        assert_eq!(out.len(), 2, "two injection points collapsed into one");
    }

    #[test]
    fn a_trailing_slash_is_not_a_different_endpoint() {
        let s1 = signature("disclosure on /api returns 307");
        let s2 = signature("disclosure on /api/ returns 307");
        assert_eq!(s1, s2);
    }

    #[test]
    fn the_default_web_ports_do_not_split_a_group() {
        // ":443" appears in half these sentences and not the other half.
        let s1 = signature("weak rsa key on www.example.test:443");
        let s2 = signature("weak rsa key on www.example.test");
        assert_eq!(s1, s2);
    }

    #[test]
    fn collapsing_keeps_the_best_evidenced_wording_and_any_validation() {
        let mut long = f("Internal address disclosure — `GET /api` returns 307 with location http://127.0.0.1:8000/api/, a loopback bind behind Caddy");
        long.validated = false;
        let mut short = f("loopback disclosure at 127.0.0.1:8000 on /api");
        short.validated = true;
        let out = collapse_by_evidence(vec![short, long]);
        assert_eq!(out.len(), 1);
        assert!(out[0].title.len() > 60, "kept the thinner write-up");
        assert!(out[0].validated, "validation lost in the merge");
    }
}
