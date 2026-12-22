//! Wire facts — turn measured evidence back into attack surface.
//!
//! The wire pass (`crate::wire`), the replay engine and the per-CWE validators
//! answer one question: does this evidence prove the claim? They are a *gate*:
//! a finding is confirmed, left for review, or rejected. A gate only ever
//! subtracts — the best it can do is not lose a real finding.
//!
//! This module makes the same bytes *additive*. Every exchange the harness
//! already measured — a `Location` header, a `Server` banner, an internal IP
//! printed in an error page, a bearer token in a JS bundle, a `169.254.169.254`
//! reference, a `docker.sock` path — is new attack surface for the next round.
//! Extracting it deterministically turns the wire from a filter into a
//! *generator*: a confirmed finding does not just land in the report, it seeds
//! the planner with the hosts, endpoints, credentials and services it exposed.
//!
//! Scope-generic on purpose. The extractors below read raw text and measured
//! headers/body — the same shape whether the bytes came from an HTTP endpoint,
//! an API, a host service banner, a cloud metadata response, a container
//! runtime, or a mobile/API back-end. There is no per-scope branch in the
//! extraction; only the *recipe* engine (see `crate::recipe`) specialises what
//! to do with the receipts.

use serde::{Deserialize, Serialize};
use std::collections::HashSet;

/// The engagement surface a fact came from. Informational: used to segregate
/// cross-run memory, not to gate anything. `Generic` is the honest default.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Scope {
    Web,
    Api,
    Mobile,
    Network,
    Host,
    Ad,
    Cloud,
    Container,
    Binary,
    Ai,
    Generic,
}

/// What kind of surface a fact describes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum FactKind {
    Endpoint,
    Host,
    Subdomain,
    IpAddress,
    InternalAddress,
    Credential,
    Token,
    Hash,
    Technology,
    Service,
    Parameter,
    Cookie,
    CloudResource,
    File,
    Waf,
    Fingerprint,
    Cve,
    Container,
    DnsRecord,
}

impl FactKind {
    /// The short tag used in `wf:<tag>:...` fact lines and `fx:` receipts.
    pub fn tag(&self) -> &'static str {
        match self {
            FactKind::Endpoint => "endpoint",
            FactKind::Host => "host",
            FactKind::Subdomain => "subdomain",
            FactKind::IpAddress => "ip",
            FactKind::InternalAddress => "internal",
            FactKind::Credential => "cred",
            FactKind::Token => "token",
            FactKind::Hash => "hash",
            FactKind::Technology => "tech",
            FactKind::Service => "service",
            FactKind::Parameter => "param",
            FactKind::Cookie => "cookie",
            FactKind::CloudResource => "cloud",
            FactKind::File => "file",
            FactKind::Waf => "waf",
            FactKind::Fingerprint => "fingerprint",
            FactKind::Cve => "cve",
            FactKind::Container => "container",
            FactKind::DnsRecord => "dns",
        }
    }
}

/// One measured fact. `value` is the surface itself; `host` names the host it
/// was observed on (empty when the value already carries it).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WireFact {
    pub scope: Scope,
    pub kind: FactKind,
    pub value: String,
    pub host: String,
    /// 1.0 = measured by the harness; <1.0 = heuristic from text.
    pub confidence: f64,
    /// Where it came from ("wire:header:server", "worker-output", "evidence:body").
    pub provenance: String,
}

impl WireFact {
    fn new(kind: FactKind, value: impl Into<String>, host: impl Into<String>, confidence: f64, provenance: &str) -> Self {
        let value = value.into();
        let host = host.into();
        let scope = infer_scope(kind, &value, &host);
        WireFact { scope, kind, value, host, confidence, provenance: provenance.to_string() }
    }
}

/// Rough scope inference from the fact's own shape — for memory segregation only.
fn infer_scope(kind: FactKind, value: &str, host: &str) -> Scope {
    let v = value.to_ascii_lowercase();
    if kind == FactKind::CloudResource || v.contains("169.254.169.254") || v.contains("metadata") {
        return Scope::Cloud;
    }
    if kind == FactKind::Container || v.contains("docker.sock") || v.contains("kubelet") || v.contains("kubernetes") {
        return Scope::Container;
    }
    if v.contains("kerberos") || v.contains("ntlm") || v.contains("dc=") || v.contains("smb") || v.contains("dcsync") {
        return Scope::Ad;
    }
    if v.contains("elf ") || v.contains("mach-o") || v.contains("objdump") || v.contains("rop") || v.contains("assembly") {
        return Scope::Binary;
    }
    let _ = host;
    Scope::Generic
}

/// Extract facts from arbitrary measured text (worker output, tool output,
/// recon, an exchange body). This is the scope-generic chokepoint.
pub fn from_text(text: &str, target: &str) -> Vec<WireFact> {
    let mut out: Vec<WireFact> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    let mut push = |f: WireFact, out: &mut Vec<WireFact>| {
        let key = format!("{:?}|{}|{}", f.kind, f.value, f.host);
        if f.value.len() < 2 || f.value.len() > 512 || !seen.insert(key) {
            return;
        }
        out.push(f);
    };

    // Secret-shaped material → credential/token/hash facts (structure only; the
    // raw secret is handed to the ladder/economy, never put in a graph fact).
    for a in crate::economy::harvest_text("wire-facts", text) {
        let (kind, host) = match a.kind.as_str() {
            "hash" => (FactKind::Hash, a.host.clone()),
            "token" | "apikey" => (FactKind::Token, a.host.clone()),
            _ => (FactKind::Credential, a.host.clone()),
        };
        // Structure without the secret: `user@host` (or `@host` for tokens).
        let value = if kind == FactKind::Token {
            format!("token@{}", if host.is_empty() { host_of(target) } else { host.clone() })
        } else if a.username.is_empty() {
            format!("cred@{}", if host.is_empty() { host_of(target) } else { host.clone() })
        } else {
            format!("{}@{}", a.username, if host.is_empty() { host_of(target) } else { host.clone() })
        };
        push(WireFact::new(kind, value, a.host, 0.6, "wire-facts:text"), &mut out);
    }

    // URLs → endpoints (and their hosts/subdomains).
    let url_re = regex::Regex::new(r#"https?://[^\s"'<>)\]]+"#).unwrap();
    for m in url_re.find_iter(text).take(200) {
        let u = m.as_str().trim_end_matches(['.', ',', ';']);
        let host = url_host(u);
        push(WireFact::new(FactKind::Endpoint, u, host.clone(), 0.7, "wire-facts:text"), &mut out);
        if !host.is_empty() && host != host_of(target) {
            push(WireFact::new(FactKind::Host, host.clone(), host.clone(), 0.5, "wire-facts:text"), &mut out);
        }
    }

    // IP addresses → internal (pivot candidates) or public.
    let ip_re = regex::Regex::new(r#"\b(?:\d{1,3}\.){3}\d{1,3}\b"#).unwrap();
    for m in ip_re.find_iter(text).take(200) {
        let ip = m.as_str();
        if !valid_ip(ip) {
            continue;
        }
        if is_private(ip) {
            push(WireFact::new(FactKind::InternalAddress, ip, ip.to_string(), 0.7, "wire-facts:text"), &mut out);
        } else {
            push(WireFact::new(FactKind::IpAddress, ip, ip.to_string(), 0.5, "wire-facts:text"), &mut out);
        }
    }

    // Cloud resource references.
    for (pat, kind) in [
        (r#"arn:aws:[a-z0-9\-]+:[a-z0-9\-]+:[0-9]+:[^\s"'<>]+"#, FactKind::CloudResource),
        (r#"s3://[^\s"'<>]+"#, FactKind::CloudResource),
        (r#"[a-z0-9\-]+\.(blob\.core\.windows\.net|storage\.googleapis\.com|s3[.-][a-z0-9-]*\.amazonaws\.com)"#, FactKind::CloudResource),
        (r#"169\.254\.169\.254[^\s"'<>]*"#, FactKind::CloudResource),
    ] {
        let re = regex::Regex::new(pat).unwrap();
        for m in re.find_iter(text).take(100) {
            push(WireFact::new(kind, m.as_str(), host_of(target), 0.7, "wire-facts:text"), &mut out);
        }
    }

    // Container / orchestrator references.
    for (pat, val) in [
        (r#"/var/run/docker\.sock"#, "/var/run/docker.sock"),
        (r#"kubernetes\.io[^\s"'<>]*"#, "kubernetes"),
        (r#"/run/secrets/kubernetes\.io/serviceaccount[^\s"'<>]*"#, "k8s-service-account"),
    ] {
        if regex::Regex::new(pat).unwrap().is_match(text) {
            push(WireFact::new(FactKind::Container, val, host_of(target), 0.6, "wire-facts:text"), &mut out);
        }
    }

    // CVE references.
    let cve_re = regex::Regex::new(r#"(?i)\bCVE-\d{4}-\d{4,7}\b"#).unwrap();
    for m in cve_re.find_iter(text).take(100) {
        push(WireFact::new(FactKind::Cve, m.as_str().to_uppercase(), host_of(target), 0.8, "wire-facts:text"), &mut out);
    }

    out
}

/// Extract facts from one measured exchange: headers are ground truth (1.0),
/// the body is scanned with the same text extractor.
pub fn from_exchange(ex: &crate::validation::Exchange, target: &str) -> Vec<WireFact> {
    let mut out: Vec<WireFact> = Vec::new();
    let host = url_host(&ex.url);
    let host = if host.is_empty() { host_of(target) } else { host };

    if let Some(loc) = ex.headers.get("location").or_else(|| ex.headers.get("Location")) {
        if !loc.is_empty() {
            out.push(WireFact::new(FactKind::Endpoint, loc.clone(), host.clone(), 1.0, "wire:header:location"));
        }
    }
    if let Some(server) = ex.headers.get("server").or_else(|| ex.headers.get("Server")) {
        if !server.is_empty() {
            out.push(WireFact::new(FactKind::Technology, format!("server:{server}"), host.clone(), 1.0, "wire:header:server"));
        }
    }
    if let Some(xp) = ex.headers.get("x-powered-by").or_else(|| ex.headers.get("X-Powered-By")) {
        if !xp.is_empty() {
            out.push(WireFact::new(FactKind::Technology, format!("x-powered-by:{xp}"), host.clone(), 1.0, "wire:header:x-powered-by"));
        }
    }
    if let Some(cookie) = ex.headers.get("set-cookie").or_else(|| ex.headers.get("Set-Cookie")) {
        if let Some(name) = cookie.split('=').next() {
            if !name.is_empty() {
                out.push(WireFact::new(FactKind::Cookie, name.to_string(), host.clone(), 1.0, "wire:header:set-cookie"));
            }
        }
    }
    if !ex.body.is_empty() {
        for f in from_text(&ex.body, target) {
            // Keep the measured header facts; adopt body facts with wire provenance.
            out.push(f);
        }
    }
    out
}

/// Extract facts from a full evidence bundle (baseline + attack + repeats).
pub fn from_evidence(ev: &crate::validation::Evidence, target: &str) -> Vec<WireFact> {
    let mut out: Vec<WireFact> = Vec::new();
    for ex in [&ev.baseline, &ev.attack, &ev.identity_a, &ev.identity_b].into_iter().flatten() {
        out.extend(from_exchange(ex, target));
    }
    for ex in &ev.repeats {
        out.extend(from_exchange(ex, target));
    }
    dedup(out)
}

fn dedup(mut facts: Vec<WireFact>) -> Vec<WireFact> {
    let mut seen: HashSet<String> = HashSet::new();
    facts.retain(|f| {
        let key = format!("{:?}|{}|{}", f.kind, f.value, f.host);
        seen.insert(key)
    });
    facts
}

/// Planner-facing fact lines — `wf:<kind>:<value>`, never a raw secret.
/// These go into the exploration graph so the planner wakes on the new surface.
pub fn leads(facts: &[WireFact]) -> Vec<String> {
    facts
        .iter()
        .map(|f| format!("wf:{}:{}", f.kind.tag(), f.value))
        .collect()
}

/// Credential-shaped loot lines for the credential ladder (`crate::credtest`).
/// These carry the real secret and flow through the same secret-aware path as
/// every other harvested credential (redacted in reports, raw in the vault).
pub fn loot(text: &str, target: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let host = host_of(target);
    for a in crate::economy::harvest_text("wire-facts", text) {
        let h = if a.host.is_empty() { host.clone() } else { a.host.clone() };
        match a.kind.as_str() {
            "token" | "apikey" => out.push(format!("token:{}@{}", a.secret, h)),
            "hash" => out.push(format!("cred:{}:{}@{}", a.username, a.secret, h)),
            _ if !a.username.is_empty() => out.push(format!("{}:{}@{}", a.username, a.secret, h)),
            _ => {}
        }
    }
    out.sort();
    out.dedup();
    out
}

fn url_host(url: &str) -> String {
    url.trim_start_matches("http://")
        .trim_start_matches("https://")
        .split(['/', '?', '#'])
        .next()
        .unwrap_or("")
        .split(':')
        .next()
        .unwrap_or("")
        .to_string()
}

/// Host of a target string (URL or bare host/IP).
fn host_of(target: &str) -> String {
    let t = target.trim();
    if t.starts_with("http://") || t.starts_with("https://") {
        url_host(t)
    } else {
        t.to_string()
    }
}

fn valid_ip(s: &str) -> bool {
    let parts: Vec<&str> = s.split('.').collect();
    if parts.len() != 4 {
        return false;
    }
    parts.iter().all(|p| {
        if p.is_empty() || p.len() > 3 {
            return false;
        }
        p.parse::<u8>().is_ok()
    })
}

fn is_private(s: &str) -> bool {
    let parts: Vec<u8> = s.split('.').filter_map(|p| p.parse().ok()).collect();
    if parts.len() != 4 {
        return false;
    }
    let (a, b) = (parts[0], parts[1]);
    a == 10 || a == 127 || (a == 172 && (16..=31).contains(&b)) || (a == 192 && b == 168) || a == 169 && b == 254
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn text_extracts_endpoints_hosts_and_ips() {
        let f = from_text("redirect to https://app.example.com/login and internal 10.0.1.6:445", "https://example.com");
        assert!(f.iter().any(|x| x.kind == FactKind::Endpoint && x.value == "https://app.example.com/login"));
        assert!(f.iter().any(|x| x.kind == FactKind::InternalAddress && x.value == "10.0.1.6"));
    }

    #[test]
    fn text_never_leaks_secrets_into_leads() {
        let f = from_text("api key AKIA1234567890ABCDEF leaked", "https://x.com");
        let ls = leads(&f);
        assert!(!ls.iter().any(|l| l.contains("AKIA")));
        // The structure fact is present, the secret is not.
        assert!(f.iter().any(|x| x.kind == FactKind::Token));
    }

    #[test]
    fn loot_keeps_the_secret_for_the_ladder() {
        let l = loot("leaked JWT: eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.abc123XYZ", "https://x.com");
        assert!(l.iter().any(|s| s.starts_with("token:") && s.contains("eyJ")));
        assert!(l.iter().all(|s| s.ends_with("@x.com")));
    }

    #[test]
    fn exchange_headers_are_measured_facts() {
        use crate::validation::Exchange;
        let ex = Exchange {
            url: "https://x.com/a".into(),
            status: 302,
            headers: [
                ("location".to_string(), "/admin".to_string()),
                ("server".to_string(), "nginx/1.24".to_string()),
            ]
            .into_iter()
            .collect(),
            ..Default::default()
        };
        let f = from_exchange(&ex, "https://x.com");
        assert!(f.iter().any(|x| x.kind == FactKind::Endpoint && x.confidence == 1.0));
        assert!(f.iter().any(|x| x.kind == FactKind::Technology && x.value.contains("nginx")));
    }

    #[test]
    fn cloud_and_container_are_detected() {
        let f = from_text("curl http://169.254.169.254/latest/meta-data && /var/run/docker.sock", "x");
        assert!(f.iter().any(|x| x.kind == FactKind::CloudResource));
        assert!(f.iter().any(|x| x.kind == FactKind::Container));
    }

    #[test]
    fn cve_references_are_picked_up() {
        let f = from_text("affected by cve-2021-44228", "x");
        assert!(f.iter().any(|x| x.kind == FactKind::Cve && x.value == "CVE-2021-44228"));
    }
}
