//! Fingerprint → CVE lookup.
//!
//! `svc_probe` + `nday_restore` already turn a service/version into CVEs via
//! `searchsploit`, nuclei templates and GitHub PoCs — but only when
//! `searchsploit` (and a fresh Exploit-DB mirror) is installed. This module
//! closes that dependency: it extracts `product/version` fingerprints from
//! headers/banners/nmap output and looks up known CVEs **directly**, using an
//! embedded high-signal index and (optionally) the NVD 2.0 API.
//!
//! It is advisory evidence: a hit says "this exact version has a known CVE",
//! which the agent must still verify with a PoC/nuclei before reporting.

use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::cmp::Ordering;
use std::collections::HashSet;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Fingerprint {
    pub product: String,
    pub version: String,
    pub source: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CveHit {
    pub id: String,
    pub product: String,
    pub version: String,
    pub severity: String,
    pub summary: String,
    pub source: String,
}

/// Extract `product/version` / `product version` fingerprints from raw text
/// (HTTP headers, nmap service lines, banners).
pub fn extract(text: &str) -> Vec<Fingerprint> {
    let re = regex::Regex::new(
        r"(?i)\b([A-Za-z][A-Za-z0-9._+-]{1,30})[/ ]v?(\d+\.\d+(?:\.\d+)?(?:p\d+)?)\b",
    )
    .expect("fingerprint regex");
    let skip = [
        "http", "https", "tcp", "udp", "port", "cve", "cvss", "version", "ssl", "tls",
        "ipv4", "ipv6", "iso", "utf",
    ];
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for line in text.lines() {
        for c in re.captures_iter(line) {
            let product = c[1].to_ascii_lowercase();
            if product.len() < 2 || skip.contains(&product.as_str()) {
                continue;
            }
            let version = c[2].to_string();
            if seen.insert(format!("{product}/{version}")) {
                out.push(Fingerprint {
                    product,
                    version,
                    source: line.trim().chars().take(200).collect(),
                });
            }
        }
    }
    out
}

fn parse_ver(s: &str) -> Vec<u64> {
    s.split(|c: char| !c.is_ascii_digit())
        .filter(|x| !x.is_empty())
        .map(|x| x.parse().unwrap_or(0))
        .collect()
}

fn cmp_ver(a: &[u64], b: &[u64]) -> Ordering {
    let n = a.len().max(b.len());
    for i in 0..n {
        match a.get(i).copied().unwrap_or(0).cmp(&b.get(i).copied().unwrap_or(0)) {
            Ordering::Equal => continue,
            other => return other,
        }
    }
    Ordering::Equal
}

/// Version against a comma-separated spec (`>=1.2`, `<2.0`, `=1.2.3`).
pub fn version_matches(version: &str, spec: &str) -> bool {
    let vv = parse_ver(version);
    for clause in spec.split(',') {
        let c = clause.trim();
        let (op, rest) = if let Some(r) = c.strip_prefix(">=") {
            (">=", r)
        } else if let Some(r) = c.strip_prefix("<=") {
            ("<=", r)
        } else if let Some(r) = c.strip_prefix('>') {
            (">", r)
        } else if let Some(r) = c.strip_prefix('<') {
            ("<", r)
        } else if let Some(r) = c.strip_prefix('=') {
            ("=", r)
        } else {
            ("=", c)
        };
        let rv = parse_ver(rest);
        let ok = match op {
            ">=" => cmp_ver(&vv, &rv) != Ordering::Less,
            "<=" => cmp_ver(&vv, &rv) != Ordering::Greater,
            ">" => cmp_ver(&vv, &rv) == Ordering::Greater,
            "<" => cmp_ver(&vv, &rv) == Ordering::Less,
            "=" => cmp_ver(&vv, &rv) == Ordering::Equal,
            _ => false,
        };
        if !ok {
            return false;
        }
    }
    true
}

fn product_matches(fp: &str, entry: &str) -> bool {
    let f = fp.to_ascii_lowercase();
    let alias = |p: &str| {
        if p.contains("httpd") || p == "apache" {
            "apache".to_string()
        } else if p.contains("openssh") || p == "ssh" {
            "openssh".to_string()
        } else if p.contains("log4j") {
            "log4j".to_string()
        } else if p.contains("spring") {
            "spring".to_string()
        } else if p.contains("confluence") {
            "confluence".to_string()
        } else if p.contains("exchange") {
            "exchange".to_string()
        } else if p.contains("citrix") || p.contains("netscaler") {
            "citrix".to_string()
        } else if p.contains("fortinet") || p.contains("fortios") {
            "fortinet".to_string()
        } else {
            p.to_string()
        }
    };
    let fa = alias(&f);
    let ea = alias(entry);
    fa == ea || f.contains(entry) || entry.contains(&f)
}

/// Embedded high-signal index: (CVE, product, version spec, severity, summary).
pub const OFFLINE_INDEX: &[(&str, &str, &str, &str, &str)] = &[
    ("CVE-2021-41773", "apache", "=2.4.49", "Critical", "Apache HTTP Server 2.4.49 path traversal / RCE (mod_cgi)."),
    ("CVE-2021-42013", "apache", "=2.4.50", "Critical", "Apache HTTP Server 2.4.50 path traversal (fix bypass)."),
    ("CVE-2021-44228", "log4j", "<=2.17.0", "Critical", "Log4Shell: JNDI RCE in Log4j2."),
    ("CVE-2024-6387", "openssh", "<=9.7p1", "High", "regreSSHion: unauthenticated RCE in OpenSSH."),
    ("CVE-2024-3094", "xz", "<=5.6.1", "Critical", "XZ Utils backdoor (5.6.0/5.6.1)."),
    ("CVE-2022-22965", "spring", "<=5.3.17", "Critical", "Spring4Shell RCE in Spring MVC."),
    ("CVE-2023-22527", "confluence", "<=8.5.3", "Critical", "Atlassian Confluence template injection RCE."),
    ("CVE-2021-26084", "confluence", "<=7.12.3", "Critical", "Confluence OGNL injection RCE."),
    ("CVE-2021-26855", "exchange", "<=15.2.792", "Critical", "Exchange ProxyLogon SSRF -> RCE."),
    ("CVE-2023-23397", "exchange", "<=15.2.1258", "Critical", "Outlook/Exchange privilege escalation."),
    ("CVE-2023-34362", "moveit", "<=2023.0.3", "Critical", "MOVEit Transfer SQLi -> RCE."),
    ("CVE-2024-23897", "jenkins", "<=2.441", "High", "Jenkins CLI arbitrary file read."),
    ("CVE-2024-4577", "php", "<=8.3.8", "Critical", "PHP-CGI argument injection RCE (Windows)."),
    ("CVE-2018-13379", "fortinet", "<=6.0.4", "Critical", "FortiOS SSL-VPN path traversal (credential leak)."),
    ("CVE-2023-3519", "citrix", "<=14.1", "Critical", "Citrix ADC/Gateway unauthenticated RCE."),
    ("CVE-2019-19781", "citrix", "<=13.0", "Critical", "Citrix ADC path traversal -> RCE."),
    ("CVE-2023-7028", "gitlab", "<=16.7.1", "Critical", "GitLab account takeover via password reset."),
];

pub fn lookup_offline(fps: &[Fingerprint]) -> Vec<CveHit> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for fp in fps {
        for (id, product, spec, severity, summary) in OFFLINE_INDEX {
            if product_matches(&fp.product, product) && version_matches(&fp.version, spec) {
                if seen.insert((*id).to_string()) {
                    out.push(CveHit {
                        id: (*id).to_string(),
                        product: fp.product.clone(),
                        version: fp.version.clone(),
                        severity: (*severity).to_string(),
                        summary: (*summary).to_string(),
                        source: "offline-index".into(),
                    });
                }
            }
        }
    }
    out
}

fn enc(s: &str) -> String {
    let mut out = String::new();
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => out.push(b as char),
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

/// Parse an NVD 2.0 response into hits (pure; unit-tested with a sample).
pub fn parse_nvd(v: &Value, fp: &Fingerprint) -> Vec<CveHit> {
    let mut out = Vec::new();
    let Some(arr) = v.get("vulnerabilities").and_then(|x| x.as_array()) else {
        return out;
    };
    for item in arr {
        let Some(cve) = item.get("cve") else { continue };
        let id = cve.get("id").and_then(|x| x.as_str()).unwrap_or("");
        if id.is_empty() {
            continue;
        }
        let summary = cve
            .get("descriptions")
            .and_then(|d| d.as_array())
            .and_then(|a| {
                a.iter()
                    .find(|x| x.get("lang").and_then(|l| l.as_str()) == Some("en"))
                    .or_else(|| a.first())
            })
            .and_then(|x| x.get("value"))
            .and_then(|x| x.as_str())
            .unwrap_or("")
            .to_string();
        let severity = cve
            .pointer("/metrics/cvssMetricV31/0/cvssData/baseSeverity")
            .and_then(|x| x.as_str())
            .or_else(|| cve.pointer("/metrics/cvssMetricV30/0/cvssData/baseSeverity").and_then(|x| x.as_str()))
            .or_else(|| cve.pointer("/metrics/cvssMetricV2/0/baseSeverity").and_then(|x| x.as_str()))
            .unwrap_or("unknown")
            .to_string();
        out.push(CveHit {
            id: id.to_string(),
            product: fp.product.clone(),
            version: fp.version.clone(),
            severity,
            summary,
            source: "nvd".into(),
        });
    }
    out
}

pub async fn lookup_online(fp: &Fingerprint, timeout_secs: u64) -> Result<Vec<CveHit>, String> {
    let q = format!("{} {}", fp.product, fp.version);
    let url = format!(
        "https://services.nvd.nist.gov/rest/json/cves/2.0?keywordSearch={}&resultsPerPage=10",
        enc(&q)
    );
    let client = reqwest::Client::new();
    let resp = client
        .get(&url)
        .header("accept", "application/json")
        .timeout(std::time::Duration::from_secs(timeout_secs.max(1)))
        .send()
        .await
        .map_err(|e| format!("NVD request failed: {e}"))?;
    if !resp.status().is_success() {
        return Err(format!("NVD returned {}", resp.status()));
    }
    let v: Value = resp.json().await.map_err(|e| format!("NVD body: {e}"))?;
    Ok(parse_nvd(&v, fp))
}

#[derive(Serialize, Deserialize)]
struct CacheEntry {
    ts: i64,
    hits: Vec<CveHit>,
}

fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

fn cache_path() -> std::path::PathBuf {
    std::env::current_dir()
        .unwrap_or_else(|_| std::path::PathBuf::from("."))
        .join(".neurosploit")
        .join("cve-cache.json")
}

fn cache_get(key: &str) -> Option<Vec<CveHit>> {
    let raw = std::fs::read_to_string(cache_path()).ok()?;
    let map: std::collections::BTreeMap<String, CacheEntry> = serde_json::from_str(&raw).ok()?;
    let e = map.get(key)?;
    // 7-day TTL
    if now_ms() - e.ts < 7 * 24 * 3600 * 1000 {
        Some(e.hits.clone())
    } else {
        None
    }
}

fn cache_put(key: &str, hits: &[CveHit]) {
    let path = cache_path();
    if let Some(dir) = path.parent() {
        let _ = std::fs::create_dir_all(dir);
    }
    let mut map: std::collections::BTreeMap<String, CacheEntry> = std::fs::read_to_string(&path)
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default();
    map.insert(
        key.to_string(),
        CacheEntry { ts: now_ms(), hits: hits.to_vec() },
    );
    if let Ok(body) = serde_json::to_vec_pretty(&map) {
        let _ = std::fs::write(&path, body);
    }
}

/// Online is the default; `NEUROSPLOIT_OFFLINE=1` (or `NEUROSPLOIT_CVE_ONLINE=0`)
/// keeps the lookup offline. The operator configures this once via env, not a
/// per-command flag.
pub fn online_enabled() -> bool {
    if matches!(
        std::env::var("NEUROSPLOIT_OFFLINE").ok().as_deref(),
        Some("1") | Some("true")
    ) {
        return false;
    }
    !matches!(
        std::env::var("NEUROSPLOIT_CVE_ONLINE").ok().as_deref(),
        Some("0") | Some("false")
    )
}

/// Automatic lookup: embedded index first, then NVD for fingerprints the index
/// did not cover (cached, capped, circuit-broken on network failure).
pub async fn lookup(fps: &[Fingerprint]) -> Vec<CveHit> {
    let mut out = lookup_offline(fps);
    if online_enabled() {
        let mut tried = 0;
        for fp in fps {
            if out.iter().any(|h| h.product == fp.product && h.version == fp.version) {
                continue; // already covered offline
            }
            let key = format!("{}/{}", fp.product, fp.version);
            if let Some(cached) = cache_get(&key) {
                out.extend(cached);
                continue;
            }
            if tried >= 2 {
                break;
            }
            tried += 1;
            match lookup_online(fp, 6).await {
                Ok(hits) => {
                    cache_put(&key, &hits);
                    out.extend(hits);
                }
                // Network down / rate-limited: stop hammering NVD for this call.
                Err(_) => break,
            }
        }
    }
    out.sort_by(|a, b| a.id.cmp(&b.id));
    out.dedup_by(|a, b| a.id == b.id);
    out
}

/// Enrich recon text with known CVEs found from its fingerprints. The harness
/// calls this automatically — it is not a separate command the operator runs.
/// Returns the prompt block and how many CVEs were found.
pub async fn enrich(text: &str) -> (String, usize) {
    let fps = extract(text);
    if fps.is_empty() {
        return (String::new(), 0);
    }
    let hits = lookup(&fps).await;
    if hits.is_empty() {
        return (String::new(), 0);
    }
    let rows: Vec<String> = hits
        .iter()
        .take(30)
        .map(|h| {
            format!(
                "- {} {}/{} [{}] — {}",
                h.id, h.product, h.version, h.severity, h.summary
            )
        })
        .collect();
    (
        format!(
            "\n\nKNOWN CVEs (automatic from fingerprints — verify with a nuclei template/PoC before exploiting):\n{}\n",
            rows.join("\n")
        ),
        hits.len(),
    )
}

pub fn doctrine() -> &'static str {
    "CVE LOOKUP is automatic: the harness fingerprints services and injects known CVEs into recon. Treat them as leads and verify each with a nuclei template or PoC before reporting; prefer targeted nuclei runs over blind scans."
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_headers_and_banners() {
        let text = "Server: nginx/1.18.0\nX-Powered-By: PHP/7.4.3\n22/tcp open ssh OpenSSH 8.2p1\n";
        let f = extract(text);
        assert!(f.iter().any(|x| x.product == "nginx" && x.version == "1.18.0"));
        assert!(f.iter().any(|x| x.product == "php" && x.version == "7.4.3"));
        assert!(f.iter().any(|x| x.product == "openssh" && x.version == "8.2p1"));
    }

    #[test]
    fn version_specs() {
        assert!(version_matches("2.4.49", "=2.4.49"));
        assert!(!version_matches("2.4.48", "=2.4.49"));
        assert!(version_matches("5.3.10", "<=5.3.17"));
        assert!(!version_matches("5.3.18", "<=5.3.17"));
        assert!(version_matches("9.7p1", "<=9.7p1"));
    }

    #[test]
    fn offline_hits_known_versions() {
        let fps = extract("Server: Apache/2.4.49\nX-Powered-By: PHP/8.1.0");
        let hits = lookup_offline(&fps);
        assert!(hits.iter().any(|h| h.id == "CVE-2021-41773"));
    }

    #[test]
    fn parses_nvd_sample() {
        let v = serde_json::json!({"vulnerabilities":[{"cve":{
            "id":"CVE-2024-0001",
            "descriptions":[{"lang":"en","value":"Example RCE."}],
            "metrics":{"cvssMetricV31":[{"cvssData":{"baseSeverity":"CRITICAL"}}]}
        }}]});
        let fp = Fingerprint { product: "x".into(), version: "1.0".into(), source: String::new() };
        let hits = parse_nvd(&v, &fp);
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].id, "CVE-2024-0001");
        assert_eq!(hits[0].severity, "CRITICAL");
    }
}
