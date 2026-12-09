//! Deterministic, wire-first gates.
//!
//! The LLM vote is a second opinion, not the gate. Before a finding is reported
//! the harness re-issues a safe GET itself, keeps the real request/response as
//! evidence, and applies class-specific rules:
//!
//! - sourcemap: the `.map` must be served and parse as a source map;
//! - admin/exposed panel: a redirect, WAF page, SPA fallback or an admin shell
//!   without privileged data is not an unauthenticated admin;
//! - rate-limit/IDOR: without a burst / identity-pair receipt it is a lead;
//! - everything else: the CWE validator judges the measured exchange.
//!
//! Only POST/PUT/PATCH/DELETE findings are left alone (a replay could mutate
//! state); they stay leads unless the agent already supplied evidence.

use crate::pipeline::{default_scan_headers, default_user_agent, effective_scope};
use crate::types::Finding;
use crate::validation::{Evidence, Exchange, Verdict};
use std::collections::BTreeMap;
use std::time::{Duration, Instant};
use tokio::sync::mpsc::Sender;

const MAX_PROBES: usize = 40;
const MAX_BODY: usize = 256 * 1024;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Class {
    Sourcemap,
    Admin,
    RateLimit,
    Idor,
    Generic,
}

fn class_of(f: &Finding) -> Class {
    let t = f.title.to_ascii_lowercase();
    let a = f.agent.to_ascii_lowercase();
    let cwe = f.cwe.to_ascii_lowercase();
    if a.contains("sourcemap") || t.contains("sourcemap") || t.contains("source map") {
        return Class::Sourcemap;
    }
    if t.contains("rate limit")
        || t.contains("rate-limit")
        || t.contains("ratelimit")
        || a.contains("rate_limit")
    {
        return Class::RateLimit;
    }
    if t.contains("idor")
        || t.contains("bola")
        || t.contains("sequential")
        || t.contains("broken object")
        || a == "idor"
        || a == "bola"
    {
        return Class::Idor;
    }
    if f.endpoint.to_ascii_lowercase().contains("/admin")
        || f.endpoint.to_ascii_lowercase().contains("/administrator")
        || t.contains("admin panel")
        || t.contains("admin access")
        || t.contains("exposed admin")
        || ((cwe.contains("306") || cwe.contains("862") || cwe.contains("425")) && t.contains("admin"))
    {
        return Class::Admin;
    }
    Class::Generic
}

fn unsafe_method(f: &Finding) -> bool {
    let blob = format!("{} {} {}", f.title, f.payload, f.evidence).to_ascii_lowercase();
    ["post ", "put ", "patch ", "delete "].iter().any(|m| blob.contains(m))
}

fn absolute(cfg: &crate::types::RunConfig, endpoint: &str) -> Option<reqwest::Url> {
    let e = endpoint.trim();
    if e.starts_with("http://") || e.starts_with("https://") {
        return reqwest::Url::parse(e).ok();
    }
    // "GET /admin" or a bare path.
    let path = if e.starts_with('/') {
        e.split_whitespace().next()?
    } else {
        e.split_whitespace().nth(1)?
    };
    let base = reqwest::Url::parse(&cfg.target)
        .or_else(|_| reqwest::Url::parse(&format!("https://{}", crate::scope::host_of(&cfg.target))))
        .ok()?;
    base.join(path).ok()
}

/// The port a finding's own wording claims, when it names one.
///
/// `Missing HSTS on port 8443 — tls:no-hsts:host:8443` is a claim about a
/// different service from the one on 443. The gate probes the finding's
/// endpoint; if that endpoint is the bare host it lands on 443, measures *that*
/// service, and confirms — a confirmation of something it never looked at.
///
/// Parsing fails toward noticing a port rather than missing one: the cost of a
/// spurious match is a finding demoted to `needs-review`, which is still
/// reported, while the cost of a miss is a false confirmation in a report.
fn claim_port(title: &str) -> Option<u16> {
    // Byte-only, deliberately. An earlier draft sliced `t[i..]` with offsets
    // from a byte loop and panicked inside an em dash — the same defect that
    // once cost a worker's whole reply. Digits and "port" are ASCII, so there
    // is no reason to touch a char boundary at all.
    let t = title.to_ascii_lowercase();
    let b = t.as_bytes();
    let alnum = |c: Option<&u8>| c.map(|c| c.is_ascii_alphanumeric()).unwrap_or(false);
    let mut best: Option<u16> = None;
    let mut i = 0usize;
    while i < b.len() {
        // `port 8443`, `port: 8443`
        let mut start = None;
        if b[i..].starts_with(b"port") {
            let mut j = i + 4;
            if b.get(j) == Some(&b':') {
                j += 1;
            }
            while b.get(j) == Some(&b' ') {
                j += 1;
            }
            if alnum(b.get(j)) && b[j].is_ascii_digit() {
                start = Some(j);
            }
        }
        // `:8443` — the colon must follow something host-like.
        if start.is_none()
            && b[i] == b':'
            && i > 0
            && (b[i - 1].is_ascii_alphanumeric() || b[i - 1] == b'.')
            && b.get(i + 1).map(|c| c.is_ascii_digit()).unwrap_or(false)
        {
            start = Some(i + 1);
        }
        let Some(start) = start else {
            i += 1;
            continue;
        };
        let end = start + b[start..].iter().take_while(|c| c.is_ascii_digit()).count();
        // The digits must be the whole token. `sha:9a6662c` is a commit, not
        // port 9, and `build:1796842667` is a timestamp, not a port.
        let whole_token = !alnum(b.get(end));
        if whole_token && end - start <= 5 {
            if let Ok(p) = t[start..end].parse::<u16>() {
                if p > 0 {
                    best = Some(p);
                }
            }
        }
        i = end.max(i + 1);
    }
    best
}

fn same_origin_root(url: &reqwest::Url) -> Option<reqwest::Url> {
    let mut u = url.clone();
    u.set_path("/");
    u.set_query(None);
    u.set_fragment(None);
    Some(u)
}

fn sourcemap_url(f: &Finding, endpoint: &reqwest::Url) -> Option<reqwest::Url> {
    if endpoint.path().ends_with(".map") {
        return Some(endpoint.clone());
    }
    if endpoint.path().ends_with(".js") {
        let mut u = endpoint.clone();
        u.set_query(None);
        u.set_fragment(None);
        let path = format!("{}.map", u.path());
        u.set_path(&path);
        return Some(u);
    }
    // The agent may have quoted the map URL in its evidence/PoC.
    for src in [&f.payload, &f.evidence] {
        for tok in src.split_whitespace() {
            if tok.starts_with("http") && tok.contains(".map") {
                if let Ok(u) = reqwest::Url::parse(tok.trim_end_matches(['.', ')', '"', '\''])) {
                    return Some(u);
                }
            }
        }
    }
    None
}

fn client(cfg: &crate::types::RunConfig) -> reqwest::Client {
    reqwest::Client::builder()
        .danger_accept_invalid_certs(true)
        .timeout(Duration::from_secs(12))
        .redirect(reqwest::redirect::Policy::none())
        .default_headers(default_scan_headers())
        .user_agent(cfg.user_agent.clone().unwrap_or_else(default_user_agent))
        .build()
        .unwrap_or_default()
}

async fn get(client: &reqwest::Client, cfg: &crate::types::RunConfig, url: &reqwest::Url) -> Option<Exchange> {
    let start = Instant::now();
    let mut req = client.get(url.clone());
    let mut request_headers = BTreeMap::new();
    if let Some(auth) = cfg.auth.as_deref().filter(|s| !s.trim().is_empty()) {
        if let Some((k, v)) = auth.split_once(':') {
            let (k, v) = (k.trim(), v.trim());
            if !k.is_empty() {
                req = req.header(k, v);
                request_headers.insert(k.to_ascii_lowercase(), v.to_string());
            }
        }
    }
    let resp = req.send().await.ok()?;
    let status = resp.status().as_u16();
    let headers: BTreeMap<String, String> = resp
        .headers()
        .iter()
        .map(|(k, v)| (k.as_str().to_ascii_lowercase(), v.to_str().unwrap_or("").to_string()))
        .collect();
    let content_type = headers.get("content-type").cloned().unwrap_or_default();
    let body = resp.text().await.ok()?.chars().take(MAX_BODY).collect::<String>();
    Some(Exchange {
        method: "GET".into(),
        url: url.to_string(),
        status,
        body,
        content_type,
        elapsed_ms: start.elapsed().as_millis() as u64,
        headers,
        request_headers,
        provenance: "wire:harness".into(),
        ..Default::default()
    })
}

fn stored(cfg: &crate::types::RunConfig, url: &reqwest::Url) -> Option<Exchange> {
    let wd = cfg.workdir.as_deref()?;
    crate::traffic_store::latest_for_url(wd, url.as_str()).map(|e| e.to_validation())
}

fn summary(ex: &Exchange) -> String {
    format!(
        "GET {} -> HTTP {} ({} bytes, {})",
        ex.url,
        ex.status,
        ex.body.len(),
        if ex.content_type.is_empty() { "unknown" } else { &ex.content_type }
    )
}

fn apply(f: &mut Finding, v: Verdict, evidence: Evidence) {
    f.evidence_data = Some(evidence);
    f.validation_level = "deterministic".into();
    match v {
        Verdict::Confirmed(reason) => {
            f.validated = true;
            f.review_status = "confirmed".into();
            f.review_reason = reason;
        }
        Verdict::Rejected(reason) => {
            f.validated = false;
            f.review_status = "rejected".into();
            f.review_reason = reason;
        }
        Verdict::NeedsReview(reason) => {
            f.validated = false;
            f.review_status = "needs-review".into();
            f.review_reason = reason;
        }
    }
}

fn waf_blocked(ex: &Exchange) -> Option<String> {
    let v = crate::waf::classify_exchange(ex);
    if v.origin.supports_a_finding() {
        None
    } else {
        Some(format!("the response came from the {} ({}) — the application was not reached", v.origin.as_str(), v.reason))
    }
}

fn admin_has_data(ex: &Exchange) -> bool {
    let b = ex.body.to_ascii_lowercase();
    let ct = ex.content_type.to_ascii_lowercase();
    (ct.contains("json")
        && (b.contains("\"users\"") || b.contains("\"roles\"") || b.contains("\"admin\"") || b.contains("\"accounts\"")))
        || (b.contains("<form") && (b.contains("action=\"/admin") || b.contains("action='/admin")))
        || b.contains("user management")
        || b.contains("role management")
}

async fn gate_generic(
    client: &reqwest::Client,
    cfg: &crate::types::RunConfig,
    f: &mut Finding,
    tx: &Sender<String>,
) {
    let Some(url) = absolute(cfg, &f.endpoint) else { return };
    let attack = match stored(cfg, &url) {
        Some(ex) => { let _ = tx.send(format!("gate {} → using captured traffic", f.title)).await; ex }
        None => match get(client, cfg, &url).await { Some(ex) => ex, None => return },
    };
    let evidence = Evidence { attack: Some(attack.clone()), ..Default::default() };
    if let Some(reason) = waf_blocked(&attack) {
        let _ = tx.send(format!("gate {} → rejected ({reason})", f.title)).await;
        apply(f, Verdict::Rejected(reason), evidence);
        return;
    }
    f.evidence = summary(&attack);
    let v = crate::validation::judge(f, Some(&evidence));
    let label = match &v {
        Verdict::Confirmed(_) => "confirmed",
        Verdict::Rejected(_) => "rejected",
        Verdict::NeedsReview(_) => "needs-review",
    };
    let _ = tx.send(format!("gate {} → {label} ({})", f.title, summary(&attack))).await;
    apply(f, v, evidence);
}

async fn gate_admin(
    client: &reqwest::Client,
    cfg: &crate::types::RunConfig,
    f: &mut Finding,
    tx: &Sender<String>,
) {
    let Some(url) = absolute(cfg, &f.endpoint) else { return };
    let attack = match stored(cfg, &url) {
        Some(ex) => { let _ = tx.send("gate /admin → using captured traffic".to_string()).await; ex }
        None => match get(client, cfg, &url).await {
            Some(ex) => ex,
            None => {
                apply(f, Verdict::NeedsReview("admin claim could not be replayed".into()), Evidence::default());
                return;
            }
        },
    };
    let baseline = match same_origin_root(&url) {
        Some(root) => match stored(cfg, &root) { Some(ex) => Some(ex), None => get(client, cfg, &root).await },
        None => None,
    };
    let evidence = Evidence { baseline: baseline.clone(), attack: Some(attack.clone()), ..Default::default() };
    if let Some(reason) = waf_blocked(&attack) {
        let _ = tx.send(format!("gate /admin → rejected ({reason})")).await;
        apply(f, Verdict::Rejected(reason), evidence);
        return;
    }
    if attack.is_redirect() {
        apply(f, Verdict::Rejected(format!("admin path returns a {} redirect, not the panel", attack.status)), evidence);
        return;
    }
    if !attack.is_success() {
        apply(f, Verdict::Rejected(format!("admin path returned HTTP {}", attack.status)), evidence);
        return;
    }
    if let Some(b) = &baseline {
        if !attack.body.is_empty() && attack.body == b.body {
            apply(f, Verdict::Rejected("admin path serves the same SPA/fallback body as / — not a privileged panel".into()), evidence);
            return;
        }
    }
    if admin_has_data(&attack) {
        let _ = tx.send(format!("gate /admin → confirmed (admin data, HTTP {})", attack.status)).await;
        apply(f, Verdict::Confirmed(format!("admin content served unauthenticated ({})", summary(&attack))), evidence);
    } else {
        let _ = tx.send(format!("gate /admin → needs-review (shell only, HTTP {})", attack.status)).await;
        apply(
            f,
            Verdict::NeedsReview(
                "admin shell/landing served without privileged data — needs an identity pair or admin API data".into(),
            ),
            evidence,
        );
    }
}

async fn gate_sourcemap(
    client: &reqwest::Client,
    cfg: &crate::types::RunConfig,
    f: &mut Finding,
    tx: &Sender<String>,
) {
    let Some(endpoint) = absolute(cfg, &f.endpoint) else { return };
    let Some(map_url) = sourcemap_url(f, &endpoint) else {
        apply(f, Verdict::NeedsReview("no .map URL could be derived from the finding".into()), Evidence::default());
        return;
    };
    let attack = match stored(cfg, &map_url) {
        Some(ex) => { let _ = tx.send("gate sourcemap → using captured traffic".to_string()).await; ex }
        None => match get(client, cfg, &map_url).await { Some(ex) => ex, None => return },
    };
    let evidence = Evidence { attack: Some(attack.clone()), ..Default::default() };
    if let Some(reason) = waf_blocked(&attack) {
        apply(f, Verdict::Rejected(reason), evidence);
        return;
    }
    if !attack.is_success() {
        apply(f, Verdict::Rejected(format!("source map {} returned HTTP {} — not served", map_url, attack.status)), evidence);
        return;
    }
    let Ok(v) = serde_json::from_str::<serde_json::Value>(&attack.body) else {
        apply(f, Verdict::Rejected("the .map response is not JSON (HTML/SPA/404 body)".into()), evidence);
        return;
    };
    let has_map = v.get("mappings").and_then(|m| m.as_str()).map(|m| !m.is_empty()).unwrap_or(false)
        || v.get("sources").and_then(|s| s.as_array()).map(|a| !a.is_empty()).unwrap_or(false);
    if !has_map {
        apply(f, Verdict::Rejected("JSON served, but it has no source-map `sources`/`mappings`".into()), evidence);
        return;
    }
    let has_source = v
        .get("sourcesContent")
        .and_then(|s| s.as_array())
        .map(|a| a.iter().any(|x| x.as_str().map(|s| !s.trim().is_empty()).unwrap_or(false)))
        .unwrap_or(false);
    let _ = tx.send(format!(
        "gate sourcemap → confirmed ({} sources, sourcesContent={has_source})",
        v.get("sources").and_then(|s| s.as_array()).map(|a| a.len()).unwrap_or(0)
    ))
    .await;
    if !has_source {
        f.severity = "Low".into();
    }
    f.evidence = summary(&attack);
    apply(
        f,
        Verdict::Confirmed(if has_source {
            "source map served with embedded original source (sourcesContent)".into()
        } else {
            "source map served (paths/mappings only; no embedded source content)".into()
        }),
        evidence,
    );
}

/// Apply the gates in place; returns the same findings with deterministic
/// `validated`/`review_status` decisions. Only validated findings are reported.
pub async fn enforce(
    cfg: &crate::types::RunConfig,
    mut findings: Vec<Finding>,
    tx: &Sender<String>,
) -> Vec<Finding> {
    if cfg.offline {
        return findings;
    }
    // `--no-gates`: the operator waived measurement, not just opinion. Nothing
    // is re-probed, so nothing can be disproved on the wire — every candidate
    // reaches the report on the agent's word alone. Stamp that on each finding
    // rather than letting it pass as a measured one: a report that cannot be
    // told apart from a gated report is the whole risk of this switch.
    if cfg.skip_gates {
        let n = findings.len();
        for f in &mut findings {
            f.validation_level = "ungated".into();
            if f.review_reason.is_empty() {
                f.review_reason =
                    "deterministic gates skipped (--no-gates); claim not measured on the wire"
                        .into();
            }
        }
        let _ = tx
            .send(format!(
                "gates skipped (--no-gates): {n} finding(s) reported unmeasured"
            ))
            .await;
        return findings;
    }
    let scope = effective_scope(cfg);
    let client = client(cfg);
    let mut probes = 0usize;
    for f in &mut findings {
        let class = class_of(f);
        if class == Class::RateLimit || class == Class::Idor {
            if f.evidence_data.is_none() && !f.validated {
                f.validated = false;
                f.review_status = "needs-review".into();
                f.review_reason = if class == Class::RateLimit {
                    "gate: no burst/429 receipt — rate-limit claim unverified".into()
                } else {
                    "gate: no identity pair/matrix/oracle receipt — access-control claim unverified".into()
                };
                let _ = tx.send(format!("gate {} → needs-review (no deterministic receipt)", f.title)).await;
            }
            continue;
        }
        if class == Class::Generic && f.evidence_data.is_some() {
            continue;
        }
        if unsafe_method(f) {
            if f.evidence_data.is_none() {
                f.validated = false;
                f.review_status = "needs-review".into();
                f.review_reason = "gate: state-changing request was not replayed automatically".into();
            }
            continue;
        }
        let Some(url) = absolute(cfg, &f.endpoint) else { continue };
        if !matches!(scope.check(url.as_str(), crate::scope::Action::Probe), crate::scope::Decision::Allow) {
            f.validated = false;
            f.review_status = "rejected".into();
            // Marked deterministic so no `--validation` setting can report it:
            // scope is the engagement's authorization boundary, not an opinion
            // about whether the finding is interesting.
            f.validation_level = "deterministic".into();
            f.review_reason = "gate: endpoint is outside the authorized scope".into();
            continue;
        }
        // A probe of the wrong service is not a measurement of this claim.
        // Demote rather than reject: the finding may well be true, we simply
        // have no endpoint that would show it.
        if let Some(claimed) = claim_port(&f.title) {
            let probed = url.port_or_known_default().unwrap_or(0);
            if claimed != probed {
                f.validated = false;
                f.review_status = "needs-review".into();
                f.review_reason = format!(
                    "gate: the claim names port {claimed}, but the endpoint on record probes {probed} — not measured"
                );
                let _ = tx.send(format!(
                    "gate {} → needs-review (claims :{claimed}, endpoint is :{probed})",
                    f.title
                )).await;
                continue;
            }
        }
        if probes >= MAX_PROBES {
            break;
        }
        probes += 1;
        match class {
            Class::Sourcemap => gate_sourcemap(&client, cfg, f, tx).await,
            Class::Admin => gate_admin(&client, cfg, f, tx).await,
            _ => gate_generic(&client, cfg, f, tx).await,
        }
    }
    findings
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::RunConfig;

    fn cfg() -> RunConfig {
        RunConfig::new("https://app.example.com/")
    }

    #[test]
    fn sourcemap_url_is_derived_from_the_js_bundle() {
        let f = Finding { endpoint: "https://app.example.com/static/app.js?v=15".into(), ..Default::default() };
        let u = absolute(&cfg(), &f.endpoint).unwrap();
        let map = sourcemap_url(&f, &u).unwrap();
        assert_eq!(map.as_str(), "https://app.example.com/static/app.js.map");
    }

    #[test]
    fn relative_admin_path_uses_the_target_origin() {
        let u = absolute(&cfg(), "/admin").unwrap();
        assert_eq!(u.as_str(), "https://app.example.com/admin");
    }

    #[test]
    fn classifies_the_false_positive_families() {
        let admin = Finding { endpoint: "https://x/admin".into(), title: "Unauthenticated admin panel".into(), ..Default::default() };
        assert!(matches!(class_of(&admin), Class::Admin));
        let sm = Finding { endpoint: "https://x/a.js".into(), agent: "sourcemap_exposure".into(), ..Default::default() };
        assert!(matches!(class_of(&sm), Class::Sourcemap));
        let rate = Finding { title: "Missing Rate Limiting on /api/login".into(), ..Default::default() };
        assert!(matches!(class_of(&rate), Class::RateLimit));
    }
}

/// `--no-gates` waives measurement. These pin the two things that must stay
/// true when it does: nothing is dropped, and nothing passes as measured.
#[cfg(test)]
mod no_gates_tests {
    use super::*;
    use crate::types::RunConfig;

    fn cfg_skipping() -> RunConfig {
        let mut c = RunConfig::new("https://app.example.com/");
        c.skip_gates = true;
        c
    }

    /// A rate-limit claim with no burst receipt is exactly what the gate
    /// demotes to `needs-review`. With gates waived it must survive untouched
    /// — the operator asked for the agent's word, not for a quieter report.
    #[tokio::test]
    async fn a_claim_the_gate_would_demote_survives_unmeasured() {
        let (tx, _rx) = tokio::sync::mpsc::channel(64);
        let f = Finding {
            endpoint: "https://app.example.com/login".into(),
            title: "No rate limiting on login".into(),
            ..Default::default()
        };
        let out = enforce(&cfg_skipping(), vec![f], &tx).await;
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].review_status, "", "nothing was demoted");
        assert_eq!(out[0].validation_level, "ungated");
        assert!(out[0].review_reason.contains("--no-gates"));
    }

    /// The stamp is the whole safety of the switch: a reader must be able to
    /// tell an unmeasured finding from one a probe confirmed.
    #[tokio::test]
    async fn every_finding_is_stamped_ungated() {
        let (tx, _rx) = tokio::sync::mpsc::channel(64);
        let fs = vec![
            Finding { endpoint: "https://app.example.com/a".into(), ..Default::default() },
            Finding { endpoint: "https://app.example.com/b".into(), ..Default::default() },
        ];
        let out = enforce(&cfg_skipping(), fs, &tx).await;
        assert!(out.iter().all(|f| f.validation_level == "ungated"));
    }

    /// A reason the gate already wrote is the more specific one; waiving
    /// measurement must not overwrite it.
    #[tokio::test]
    async fn an_existing_review_reason_is_kept() {
        let (tx, _rx) = tokio::sync::mpsc::channel(64);
        let f = Finding {
            endpoint: "https://app.example.com/a".into(),
            review_reason: "agent: observed in the response body".into(),
            ..Default::default()
        };
        let out = enforce(&cfg_skipping(), vec![f], &tx).await;
        assert_eq!(out[0].review_reason, "agent: observed in the response body");
    }

    /// Default-off is the contract: nobody gets unmeasured findings by accident.
    #[test]
    fn gates_are_on_unless_asked_otherwise() {
        assert!(!RunConfig::new("https://app.example.com/").skip_gates);
    }
}

/// A gate may only confirm what it actually measured. These pin the port half
/// of that: the run that prompted it reported "Missing HSTS on port 8443" and
/// the gate was about to confirm it from a probe of 443.
#[cfg(test)]
mod claim_port_tests {
    use super::claim_port;

    #[test]
    fn reads_the_port_a_claim_names() {
        assert_eq!(claim_port("Missing HSTS on port 8443"), Some(8443));
        assert_eq!(claim_port("tls:no-hsts:www.example.com:8443"), Some(8443));
        assert_eq!(claim_port("Exposed Redis on 127.0.0.1:6379"), Some(6379));
        assert_eq!(claim_port("admin panel at https://x.test:8080/admin"), Some(8080));
    }

    /// Nothing to compare against: the gate probes the endpoint and judges
    /// normally. A claim with no port must not be demoted.
    #[test]
    fn a_claim_naming_no_port_yields_none() {
        assert_eq!(claim_port("Missing SPF record — `dns:no-spf:www.example.com`"), None);
        assert_eq!(claim_port("Reflected XSS in the search parameter"), None);
        assert_eq!(claim_port("Weak TLS key — RSA 256 bits"), None);
        assert_eq!(claim_port("CVE-2021-44228 in log4j"), None);
    }

    /// `:443` and `:80` are real claims too — they just happen to agree with
    /// the default, so the caller finds no mismatch and probes as usual.
    #[test]
    fn default_ports_are_still_read() {
        assert_eq!(claim_port("tls:no-hsts:host:443"), Some(443));
    }

    /// Every title the engine actually writes is full of em dashes and
    /// backticks. A byte-indexed parser that slices there panics inside the
    /// per-finding loop and takes the gate down with it — that defect has
    /// already shipped once. Run the real wordings through.
    #[test]
    fn real_finding_titles_do_not_panic() {
        let real = [
            "Weak TLS key — the certificate/public key served on www.example.com:443 and :8443 is RSA 256 bits (< 2048)",
            "Email spoofing — www.example.com publishes neither an SPF nor a DMARC record, so an attacker can send mail",
            "Missing SPF record — `dns:no-spf:www.example.com`; an attacker can send mail claiming to originate",
            "Missing DNSSEC — `dns:no-dnssec:www.example.com`; responses for the zone are unauthenticated",
            "Missing HSTS on port 8443 — `tls:no-hsts:www.example.com:8443`; without a Strict-Transport-Security header",
            "Internal address disclosed – 307 to http://127.0.0.1:8000/api/ — não é pivotável",
        ];
        for t in real {
            let _ = claim_port(t);
        }
        assert_eq!(claim_port(real[4]), Some(8443));
        assert_eq!(claim_port(real[5]), Some(8000));
    }

    /// A digit run too long to be a port is an id or a size, not a service.
    #[test]
    fn long_digit_runs_are_not_ports() {
        assert_eq!(claim_port("build:1796842667"), None);
        assert_eq!(claim_port("sha:9a6662cfd1b"), None);
    }
}
