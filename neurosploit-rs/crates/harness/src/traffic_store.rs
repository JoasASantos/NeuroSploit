//! Durable traffic store (v1): normalized request/response records captured by
//! the real browser (and HAR imports), with search, replay and HAR export.
//!
//! Storage is an append-only JSONL at `<run>/traffic/exchanges.jsonl`; the
//! record shape is deliberately flat so the web Traffic tab and the gates can
//! consume it without a database. HTTPS bodies come from the browser/CDP capture
//! (or an external CA proxy — Burp/mitmproxy — chained through `--intercept`).

use crate::validation::{Evidence, Exchange};
use base64::Engine;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const MAX_BODY: usize = 256 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct StoredExchange {
    pub id: String,
    pub at: u64,
    pub source: String,
    pub method: String,
    pub url: String,
    pub status: u16,
    pub content_type: String,
    pub req_bytes: usize,
    pub resp_bytes: usize,
    pub req_headers: BTreeMap<String, String>,
    pub req_body: String,
    pub resp_headers: BTreeMap<String, String>,
    pub resp_body: String,
}

fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

fn store_file(workdir: &str) -> PathBuf {
    Path::new(workdir).join("traffic").join("exchanges.jsonl")
}

fn digest_id(e: &StoredExchange) -> String {
    let mut h = Sha256::new();
    h.update(e.at.to_le_bytes());
    h.update(e.method.as_bytes());
    h.update(b"\0");
    h.update(e.url.as_bytes());
    h.update(b"\0");
    h.update(e.status.to_le_bytes());
    h.update(b"\0");
    h.update(e.req_body.as_bytes());
    h.update(b"\0");
    h.update(e.resp_body.as_bytes());
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(h.finalize())
}

fn header_map(v: Option<&serde_json::Value>) -> BTreeMap<String, String> {
    let mut m = BTreeMap::new();
    if let Some(o) = v.and_then(|v| v.as_object()) {
        for (k, v) in o {
            let val = v.as_str().map(str::to_string).unwrap_or_else(|| v.to_string());
            m.insert(k.to_ascii_lowercase(), val);
        }
    }
    m
}

fn clip(s: String) -> String {
    if s.len() > MAX_BODY { s.chars().take(MAX_BODY).collect() } else { s }
}

/// Load every stored exchange (bounded by the file; malformed lines skipped).
pub fn load(workdir: &str) -> Vec<StoredExchange> {
    let Ok(raw) = std::fs::read_to_string(store_file(workdir)) else { return Vec::new() };
    raw.lines().filter_map(|l| serde_json::from_str(l).ok()).collect()
}

/// Append new exchanges, de-duplicated by id. Returns the number added.
pub fn append_many(workdir: &str, items: &[StoredExchange]) -> usize {
    if items.is_empty() { return 0; }
    let path = store_file(workdir);
    if let Some(dir) = path.parent() {
        let _ = std::fs::create_dir_all(dir);
    }
    let existing: std::collections::HashSet<String> = load(workdir).into_iter().map(|e| e.id).collect();
    use std::io::Write;
    let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(&path) else { return 0 };
    let mut added = 0;
    for e in items {
        if e.id.is_empty() || existing.contains(&e.id) { continue; }
        if let Ok(line) = serde_json::to_string(e) {
            if writeln!(f, "{line}").is_ok() { added += 1; }
        }
    }
    added
}

/// Ingest the browser-capture payload's `records` array.
pub fn ingest_capture(workdir: &str, cap: &serde_json::Value) -> usize {
    let mut out = Vec::new();
    for r in cap.get("records").and_then(|r| r.as_array()).into_iter().flatten() {
        let method = r.get("method").and_then(|v| v.as_str()).unwrap_or("GET").to_uppercase();
        let url = r.get("url").and_then(|v| v.as_str()).unwrap_or("").to_string();
        if url.is_empty() { continue; }
        let req_body = clip(r.get("reqBody").and_then(|v| v.as_str()).unwrap_or("").to_string());
        let resp_body = clip(r.get("respBody").and_then(|v| v.as_str()).unwrap_or("").to_string());
        let mut e = StoredExchange {
            at: r.get("at").and_then(|v| v.as_u64()).unwrap_or_else(now),
            source: "browser".into(),
            method,
            url,
            status: r.get("status").and_then(|v| v.as_u64()).unwrap_or(0) as u16,
            content_type: r.get("contentType").and_then(|v| v.as_str()).unwrap_or("").to_string(),
            req_bytes: req_body.len(),
            resp_bytes: resp_body.len(),
            req_headers: header_map(r.get("reqHeaders")),
            req_body,
            resp_headers: header_map(r.get("respHeaders")),
            resp_body,
            ..Default::default()
        };
        e.id = digest_id(&e);
        out.push(e);
    }
    append_many(workdir, &out)
}

fn url_parts(u: &str) -> Option<(String, String)> {
    let url = reqwest::Url::parse(u).ok()?;
    Some((url.host_str()?.to_ascii_lowercase(), url.path().to_string()))
}

/// Latest exchange for an exact URL (prefers a 2xx capture).
pub fn latest_for_url(workdir: &str, url: &str) -> Option<StoredExchange> {
    let (host, path) = url_parts(url)?;
    let mut best: Option<StoredExchange> = None;
    let mut best_ok = false;
    for e in load(workdir) {
        let Some((h, p)) = url_parts(&e.url) else { continue };
        if h != host || p != path { continue; }
        let ok = (200..300).contains(&e.status);
        if best.is_none() || (ok && !best_ok) || (ok == best_ok && e.at >= best.as_ref().map(|b| b.at).unwrap_or(0)) {
            best_ok = ok;
            best = Some(e);
        }
    }
    best
}

pub fn get(workdir: &str, id: &str) -> Option<StoredExchange> {
    load(workdir).into_iter().find(|e| e.id == id)
}

pub fn search(workdir: &str, host: Option<&str>, method: Option<&str>, needle: Option<&str>, limit: usize) -> Vec<StoredExchange> {
    let host = host.map(|h| h.trim().to_ascii_lowercase()).filter(|h| !h.is_empty());
    let method = method.map(|m| m.trim().to_ascii_uppercase()).filter(|m| !m.is_empty());
    let needle = needle.map(|n| n.trim().to_ascii_lowercase()).filter(|n| !n.is_empty());
    let mut rows: Vec<StoredExchange> = load(workdir)
        .into_iter()
        .filter(|e| {
            if let Some(h) = &host {
                if url_parts(&e.url).map(|(uh, _)| !uh.contains(h.as_str())).unwrap_or(true) { return false; }
            }
            if let Some(m) = &method {
                if !e.method.eq_ignore_ascii_case(m) { return false; }
            }
            if let Some(n) = &needle {
                let blob = format!("{} {} {} {} {} {}", e.method, e.url, e.status, e.content_type, e.req_body, e.resp_body).to_ascii_lowercase();
                if !blob.contains(n) { return false; }
            }
            true
        })
        .collect();
    rows.sort_by_key(|e| std::cmp::Reverse(e.at));
    rows.truncate(limit.max(1).min(500));
    rows
}

impl StoredExchange {
    pub fn to_validation(&self) -> Exchange {
        Exchange {
            method: self.method.clone(),
            url: self.url.clone(),
            status: self.status,
            body: self.resp_body.clone(),
            content_type: self.content_type.clone(),
            elapsed_ms: 0,
            headers: self.resp_headers.clone(),
            request_headers: self.req_headers.clone(),
            provenance: "wire:recorded".into(),
            ..Default::default()
        }
    }

    pub fn evidence(&self) -> Evidence {
        Evidence { attack: Some(self.to_validation()), ..Default::default() }
    }
}

/// Replay one captured exchange (GET/HEAD by default; `allow_write` for the rest).
pub async fn replay(workdir: &str, id: &str, allow_write: bool) -> Result<StoredExchange, String> {
    let e = get(workdir, id).ok_or_else(|| format!("no exchange {id}"))?;
    let method_ok = e.method.eq_ignore_ascii_case("GET") || e.method.eq_ignore_ascii_case("HEAD");
    if !method_ok && !allow_write {
        return Err(format!("refusing to replay {} without --allow-write (state change)", e.method));
    }
    let method = reqwest::Method::from_bytes(e.method.as_bytes()).map_err(|_| "invalid method".to_string())?;
    let client = reqwest::Client::builder()
        .danger_accept_invalid_certs(true)
        .timeout(Duration::from_secs(20))
        .build()
        .map_err(|e| e.to_string())?;
    let mut req = client.request(method, &e.url);
    for (k, v) in &e.req_headers {
        if ["host", "content-length", "connection", "transfer-encoding", "accept-encoding"].contains(&k.as_str()) {
            continue;
        }
        req = req.header(k.as_str(), v.as_str());
    }
    if !e.req_body.is_empty() {
        req = req.body(e.req_body.clone());
    }
    let resp = req.send().await.map_err(|e| e.to_string())?;
    let status = resp.status().as_u16();
    let content_type = resp.headers().get(reqwest::header::CONTENT_TYPE).and_then(|v| v.to_str().ok()).unwrap_or("").to_string();
    let headers: BTreeMap<String, String> = resp.headers().iter().map(|(k, v)| (k.as_str().to_string(), v.to_str().unwrap_or("").to_string())).collect();
    let body = clip(resp.text().await.map_err(|e| e.to_string())?);
    let mut out = StoredExchange {
        at: now(),
        source: "replay".into(),
        method: e.method.clone(),
        url: e.url.clone(),
        status,
        content_type,
        req_bytes: e.req_body.len(),
        resp_bytes: body.len(),
        req_headers: e.req_headers.clone(),
        req_body: e.req_body.clone(),
        resp_headers: headers,
        resp_body: body,
        ..Default::default()
    };
    out.id = digest_id(&out);
    append_many(workdir, &[out.clone()]);
    Ok(out)
}

// ---- HAR 1.2 -------------------------------------------------------------

fn har_headers(v: Option<&serde_json::Value>) -> BTreeMap<String, String> {
    let mut m = BTreeMap::new();
    for h in v.and_then(|x| x.as_array()).into_iter().flatten() {
        let k = h.get("name").and_then(|x| x.as_str()).unwrap_or("");
        let v = h.get("value").and_then(|x| x.as_str()).unwrap_or("");
        if !k.is_empty() { m.insert(k.to_ascii_lowercase(), v.to_string()); }
    }
    m
}

fn headers_to_har(m: &BTreeMap<String, String>) -> serde_json::Value {
    serde_json::Value::Array(m.iter().map(|(k, v)| serde_json::json!({ "name": k, "value": v })).collect())
}

pub fn ingest_har(workdir: &str, har: &serde_json::Value) -> usize {
    let mut out = Vec::new();
    for ent in har.get("log").and_then(|l| l.get("entries")).and_then(|e| e.as_array()).into_iter().flatten() {
        let req = ent.get("request").cloned().unwrap_or_default();
        let resp = ent.get("response").cloned().unwrap_or_default();
        let url = req.get("url").and_then(|v| v.as_str()).unwrap_or("").to_string();
        if url.is_empty() { continue; }
        let req_body = req.get("postData").and_then(|p| p.get("text")).and_then(|v| v.as_str()).unwrap_or("").to_string();
        let content = resp.get("content").cloned().unwrap_or_default();
        let mut resp_body = content.get("text").and_then(|v| v.as_str()).unwrap_or("").to_string();
        if content.get("encoding").and_then(|v| v.as_str()) == Some("base64") {
            if let Ok(b) = base64::engine::general_purpose::STANDARD.decode(resp_body.as_bytes()) {
                resp_body = String::from_utf8_lossy(&b).to_string();
            }
        }
        let resp_body = clip(resp_body);
        let req_body = clip(req_body);
        let mut e = StoredExchange {
            at: ent.get("startedDateTime").and_then(|v| v.as_str()).and_then(parse_iso8601).unwrap_or_else(now),
            source: "har".into(),
            method: req.get("method").and_then(|v| v.as_str()).unwrap_or("GET").to_uppercase(),
            url,
            status: resp.get("status").and_then(|v| v.as_u64()).unwrap_or(0) as u16,
            content_type: content.get("mimeType").and_then(|v| v.as_str()).unwrap_or("").to_string(),
            req_bytes: req_body.len(),
            resp_bytes: resp_body.len(),
            req_headers: har_headers(req.get("headers")),
            req_body,
            resp_headers: har_headers(resp.get("headers")),
            resp_body,
            ..Default::default()
        };
        e.id = digest_id(&e);
        out.push(e);
    }
    append_many(workdir, &out)
}

pub fn export_har(workdir: &str) -> serde_json::Value {
    let entries: Vec<serde_json::Value> = load(workdir).into_iter().map(|e| {
        serde_json::json!({
            "startedDateTime": iso8601(e.at),
            "time": 0,
            "request": {
                "method": e.method,
                "url": e.url,
                "httpVersion": "HTTP/1.1",
                "headers": headers_to_har(&e.req_headers),
                "queryString": [],
                "cookies": [],
                "headersSize": -1,
                "bodySize": e.req_bytes,
                "postData": if e.req_body.is_empty() { serde_json::Value::Null } else { serde_json::json!({ "mimeType": e.content_type, "text": e.req_body }) }
            },
            "response": {
                "status": e.status,
                "statusText": "",
                "httpVersion": "HTTP/1.1",
                "headers": headers_to_har(&e.resp_headers),
                "cookies": [],
                "content": { "size": e.resp_bytes, "mimeType": e.content_type, "text": e.resp_body },
                "redirectURL": "",
                "headersSize": -1,
                "bodySize": e.resp_bytes
            },
            "cache": {},
            "timings": { "send": 0, "wait": 0, "receive": 0 },
            "_neurosploitSource": e.source,
            "_neurosploitId": e.id
        })
    }).collect();
    serde_json::json!({
        "log": {
            "version": "1.2",
            "creator": { "name": "NeuroSploit", "version": env!("CARGO_PKG_VERSION") },
            "entries": entries
        }
    })
}

fn iso8601(ts: u64) -> String {
    let days = (ts / 86400) as i64;
    let secs = ts % 86400;
    let (y, m, d) = civil_from_days(days);
    format!("{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z", secs / 3600, (secs % 3600) / 60, secs % 60)
}

fn parse_iso8601(s: &str) -> Option<u64> {
    let b = s.as_bytes();
    if b.len() < 19 { return None; }
    let y: i64 = s.get(0..4)?.parse().ok()?;
    let m: u32 = s.get(5..7)?.parse().ok()?;
    let d: u32 = s.get(8..10)?.parse().ok()?;
    let hh: u64 = s.get(11..13)?.parse().ok()?;
    let mm: u64 = s.get(14..16)?.parse().ok()?;
    let ss: u64 = s.get(17..19)?.parse().ok()?;
    Some((days_from_civil(y, m, d) * 86400 + hh as i64 * 3600 + mm as i64 * 60 + ss as i64) as u64)
}

fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719468;
    let era = (if z >= 0 { z } else { z - 146096 }) / 146097;
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    ((if m <= 2 { y + 1 } else { y }), m as u32, d as u32)
}

fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = (if y >= 0 { y } else { y - 399 }) / 400;
    let yoe = y - era * 400;
    let mp = (if m > 2 { m - 3 } else { m + 9 }) as i64;
    let doy = (153 * mp + 2) / 5 + d as i64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146097 + doe - 719468
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp() -> String {
        use std::sync::atomic::{AtomicUsize, Ordering};
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let n = NEXT.fetch_add(1, Ordering::Relaxed);
        let d = std::env::temp_dir().join(format!("ns-traffic-{}-{}", std::process::id(), n));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d.display().to_string()
    }

    #[test]
    fn ingests_browser_records_and_finds_the_endpoint() {
        let wd = tmp();
        let cap = serde_json::json!({ "records": [{
            "at": 100, "method": "GET", "url": "https://x/api/products", "status": 200,
            "contentType": "application/json", "reqHeaders": {"accept":"*/*"}, "reqBody": "",
            "respHeaders": {"content-type":"application/json"}, "respBody": "{\"ok\":true}"
        }]});
        assert_eq!(ingest_capture(&wd, &cap), 1);
        assert_eq!(ingest_capture(&wd, &cap), 0, "idempotent");
        let e = latest_for_url(&wd, "https://x/api/products").unwrap();
        assert_eq!(e.status, 200);
        assert!(e.to_validation().body.contains("ok"));
        assert_eq!(search(&wd, Some("x"), Some("GET"), Some("products"), 10).len(), 1);
        let _ = std::fs::remove_dir_all(&wd);
    }

    #[test]
    fn har_roundtrip() {
        let wd = tmp();
        let har = serde_json::json!({ "log": { "version": "1.2", "entries": [{
            "startedDateTime": "2026-01-02T03:04:05Z",
            "request": { "method": "GET", "url": "https://x/a", "headers": [{"name":"accept","value":"*/*"}] },
            "response": { "status": 200, "headers": [{"name":"content-type","value":"text/plain"}], "content": { "mimeType":"text/plain", "text":"hi" } }
        }]}});
        assert_eq!(ingest_har(&wd, &har), 1);
        let out = export_har(&wd);
        assert_eq!(out["log"]["version"], "1.2");
        assert_eq!(out["log"]["entries"][0]["request"]["url"], "https://x/a");
        assert_eq!(out["log"]["entries"][0]["response"]["content"]["text"], "hi");
        let _ = std::fs::remove_dir_all(&wd);
    }

    #[test]
    fn capture_records_are_owner_wire() {
        let wd = tmp();
        let cap = serde_json::json!({ "records": [{
            "at": 1700000000, "method": "GET", "url": "http://app/api/users", "status": 200,
            "contentType": "application/json", "reqHeaders": {"cookie": "sid=1"},
            "respHeaders": {"content-type": "application/json"}, "respBody": "{\"id\":1}"
        }] });
        assert_eq!(ingest_capture(&wd, &cap), 1);
        let ex = latest_for_url(&wd, "http://app/api/users").expect("captured exchange");
        assert_eq!(ex.source, "browser");
        assert!(ex.req_headers.contains_key("cookie"));
        assert!(ex.resp_body.contains("\"id\""));
        let _ = std::fs::remove_dir_all(&wd);
    }
}
