use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};
use serde::{Deserialize, Serialize};

// ─── Traffic entry ──────────────────────────────────────────────────────────

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TrafficEntry {
    pub id: u64,
    pub timestamp: f64,
    pub agent: String,
    pub method: String,
    pub url: String,
    pub request_headers: HashMap<String, String>,
    pub request_body: String,
    pub status: u16,
    pub response_headers: HashMap<String, String>,
    pub response_body: String,
    pub duration_ms: u64,
    pub size_bytes: u64,
    pub tls: bool,
    pub finding_id: Option<String>,
    pub tags: Vec<String>,
}

impl TrafficEntry {
    pub fn is_error(&self) -> bool {
        self.status >= 400
    }

    pub fn is_redirect(&self) -> bool {
        (300..400).contains(&self.status)
    }

    pub fn is_blocked(&self) -> bool {
        self.status == 403 || self.status == 429
            || self.response_headers.values().any(|v| {
                let lower = v.to_lowercase();
                lower.contains("cloudflare") || lower.contains("akamai")
                    || lower.contains("imperva") || lower.contains("incapsula")
            })
    }

    pub fn content_type(&self) -> &str {
        self.response_headers.get("content-type")
            .or_else(|| self.response_headers.get("Content-Type"))
            .map(|s| s.as_str())
            .unwrap_or("")
    }
}

// ─── Traffic log ────────────────────────────────────────────────────────────

pub struct TrafficLog {
    entries: Vec<TrafficEntry>,
    next_id: u64,
    max_entries: usize,
    max_body_bytes: usize,
}

impl TrafficLog {
    pub fn new() -> Self {
        let max = std::env::var("NEUROSPLOIT_TRAFFIC_MAX")
            .ok().and_then(|v| v.parse().ok())
            .unwrap_or(10_000);
        let max_body = std::env::var("NEUROSPLOIT_TRAFFIC_BODY_MAX")
            .ok().and_then(|v| v.parse().ok())
            .unwrap_or(32_768);
        Self {
            entries: Vec::new(),
            next_id: 1,
            max_entries: max,
            max_body_bytes: max_body,
        }
    }

    pub fn record(
        &mut self,
        agent: &str,
        method: &str,
        url: &str,
        req_headers: HashMap<String, String>,
        req_body: &str,
        status: u16,
        resp_headers: HashMap<String, String>,
        resp_body: &str,
        duration_ms: u64,
    ) -> u64 {
        let id = self.next_id;
        self.next_id += 1;

        let truncated_req = if req_body.len() > self.max_body_bytes {
            format!("{}...[truncated {} bytes]", &req_body[..self.max_body_bytes], req_body.len())
        } else {
            req_body.to_string()
        };
        let truncated_resp = if resp_body.len() > self.max_body_bytes {
            format!("{}...[truncated {} bytes]", &resp_body[..self.max_body_bytes], resp_body.len())
        } else {
            resp_body.to_string()
        };

        let entry = TrafficEntry {
            id,
            timestamp: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs_f64(),
            agent: agent.to_string(),
            method: method.to_uppercase(),
            url: url.to_string(),
            request_headers: req_headers,
            request_body: truncated_req,
            status,
            response_headers: resp_headers,
            response_body: truncated_resp,
            duration_ms,
            size_bytes: resp_body.len() as u64,
            tls: url.starts_with("https"),
            finding_id: None,
            tags: Vec::new(),
        };

        if self.entries.len() >= self.max_entries {
            self.entries.remove(0);
        }
        self.entries.push(entry);
        id
    }

    pub fn tag_entry(&mut self, id: u64, tag: &str) {
        if let Some(e) = self.entries.iter_mut().find(|e| e.id == id) {
            e.tags.push(tag.to_string());
        }
    }

    pub fn link_finding(&mut self, id: u64, finding_id: &str) {
        if let Some(e) = self.entries.iter_mut().find(|e| e.id == id) {
            e.finding_id = Some(finding_id.to_string());
        }
    }

    pub fn entries(&self) -> &[TrafficEntry] {
        &self.entries
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn search(&self, query: &str) -> Vec<&TrafficEntry> {
        let q = query.to_lowercase();
        self.entries.iter().filter(|e| {
            e.url.to_lowercase().contains(&q)
                || e.request_body.to_lowercase().contains(&q)
                || e.response_body.to_lowercase().contains(&q)
                || e.agent.to_lowercase().contains(&q)
                || e.tags.iter().any(|t| t.to_lowercase().contains(&q))
        }).collect()
    }

    pub fn by_agent(&self, agent: &str) -> Vec<&TrafficEntry> {
        self.entries.iter().filter(|e| e.agent == agent).collect()
    }

    pub fn by_status(&self, status: u16) -> Vec<&TrafficEntry> {
        self.entries.iter().filter(|e| e.status == status).collect()
    }

    pub fn blocked_requests(&self) -> Vec<&TrafficEntry> {
        self.entries.iter().filter(|e| e.is_blocked()).collect()
    }

    pub fn with_findings(&self) -> Vec<&TrafficEntry> {
        self.entries.iter().filter(|e| e.finding_id.is_some()).collect()
    }

    pub fn stats(&self) -> TrafficStats {
        let total = self.entries.len();
        let errors = self.entries.iter().filter(|e| e.is_error()).count();
        let blocked = self.entries.iter().filter(|e| e.is_blocked()).count();
        let total_duration: u64 = self.entries.iter().map(|e| e.duration_ms).sum();
        let total_bytes: u64 = self.entries.iter().map(|e| e.size_bytes).sum();
        let avg_duration = if total > 0 { total_duration / total as u64 } else { 0 };

        TrafficStats { total, errors, blocked, waf_blocks: blocked, avg_duration_ms: avg_duration, total_bytes }
    }

    pub fn summary(&self) -> TrafficStats {
        self.stats()
    }

    pub fn persist(&self, path: &std::path::Path) -> std::io::Result<()> {
        let json = serde_json::to_string_pretty(&self.entries).unwrap_or_default();
        std::fs::write(path, json)
    }

    pub fn to_har(&self) -> String {
        export_har(self)
    }
}

impl Default for TrafficLog {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TrafficStats {
    pub total: usize,
    pub errors: usize,
    pub blocked: usize,
    pub waf_blocks: usize,
    pub avg_duration_ms: u64,
    pub total_bytes: u64,
}

// ─── Global traffic log ─────────────────────────────────────────────────────

pub fn enabled() -> bool {
    std::env::var("NEUROSPLOIT_TRAFFIC_RECORD")
        .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
        .unwrap_or(true)
}

static GLOBAL_STORE: std::sync::LazyLock<Mutex<TrafficLog>> =
    std::sync::LazyLock::new(|| Mutex::new(TrafficLog::new()));

pub fn store() -> std::sync::MutexGuard<'static, TrafficLog> {
    GLOBAL_STORE.lock().unwrap_or_else(|e| e.into_inner())
}

pub fn record_traffic(
    agent: &str,
    method: &str,
    url: &str,
    req_headers: HashMap<String, String>,
    req_body: &str,
    status: u16,
    resp_headers: HashMap<String, String>,
    resp_body: &str,
    duration_ms: u64,
) -> u64 {
    store().record(agent, method, url, req_headers, req_body, status, resp_headers, resp_body, duration_ms)
}

// ─── HAR export ─────────────────────────────────────────────────────────────

pub fn export_har(log: &TrafficLog) -> String {
    let entries: Vec<serde_json::Value> = log.entries().iter().map(|e| {
        let req_headers: Vec<serde_json::Value> = e.request_headers.iter()
            .map(|(k, v)| serde_json::json!({"name": k, "value": v}))
            .collect();
        let resp_headers: Vec<serde_json::Value> = e.response_headers.iter()
            .map(|(k, v)| serde_json::json!({"name": k, "value": v}))
            .collect();

        serde_json::json!({
            "startedDateTime": format_timestamp(e.timestamp),
            "time": e.duration_ms,
            "request": {
                "method": e.method,
                "url": e.url,
                "httpVersion": "HTTP/1.1",
                "headers": req_headers,
                "postData": {
                    "mimeType": e.request_headers.get("content-type").unwrap_or(&String::new()),
                    "text": e.request_body,
                },
                "headersSize": -1,
                "bodySize": e.request_body.len(),
            },
            "response": {
                "status": e.status,
                "statusText": status_text(e.status),
                "httpVersion": "HTTP/1.1",
                "headers": resp_headers,
                "content": {
                    "size": e.size_bytes,
                    "mimeType": e.content_type(),
                    "text": e.response_body,
                },
                "headersSize": -1,
                "bodySize": e.size_bytes,
            },
            "cache": {},
            "timings": {
                "send": 0,
                "wait": e.duration_ms,
                "receive": 0,
            },
            "comment": format!("agent={} tags={}", e.agent, e.tags.join(",")),
        })
    }).collect();

    let har = serde_json::json!({
        "log": {
            "version": "1.2",
            "creator": {
                "name": "NeuroSploit",
                "version": "5.0.0",
            },
            "entries": entries,
        }
    });

    serde_json::to_string_pretty(&har).unwrap_or_default()
}

fn format_timestamp(ts: f64) -> String {
    let secs = ts as u64;
    let _nanos = ((ts - secs as f64) * 1_000_000_000.0) as u32;
    if let Some(dt) = chrono_lite_format(secs) {
        dt
    } else {
        format!("{:.3}", ts)
    }
}

fn chrono_lite_format(epoch_secs: u64) -> Option<String> {
    let days_since_epoch = epoch_secs / 86400;
    let time_of_day = epoch_secs % 86400;
    let hours = time_of_day / 3600;
    let minutes = (time_of_day % 3600) / 60;
    let seconds = time_of_day % 60;

    let mut y: i64 = 1970;
    let mut remaining = days_since_epoch as i64;
    loop {
        let days_in_year = if is_leap(y) { 366 } else { 365 };
        if remaining < days_in_year { break; }
        remaining -= days_in_year;
        y += 1;
    }
    let month_days: [i64; 12] = if is_leap(y) {
        [31, 29, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31]
    } else {
        [31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31]
    };
    let mut m = 0;
    for md in &month_days {
        if remaining < *md { break; }
        remaining -= *md;
        m += 1;
    }
    let d = remaining + 1;

    Some(format!("{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z", y, m + 1, d, hours, minutes, seconds))
}

fn is_leap(y: i64) -> bool {
    (y % 4 == 0 && y % 100 != 0) || y % 400 == 0
}

fn status_text(code: u16) -> &'static str {
    match code {
        200 => "OK",
        201 => "Created",
        204 => "No Content",
        301 => "Moved Permanently",
        302 => "Found",
        304 => "Not Modified",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        429 => "Too Many Requests",
        500 => "Internal Server Error",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        _ => "",
    }
}

// ─── Save to disk ───────────────────────────────────────────────────────────

pub fn save_to_file(log: &TrafficLog, path: &str) -> std::io::Result<()> {
    let har = export_har(log);
    std::fs::write(path, har)
}

pub fn save_json(log: &TrafficLog, path: &str) -> std::io::Result<()> {
    let json = serde_json::to_string_pretty(log.entries()).unwrap_or_default();
    std::fs::write(path, json)
}


#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn record_and_search() {
        let mut log = TrafficLog::new();
        let id = log.record(
            "xss-agent", "GET", "https://example.com/search?q=<script>",
            HashMap::new(), "",
            200, HashMap::new(), "<html>reflected</html>", 150,
        );
        assert_eq!(log.len(), 1);
        assert_eq!(id, 1);

        let results = log.search("example.com");
        assert_eq!(results.len(), 1);

        let results = log.search("nonexistent");
        assert!(results.is_empty());
    }

    #[test]
    fn blocked_detection() {
        let mut log = TrafficLog::new();
        let mut headers = HashMap::new();
        headers.insert("server".to_string(), "cloudflare".to_string());
        log.record("test", "GET", "https://example.com/", HashMap::new(), "",
            403, headers, "Access Denied", 50);
        assert_eq!(log.blocked_requests().len(), 1);
    }

    #[test]
    fn har_export() {
        let mut log = TrafficLog::new();
        log.record("test", "POST", "https://example.com/api",
            HashMap::new(), "{\"user\":\"test\"}",
            200, HashMap::new(), "{\"ok\":true}", 100);
        let har = export_har(&log);
        assert!(har.contains("NeuroSploit"));
        assert!(har.contains("example.com/api"));
    }

    #[test]
    fn stats() {
        let mut log = TrafficLog::new();
        log.record("a", "GET", "https://example.com/1", HashMap::new(), "", 200, HashMap::new(), "ok", 100);
        log.record("a", "GET", "https://example.com/2", HashMap::new(), "", 403, HashMap::new(), "denied", 200);
        let stats = log.stats();
        assert_eq!(stats.total, 2);
        assert_eq!(stats.errors, 1);
        assert_eq!(stats.avg_duration_ms, 150);
    }

    #[test]
    fn timestamp_format() {
        let ts = 1733356800.0; // 2024-12-05T00:00:00Z approx
        let formatted = format_timestamp(ts);
        assert!(formatted.contains("2024"));
    }
}

#[cfg(test)]
mod send_tests {
    /// The run futures must stay `Send`, because both binaries hand them to
    /// `tokio::spawn`, which requires it.
    ///
    /// This is easy to break from inside the library and impossible to notice
    /// there: holding a `std::sync::MutexGuard` — `traffic_record::store()`
    /// returns one — across an `.await` makes the enclosing future non-Send,
    /// and `cargo check -p neurosploit-harness` still passes because nothing
    /// in the library spawns them. Only the binaries fail, which is how the
    /// release binary came to be three weeks older than the source.
    #[test]
    fn the_run_futures_are_send() {
        fn assert_send<T: Send>(_: &T) {}

        let cfg = crate::types::RunConfig::new("example.test");
        let lib = crate::agents::Library::default();
        let pool = crate::pool::ModelPool::new(Vec::new(), 1);
        let (tx, _rx) = tokio::sync::mpsc::channel::<String>(1);

        assert_send(&crate::pipeline::run(cfg.clone(), &lib, &pool, tx.clone()));
        assert_send(&crate::pipeline::run_whitebox(cfg.clone(), &lib, &pool, tx.clone()));
        assert_send(&crate::pipeline::run_greybox(cfg.clone(), &lib, &pool, tx.clone()));
        assert_send(&crate::pipeline::run_host(cfg.clone(), &lib, &pool, tx.clone()));
        assert_send(&crate::pipeline::run_container(cfg.clone(), &lib, &pool, tx.clone()));
        assert_send(&crate::pipeline::run_mobile(cfg, &lib, &pool, tx));
    }
}
