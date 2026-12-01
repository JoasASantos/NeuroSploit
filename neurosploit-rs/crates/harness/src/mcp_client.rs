//! Minimal MCP stdio client (newline-delimited JSON-RPC 2.0).
//!
//! Just enough to drive *any* stdio MCP server generically: `initialize`,
//! `tools/list`, `tools/call`. Used by [`crate::c2_reuse`] to discover C2
//! sessions from Sliver/Havoc/Mythic/Adaptix (or any custom server) instead of
//! hard-coding each C2's API. HTTP-transport MCP servers are handled by
//! exporting their session list and using `c2x import`.

use serde_json::{json, Value};
use std::process::Stdio;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::process::{Child, ChildStdin, ChildStdout, Command};

pub const DEFAULT_PROTOCOL: &str = "2024-11-05";

pub struct McpStdio {
    child: Child,
    stdin: ChildStdin,
    out: BufReader<ChildStdout>,
    next_id: u64,
}

impl McpStdio {
    pub async fn spawn(
        command: &str,
        args: &[String],
        env: &[(String, String)],
    ) -> Result<Self, String> {
        if command.trim().is_empty() {
            return Err("MCP command is empty".into());
        }
        let mut cmd = Command::new(command);
        cmd.args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        for (k, v) in env {
            if !v.is_empty() {
                cmd.env(k, v);
            }
        }
        let mut child = cmd
            .spawn()
            .map_err(|e| format!("could not spawn MCP server `{command}`: {e}"))?;
        let stdin = child.stdin.take().ok_or("MCP server has no stdin")?;
        let stdout = child.stdout.take().ok_or("MCP server has no stdout")?;
        Ok(Self {
            child,
            stdin,
            out: BufReader::new(stdout),
            next_id: 1,
        })
    }

    async fn send(&mut self, msg: &Value) -> Result<(), String> {
        let mut line = serde_json::to_string(msg).map_err(|e| e.to_string())?;
        line.push('\n');
        self.stdin
            .write_all(line.as_bytes())
            .await
            .map_err(|e| format!("MCP write failed: {e}"))?;
        self.stdin
            .flush()
            .await
            .map_err(|e| format!("MCP flush failed: {e}"))
    }

    async fn request(&mut self, method: &str, params: Value, timeout: Duration) -> Result<Value, String> {
        let id = self.next_id;
        self.next_id += 1;
        self.send(&json!({ "jsonrpc": "2.0", "id": id, "method": method, "params": params }))
            .await?;
        let out = &mut self.out;
        let fut = async move {
            loop {
                let mut buf = String::new();
                let n = match out.read_line(&mut buf).await {
                    Ok(n) => n,
                    Err(e) => return Err(format!("MCP read failed: {e}")),
                };
                if n == 0 {
                    return Err::<Value, String>("MCP server closed its stdout".into());
                }
                let line = buf.trim();
                if line.is_empty() {
                    continue;
                }
                let v: Value = match serde_json::from_str(line) {
                    Ok(v) => v,
                    Err(_) => continue, // log/noise line
                };
                let rid = v
                    .get("id")
                    .and_then(|x| x.as_u64().or_else(|| x.as_i64().map(|n| n as u64)));
                if rid != Some(id) {
                    continue; // a notification or another request's response
                }
                if let Some(err) = v.get("error") {
                    return Err(format!("MCP error: {err}"));
                }
                return Ok(v.get("result").cloned().unwrap_or(Value::Null));
            }
        };
        match tokio::time::timeout(timeout, fut).await {
            Ok(r) => r,
            Err(_) => Err(format!("MCP `{method}` timed out")),
        }
    }

    pub async fn initialize(&mut self, timeout: Duration) -> Result<(), String> {
        let _ = self
            .request(
                "initialize",
                json!({
                    "protocolVersion": DEFAULT_PROTOCOL,
                    "capabilities": {},
                    "clientInfo": { "name": "neurosploit", "version": env!("CARGO_PKG_VERSION") }
                }),
                timeout,
            )
            .await?;
        self.send(&json!({ "jsonrpc": "2.0", "method": "notifications/initialized" }))
            .await?;
        Ok(())
    }

    pub async fn tools_list(&mut self, timeout: Duration) -> Result<Vec<Value>, String> {
        let r = self.request("tools/list", json!({}), timeout).await?;
        Ok(r.get("tools").and_then(|x| x.as_array()).cloned().unwrap_or_default())
    }

    pub async fn call_tool(&mut self, name: &str, args: Value, timeout: Duration) -> Result<Value, String> {
        self.request("tools/call", json!({ "name": name, "arguments": args }), timeout)
            .await
    }

    pub fn kill(&mut self) {
        let _ = self.child.start_kill();
    }
}

impl Drop for McpStdio {
    fn drop(&mut self) {
        let _ = self.child.start_kill();
    }
}

/// Expand `${NAME}` / `${NAME:-default}` in an MCP profile arg (the profiles use
/// this shell-style form for install paths). Empty env values fall back to the
/// default.
pub fn expand_vars(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = String::with_capacity(s.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'$' && i + 1 < bytes.len() && bytes[i + 1] == b'{' {
            if let Some(rel_end) = s[i + 2..].find('}') {
                let inner = &s[i + 2..i + 2 + rel_end];
                let (name, default) = match inner.split_once(":-") {
                    Some((n, d)) => (n, Some(d)),
                    None => (inner, None),
                };
                let val = std::env::var(name)
                    .ok()
                    .filter(|v| !v.is_empty())
                    .or_else(|| default.map(|d| d.to_string()))
                    .unwrap_or_default();
                out.push_str(&val);
                i = i + 2 + rel_end + 1;
                continue;
            }
        }
        out.push(bytes[i] as char);
        i += 1;
    }
    out
}

// ---------------------------------------------------------------------------
// HTTP transport (Streamable HTTP MCP): Cobalt Strike and any HTTP MCP server.
// ---------------------------------------------------------------------------

pub struct McpHttp {
    client: reqwest::Client,
    url: String,
    headers: Vec<(String, String)>,
    session_id: Option<String>,
    next_id: u64,
}

impl McpHttp {
    pub fn new(url: &str, headers: Vec<(String, String)>) -> Self {
        Self {
            client: reqwest::Client::new(),
            url: url.trim().to_string(),
            headers,
            session_id: None,
            next_id: 1,
        }
    }

    fn apply_headers(&self, req: reqwest::RequestBuilder) -> reqwest::RequestBuilder {
        let mut req = req;
        for (k, v) in &self.headers {
            req = req.header(k, v);
        }
        if let Some(sid) = &self.session_id {
            req = req.header("mcp-session-id", sid);
        }
        req
    }

    async fn rpc(&mut self, method: &str, params: Value, timeout: Duration) -> Result<Value, String> {
        let id = self.next_id;
        self.next_id += 1;
        let body = json!({ "jsonrpc": "2.0", "id": id, "method": method, "params": params });
        let req = self
            .client
            .post(&self.url)
            .header("accept", "application/json, text/event-stream")
            .header("content-type", "application/json")
            .timeout(timeout)
            .json(&body);
        let resp = self
            .apply_headers(req)
            .send()
            .await
            .map_err(|e| format!("MCP HTTP request failed: {e}"))?;
        if let Some(sid) = resp.headers().get("mcp-session-id").and_then(|v| v.to_str().ok()) {
            self.session_id = Some(sid.to_string());
        }
        let status = resp.status();
        let ctype = resp
            .headers()
            .get("content-type")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_ascii_lowercase();
        let text = resp.text().await.unwrap_or_default();
        if !status.is_success() {
            return Err(format!(
                "MCP HTTP {}: {}",
                status,
                text.chars().take(200).collect::<String>()
            ));
        }
        let v = if ctype.contains("text/event-stream") {
            parse_sse_json(&text, id)?
        } else {
            serde_json::from_str(&text).map_err(|e| format!("MCP HTTP unparseable body: {e}"))?
        };
        if let Some(err) = v.get("error") {
            return Err(format!("MCP error: {err}"));
        }
        Ok(v.get("result").cloned().unwrap_or(Value::Null))
    }

    pub async fn initialize(&mut self, timeout: Duration) -> Result<(), String> {
        self.rpc(
            "initialize",
            json!({
                "protocolVersion": DEFAULT_PROTOCOL,
                "capabilities": {},
                "clientInfo": { "name": "neurosploit", "version": env!("CARGO_PKG_VERSION") }
            }),
            timeout,
        )
        .await?;
        // Fire-and-forget initialized notification.
        let body = json!({ "jsonrpc": "2.0", "method": "notifications/initialized" });
        let req = self
            .client
            .post(&self.url)
            .header("content-type", "application/json")
            .timeout(timeout)
            .json(&body);
        let _ = self.apply_headers(req).send().await;
        Ok(())
    }

    pub async fn tools_list(&mut self, timeout: Duration) -> Result<Vec<Value>, String> {
        let r = self.rpc("tools/list", json!({}), timeout).await?;
        Ok(r.get("tools").and_then(|x| x.as_array()).cloned().unwrap_or_default())
    }

    pub async fn call_tool(&mut self, name: &str, args: Value, timeout: Duration) -> Result<Value, String> {
        self.rpc("tools/call", json!({ "name": name, "arguments": args }), timeout)
            .await
    }
}

fn parse_sse_json(text: &str, id: u64) -> Result<Value, String> {
    let mut fallback: Option<Value> = None;
    for line in text.lines() {
        let line = line.trim_start();
        let Some(payload) = line.strip_prefix("data:") else { continue };
        let payload = payload.trim();
        if payload.is_empty() || payload == "[DONE]" {
            continue;
        }
        if let Ok(v) = serde_json::from_str::<Value>(payload) {
            let rid = v.get("id").and_then(|x| x.as_u64());
            if rid == Some(id) {
                return Ok(v);
            }
            if fallback.is_none() && (v.get("result").is_some() || v.get("error").is_some()) {
                fallback = Some(v);
            }
        }
    }
    fallback.ok_or_else(|| "no JSON-RPC response in the SSE body".to_string())
}

/// Transport-agnostic MCP client so callers (C2 sync/task) work for both stdio
/// and HTTP servers without duplicating logic.
pub enum McpTransport {
    Stdio(McpStdio),
    Http(McpHttp),
}

impl McpTransport {
    pub async fn initialize(&mut self, timeout: Duration) -> Result<(), String> {
        match self {
            McpTransport::Stdio(c) => c.initialize(timeout).await,
            McpTransport::Http(c) => c.initialize(timeout).await,
        }
    }
    pub async fn tools_list(&mut self, timeout: Duration) -> Result<Vec<Value>, String> {
        match self {
            McpTransport::Stdio(c) => c.tools_list(timeout).await,
            McpTransport::Http(c) => c.tools_list(timeout).await,
        }
    }
    pub async fn call_tool(&mut self, name: &str, args: Value, timeout: Duration) -> Result<Value, String> {
        match self {
            McpTransport::Stdio(c) => c.call_tool(name, args, timeout).await,
            McpTransport::Http(c) => c.call_tool(name, args, timeout).await,
        }
    }
    pub fn kill(&mut self) {
        if let McpTransport::Stdio(c) = self {
            c.kill();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn expands_default_and_env() {
        std::env::set_var("NS_MCP_TEST_VAL", "/opt/x");
        assert_eq!(expand_vars("${NS_MCP_TEST_VAL}/bin"), "/opt/x/bin");
        assert_eq!(expand_vars("${NS_MCP_UNSET_VAR:-/opt/default}/db"), "/opt/default/db");
        assert_eq!(expand_vars("no-vars"), "no-vars");
        std::env::remove_var("NS_MCP_TEST_VAL");
    }
}
