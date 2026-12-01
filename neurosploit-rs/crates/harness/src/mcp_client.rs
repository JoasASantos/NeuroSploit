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
