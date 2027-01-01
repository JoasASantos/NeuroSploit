use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use serde_json::{json, Value};

use super::store::{domain_matches_allowlist, write_executable, write_private, PhishStore};
use super::templates;
use super::types::{push_event, Campaign, Capture, PhishState, Phishlet};
use super::{clip, new_id, now_ms, CAPTURE_CAP};

/// Single implementation of phishlet generation, Evilginx lifecycle and capture
/// ingestion. Disabled by default; every mutation re-checks the stored policy.
pub struct PhishManager {
    pub(crate) dir: PathBuf,
    pub(crate) store: PhishStore,
}

impl PhishManager {
    pub async fn open(dir: PathBuf) -> std::io::Result<Arc<Self>> {
        let store = PhishStore::open(&dir)?;
        Ok(Arc::new(Self { dir, store }))
    }

    // -- status / policy ----------------------------------------------------

    pub async fn status(&self) -> Value {
        let s = self.store.snapshot().await;
        let evil = self.evilginx_status().await;
        let events = clamp_tail(&s.events, 50);
        let captures = clamp_tail(&s.captures, 100);
        let active = s.campaigns.iter().filter(|c| c.status == "active").count();
        json!({
            "policy": s.policy,
            "evilginx": evil,
            "phishlets": s.phishlets,
            "campaigns": s.campaigns,
            "captures": captures.iter().map(|c| c.safe()).collect::<Vec<_>>(),
            "events": events,
            "counts": {
                "phishlets": s.phishlets.len(),
                "campaigns": s.campaigns.len(),
                "campaigns_active": active,
                "captures": s.captures.len(),
            },
            "templates": templates::templates(),
        })
    }

    pub async fn enable(
        &self,
        authorization: &str,
        domains: Vec<String>,
        phishing_domains: Vec<String>,
        allow_public: bool,
        allow_capture: bool,
        server_ip: String,
    ) -> Result<Value, String> {
        if authorization.trim().is_empty() {
            return Err(
                "phishing requires an authorization reference: neurosploit phish enable --authorization \"SOW/ticket/URL\""
                    .into(),
            );
        }
        let policy = self
            .store
            .mutate(|s| {
                s.policy.enabled = true;
                s.policy.authorized_by = authorization.trim().to_string();
                if !domains.is_empty() {
                    s.policy.allowed_domains = domains;
                }
                if !phishing_domains.is_empty() {
                    s.policy.phishing_domains = phishing_domains;
                }
                s.policy.allow_public = allow_public;
                s.policy.allow_capture = allow_capture;
                if !server_ip.trim().is_empty() {
                    s.policy.server_ip = server_ip.trim().to_string();
                }
                push_event(
                    s,
                    "info",
                    "policy.enable",
                    format!("phishing enabled by {}", authorization.trim()),
                    json!({ "allow_capture": allow_capture, "allow_public": allow_public }),
                );
                s.policy.clone()
            })
            .await;
        self.store
            .audit("policy.enable", json!({"authorized_by": authorization}));
        Ok(json!({ "ok": true, "policy": policy }))
    }

    /// Enable for a `run` without resetting an existing policy's allow-lists or
    /// opt-ins. Used by `neurosploit run --phish`.
    pub async fn ensure_enabled(
        &self,
        authorization: &str,
        allow_capture: bool,
    ) -> Result<Value, String> {
        if authorization.trim().is_empty() {
            return Err(
                "--phish requires an authorization reference: --phish-authorization \"SOW/ticket/URL\""
                    .into(),
            );
        }
        let policy = self
            .store
            .mutate(|s| {
                if !s.policy.enabled {
                    s.policy.enabled = true;
                    s.policy.authorized_by = authorization.trim().to_string();
                }
                if allow_capture {
                    s.policy.allow_capture = true;
                }
                push_event(
                    s,
                    "info",
                    "policy.bootstrap",
                    format!("phishing active for run ({})", authorization.trim()),
                    json!({ "allow_capture": s.policy.allow_capture }),
                );
                s.policy.clone()
            })
            .await;
        self.store
            .audit("policy.bootstrap", json!({ "authorized_by": authorization }));
        Ok(json!({ "ok": true, "policy": policy }))
    }

    pub async fn disable(&self) -> Value {
        let _ = self.stop_process().await;
        let policy = self
            .store
            .mutate(|s| {
                s.policy.enabled = false;
                for c in &mut s.campaigns {
                    if c.status == "active" {
                        c.status = "stopped".into();
                    }
                }
                push_event(s, "info", "policy.disable", "phishing disabled", json!({}));
                s.policy.clone()
            })
            .await;
        self.store.audit("policy.disable", json!({}));
        json!({ "ok": true, "policy": policy })
    }

    pub async fn set_policy(&self, patch: &Value) -> Result<Value, String> {
        let s = self.store.snapshot().await;
        ensure_enabled(&s)?;
        let policy = self
            .store
            .mutate(|s| {
                if let Some(v) = patch.get("authorized_by").and_then(|v| v.as_str()) {
                    if !v.trim().is_empty() {
                        s.policy.authorized_by = v.trim().to_string();
                    }
                }
                if let Some(v) = patch.get("allow_public").and_then(|v| v.as_bool()) {
                    s.policy.allow_public = v;
                }
                if let Some(v) = patch.get("allow_capture").and_then(|v| v.as_bool()) {
                    s.policy.allow_capture = v;
                }
                if let Some(v) = patch.get("server_ip").and_then(|v| v.as_str()) {
                    s.policy.server_ip = v.trim().to_string();
                }
                if let Some(arr) = patch.get("allowed_domains").and_then(|v| v.as_array()) {
                    s.policy.allowed_domains = arr
                        .iter()
                        .filter_map(|x| x.as_str())
                        .map(|x| x.trim().to_string())
                        .filter(|x| !x.is_empty())
                        .collect();
                }
                if let Some(arr) = patch.get("phishing_domains").and_then(|v| v.as_array()) {
                    s.policy.phishing_domains = arr
                        .iter()
                        .filter_map(|x| x.as_str())
                        .map(|x| x.trim().to_string())
                        .filter(|x| !x.is_empty())
                        .collect();
                }
                push_event(s, "info", "policy.update", "policy updated", json!({}));
                s.policy.clone()
            })
            .await;
        self.store.audit("policy.update", json!({}));
        Ok(json!({ "ok": true, "policy": policy }))
    }

    // -- Evilginx lifecycle -------------------------------------------------

    pub async fn evilginx_status(&self) -> Value {
        let (bin, source) = self.find_binary();
        let installed = bin.is_some();
        let pid_path = self.dir.join("evilginx.pid");
        let pid = read_pid(&pid_path);
        let running = pid.map(process_alive).unwrap_or(false);
        let config = self.dir.join("evilginx").join("config.yaml");
        json!({
            "installed": installed,
            "binary": bin.map(|p| p.display().to_string()),
            "source": source,
            "running": running,
            "pid": if running { json!(pid) } else { Value::Null },
            "config_path": config.display().to_string(),
            "config_exists": config.is_file(),
            "phishlets_dir": self.dir.join("phishlets").display().to_string(),
            "lures_dir": self.dir.join("lures").display().to_string(),
            "log_path": self.dir.join("logs").join("evilginx.log").display().to_string(),
        })
    }

    pub async fn install(&self) -> Result<Value, String> {
        let s = self.store.snapshot().await;
        ensure_enabled(&s)?;
        let dest = self.dir.join("evilginx");
        let bin = dest.join("evilginx");
        if bin.is_file() {
            return Ok(json!({ "ok": true, "installed": true, "binary": bin.display().to_string(), "message": "already installed" }));
        }
        if which("git").is_none() {
            return Err("git is required to install Evilginx".into());
        }
        if which("go").is_none() {
            return Err("Go is required to build Evilginx (https://go.dev/dl/)".into());
        }
        if !dest.exists() {
            let (code, out) = run_sh(
                &format!(
                    "git clone --depth 1 https://github.com/kgretzky/evilginx2.git {}",
                    shq(&dest.display().to_string())
                ),
                300,
            )
            .await?;
            if code != 0 {
                return Err(format!("git clone failed (exit {code}): {}", clip(out)));
            }
        }
        let (code, out) = run_sh(
            &format!("cd {} && make", shq(&dest.display().to_string())),
            900,
        )
        .await?;
        let installed = bin.is_file();
        self.store
            .mutate(|st| {
                push_event(
                    st,
                    if installed { "info" } else { "error" },
                    "evilginx.install",
                    format!("evilginx build exit {code}"),
                    json!({ "installed": installed }),
                );
            })
            .await;
        self.store.audit("evilginx.install", json!({ "exit": code }));
        if !installed {
            return Err(format!(
                "Evilginx build did not produce {} (exit {code}): {}",
                bin.display(),
                clip(out)
            ));
        }
        Ok(json!({ "ok": true, "installed": true, "binary": bin.display().to_string(), "output": clip(out) }))
    }

    pub async fn setup(
        &self,
        server_ip: &str,
        domain: &str,
        phishing_domains: Vec<String>,
    ) -> Result<Value, String> {
        let s = self.store.snapshot().await;
        ensure_enabled(&s)?;
        let domain = host_only(domain);
        if domain.is_empty() {
            return Err("a lure domain is required (e.g. phish.example.com)".into());
        }
        if !s.policy.allow_public && !domain_matches_allowlist(&domain, &s.policy.phishing_domains) {
            return Err(format!(
                "lure domain '{domain}' is not in the authorized phishing-domains list — add it with `neurosploit phish enable --phishing-domain {domain}` (or `--allow-public`)"
            ));
        }
        let ip = if server_ip.trim().is_empty() {
            s.policy.server_ip.trim().to_string()
        } else {
            server_ip.trim().to_string()
        };
        if ip.is_empty() {
            return Err("server_ip is required for the Evilginx config (public IP or host)".into());
        }
        let edir = self.dir.join("evilginx");
        std::fs::create_dir_all(&edir).map_err(|e| e.to_string())?;
        let phishlets_dir = self.dir.join("phishlets");
        let lures_dir = self.dir.join("lures");
        std::fs::create_dir_all(&phishlets_dir).map_err(|e| e.to_string())?;
        std::fs::create_dir_all(&lures_dir).map_err(|e| e.to_string())?;
        let cfg = format!(
            "domain: {}\nipv4: {}\nphishlets_dir: {}\nlures_dir: {}\nunauth_url: 'https://{}'\nblacklist: false\ndeveloper: false\n",
            yaml_str(&domain),
            yaml_str(&ip),
            yaml_str(&phishlets_dir.display().to_string()),
            yaml_str(&lures_dir.display().to_string()),
            domain,
        );
        let config_path = edir.join("config.yaml");
        write_private(&config_path, cfg.as_bytes()).map_err(|e| e.to_string())?;
        self.store
            .mutate(|st| {
                st.policy.server_ip = ip.clone();
                for d in &phishing_domains {
                    let d = d.trim().to_string();
                    if !d.is_empty() && !st.policy.phishing_domains.contains(&d) {
                        st.policy.phishing_domains.push(d);
                    }
                }
                push_event(
                    st,
                    "info",
                    "evilginx.setup",
                    format!("evilginx configured for {domain} @ {ip}"),
                    json!({ "domain": domain, "server_ip": ip }),
                );
            })
            .await;
        self.store
            .audit("evilginx.setup", json!({ "domain": domain, "server_ip": ip }));
        Ok(json!({
            "ok": true,
            "config_path": config_path.display().to_string(),
            "server_ip": ip,
            "domain": domain,
        }))
    }

    pub async fn start(&self) -> Result<Value, String> {
        let s = self.store.snapshot().await;
        ensure_enabled(&s)?;
        if !cfg!(unix) {
            return Err(
                "Evilginx auto-start is supported on Linux/macOS; start Evilginx manually on this platform"
                    .into(),
            );
        }
        let (bin, _src) = self.find_binary();
        let bin = bin
            .ok_or_else(|| "Evilginx is not installed — run `neurosploit phish install`".to_string())?;
        let pid_path = self.dir.join("evilginx.pid");
        if let Some(pid) = read_pid(&pid_path) {
            if process_alive(pid) {
                return Ok(json!({ "ok": true, "running": true, "pid": pid }));
            }
        }
        let log = self.dir.join("logs").join("evilginx.log");
        if let Some(parent) = log.parent() {
            std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
        let launcher = self.dir.join("run-evilginx.sh");
        let edir = self.dir.join("evilginx");
        let phishlets = self.dir.join("phishlets");
        // Keep stdin open with `tail -f /dev/null` so Evilginx does not exit on
        // EOF, and redirect its console to a log we can scrape for captures.
        let script = format!(
            "#!/bin/sh\ncd {}\ntail -f /dev/null | {} -p {} >> {} 2>&1\n",
            shq(&edir.display().to_string()),
            shq(&bin.display().to_string()),
            shq(&phishlets.display().to_string()),
            shq(&log.display().to_string()),
        );
        write_executable(&launcher, script.as_bytes()).map_err(|e| e.to_string())?;
        let (code, out) = run_sh(
            &format!(
                "setsid sh {} </dev/null >/dev/null 2>&1 & echo $!",
                shq(&launcher.display().to_string())
            ),
            15,
        )
        .await?;
        if code != 0 {
            return Err(format!("could not launch Evilginx (exit {code}): {}", clip(out)));
        }
        let pid: i32 = out
            .trim()
            .parse()
            .map_err(|_| format!("could not determine Evilginx pid: {}", clip(out)))?;
        write_private(&pid_path, pid.to_string().as_bytes()).map_err(|e| e.to_string())?;
        self.store
            .mutate(|st| {
                push_event(st, "info", "evilginx.start", format!("evilginx started pid {pid}"), json!({ "pid": pid }));
            })
            .await;
        self.store.audit("evilginx.start", json!({ "pid": pid }));
        Ok(json!({
            "ok": true,
            "running": true,
            "pid": pid,
            "log": log.display().to_string(),
        }))
    }

    pub async fn stop(&self) -> Result<Value, String> {
        let v = self.stop_process().await?;
        self.store
            .mutate(|st| {
                for c in &mut st.campaigns {
                    if c.status == "active" {
                        c.status = "stopped".into();
                    }
                }
                push_event(st, "info", "evilginx.stop", "evilginx stopped", json!({}));
            })
            .await;
        self.store.audit("evilginx.stop", json!({}));
        Ok(v)
    }

    async fn stop_process(&self) -> Result<Value, String> {
        let pid_path = self.dir.join("evilginx.pid");
        let Some(pid) = read_pid(&pid_path) else {
            return Ok(json!({ "ok": true, "running": false }));
        };
        if !cfg!(unix) {
            let _ = std::fs::remove_file(&pid_path);
            return Ok(json!({ "ok": true, "running": false, "pid": pid }));
        }
        let _ = run_sh(
            &format!(
                "kill -TERM -{pid} 2>/dev/null || kill -TERM {pid} 2>/dev/null"
            ),
            10,
        )
        .await;
        tokio::time::sleep(Duration::from_millis(400)).await;
        if process_alive(pid) {
            let _ = run_sh(
                &format!(
                    "kill -KILL -{pid} 2>/dev/null || kill -KILL {pid} 2>/dev/null"
                ),
                10,
            )
            .await;
        }
        let _ = std::fs::remove_file(&pid_path);
        Ok(json!({ "ok": true, "running": false, "pid": pid }))
    }

    // -- phishlets ----------------------------------------------------------

    pub async fn phishlet_create(
        &self,
        name: &str,
        target_domain: &str,
        template: &str,
        note: &str,
    ) -> Result<Value, String> {
        let s = self.store.snapshot().await;
        ensure_enabled(&s)?;
        let name = sanitize_name(name);
        if name.is_empty() {
            return Err("a phishlet name is required".into());
        }
        let host = host_only(target_domain);
        if host.is_empty() {
            return Err("a target domain is required (e.g. login.example.com)".into());
        }
        if !s.policy.allow_public && !domain_matches_allowlist(&host, &s.policy.allowed_domains) {
            return Err(format!(
                "target domain '{host}' is not in the authorized domains list — add it with `neurosploit phish enable --domain {host}` (or `--allow-public`)"
            ));
        }
        let template = if template.trim().is_empty() {
            "generic"
        } else {
            template.trim()
        };
        let yaml = templates::render(&name, &host, template);
        let path = self.dir.join("phishlets").join(format!("{name}.yaml"));
        write_private(&path, yaml.as_bytes()).map_err(|e| e.to_string())?;
        let rec = Phishlet {
            id: new_id("pl"),
            name: name.clone(),
            target_domain: host.clone(),
            template: template.to_string(),
            path: path.display().to_string(),
            deployed: true,
            created_at: now_ms(),
            note: note.to_string(),
        };
        let rec_out = rec.clone();
        self.store
            .mutate(|st| {
                st.phishlets.retain(|p| p.name != name);
                st.phishlets.push(rec);
                push_event(
                    st,
                    "info",
                    "phishlet.create",
                    format!("phishlet {name} for {host}"),
                    json!({ "template": template }),
                );
            })
            .await;
        self.store.audit(
            "phishlet.create",
            json!({ "name": name, "target_domain": host, "template": template }),
        );
        Ok(json!({ "ok": true, "phishlet": rec_out, "yaml": yaml }))
    }

    pub async fn phishlet_list(&self) -> Value {
        let s = self.store.snapshot().await;
        json!({ "phishlets": s.phishlets, "templates": templates::templates() })
    }

    pub async fn phishlet_get(&self, name: &str) -> Result<Value, String> {
        let name = sanitize_name(name);
        let s = self.store.snapshot().await;
        let rec = s
            .phishlets
            .iter()
            .find(|p| p.name == name)
            .cloned()
            .ok_or_else(|| format!("no such phishlet: {name}"))?;
        let yaml = std::fs::read_to_string(&rec.path).unwrap_or_default();
        Ok(json!({ "ok": true, "phishlet": rec, "yaml": yaml }))
    }

    pub async fn phishlet_delete(&self, name: &str) -> Result<Value, String> {
        let s = self.store.snapshot().await;
        ensure_enabled(&s)?;
        let name = sanitize_name(name);
        let path = self.dir.join("phishlets").join(format!("{name}.yaml"));
        let _ = std::fs::remove_file(&path);
        self.store
            .mutate(|st| {
                st.phishlets.retain(|p| p.name != name);
                push_event(st, "info", "phishlet.delete", format!("phishlet {name} deleted"), json!({}));
            })
            .await;
        self.store.audit("phishlet.delete", json!({ "name": name }));
        Ok(json!({ "ok": true, "deleted": name }))
    }

    pub async fn phishlet_deploy(&self, name: &str) -> Result<Value, String> {
        let s = self.store.snapshot().await;
        ensure_enabled(&s)?;
        let name = sanitize_name(name);
        let rec = s
            .phishlets
            .iter()
            .find(|p| p.name == name)
            .cloned()
            .ok_or_else(|| format!("no such phishlet: {name}"))?;
        if !PathBuf::from(&rec.path).is_file() {
            return Err(format!("phishlet file is missing: {}", rec.path));
        }
        self.store
            .mutate(|st| {
                if let Some(p) = st.phishlets.iter_mut().find(|p| p.name == name) {
                    p.deployed = true;
                }
                push_event(st, "info", "phishlet.deploy", format!("phishlet {name} deployed"), json!({}));
            })
            .await;
        self.store.audit("phishlet.deploy", json!({ "name": name }));
        Ok(json!({ "ok": true, "deployed": name, "phishlets_dir": self.dir.join("phishlets").display().to_string() }))
    }

    // -- campaigns / lures --------------------------------------------------

    pub async fn campaign_create(
        &self,
        name: &str,
        phishlet: &str,
        hostname: &str,
        redirect_url: &str,
        note: &str,
    ) -> Result<Value, String> {
        let s = self.store.snapshot().await;
        ensure_enabled(&s)?;
        let name = sanitize_name(name);
        let phishlet = sanitize_name(phishlet);
        if name.is_empty() || phishlet.is_empty() {
            return Err("campaign name and phishlet are required".into());
        }
        if !s.phishlets.iter().any(|p| p.name == phishlet) {
            return Err(format!("no such phishlet: {phishlet}"));
        }
        let host = host_only(hostname);
        if host.is_empty() {
            return Err("a lure hostname is required (an operator-owned domain)".into());
        }
        if !s.policy.allow_public && !domain_matches_allowlist(&host, &s.policy.phishing_domains) {
            return Err(format!(
                "lure hostname '{host}' is not in the authorized phishing-domains list — add it with `neurosploit phish enable --phishing-domain {host}` (or `--allow-public`)"
            ));
        }
        if s.campaigns.len() >= s.policy.max_campaigns {
            return Err(format!("campaign limit reached ({})", s.policy.max_campaigns));
        }
        let rec = Campaign {
            id: new_id("cp"),
            name: name.clone(),
            phishlet: phishlet.clone(),
            hostname: host.clone(),
            redirect_url: redirect_url.trim().to_string(),
            lure_url: format!("https://{host}/"),
            status: "draft".into(),
            created_at: now_ms(),
            note: note.to_string(),
        };
        let out = rec.clone();
        self.store
            .mutate(|st| {
                st.campaigns.push(rec);
                push_event(st, "info", "campaign.create", format!("campaign {name} ({phishlet}) on {host}"), json!({}));
            })
            .await;
        self.store.audit(
            "campaign.create",
            json!({ "name": name, "phishlet": phishlet, "hostname": host }),
        );
        Ok(json!({ "ok": true, "campaign": out }))
    }

    pub async fn campaign_list(&self) -> Value {
        let s = self.store.snapshot().await;
        json!({ "campaigns": s.campaigns })
    }

    pub async fn campaign_delete(&self, id: &str) -> Result<Value, String> {
        let s = self.store.snapshot().await;
        ensure_enabled(&s)?;
        let id = id.trim().to_string();
        self.store
            .mutate(|st| {
                st.campaigns.retain(|c| c.id != id);
                push_event(st, "info", "campaign.delete", format!("campaign {id} deleted"), json!({}));
            })
            .await;
        self.store.audit("campaign.delete", json!({ "id": id }));
        Ok(json!({ "ok": true, "deleted": id }))
    }

    pub async fn campaign_set_status(&self, id: &str, status: &str) -> Result<Value, String> {
        let s = self.store.snapshot().await;
        ensure_enabled(&s)?;
        let id = id.trim().to_string();
        let out = self
            .store
            .mutate(|st| {
                for c in &mut st.campaigns {
                    if c.id == id {
                        c.status = status.to_string();
                        let c2 = c.clone();
                        push_event(
                            st,
                            "info",
                            "campaign.status",
                            format!("campaign {} -> {}", id, status),
                            json!({ "hostname": c2.hostname, "phishlet": c2.phishlet }),
                        );
                        return Some(c2);
                    }
                }
                None
            })
            .await;
        match out {
            Some(c) => {
                self.store.audit("campaign.status", json!({ "id": id, "status": status }));
                Ok(json!({ "ok": true, "campaign": c }))
            }
            None => Err(format!("no such campaign: {id}")),
        }
    }

    pub async fn campaign_start(&self, id: &str) -> Result<Value, String> {
        self.campaign_set_status(id, "active").await
    }

    pub async fn campaign_stop(&self, id: &str) -> Result<Value, String> {
        self.campaign_set_status(id, "stopped").await
    }

    // -- captures -----------------------------------------------------------

    pub async fn capture_list(&self, limit: usize) -> Value {
        let s = self.store.snapshot().await;
        let n = limit.clamp(1, CAPTURE_CAP);
        let start = s.captures.len().saturating_sub(n);
        json!({
            "captures": s.captures[start..].iter().map(|c| c.safe()).collect::<Vec<_>>(),
            "total": s.captures.len(),
        })
    }

    pub async fn capture_import(
        &self,
        campaign: &str,
        phishlet: &str,
        hostname: &str,
        username: &str,
        password: &str,
        cookies: &str,
        client_ip: &str,
        user_agent: &str,
        source: &str,
    ) -> Result<Value, String> {
        let s = self.store.snapshot().await;
        if !s.policy.enabled {
            ensure_enabled(&s)?;
        }
        if !s.policy.allow_capture {
            return Err(
                "credential capture is disabled — re-enable with --allow-capture on an authorized engagement"
                    .into(),
            );
        }
        if username.trim().is_empty() {
            return Err("username is required".into());
        }
        let safe = self
            .add_capture(
                campaign, phishlet, hostname, username, password, cookies, client_ip, user_agent,
                source,
            )
            .await;
        Ok(json!({ "ok": true, "capture": safe }))
    }

    async fn add_capture(
        &self,
        campaign: &str,
        phishlet: &str,
        hostname: &str,
        username: &str,
        password: &str,
        cookies: &str,
        client_ip: &str,
        user_agent: &str,
        source: &str,
    ) -> Value {
        let rec = Capture {
            id: new_id("cap"),
            ts: now_ms(),
            campaign: campaign.trim().to_string(),
            phishlet: phishlet.trim().to_string(),
            hostname: hostname.trim().to_string(),
            username: username.trim().to_string(),
            password: password.to_string(),
            cookies: cookies.to_string(),
            client_ip: client_ip.trim().to_string(),
            user_agent: user_agent.trim().to_string(),
            source: source.to_string(),
        };
        let safe = rec.safe();
        self.store
            .mutate(|st| {
                st.captures.push(rec);
                if st.captures.len() > CAPTURE_CAP {
                    let drop = st.captures.len() - CAPTURE_CAP;
                    st.captures.drain(0..drop);
                }
                push_event(
                    st,
                    "warn",
                    "capture.add",
                    format!("capture for user {} ({})", username, source),
                    json!({ "hostname": hostname }),
                );
            })
            .await;
        self.store
            .audit("capture.add", json!({ "username": username, "hostname": hostname, "source": source }));
        // Feed the credential economy so the captured password/session is
        // reusable by the engagement (redacted in prompts, 0600 at rest).
        let _ = crate::economy::record_from_phish(campaign, hostname, username, password, cookies).await;
        safe
    }

    /// Best-effort scrape of an Evilginx console log (or an exported file) for
    /// `username=… password=…` style capture lines. Returns how many new
    /// captures were imported, de-duplicated against the stored set.
    pub async fn capture_sync(
        &self,
        file: Option<String>,
        campaign: &str,
        phishlet: &str,
        hostname: &str,
    ) -> Result<Value, String> {
        let s = self.store.snapshot().await;
        ensure_enabled(&s)?;
        if !s.policy.allow_capture {
            return Err(
                "credential capture is disabled — re-enable with --allow-capture on an authorized engagement"
                    .into(),
            );
        }
        let path = file
            .filter(|f| !f.trim().is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| self.dir.join("logs").join("evilginx.log"));
        let text = std::fs::read_to_string(&path)
            .map_err(|e| format!("could not read {}: {e}", path.display()))?;
        let mut imported = 0usize;
        let mut seen = 0usize;
        for hit in scan_captures(&text) {
            seen += 1;
            let dupe = s.captures.iter().any(|c| {
                c.username == hit.username && c.password == hit.password && c.hostname == hostname
            });
            if dupe {
                continue;
            }
            self.add_capture(
                campaign,
                phishlet,
                hostname,
                &hit.username,
                &hit.password,
                &hit.cookies,
                &hit.client_ip,
                &hit.user_agent,
                "sync",
            )
            .await;
            imported += 1;
        }
        let _ = seen;
        Ok(json!({ "ok": true, "imported": imported, "source": path.display().to_string() }))
    }

    pub async fn events(&self, limit: usize) -> Value {
        let s = self.store.snapshot().await;
        let n = limit.clamp(1, super::EVENT_CAP);
        let start = s.events.len().saturating_sub(n);
        json!({ "events": s.events[start..] })
    }

    // -- helpers ------------------------------------------------------------

    fn find_binary(&self) -> (Option<PathBuf>, &'static str) {
        let local = self.dir.join("evilginx").join("evilginx");
        if local.is_file() {
            return (Some(local), "local");
        }
        if let Some(p) = which("evilginx2") {
            return (Some(p), "path");
        }
        if let Some(p) = which("evilginx") {
            return (Some(p), "path");
        }
        (None, "none")
    }
}

fn ensure_enabled(s: &PhishState) -> Result<(), String> {
    if !s.policy.enabled {
        return Err(
            "phishing is disabled — enable it explicitly first: neurosploit phish enable --authorization <ref>"
                .into(),
        );
    }
    Ok(())
}

fn clamp_tail<T: Clone>(items: &[T], n: usize) -> Vec<T> {
    let start = items.len().saturating_sub(n);
    items[start..].to_vec()
}

fn sanitize_name(s: &str) -> String {
    let cleaned: String = s
        .trim()
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '_' || c == '-' || c == '.' {
                c
            } else {
                '-'
            }
        })
        .collect();
    cleaned.trim_matches('-').chars().take(64).collect()
}

fn host_only(s: &str) -> String {
    let s = s.trim();
    let s = s.trim_start_matches("https://").trim_start_matches("http://");
    let s = s.split('/').next().unwrap_or(s);
    let s = s.split('?').next().unwrap_or(s);
    let s = s.split(':').next().unwrap_or(s);
    s.trim().trim_end_matches('.').to_ascii_lowercase()
}

fn yaml_str(s: &str) -> String {
    format!("'{}'", s.replace('\'', "''"))
}

fn shq(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

fn which(bin: &str) -> Option<PathBuf> {
    let path = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path) {
        let candidate = dir.join(bin);
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    None
}

fn read_pid(path: &PathBuf) -> Option<i32> {
    std::fs::read_to_string(path)
        .ok()
        .and_then(|s| s.trim().parse::<i32>().ok())
}

/// Whether a process we started is still running.
///
/// `kill -0` is POSIX. On Windows the same question is `tasklist`, and asking it through a shell that
/// does not understand the first spelling would report every live process as dead.
fn process_alive(pid: i32) -> bool {
    if cfg!(windows) {
        return std::process::Command::new("tasklist")
            .args(["/FI", &format!("PID eq {pid}"), "/NH"])
            .output()
            .map(|o| String::from_utf8_lossy(&o.stdout).contains(&pid.to_string()))
            .unwrap_or(false);
    }
    crate::hostcmd::shell_command(&format!("kill -0 {pid} 2>/dev/null"))
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

async fn run_sh(command: &str, timeout_secs: u64) -> Result<(i32, String), String> {
    let fut = crate::hostcmd::tokio_shell_command(command).kill_on_drop(true).output();
    match tokio::time::timeout(Duration::from_secs(timeout_secs), fut).await {
        Ok(Ok(out)) => {
            let mut text = String::from_utf8_lossy(&out.stdout).to_string();
            let err = String::from_utf8_lossy(&out.stderr).to_string();
            if !err.is_empty() {
                if !text.is_empty() {
                    text.push('\n');
                }
                text.push_str(&err);
            }
            Ok((out.status.code().unwrap_or(-1), text))
        }
        Ok(Err(e)) => Err(format!("command failed: {e}")),
        Err(_) => Err(format!("command timed out after {timeout_secs}s")),
    }
}

struct ScanHit {
    username: String,
    password: String,
    cookies: String,
    client_ip: String,
    user_agent: String,
}

fn scan_captures(text: &str) -> Vec<ScanHit> {
    let mut out = Vec::new();
    for line in text.lines() {
        if let Some(hit) = scan_line(line) {
            out.push(hit);
        }
    }
    out
}

fn scan_line(line: &str) -> Option<ScanHit> {
    // JSON object line.
    if let Ok(v) = serde_json::from_str::<Value>(line.trim()) {
        if let Some(obj) = v.as_object() {
            let username = str_field(obj, &["username", "user", "email", "login"]);
            let password = str_field(obj, &["password", "pass", "passwd"]);
            if let (Some(u), Some(p)) = (username, password) {
                return Some(ScanHit {
                    username: u,
                    password: p,
                    cookies: v
                        .get("cookies")
                        .map(|c| c.to_string())
                        .unwrap_or_default(),
                    client_ip: str_field(obj, &["ip", "client_ip", "remote_addr"]).unwrap_or_default(),
                    user_agent: str_field(obj, &["user_agent", "ua"]).unwrap_or_default(),
                });
            }
        }
    }
    // key=value / key: value line.
    let username = kv(line, &["username", "user", "email", "login"]);
    let password = kv(line, &["password", "passwd", "pass"]);
    match (username, password) {
        (Some(u), Some(p)) => Some(ScanHit {
            username: u,
            password: p,
            cookies: String::new(),
            client_ip: kv(line, &["ip", "client_ip", "remote_addr"]).unwrap_or_default(),
            user_agent: String::new(),
        }),
        _ => None,
    }
}

fn str_field(obj: &serde_json::Map<String, Value>, keys: &[&str]) -> Option<String> {
    for k in keys {
        if let Some(v) = obj.get(*k).and_then(|v| v.as_str()) {
            if !v.trim().is_empty() {
                return Some(v.trim().to_string());
            }
        }
    }
    None
}

fn kv(line: &str, keys: &[&str]) -> Option<String> {
    let lower = line.to_ascii_lowercase();
    for k in keys {
        if let Some(idx) = lower.find(k) {
            let rest = &line[idx + k.len()..];
            let rest = rest.trim_start_matches(
                |c: char| c == '=' || c == ':' || c == ' ' || c == '\t' || c == '"' || c == '\'',
            );
            let val: String = rest
                .chars()
                .take_while(|c| {
                    !c.is_whitespace()
                        && *c != ','
                        && *c != '}'
                        && *c != ';'
                        && *c != '"'
                        && *c != '\''
                })
                .collect();
            if !val.is_empty() && val != ":" {
                return Some(val);
            }
        }
    }
    None
}
