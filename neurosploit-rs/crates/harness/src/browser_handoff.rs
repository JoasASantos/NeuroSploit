//! Bidirectional browser handoff — allows operator and agent to share
//! a browser session, with explicit ownership transfer. The operator can
//! take over to perform manual actions (login, CAPTCHA, 2FA), then hand
//! back to the agent which continues from the current state.

use serde::{Deserialize, Serialize};

// ── Owner state machine ───────────────────────────────────────────

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub enum BrowserOwner {
    Agent,
    Operator,
    Idle,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct HandoffRequest {
    pub from: BrowserOwner,
    pub to: BrowserOwner,
    pub reason: String,
    pub timestamp: String,
}

// ── Browser state serialisation ───────────────────────────────────

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AgentBrowserState {
    pub url: String,
    pub cookies: Vec<CookieEntry>,
    pub local_storage: Vec<(String, String)>,
    pub open_tabs: Vec<TabInfo>,
    pub scroll_position: (i32, i32),
    pub form_data: Vec<FormField>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CookieEntry {
    pub name: String,
    pub value: String,
    pub domain: String,
    pub path: String,
    pub secure: bool,
    pub http_only: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TabInfo {
    pub id: String,
    pub url: String,
    pub title: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct FormField {
    pub selector: String,
    pub value: String,
    pub field_type: String,
}

// ── Session ───────────────────────────────────────────────────────

#[derive(Clone, Debug)]
pub struct BrowserSession {
    pub id: String,
    pub cdp_endpoint: Option<String>,
    pub owner: BrowserOwner,
    pub target_url: Option<String>,
    pub history: Vec<HandoffRequest>,
    pub paused_agent_state: Option<AgentBrowserState>,
}

// ── Result ────────────────────────────────────────────────────────

#[derive(Clone, Debug)]
pub struct HandoffResult {
    pub success: bool,
    pub session_id: String,
    pub new_owner: BrowserOwner,
    pub state: Option<AgentBrowserState>,
    pub evidence: String,
}

// ── Manager ───────────────────────────────────────────────────────

pub struct HandoffManager {
    pub sessions: Vec<BrowserSession>,
    pub default_cdp_port: u16,
    next_id: u64,
}

impl HandoffManager {
    pub fn new(cdp_port: u16) -> Self {
        Self { sessions: Vec::new(), default_cdp_port: cdp_port, next_id: 1 }
    }

    pub fn create_session(&mut self, cdp_endpoint: &str) -> String {
        let id = format!("bh-{}", self.next_id);
        self.next_id += 1;
        self.sessions.push(BrowserSession {
            id: id.clone(),
            cdp_endpoint: Some(cdp_endpoint.to_string()),
            owner: BrowserOwner::Agent,
            target_url: None,
            history: Vec::new(),
            paused_agent_state: None,
        });
        id
    }

    fn find_mut(&mut self, session_id: &str) -> Option<&mut BrowserSession> {
        self.sessions.iter_mut().find(|s| s.id == session_id)
    }

    fn find(&self, session_id: &str) -> Option<&BrowserSession> {
        self.sessions.iter().find(|s| s.id == session_id)
    }

    pub fn request_takeover(&mut self, session_id: &str, reason: &str) -> HandoffResult {
        let now = chrono_now();
        let Some(session) = self.find_mut(session_id) else {
            return HandoffResult {
                success: false,
                session_id: session_id.to_string(),
                new_owner: BrowserOwner::Idle,
                state: None,
                evidence: "session not found".into(),
            };
        };
        if session.owner == BrowserOwner::Operator {
            return HandoffResult {
                success: false,
                session_id: session_id.to_string(),
                new_owner: BrowserOwner::Operator,
                state: session.paused_agent_state.clone(),
                evidence: "operator already owns this session".into(),
            };
        }
        session.history.push(HandoffRequest {
            from: session.owner.clone(),
            to: BrowserOwner::Operator,
            reason: reason.to_string(),
            timestamp: now,
        });
        session.owner = BrowserOwner::Operator;
        HandoffResult {
            success: true,
            session_id: session_id.to_string(),
            new_owner: BrowserOwner::Operator,
            state: session.paused_agent_state.clone(),
            evidence: format!("takeover granted: {reason}"),
        }
    }

    pub fn request_handback(&mut self, session_id: &str) -> HandoffResult {
        let now = chrono_now();
        let Some(session) = self.find_mut(session_id) else {
            return HandoffResult {
                success: false,
                session_id: session_id.to_string(),
                new_owner: BrowserOwner::Idle,
                state: None,
                evidence: "session not found".into(),
            };
        };
        if session.owner == BrowserOwner::Agent {
            return HandoffResult {
                success: false,
                session_id: session_id.to_string(),
                new_owner: BrowserOwner::Agent,
                state: session.paused_agent_state.clone(),
                evidence: "agent already owns this session".into(),
            };
        }
        session.history.push(HandoffRequest {
            from: session.owner.clone(),
            to: BrowserOwner::Agent,
            reason: "operator handback".into(),
            timestamp: now,
        });
        session.owner = BrowserOwner::Agent;
        HandoffResult {
            success: true,
            session_id: session_id.to_string(),
            new_owner: BrowserOwner::Agent,
            state: session.paused_agent_state.clone(),
            evidence: "control returned to agent".into(),
        }
    }

    pub fn current_owner(&self, session_id: &str) -> Option<BrowserOwner> {
        self.find(session_id).map(|s| s.owner.clone())
    }

    pub fn session_state(&self, session_id: &str) -> Option<&AgentBrowserState> {
        self.find(session_id).and_then(|s| s.paused_agent_state.as_ref())
    }

    pub fn update_state(&mut self, session_id: &str, state: AgentBrowserState) {
        if let Some(s) = self.find_mut(session_id) {
            s.target_url = Some(state.url.clone());
            s.paused_agent_state = Some(state);
        }
    }

    pub fn close_session(&mut self, session_id: &str) {
        self.sessions.retain(|s| s.id != session_id);
    }

    pub fn active_sessions(&self) -> Vec<&BrowserSession> {
        self.sessions.iter().filter(|s| s.owner != BrowserOwner::Idle).collect()
    }
}

// ── State capture / restore scripts ───────────────────────────────

pub fn capture_state_script() -> String {
    r#"(function() {
  var ls = {};
  try { for (var i = 0; i < localStorage.length; i++) {
    var k = localStorage.key(i); ls[k] = localStorage.getItem(k);
  }} catch(e) {}
  var forms = [];
  document.querySelectorAll('input,select,textarea').forEach(function(el) {
    var sel = el.id ? '#' + el.id : el.name ? '[name="' + el.name + '"]' : null;
    if (sel) forms.push({ selector: sel, value: el.value, field_type: el.type || 'text' });
  });
  return JSON.stringify({
    url: location.href,
    cookies: document.cookie.split(';').map(function(c) {
      var p = c.trim().split('=');
      return { name: p[0], value: p.slice(1).join('='), domain: location.hostname,
               path: '/', secure: location.protocol === 'https:', http_only: false };
    }).filter(function(c) { return c.name; }),
    local_storage: Object.entries(ls),
    open_tabs: [{ id: '0', url: location.href, title: document.title }],
    scroll_position: [window.scrollX, window.scrollY],
    form_data: forms
  });
})();"#
        .to_string()
}

pub fn restore_state_script(state: &AgentBrowserState) -> String {
    let ls_entries: Vec<String> = state
        .local_storage
        .iter()
        .map(|(k, v)| {
            format!(
                "try {{ localStorage.setItem({}, {}); }} catch(e) {{}}",
                serde_json::to_string(k).unwrap_or_default(),
                serde_json::to_string(v).unwrap_or_default()
            )
        })
        .collect();
    let form_entries: Vec<String> = state
        .form_data
        .iter()
        .map(|f| {
            format!(
                "try {{ var el = document.querySelector({}); if(el) el.value = {}; }} catch(e) {{}}",
                serde_json::to_string(&f.selector).unwrap_or_default(),
                serde_json::to_string(&f.value).unwrap_or_default()
            )
        })
        .collect();
    format!(
        "(function() {{\n  window.scrollTo({},{});\n  {}\n  {}\n}})();",
        state.scroll_position.0,
        state.scroll_position.1,
        ls_entries.join("\n  "),
        form_entries.join("\n  ")
    )
}

pub fn parse_browser_state(json: &str) -> Option<AgentBrowserState> {
    serde_json::from_str(json).ok()
}

// ── CDP JSON-RPC commands ─────────────────────────────────────────

pub fn cdp_navigate_command(url: &str) -> String {
    serde_json::json!({
        "id": 1,
        "method": "Page.navigate",
        "params": { "url": url }
    })
    .to_string()
}

pub fn cdp_get_cookies_command() -> String {
    serde_json::json!({
        "id": 2,
        "method": "Network.getAllCookies"
    })
    .to_string()
}

pub fn cdp_set_cookies_command(cookies: &[CookieEntry]) -> String {
    let cdp_cookies: Vec<serde_json::Value> = cookies
        .iter()
        .map(|c| {
            serde_json::json!({
                "name": c.name,
                "value": c.value,
                "domain": c.domain,
                "path": c.path,
                "secure": c.secure,
                "httpOnly": c.http_only
            })
        })
        .collect();
    serde_json::json!({
        "id": 3,
        "method": "Network.setCookies",
        "params": { "cookies": cdp_cookies }
    })
    .to_string()
}

pub fn cdp_screenshot_command() -> String {
    serde_json::json!({
        "id": 4,
        "method": "Page.captureScreenshot",
        "params": { "format": "png" }
    })
    .to_string()
}

// ── Integration helpers ───────────────────────────────────────────

pub fn pause_agent_prompt(session_id: &str, reason: &str) -> String {
    format!(
        "BROWSER SESSION PAUSED — session {session_id}.\n\
         The operator has taken control of the browser for: {reason}.\n\
         Do NOT navigate, click, or interact with the browser until you receive \
         a BROWSER SESSION RESUMED message. Continue with non-browser tasks if \
         any remain, or wait for the handback."
    )
}

pub fn resume_agent_prompt(session_id: &str, state: &AgentBrowserState) -> String {
    let tab_count = state.open_tabs.len();
    let cookie_count = state.cookies.len();
    format!(
        "BROWSER SESSION RESUMED — session {session_id}.\n\
         The operator has returned browser control. Current state:\n\
         • URL: {}\n\
         • Tabs open: {tab_count}\n\
         • Cookies: {cookie_count}\n\
         • Scroll: ({}, {})\n\
         Continue your testing from this state. The operator may have logged in, \
         solved a CAPTCHA, or completed 2FA — check the page content before \
         repeating actions.",
        state.url, state.scroll_position.0, state.scroll_position.1
    )
}

pub fn operator_takeover_event(session_id: &str, cdp_endpoint: &str) -> String {
    serde_json::json!({
        "event": "browser:takeover",
        "session_id": session_id,
        "cdp_endpoint": cdp_endpoint,
        "message": "Operator took control of browser session"
    })
    .to_string()
}

pub fn operator_handback_event(session_id: &str) -> String {
    serde_json::json!({
        "event": "browser:handback",
        "session_id": session_id,
        "message": "Control returned to agent"
    })
    .to_string()
}

// ── Helpers ───────────────────────────────────────────────────────

fn chrono_now() -> String {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs().to_string())
        .unwrap_or_default()
}

// ── Tests ─────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    fn mgr() -> HandoffManager {
        HandoffManager::new(9222)
    }

    fn sample_state() -> AgentBrowserState {
        AgentBrowserState {
            url: "https://target.example.com/login".into(),
            cookies: vec![CookieEntry {
                name: "session".into(),
                value: "abc123".into(),
                domain: "target.example.com".into(),
                path: "/".into(),
                secure: true,
                http_only: true,
            }],
            local_storage: vec![("theme".into(), "dark".into())],
            open_tabs: vec![TabInfo {
                id: "0".into(),
                url: "https://target.example.com/login".into(),
                title: "Login".into(),
            }],
            scroll_position: (0, 150),
            form_data: vec![FormField {
                selector: "#username".into(),
                value: "admin".into(),
                field_type: "text".into(),
            }],
        }
    }

    #[test]
    fn create_session_assigns_id() {
        let mut m = mgr();
        let id = m.create_session("ws://localhost:9222/devtools/browser/abc");
        assert!(id.starts_with("bh-"));
        assert_eq!(m.sessions.len(), 1);
    }

    #[test]
    fn create_session_sets_owner_agent() {
        let mut m = mgr();
        let id = m.create_session("ws://localhost:9222/devtools/browser/abc");
        assert_eq!(m.current_owner(&id), Some(BrowserOwner::Agent));
    }

    #[test]
    fn request_takeover_changes_owner() {
        let mut m = mgr();
        let id = m.create_session("ws://localhost:9222/devtools/browser/abc");
        let r = m.request_takeover(&id, "CAPTCHA solve");
        assert!(r.success);
        assert_eq!(r.new_owner, BrowserOwner::Operator);
        assert_eq!(m.current_owner(&id), Some(BrowserOwner::Operator));
    }

    #[test]
    fn request_takeover_records_history() {
        let mut m = mgr();
        let id = m.create_session("ws://localhost:9222/devtools/browser/abc");
        m.request_takeover(&id, "2FA");
        let session = m.find(&id).unwrap();
        assert_eq!(session.history.len(), 1);
        assert_eq!(session.history[0].reason, "2FA");
        assert_eq!(session.history[0].to, BrowserOwner::Operator);
    }

    #[test]
    fn request_handback_changes_owner() {
        let mut m = mgr();
        let id = m.create_session("ws://localhost:9222/devtools/browser/abc");
        m.request_takeover(&id, "login");
        let r = m.request_handback(&id);
        assert!(r.success);
        assert_eq!(r.new_owner, BrowserOwner::Agent);
        assert_eq!(m.current_owner(&id), Some(BrowserOwner::Agent));
    }

    #[test]
    fn request_handback_no_session_fails() {
        let mut m = mgr();
        let r = m.request_handback("nonexistent");
        assert!(!r.success);
        assert_eq!(r.new_owner, BrowserOwner::Idle);
    }

    #[test]
    fn current_owner_returns_correct() {
        let mut m = mgr();
        let id = m.create_session("ws://localhost:9222/devtools/browser/abc");
        assert_eq!(m.current_owner(&id), Some(BrowserOwner::Agent));
        m.request_takeover(&id, "test");
        assert_eq!(m.current_owner(&id), Some(BrowserOwner::Operator));
    }

    #[test]
    fn current_owner_missing_returns_none() {
        let m = mgr();
        assert_eq!(m.current_owner("nope"), None);
    }

    #[test]
    fn update_state_stores_state() {
        let mut m = mgr();
        let id = m.create_session("ws://localhost:9222/devtools/browser/abc");
        m.update_state(&id, sample_state());
        assert!(m.session_state(&id).is_some());
    }

    #[test]
    fn session_state_retrieves_stored() {
        let mut m = mgr();
        let id = m.create_session("ws://localhost:9222/devtools/browser/abc");
        m.update_state(&id, sample_state());
        let st = m.session_state(&id).unwrap();
        assert_eq!(st.url, "https://target.example.com/login");
        assert_eq!(st.cookies.len(), 1);
    }

    #[test]
    fn close_session_removes() {
        let mut m = mgr();
        let id = m.create_session("ws://localhost:9222/devtools/browser/abc");
        m.close_session(&id);
        assert!(m.sessions.is_empty());
        assert_eq!(m.current_owner(&id), None);
    }

    #[test]
    fn capture_state_script_returns_valid_js() {
        let js = capture_state_script();
        assert!(js.contains("localStorage"));
        assert!(js.contains("document.cookie"));
        assert!(js.contains("JSON.stringify"));
        assert!(js.contains("scroll"));
    }

    #[test]
    fn restore_state_script_includes_url_scroll() {
        let st = sample_state();
        let js = restore_state_script(&st);
        assert!(js.contains("scrollTo(0,150)"));
        assert!(js.contains("localStorage.setItem"));
        assert!(js.contains("#username"));
    }

    #[test]
    fn parse_browser_state_valid_json() {
        let st = sample_state();
        let json = serde_json::to_string(&st).unwrap();
        let parsed = parse_browser_state(&json);
        assert!(parsed.is_some());
        let p = parsed.unwrap();
        assert_eq!(p.url, "https://target.example.com/login");
        assert_eq!(p.cookies.len(), 1);
    }

    #[test]
    fn parse_browser_state_invalid_returns_none() {
        assert!(parse_browser_state("not json").is_none());
        assert!(parse_browser_state("{}").is_none());
    }

    #[test]
    fn cdp_navigate_command_valid_jsonrpc() {
        let cmd = cdp_navigate_command("https://example.com");
        let v: serde_json::Value = serde_json::from_str(&cmd).unwrap();
        assert_eq!(v["method"], "Page.navigate");
        assert_eq!(v["params"]["url"], "https://example.com");
    }

    #[test]
    fn cdp_get_cookies_command_valid_jsonrpc() {
        let cmd = cdp_get_cookies_command();
        let v: serde_json::Value = serde_json::from_str(&cmd).unwrap();
        assert_eq!(v["method"], "Network.getAllCookies");
    }

    #[test]
    fn cdp_set_cookies_command_includes_cookies() {
        let cookies = vec![CookieEntry {
            name: "tok".into(),
            value: "xyz".into(),
            domain: ".example.com".into(),
            path: "/".into(),
            secure: true,
            http_only: false,
        }];
        let cmd = cdp_set_cookies_command(&cookies);
        let v: serde_json::Value = serde_json::from_str(&cmd).unwrap();
        assert_eq!(v["method"], "Network.setCookies");
        assert_eq!(v["params"]["cookies"][0]["name"], "tok");
    }

    #[test]
    fn cdp_screenshot_command_valid() {
        let cmd = cdp_screenshot_command();
        let v: serde_json::Value = serde_json::from_str(&cmd).unwrap();
        assert_eq!(v["method"], "Page.captureScreenshot");
    }

    #[test]
    fn pause_agent_prompt_includes_session_id() {
        let p = pause_agent_prompt("bh-7", "CAPTCHA");
        assert!(p.contains("bh-7"));
        assert!(p.contains("CAPTCHA"));
        assert!(p.contains("PAUSED"));
    }

    #[test]
    fn resume_agent_prompt_includes_state() {
        let st = sample_state();
        let p = resume_agent_prompt("bh-7", &st);
        assert!(p.contains("bh-7"));
        assert!(p.contains("https://target.example.com/login"));
        assert!(p.contains("Cookies: 1"));
        assert!(p.contains("RESUMED"));
    }

    #[test]
    fn operator_takeover_event_valid_json() {
        let e = operator_takeover_event("bh-3", "ws://localhost:9222/devtools/browser/xyz");
        let v: serde_json::Value = serde_json::from_str(&e).unwrap();
        assert_eq!(v["event"], "browser:takeover");
        assert_eq!(v["session_id"], "bh-3");
        assert!(v["cdp_endpoint"].as_str().unwrap().contains("devtools"));
    }

    #[test]
    fn operator_handback_event_valid_json() {
        let e = operator_handback_event("bh-3");
        let v: serde_json::Value = serde_json::from_str(&e).unwrap();
        assert_eq!(v["event"], "browser:handback");
        assert_eq!(v["session_id"], "bh-3");
    }

    #[test]
    fn double_takeover_returns_already_owned() {
        let mut m = mgr();
        let id = m.create_session("ws://localhost:9222/devtools/browser/abc");
        m.request_takeover(&id, "first");
        let r = m.request_takeover(&id, "second");
        assert!(!r.success);
        assert!(r.evidence.contains("already owns"));
    }

    #[test]
    fn multiple_sessions_independent() {
        let mut m = mgr();
        let a = m.create_session("ws://localhost:9222/devtools/browser/aaa");
        let b = m.create_session("ws://localhost:9222/devtools/browser/bbb");
        m.request_takeover(&a, "test");
        assert_eq!(m.current_owner(&a), Some(BrowserOwner::Operator));
        assert_eq!(m.current_owner(&b), Some(BrowserOwner::Agent));
    }

    #[test]
    fn active_sessions_filters_idle() {
        let mut m = mgr();
        let id = m.create_session("ws://localhost:9222/devtools/browser/abc");
        assert_eq!(m.active_sessions().len(), 1);
        m.close_session(&id);
        assert_eq!(m.active_sessions().len(), 0);
    }

    #[test]
    fn handoff_roundtrip_preserves_state() {
        let mut m = mgr();
        let id = m.create_session("ws://localhost:9222/devtools/browser/abc");
        m.update_state(&id, sample_state());
        m.request_takeover(&id, "login");
        let r = m.request_handback(&id);
        assert!(r.success);
        let st = r.state.unwrap();
        assert_eq!(st.url, "https://target.example.com/login");
        assert_eq!(st.cookies[0].name, "session");
    }
}
