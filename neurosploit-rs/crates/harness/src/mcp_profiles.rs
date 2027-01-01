//! Pre-configured MCP tool profiles for different testing modes.
//!
//! Each [`Profile`] maps to a curated set of MCP tools, server configuration,
//! and prompt context appropriate for a specific engagement type (web, mobile,
//! binary analysis, etc.). Profiles integrate with the MCP hot-reload system
//! in `mcp_hot_reload.rs` to swap tool sets at runtime.

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

// ---------------------------------------------------------------------------
// Profile enum
// ---------------------------------------------------------------------------

/// Supported testing profiles.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Profile {
    Web,
    MobileAndroid,
    MobileIos,
    BinaryAnalysis,
    BurpSuite,
    CobaltStrike,
    SliverC2,
    AdaptixC2,
    HavocC2,
    MythicC2,
    NukeratC2,
    Infra,
    Ad,
    Cloud,
    Kali,
    Nmap,
    Full,
    Custom(String),
}

// ---------------------------------------------------------------------------
// McpProfile
// ---------------------------------------------------------------------------

/// A fully-resolved MCP profile ready for activation.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct McpProfile {
    /// Human-readable name.
    pub name: String,
    /// One-line description of the profile's purpose.
    pub description: String,
    /// MCP server name to register via hot-reload.
    pub server_name: String,
    /// Tool names relevant to this profile.
    pub tools: Vec<String>,
    /// Server configuration JSON passed to `add_server()`.
    pub config: Value,
}

// ---------------------------------------------------------------------------
// Profile -> McpProfile
// ---------------------------------------------------------------------------

/// Return the preset [`McpProfile`] for the given profile variant.
pub fn profile(p: &Profile) -> McpProfile {
    match p {
        Profile::Web => McpProfile {
            name: "Web".into(),
            description: "Playwright-based web application testing".into(),
            server_name: "playwright".into(),
            tools: tool_allowlist(p),
            config: json!({
                "command": "npx",
                "args": ["-y", "@anthropic-ai/mcp-playwright"],
                "env": {}
            }),
        },
        Profile::MobileAndroid => McpProfile {
            name: "Mobile Android".into(),
            description: "REA-powered APK / Android binary analysis".into(),
            server_name: "rea".into(),
            tools: tool_allowlist(p),
            config: json!({
                "command": "rea",
                "args": ["--mode", "android"],
                "env": {}
            }),
        },
        Profile::MobileIos => McpProfile {
            name: "Mobile iOS".into(),
            description: "REA-powered IPA / iOS binary analysis".into(),
            server_name: "rea".into(),
            tools: tool_allowlist(p),
            config: json!({
                "command": "rea",
                "args": ["--mode", "ios"],
                "env": {}
            }),
        },
        Profile::BinaryAnalysis => McpProfile {
            name: "Binary Analysis".into(),
            description: "REA-powered native binary reverse engineering".into(),
            server_name: "rea".into(),
            tools: tool_allowlist(p),
            config: json!({
                "command": "rea",
                "args": ["--mode", "binary"],
                "env": {}
            }),
        },
        Profile::BurpSuite => McpProfile {
            name: "Burp Suite".into(),
            description: "Burp Suite REST API integration (placeholder)".into(),
            server_name: "burpsuite".into(),
            tools: tool_allowlist(p),
            config: json!({
                "base_url": "http://127.0.0.1:1337/v0.1",
                "api_key": "",
                "env": {}
            }),
        },
        // Official Cobalt Strike MCP (github.com/Cobalt-Strike/cobaltstrike-mcp-server).
        // It is an HTTP-transport MCP served by the team server (Cobalt Strike
        // 4.13+), not a stdio child — point `CS_MCP_URL` at it (default
        // http://teamserver:50051/mcp) and keep the credentials in the env.
        Profile::CobaltStrike => McpProfile {
            name: "Cobalt Strike".into(),
            description: "Cobalt Strike team-server C2 via the official HTTP MCP".into(),
            server_name: "cobaltstrike".into(),
            tools: tool_allowlist(p),
            config: json!({
                "transport": "http",
                "url": "http://teamserver:50051/mcp",
                "env": {
                    "CS_MCP_URL": "https://localhost:50443",
                    "CS_MCP_USERNAME": "mcp",
                    "CS_MCP_PASSWORD": "",
                    "CS_MCP_VERIFY_SSL": "false"
                }
            }),
        },
        Profile::SliverC2 => McpProfile {
            name: "Sliver C2".into(),
            description: "Sliver C2 framework via sec-sliver-c2-mcp (stdio MCP)".into(),
            server_name: "sliver-c2".into(),
            tools: tool_allowlist(p),
            config: json!({
                "command": "node",
                "args": [
                    "${NEUROSPLOIT_SLIVER_MCP_PATH:-/opt/sec-sliver-c2-mcp}/dist/index.js",
                    "--operator-config",
                    "${SLIVER_OPERATOR_CONFIG:-/etc/sliver/operator.cfg}"
                ],
                "env": {
                    "SLIVER_OPERATOR_CONFIG": "",
                    "PYTHON_PATH": "python3",
                    "SLIVER_TIMEOUT": "30000"
                }
            }),
        },
        Profile::AdaptixC2 => McpProfile {
            name: "Adaptix C2".into(),
            description: "AdaptixC2 framework via Python MCP (beacons, BOFs, Kerberos, execute-assembly)".into(),
            server_name: "adaptix-c2".into(),
            tools: tool_allowlist(p),
            config: json!({
                "command": "uv",
                "args": [
                    "--directory",
                    "${NEUROSPLOIT_ADAPTIX_MCP_PATH:-/opt/AdaptixC2_mcp}",
                    "run",
                    "AdaptixC2_mcp.py"
                ],
                "env": {
                    "ADAPTIX_ENDPOINT": "",
                    "ADAPTIX_USERNAME": "neurosploit",
                    "ADAPTIX_PASSWORD": ""
                }
            }),
        },
        Profile::HavocC2 => McpProfile {
            name: "Havoc C2".into(),
            description: "Havoc C2 framework via Python teamserver MCP (demons, BOFs, .NET, token manipulation)".into(),
            server_name: "havoc-c2".into(),
            tools: tool_allowlist(p),
            config: json!({
                "command": "python3",
                "args": [
                    "${NEUROSPLOIT_HAVOC_MCP_PATH:-/opt/havoc-c2-mcp}/havoc_mcp.py"
                ],
                "env": {
                    "HAVOC_TEAMSERVER_HOST": "",
                    "HAVOC_TEAMSERVER_PORT": "40056",
                    "HAVOC_USERNAME": "neurosploit",
                    "HAVOC_PASSWORD": ""
                }
            }),
        },
        Profile::MythicC2 => McpProfile {
            name: "Mythic C2".into(),
            description: "Mythic C2 framework via REST API MCP (multi-agent: Apollo, Poseidon, Medusa)".into(),
            server_name: "mythic-c2".into(),
            tools: tool_allowlist(p),
            config: json!({
                "command": "python3",
                "args": [
                    "${NEUROSPLOIT_MYTHIC_MCP_PATH:-/opt/mythic-c2-mcp}/mythic_mcp.py"
                ],
                "env": {
                    "MYTHIC_SERVER_HOST": "",
                    "MYTHIC_SERVER_PORT": "7443",
                    "MYTHIC_API_KEY": "",
                    "MYTHIC_USERNAME": "neurosploit",
                    "MYTHIC_PASSWORD": ""
                }
            }),
        },
        // Nukerat's own MCP server: 56 tools over Streamable HTTP, default 127.0.0.1:9100/mcp, bearer
        // token from server.conf → [mcp.http] access_token. Sessions are named by `tag`, and every tool
        // takes `host_tag` — the numeric `id` it also reports is the database key and is not accepted
        // anywhere, which is what made `c2x task` fail against it.
        Profile::NukeratC2 => McpProfile {
            name: "Nukerat C2".into(),
            description: "Nukerat C2 framework via its built-in MCP server (sessions by tag, terminal, files, screenshots)".into(),
            server_name: "nukerat".into(),
            tools: tool_allowlist(p),
            config: json!({
                "transport": "http",
                "url": "http://127.0.0.1:9100/mcp",
                "env": {
                    "NUKERAT_MCP_URL": "http://127.0.0.1:9100/mcp",
                    "NUKERAT_MCP_TOKEN": ""
                }
            }),
        },
        Profile::Infra => McpProfile {
            name: "Infra".into(),
            description: "Network/infra testing with an Nmap MCP server".into(),
            server_name: "nmap".into(),
            tools: tool_allowlist(p),
            config: json!({
                "command": "npx",
                "args": ["-y", "gc-nmap-mcp"],
                "env": { "NMAP_PATH": "nmap" }
            }),
        },
        Profile::Ad => McpProfile {
            name: "Active Directory".into(),
            description: "AD assessment with a Kali MCP tool server".into(),
            server_name: "kali".into(),
            tools: tool_allowlist(p),
            config: json!({ "command": "kali-mcp", "args": [], "env": {} }),
        },
        Profile::Cloud => McpProfile {
            name: "Cloud".into(),
            description: "Cloud/container assessment (Kali MCP for cloud CLIs)".into(),
            server_name: "kali".into(),
            tools: tool_allowlist(p),
            config: json!({ "command": "kali-mcp", "args": [], "env": {} }),
        },
        Profile::Kali => McpProfile {
            name: "Kali".into(),
            description: "Full Kali Linux MCP tool server (80+ tools)".into(),
            server_name: "kali".into(),
            tools: tool_allowlist(p),
            config: json!({ "command": "kali-mcp", "args": [], "env": {} }),
        },
        Profile::Nmap => McpProfile {
            name: "Nmap".into(),
            description: "Nmap MCP server for port/service discovery".into(),
            server_name: "nmap".into(),
            tools: tool_allowlist(p),
            config: json!({
                "command": "npx",
                "args": ["-y", "gc-nmap-mcp"],
                "env": { "NMAP_PATH": "nmap" }
            }),
        },
        Profile::Full => McpProfile {
            name: "Full".into(),
            description: "Playwright browser plus external tool servers via --mcp-server".into(),
            server_name: "playwright".into(),
            tools: tool_allowlist(p),
            config: json!({
                "command": "npx",
                "args": ["-y", "@playwright/mcp@latest", "--headless", "--isolated"],
                "env": {}
            }),
        },
        Profile::Custom(ref name) => McpProfile {
            name: format!("Custom: {name}"),
            description: format!("User-defined custom profile '{name}'"),
            server_name: name.clone(),
            tools: Vec::new(),
            config: json!({}),
        },
    }
}

// ---------------------------------------------------------------------------
// Catalogue
// ---------------------------------------------------------------------------

/// List every built-in profile with a short description.
pub fn all_profiles() -> Vec<(Profile, &'static str)> {
    vec![
        (Profile::Web, "Playwright-based web application testing"),
        (
            Profile::MobileAndroid,
            "REA-powered APK / Android binary analysis",
        ),
        (
            Profile::MobileIos,
            "REA-powered IPA / iOS binary analysis",
        ),
        (
            Profile::BinaryAnalysis,
            "REA-powered native binary reverse engineering",
        ),
        (
            Profile::BurpSuite,
            "Burp Suite REST API integration (placeholder)",
        ),
        (
            Profile::CobaltStrike,
            "Cobalt Strike team-server C2 via the official HTTP MCP",
        ),
        (
            Profile::SliverC2,
            "Sliver C2 framework via sec-sliver-c2-mcp (sessions, beacons, listeners, pivoting)",
        ),
        (
            Profile::AdaptixC2,
            "AdaptixC2 framework (beacons, BOFs, Kerberos, execute-assembly, SOCKS, port-forwarding)",
        ),
        (
            Profile::HavocC2,
            "Havoc C2 framework (demons, BOFs, .NET assembly, token manipulation, SMB pivoting)",
        ),
        (
            Profile::MythicC2,
            "Mythic C2 framework (multi-agent: Apollo/Poseidon/Medusa, lateral movement, persistence)",
        ),
        (
            Profile::NukeratC2,
            "Nukerat C2 framework via its built-in MCP server (sessions by tag, terminal, files, screenshots)",
        ),
        (Profile::Infra, "Network/infra testing with Nmap MCP"),
        (Profile::Ad, "Active Directory testing with Kali MCP"),
        (Profile::Cloud, "Cloud/container tooling via Kali MCP"),
        (Profile::Kali, "Full Kali Linux MCP tool server"),
        (Profile::Nmap, "Nmap MCP server"),
        (Profile::Full, "Playwright + external tool servers"),
    ]
}

// ---------------------------------------------------------------------------
// Tool allow-lists
// ---------------------------------------------------------------------------

/// Return the MCP tool names relevant to `p`.
pub fn tool_allowlist(p: &Profile) -> Vec<String> {
    let names: &[&str] = match p {
        Profile::Web => &[
            "browser_navigate",
            "browser_click",
            "browser_fill_form",
            "browser_snapshot",
            "browser_take_screenshot",
            "browser_press_key",
            "browser_type",
            "browser_select_option",
            "browser_hover",
            "browser_tabs",
            "browser_navigate_back",
            "browser_evaluate",
            "browser_console_messages",
            "browser_network_requests",
            "browser_find",
            "browser_wait_for",
        ],
        Profile::MobileAndroid => &[
            "open_binary",
            "extract_artifact",
            "batch_decompile",
            "search_strings",
            "analyze_javascript_application",
            "survey_binary",
            "list_strings",
            "inspect_artifact",
        ],
        Profile::MobileIos => &[
            "inspect_macho",
            "inspect_plist",
            "inspect_signature",
            "analyze_swift_types",
            "extract_artifact",
            "decode_interface_builder",
            "inspect_asset_catalog",
        ],
        Profile::BinaryAnalysis => &[
            "open_binary",
            "survey_binary",
            "batch_decompile",
            "trace_data_flow",
            "build_call_path",
            "search_strings",
            "procedure_pseudo_code",
            "procedure_assembly",
            "get_call_graph",
            "list_procedures",
        ],
        Profile::BurpSuite => &[
            "scan",
            "get_issues",
            "proxy_history",
            "send_to_repeater",
        ],
        Profile::CobaltStrike => &[
            "cs_list_beacons",
            "cs_list_commands",
            "cs_execute_command",
            "cs_list_command_executions",
            "cs_read_command_output",
            "cs_list_artifacts",
            "cs_upload_artifact",
            "cs_list_downloads",
            "cs_fetch_download",
            "cs_list_screenshots",
            "cs_fetch_screenshot",
            "cs_get_team_server",
        ],
        Profile::SliverC2 => &[
            "sliver_version", "sliver_operators",
            "sliver_sessions", "sliver_kill_session",
            "sliver_beacons",
            "sliver_listeners", "sliver_start_mtls", "sliver_start_https",
            "sliver_ls", "sliver_cd", "sliver_pwd", "sliver_download", "sliver_upload",
            "sliver_execute", "sliver_shell",
            "sliver_ps", "sliver_ifconfig", "sliver_netstat", "sliver_screenshot",
            "sliver_pivot_listeners", "sliver_pivot_start_tcp",
            "sliver_creds", "sliver_hosts",
        ],
        Profile::AdaptixC2 => &[
            "get_live_beacons",
            "cat", "cd", "cp", "disks", "download", "ls", "mkdir", "mv", "pwd", "rm", "upload",
            "execute_bof", "execute_assembly", "powershell",
            "getuid", "whoami", "ps_list", "ps_kill",
            "ipconfig", "netstat", "arp", "routeprint", "listdns", "env",
            "link_smb", "link_tcp", "unlink",
            "lportfwd_start", "lportfwd_stop", "rportfwd_start", "rportfwd_stop",
            "socks_start", "socks_stop",
            "sleep", "jobs_list", "jobs_kill",
            "hashdump", "credman", "autologon",
            "kerbeus_asreproasting", "kerbeus_kerberoasting", "kerbeus_asktgt", "kerbeus_asktgs",
            "kerbeus_dump", "kerbeus_klist", "kerbeus_ptt", "kerbeus_hash",
            "kerbeus_s4u", "kerbeus_tgtdeleg", "kerbeus_triage",
            "getsystem_token", "uacbybass_sspi", "uacbybass_regshellcmd", "rev2self",
            "privcheck_alwayselevated", "privcheck_hijackablepath", "privcheck_tokenpriv",
            "privcheck_unattendfiles", "privcheck_unquotedsvc", "privcheck_vulndrivers",
            "quser", "uptime", "useridletime", "winver", "cacls",
            "findobj_module", "findobj_prochandle", "process_conn",
            "exfil_start", "exfil_stop", "exfil_cancel",
        ],
        Profile::HavocC2 => &[
            "havoc_demons", "havoc_listeners",
            "havoc_demon_shell", "havoc_demon_upload", "havoc_demon_download",
            "havoc_demon_ps", "havoc_demon_inject",
            "havoc_demon_token", "havoc_demon_pivot",
            "havoc_demon_dotnet", "havoc_demon_bof",
            "havoc_demon_sleep", "havoc_demon_exit",
            "havoc_creds", "havoc_net_interfaces",
        ],
        Profile::MythicC2 => &[
            "mythic_callbacks", "mythic_tasks", "mythic_payloads",
            "mythic_credentials", "mythic_files", "mythic_processes",
            "mythic_shell", "mythic_keylog", "mythic_screenshot",
            "mythic_socks", "mythic_portfwd",
            "mythic_assembly", "mythic_bof", "mythic_tokens",
            "mythic_lateral", "mythic_persist",
        ],
        Profile::NukeratC2 => &[
            "nukerat_list_sessions", "nukerat_list_hosts", "nukerat_host_info",
            "nukerat_terminal_command", "nukerat_list_files", "nukerat_download_file",
            "nukerat_upload_file", "nukerat_screenshot", "nukerat_list_processes",
            "nukerat_kill_process", "nukerat_list_listeners", "nukerat_build_payload",
        ],
        Profile::Infra | Profile::Nmap => &[
            "do-nmap", "nmap_scan", "nmap_service_scan", "nmap_vuln_scan",
            "nmap_os_detect", "nmap_ping_sweep",
        ],
        Profile::Ad => &[
            "netexec", "enum4linux_ng", "ldapsearch", "smbclient", "rpcclient",
            "impacket", "kerbrute", "certipy", "bloodhound",
        ],
        Profile::Cloud => &[
            "trivy", "prowler", "scoutsuite", "checkov", "kube_bench", "kube_hunter",
            "cloud_enum", "s3scanner",
        ],
        Profile::Kali | Profile::Full => &[
            "nmap", "sqlmap", "nikto", "gobuster", "ffuf", "nuclei", "whatweb",
            "httpx_probe", "hydra", "john", "searchsploit", "enum4linux", "smbclient",
        ],
        Profile::Custom(_) => &[],
    };
    names.iter().map(|s| (*s).to_string()).collect()
}

// ---------------------------------------------------------------------------
// Prompt context
// ---------------------------------------------------------------------------

/// Return context text to inject into agent prompts for `p`.
pub fn prompt_context(p: &Profile) -> String {
    let tools = tool_allowlist(p);
    let tool_list = tools.join(", ");

    match p {
        Profile::Web => format!(
            "You are operating in WEB testing mode. \
             Use Playwright MCP tools to interact with the target web application. \
             Available tools: {tool_list}. \
             Prefer snapshots over screenshots for speed; use screenshots only \
             when visual verification is required."
        ),
        Profile::MobileAndroid => format!(
            "You are operating in MOBILE ANDROID testing mode. \
             Use REA MCP tools to analyze APK files and Android binaries. \
             Available tools: {tool_list}. \
             Start by opening the binary, then survey its structure before \
             diving into decompilation."
        ),
        Profile::MobileIos => format!(
            "You are operating in MOBILE iOS testing mode. \
             Use REA MCP tools to analyze IPA files and iOS binaries. \
             Available tools: {tool_list}. \
             Check the Mach-O header, plist, and code signature before \
             inspecting Swift types and Interface Builder files."
        ),
        Profile::BinaryAnalysis => format!(
            "You are operating in BINARY ANALYSIS mode. \
             Use REA MCP tools for native binary reverse engineering. \
             Available tools: {tool_list}. \
             Open the binary, survey it, then trace data flow and call paths \
             to identify interesting code paths."
        ),
        Profile::BurpSuite => format!(
            "You are operating in BURP SUITE mode. \
             Use the Burp Suite REST API to drive scans and inspect results. \
             Available tools: {tool_list}. \
             Note: this profile is a placeholder; ensure the Burp REST API \
             is running before invoking tools."
        ),
        Profile::CobaltStrike => format!(
            "You are operating in COBALT STRIKE mode through the official team-server MCP. \
             Available tools: {tool_list}. Use cs_list_beacons to establish the current session \
             inventory before acting, cs_execute_command to run one authorized command at a time, \
             and cs_read_command_output for the receipt. Every action is attributable to the \
             engagement — stay inside the authorized hosts, never run destructive or \
             persistence-changing commands unless the operator explicitly approved them, \
             and put the raw command output into the finding evidence."
        ),
        Profile::SliverC2 => format!(
            "You are operating in SLIVER C2 mode through the sec-sliver-c2-mcp server. \
             Available tools: {tool_list}. Use sliver_sessions and sliver_beacons to inventory \
             active implants before acting. Use sliver_listeners to check existing infrastructure, \
             sliver_start_mtls or sliver_start_https to establish new listeners when needed. \
             For post-exploitation: sliver_execute for precise commands, sliver_shell for \
             interactive shells, sliver_ls/sliver_download for file access, sliver_ps/sliver_ifconfig/ \
             sliver_netstat for enumeration. Use sliver_pivot_start_tcp for lateral movement. \
             sliver_creds and sliver_hosts provide harvested intelligence. Every action is \
             attributable — stay inside authorized hosts, never run destructive or \
             persistence-changing commands unless the operator explicitly approved them, \
             and capture raw command output as finding evidence."
        ),
        Profile::AdaptixC2 => format!(
            "You are operating in ADAPTIX C2 mode through the AdaptixC2 MCP server. \
             Available tools: {tool_list}. Use get_live_beacons to inventory active agents \
             before any action. This C2 provides deep Windows post-exploitation: \
             execute_assembly for .NET tools (SharpHound, Rubeus, Certify, Seatbelt), \
             execute_bof for Beacon Object Files, and powershell for scripts. \
             Kerberos attacks: kerbeus_kerberoasting, kerbeus_asreproasting, kerbeus_asktgt, \
             kerbeus_ptt for pass-the-ticket. Credential access: hashdump, credman, autologon. \
             Privilege escalation: getsystem_token, uacbybass_sspi, privcheck_* for enumeration. \
             Lateral movement: link_smb/link_tcp for agent linking, lportfwd/rportfwd for \
             port forwarding, socks_start for SOCKS proxy. Network recon: ipconfig, netstat, \
             arp, routeprint, listdns. Every action is attributable — stay inside authorized \
             hosts, capture raw output as evidence, and never run destructive commands \
             unless the operator explicitly approved them."
        ),
        Profile::HavocC2 => format!(
            "You are operating in HAVOC C2 mode through the Havoc teamserver MCP. \
             Available tools: {tool_list}. Use havoc_demons to inventory active demon \
             sessions before acting. Use havoc_listeners to check/create listeners \
             (HTTP/HTTPS/SMB). Post-exploitation: havoc_demon_shell for command execution, \
             havoc_demon_ps for process listing, havoc_demon_upload/havoc_demon_download \
             for file transfer. Advanced: havoc_demon_dotnet for .NET assembly execution \
             (SharpHound, Rubeus, Seatbelt), havoc_demon_bof for Beacon Object Files, \
             havoc_demon_inject for shellcode injection. Privilege escalation: \
             havoc_demon_token for token steal/make/revert. Lateral movement: \
             havoc_demon_pivot for SMB pivoting. Intelligence: havoc_creds for credential \
             store, havoc_net_interfaces for network recon. Every action is attributable — \
             stay inside authorized hosts, capture raw output as evidence, and never run \
             destructive commands unless the operator explicitly approved them."
        ),
        Profile::MythicC2 => format!(
            "You are operating in MYTHIC C2 mode through the Mythic REST API MCP. \
             Available tools: {tool_list}. Mythic supports multiple agent types \
             (Apollo for Windows, Poseidon for Linux/macOS, Medusa for Python). \
             Use mythic_callbacks to inventory active callbacks before acting. \
             Use mythic_tasks to create and monitor tasks on callbacks. \
             Post-exploitation: mythic_shell for command execution, mythic_files for \
             file browser/download/upload, mythic_processes for process listing, \
             mythic_screenshot for visual recon. Advanced: mythic_assembly for .NET \
             execution, mythic_bof for BOFs, mythic_tokens for token manipulation. \
             Credential access: mythic_credentials for the credential store, \
             mythic_keylog for keylogger data. Lateral movement: mythic_lateral for \
             psexec/wmi/ssh pivoting, mythic_socks for SOCKS proxy, mythic_portfwd for \
             port forwarding. Persistence: mythic_persist for persistence mechanisms \
             (only with explicit operator authorization). Every action is attributable — \
             stay inside authorized hosts, capture raw output as evidence, and never \
             establish persistence or lateral movement without explicit approval."
        ),
        Profile::NukeratC2 => format!(
            "You are operating in NUKERAT C2 mode through Nukerat's built-in MCP server. \
             Available tools: {tool_list}. \
             A session is identified by its TAG, not by the numeric id that nukerat_list_sessions also \
             reports: the id is the team server's database key and no tool accepts it. Every tool that \
             acts on a session takes `host_tag`, so read the `tag` field and pass that. \
             Inventory with nukerat_list_sessions before acting, and check `last_seen` — it is an \
             ISO-8601 timestamp, and a session that has not checked in recently will swallow a command \
             without running it. Execute with nukerat_terminal_command(host_tag, command). \
             Every action is attributable — stay inside authorized hosts, capture raw output as \
             evidence, and never establish persistence or move laterally without explicit approval."
        ),
        Profile::Infra => format!(
            "You are operating in INFRA/NETWORK testing mode. Use the Nmap MCP server for \
             host discovery, port/service identification and NSE checks. Available tools: {tool_list}. \
             Keep scans targeted and within the authorized scope; prefer -sV over full-range scans."
        ),
        Profile::Ad => format!(
            "You are operating in ACTIVE DIRECTORY testing mode. Use the Kali MCP server for \
             SMB/LDAP/Kerberos enumeration, credential validation and authenticated checks. \
             Available tools: {tool_list}. Reuse credentials already proven in the engagement; \
             never brute-force or run destructive actions."
        ),
        Profile::Cloud => format!(
            "You are operating in CLOUD/CONTAINER testing mode. Use the Kali MCP server for \
             cloud CLIs and container scanners. Available tools: {tool_list}. Read-only discovery \
             first; never delete/modify cloud resources."
        ),
        Profile::Kali | Profile::Full => format!(
            "You are operating in TOOLBOX mode with a Kali Linux MCP server. Real pentest tools are \
             available as MCP tools: {tool_list}. Prefer the right tool over hand-rolled scripts; \
             stay in scope and avoid destructive/DoS actions."
        ),
        Profile::Nmap => format!(
            "You are operating in NMAP mode. Use the Nmap MCP server for port/service discovery. \
             Available tools: {tool_list}. Keep scans targeted and authorized."
        ),
        Profile::Custom(ref name) => format!(
            "You are operating with the custom profile '{name}'. \
             No predefined tools are configured; add tools via the \
             McpProfile struct before activating."
        ),
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn profiles_have_non_empty_tools() {
        for (p, _desc) in all_profiles() {
            let mcp = profile(&p);
            assert!(
                !mcp.tools.is_empty(),
                "Profile {:?} must have at least one tool",
                p
            );
        }
    }

    #[test]
    fn prompt_context_mentions_tools() {
        for (p, _desc) in all_profiles() {
            let ctx = prompt_context(&p);
            let tools = tool_allowlist(&p);
            for tool in &tools {
                assert!(
                    ctx.contains(tool),
                    "Prompt context for {:?} should mention tool '{}'",
                    p,
                    tool
                );
            }
        }
    }

    #[test]
    fn all_profiles_covers_every_variant() {
        let listed: Vec<Profile> = all_profiles().into_iter().map(|(p, _)| p).collect();

        // Every built-in variant must appear in all_profiles().
        let expected = vec![
            Profile::Web,
            Profile::MobileAndroid,
            Profile::MobileIos,
            Profile::BinaryAnalysis,
            Profile::BurpSuite,
            Profile::CobaltStrike,
            Profile::Infra,
            Profile::Ad,
            Profile::Cloud,
            Profile::Kali,
            Profile::Nmap,
            Profile::Full,
        ];

        for variant in &expected {
            assert!(
                listed.contains(variant),
                "all_profiles() is missing {:?}",
                variant
            );
        }

        // Custom is intentionally excluded from the catalogue.
        assert!(
            !listed.contains(&Profile::Custom("x".into())),
            "Custom should not appear in all_profiles()"
        );
    }
}
