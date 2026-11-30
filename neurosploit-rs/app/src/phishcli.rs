//! `neurosploit phish …` command surface.
//!
//! Thin wrapper over `harness::phish::PhishManager`, which owns the phishlet
//! store, Evilginx lifecycle and capture log. Disabled by default: every
//! mutation fails closed until the operator enables it with an authorization
//! reference. The web console drives these same verbs.

use clap::Subcommand;
use serde_json::{json, Value};

#[derive(Subcommand)]
pub enum PhishCmd {
    /// Show policy, Evilginx status, phishlets, campaigns, captures and events.
    Status {
        #[arg(long)]
        json: bool,
    },
    /// Enable phishing for this engagement. Requires an authorization reference.
    Enable {
        /// SOW / ticket / bug-bounty URL authorizing this work.
        #[arg(long)]
        authorization: String,
        /// Authorized target brand domain (repeatable).
        #[arg(long = "domain")]
        domains: Vec<String>,
        /// Operator-owned lure domain (repeatable).
        #[arg(long = "phishing-domain")]
        phishing_domains: Vec<String>,
        /// Allow targets outside the allow-lists (explicit opt-in).
        #[arg(long)]
        allow_public: bool,
        /// Persist captured credentials (explicit opt-in).
        #[arg(long)]
        allow_capture: bool,
        /// Public IP/host Evilginx advertises.
        #[arg(long)]
        server_ip: Option<String>,
        #[arg(long)]
        json: bool,
    },
    /// Disable phishing and stop Evilginx.
    Disable {
        #[arg(long)]
        json: bool,
    },
    /// Update the stored policy without re-enabling.
    Policy {
        #[arg(long)]
        authorized_by: Option<String>,
        #[arg(long)]
        allow_public: Option<bool>,
        #[arg(long)]
        allow_capture: Option<bool>,
        #[arg(long = "domain")]
        domains: Vec<String>,
        #[arg(long = "phishing-domain")]
        phishing_domains: Vec<String>,
        #[arg(long)]
        server_ip: Option<String>,
        #[arg(long)]
        json: bool,
    },
    /// Clone and build Evilginx under the state directory.
    Install {
        #[arg(long)]
        json: bool,
    },
    /// Write the Evilginx config for a lure domain.
    Setup {
        #[arg(long)]
        server_ip: String,
        #[arg(long)]
        domain: String,
        #[arg(long = "phishing-domain")]
        phishing_domains: Vec<String>,
        #[arg(long)]
        json: bool,
    },
    /// Start Evilginx (detached) with the configured phishlets directory.
    Start {
        #[arg(long)]
        json: bool,
    },
    /// Stop the detached Evilginx process.
    Stop {
        #[arg(long)]
        json: bool,
    },
    /// Show Evilginx install / run status.
    EvilginxStatus {
        #[arg(long)]
        json: bool,
    },
    /// Phishlet management.
    Phishlet {
        #[command(subcommand)]
        cmd: PhishletCmd,
    },
    /// Campaign / lure management.
    Campaign {
        #[command(subcommand)]
        cmd: CampaignCmd,
    },
    /// Captured credential management.
    Capture {
        #[command(subcommand)]
        cmd: CaptureCmd,
    },
    /// Recent audit events from the phishing module.
    Events {
        #[arg(long, default_value_t = 50)]
        limit: usize,
        #[arg(long)]
        json: bool,
    },
}

#[derive(Subcommand)]
pub enum PhishletCmd {
    /// List phishlets and available templates.
    List {
        #[arg(long)]
        json: bool,
    },
    /// Show a phishlet record and its YAML.
    Get {
        name: String,
        #[arg(long)]
        json: bool,
    },
    /// Generate a phishlet from a template for an authorized target domain.
    Create {
        #[arg(long)]
        name: String,
        #[arg(long)]
        target_domain: String,
        #[arg(long, default_value = "generic")]
        template: String,
        #[arg(long)]
        note: Option<String>,
        #[arg(long)]
        json: bool,
    },
    /// Delete a phishlet file and record.
    Delete {
        name: String,
        #[arg(long)]
        json: bool,
    },
    /// Mark a phishlet as deployed to the Evilginx phishlets directory.
    Deploy {
        name: String,
        #[arg(long)]
        json: bool,
    },
}

#[derive(Subcommand)]
pub enum CampaignCmd {
    /// List campaigns / lures.
    List {
        #[arg(long)]
        json: bool,
    },
    /// Create a lure for a phishlet on an operator-owned hostname.
    Create {
        #[arg(long)]
        name: String,
        #[arg(long)]
        phishlet: String,
        #[arg(long)]
        hostname: String,
        #[arg(long)]
        redirect_url: Option<String>,
        #[arg(long)]
        note: Option<String>,
        #[arg(long)]
        json: bool,
    },
    /// Delete a campaign.
    Delete {
        id: String,
        #[arg(long)]
        json: bool,
    },
    /// Mark a campaign active.
    Start {
        id: String,
        #[arg(long)]
        json: bool,
    },
    /// Mark a campaign stopped.
    Stop {
        id: String,
        #[arg(long)]
        json: bool,
    },
}

#[derive(Subcommand)]
pub enum CaptureCmd {
    /// List captured credentials (secrets redacted).
    List {
        #[arg(long, default_value_t = 100)]
        limit: usize,
        #[arg(long)]
        json: bool,
    },
    /// Scrape the Evilginx log (or an exported file) for new captures.
    Sync {
        #[arg(long)]
        file: Option<String>,
        #[arg(long)]
        campaign: Option<String>,
        #[arg(long)]
        phishlet: Option<String>,
        #[arg(long)]
        hostname: Option<String>,
        #[arg(long)]
        json: bool,
    },
    /// Record a capture manually.
    Add {
        #[arg(long)]
        username: String,
        #[arg(long)]
        password: String,
        #[arg(long)]
        cookies: Option<String>,
        #[arg(long)]
        campaign: Option<String>,
        #[arg(long)]
        phishlet: Option<String>,
        #[arg(long)]
        hostname: Option<String>,
        #[arg(long)]
        json: bool,
    },
}

pub async fn handle_phish(cmd: PhishCmd) -> anyhow::Result<()> {
    let mgr = harness::phish::PhishManager::open(harness::phish::phish_dir())
        .await
        .map_err(|e| anyhow::anyhow!(e))?;

    let out: Value = match cmd {
        PhishCmd::Status { .. } => Ok(mgr.status().await),
        PhishCmd::Enable {
            authorization,
            domains,
            phishing_domains,
            allow_public,
            allow_capture,
            server_ip,
            ..
        } => {
            mgr.enable(
                &authorization,
                domains,
                phishing_domains,
                allow_public,
                allow_capture,
                server_ip.unwrap_or_default(),
            )
            .await
        }
        PhishCmd::Disable { .. } => Ok(mgr.disable().await),
        PhishCmd::Policy {
            authorized_by,
            allow_public,
            allow_capture,
            domains,
            phishing_domains,
            server_ip,
            ..
        } => {
            let mut patch = serde_json::Map::new();
            if let Some(v) = authorized_by {
                patch.insert("authorized_by".into(), json!(v));
            }
            if let Some(v) = allow_public {
                patch.insert("allow_public".into(), json!(v));
            }
            if let Some(v) = allow_capture {
                patch.insert("allow_capture".into(), json!(v));
            }
            if let Some(v) = server_ip {
                patch.insert("server_ip".into(), json!(v));
            }
            if !domains.is_empty() {
                patch.insert("allowed_domains".into(), json!(domains));
            }
            if !phishing_domains.is_empty() {
                patch.insert("phishing_domains".into(), json!(phishing_domains));
            }
            mgr.set_policy(&Value::Object(patch)).await
        }
        PhishCmd::Install { .. } => mgr.install().await,
        PhishCmd::Setup {
            server_ip,
            domain,
            phishing_domains,
            ..
        } => mgr.setup(&server_ip, &domain, phishing_domains).await,
        PhishCmd::Start { .. } => mgr.start().await,
        PhishCmd::Stop { .. } => mgr.stop().await,
        PhishCmd::EvilginxStatus { .. } => Ok(mgr.evilginx_status().await),
        PhishCmd::Phishlet { cmd } => handle_phishlet(&mgr, cmd).await,
        PhishCmd::Campaign { cmd } => handle_campaign(&mgr, cmd).await,
        PhishCmd::Capture { cmd } => handle_capture(&mgr, cmd).await,
        PhishCmd::Events { limit, .. } => Ok(mgr.events(limit).await),
    }
    .map_err(|e: String| anyhow::anyhow!(e))?;

    println!(
        "{}",
        serde_json::to_string_pretty(&out).unwrap_or_else(|_| "{}".into())
    );
    Ok(())
}

async fn handle_phishlet(
    mgr: &std::sync::Arc<harness::phish::PhishManager>,
    cmd: PhishletCmd,
) -> Result<Value, String> {
    match cmd {
        PhishletCmd::List { .. } => Ok(mgr.phishlet_list().await),
        PhishletCmd::Get { name, .. } => mgr.phishlet_get(&name).await,
        PhishletCmd::Create {
            name,
            target_domain,
            template,
            note,
            ..
        } => {
            mgr.phishlet_create(&name, &target_domain, &template, &note.unwrap_or_default())
                .await
        }
        PhishletCmd::Delete { name, .. } => mgr.phishlet_delete(&name).await,
        PhishletCmd::Deploy { name, .. } => mgr.phishlet_deploy(&name).await,
    }
}

async fn handle_campaign(
    mgr: &std::sync::Arc<harness::phish::PhishManager>,
    cmd: CampaignCmd,
) -> Result<Value, String> {
    match cmd {
        CampaignCmd::List { .. } => Ok(mgr.campaign_list().await),
        CampaignCmd::Create {
            name,
            phishlet,
            hostname,
            redirect_url,
            note,
            ..
        } => {
            mgr.campaign_create(
                &name,
                &phishlet,
                &hostname,
                &redirect_url.unwrap_or_default(),
                &note.unwrap_or_default(),
            )
            .await
        }
        CampaignCmd::Delete { id, .. } => mgr.campaign_delete(&id).await,
        CampaignCmd::Start { id, .. } => mgr.campaign_start(&id).await,
        CampaignCmd::Stop { id, .. } => mgr.campaign_stop(&id).await,
    }
}

async fn handle_capture(
    mgr: &std::sync::Arc<harness::phish::PhishManager>,
    cmd: CaptureCmd,
) -> Result<Value, String> {
    match cmd {
        CaptureCmd::List { limit, .. } => Ok(mgr.capture_list(limit).await),
        CaptureCmd::Sync {
            file,
            campaign,
            phishlet,
            hostname,
            ..
        } => {
            mgr.capture_sync(
                file,
                &campaign.unwrap_or_default(),
                &phishlet.unwrap_or_default(),
                &hostname.unwrap_or_default(),
            )
            .await
        }
        CaptureCmd::Add {
            username,
            password,
            cookies,
            campaign,
            phishlet,
            hostname,
            ..
        } => {
            mgr.capture_import(
                &campaign.unwrap_or_default(),
                &phishlet.unwrap_or_default(),
                &hostname.unwrap_or_default(),
                &username,
                &password,
                &cookies.unwrap_or_default(),
                "",
                "",
                "manual",
            )
            .await
        }
    }
}
