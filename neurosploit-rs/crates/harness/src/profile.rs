//! Engagement profiles: which agents belong to which kind of engagement.
//!
//! `host` used to hand every infrastructure agent to every host run, so an
//! internal-network test with no domain still ran Kerberoasting and DCSync, an
//! Active Directory test ran Linux cron checks, and a "cloud" run was just a host
//! run with a label. A profile restricts the catalog to the agents that make
//! sense for the engagement; an operator's explicit `--only` always wins.
//!
//! - `network` — hosts, services, Linux/Windows hosts. No AD assumed.
//! - `ad`      — Active Directory: the `ad_*` agents plus Windows/SMB and the
//!               service scan that finds the domain controllers.
//! - `cloud:<aws|azure|gcp>` — that provider's agents and the shared cloud recon.
//! - `web`     — web-application agents only; drops the ones that need a direct
//!               database, container or cluster-API foothold rather than HTTP.

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Profile {
    Network,
    Ad,
    Cloud(String),
    Web,
    /// A mobile or native artifact of one platform.
    Mobile(crate::artifact::Platform),
}

/// Agents in the web library that need a non-HTTP foothold (direct DB, Docker
/// socket, cluster API with credentials, cloud IAM with credentials).
const NOT_WEB: &[&str] = &[
    "postgres_superuser_rce",
    "docker_socket_exposure",
    "k8s_exposed_kubelet",
    "k8s_rbac_misconfig",
    "cloud_iam_privesc",
];

const CLOUD_PROVIDERS: &[&str] = &["aws", "azure", "gcp"];

fn is_cloud_agent(name: &str) -> bool {
    CLOUD_PROVIDERS.iter().any(|p| name.starts_with(&format!("{p}_"))) || name.starts_with("cloud_")
}

impl Profile {
    /// `network` · `ad` · `web` · `cloud:aws` (`cloud` alone is not valid: a cloud
    /// run needs to know which provider).
    pub fn parse(s: &str) -> Option<Profile> {
        let l = s.trim().to_ascii_lowercase();
        match l.as_str() {
            "network" | "internal" => Some(Profile::Network),
            "ad" | "active-directory" | "activedirectory" => Some(Profile::Ad),
            "web" => Some(Profile::Web),
            "android" => Some(Profile::Mobile(crate::artifact::Platform::Android)),
            "ios" => Some(Profile::Mobile(crate::artifact::Platform::Ios)),
            "binary" => Some(Profile::Mobile(crate::artifact::Platform::Binary)),
            _ => l.strip_prefix("cloud:").and_then(normalize_provider).map(|p| Profile::Cloud(p.to_string())),
        }
    }

    pub fn as_string(&self) -> String {
        match self {
            Profile::Network => "network".into(),
            Profile::Ad => "ad".into(),
            Profile::Web => "web".into(),
            Profile::Cloud(p) => format!("cloud:{p}"),
            Profile::Mobile(p) => p.as_str().to_string(),
        }
    }

    /// Should an agent with this name run under the profile?
    pub fn keep(&self, name: &str) -> bool {
        match self {
            Profile::Web => !NOT_WEB.contains(&name),
            Profile::Mobile(crate::artifact::Platform::Android) => name.starts_with("android_") || name.starts_with("mobile_"),
            Profile::Mobile(crate::artifact::Platform::Ios) => name.starts_with("ios_") || name.starts_with("mobile_"),
            // A native binary is not an app bundle: the app-store agents and the
            // app-specific shared ones (SDK/endpoint inventory) do not apply.
            Profile::Mobile(crate::artifact::Platform::Binary) => name.starts_with("binary_"),
            Profile::Cloud(p) => name.starts_with(&format!("{p}_")) || name == "cloud_recon_footprint",
            Profile::Ad => {
                // A domain is rarely pure Windows (Samba DCs, Linux-joined
                // workstations, a jump host used to reach the DC) — keep the
                // Linux agents too, not just ad_/windows_.
                name.starts_with("ad_")
                    || name.starts_with("windows_")
                    || name.starts_with("linux_")
                    || name == "infra_smb_enum"
                    || name == "infra_port_service_scan"
            }
            Profile::Network => !name.starts_with("ad_") && !is_cloud_agent(name),
        }
    }

    pub fn retain(&self, agents: &mut Vec<crate::agents::Agent>) {
        agents.retain(|a| self.keep(&a.name));
    }

    /// Orientation added to the recon prompt so it surveys the right thing.
    pub fn recon_hint(&self) -> &'static str {
        match self {
            Profile::Network => "ENGAGEMENT TYPE: internal network. Map live hosts, open services, OS and versions, shares, remote-access services and exposed management interfaces. Do not assume a Windows domain exists; say whether you found one.\n",
            Profile::Ad => "ENGAGEMENT TYPE: Active Directory. Locate the domain controllers (88/389/636/445/3268), the domain and forest names, trusts, SMB signing state, and whether LDAP allows anonymous or low-privilege binds.\n",
            Profile::Cloud(_) | Profile::Web | Profile::Mobile(_) => "",
        }
    }
}

pub fn normalize_provider(p: &str) -> Option<&'static str> {
    match p.trim().to_ascii_lowercase().as_str() {
        "aws" | "amazon" => Some("aws"),
        "azure" | "az" | "entra" => Some("azure"),
        "gcp" | "google" | "gcloud" => Some("gcp"),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_every_profile_and_rejects_a_bare_cloud() {
        assert_eq!(Profile::parse("network"), Some(Profile::Network));
        assert_eq!(Profile::parse("internal"), Some(Profile::Network));
        assert_eq!(Profile::parse("AD"), Some(Profile::Ad));
        assert_eq!(Profile::parse("web"), Some(Profile::Web));
        assert_eq!(Profile::parse("cloud:google"), Some(Profile::Cloud("gcp".into())));
        assert_eq!(Profile::parse("cloud"), None);
        assert_eq!(Profile::parse("cloud:oracle"), None);
        assert_eq!(Profile::Cloud("aws".into()).as_string(), "cloud:aws");
    }

    #[test]
    fn a_network_run_has_no_ad_and_no_cloud_agents() {
        let p = Profile::Network;
        assert!(p.keep("linux_ssh_weak_auth") && p.keep("windows_smb_signing") && p.keep("infra_port_service_scan"));
        assert!(!p.keep("ad_kerberoasting") && !p.keep("ad_dcsync"));
        assert!(!p.keep("aws_s3_exposure") && !p.keep("cloud_recon_footprint"));
    }

    #[test]
    fn an_ad_run_keeps_domain_agents_and_the_scan_that_finds_the_dcs() {
        let p = Profile::Ad;
        assert!(p.keep("ad_kerberoasting") && p.keep("windows_winrm_access") && p.keep("infra_port_service_scan"));
        // A domain is rarely pure Windows (Samba DC, Linux-joined host, a jump
        // box reaching the DC), so the Linux infra agents still apply.
        assert!(p.keep("linux_cron_writable"));
        assert!(!p.keep("aws_iam_privesc"));
    }

    #[test]
    fn a_cloud_run_keeps_only_its_own_provider() {
        let p = Profile::Cloud("azure".into());
        assert!(p.keep("azure_keyvault_access") && p.keep("cloud_recon_footprint"));
        assert!(!p.keep("aws_s3_exposure") && !p.keep("gcp_iam_privesc") && !p.keep("ad_dcsync"));
    }

    #[test]
    fn web_only_drops_non_http_footholds_but_keeps_ssrf_to_metadata() {
        let p = Profile::Web;
        assert!(!p.keep("postgres_superuser_rce") && !p.keep("docker_socket_exposure") && !p.keep("cloud_iam_privesc"));
        assert!(p.keep("ssrf_cloud") && p.keep("aws_imds_v2_bypass") && p.keep("sql_injection"));
    }
    #[test]
    fn mobile_profiles_split_android_ios_and_native_binaries() {
        assert_eq!(Profile::parse("android").unwrap().as_string(), "android");
        let a = Profile::parse("android").unwrap();
        let i = Profile::parse("ios").unwrap();
        let b = Profile::parse("binary").unwrap();
        assert!(a.keep("android_manifest_audit") && a.keep("mobile_backend_endpoints") && !a.keep("ios_plist_ats_audit") && !a.keep("binary_hardening_audit"));
        assert!(i.keep("ios_binary_protections") && i.keep("mobile_third_party_sdks") && !i.keep("android_crypto_misuse"));
        assert!(b.keep("binary_secrets_strings") && !b.keep("android_manifest_audit") && !b.keep("mobile_backend_endpoints"));
    }
}
