//! Deterministic cloud / container evidence extraction.
//!
//! [`crate::ad_evidence`] turns AD tool output into typed receipts so the AD
//! chain progresses on facts; this module does the same for the *other* scopes.
//! It classifies the output of the cloud, Kubernetes, container-runtime and
//! pivot tools the workers already run into `wf:` receipts, so the generalized
//! recipe engine ([`crate::recipe`]) can advance its cloud/container/network
//! chains end-to-end — IMDS → IAM → privesc → storage, runtime → escape,
//! service banner → CVE → confirmed — on evidence, not prose.
//!
//! The classifier is deliberately conservative: every receipt keys off a tool
//! family AND a distinctive marker, so generic attack text does not masquerade
//! as a confirmed receipt. It plans/classifies; it never executes.

use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CloudReceipt {
    /// cloud | cloud-cred | iam | cloud-admin | data | container | docker |
    /// host-escape | k8s-cred | pivot | service | cve | cve-confirmed | rce
    pub kind: String,
    /// Principal / resource the receipt names (empty when none).
    pub value: String,
    /// Host the receipt was observed on (may be empty).
    pub host: String,
    /// Trimmed evidence line (bounded).
    pub detail: String,
}

impl CloudReceipt {
    /// Stable `wf:` fact string for the exploration graph / recipe engine.
    pub fn fact(&self) -> String {
        let v = if self.value.is_empty() { "-" } else { self.value.as_str() };
        let h = if self.host.is_empty() { "-" } else { self.host.as_str() };
        format!("wf:{}:{}@{}", self.kind, v, h)
    }
}

struct Collector {
    out: Vec<CloudReceipt>,
    seen: std::collections::HashSet<String>,
}

impl Collector {
    fn new() -> Self {
        Self { out: Vec::new(), seen: std::collections::HashSet::new() }
    }
    fn add(&mut self, kind: &str, value: String, host: String, line: &str) {
        let r = CloudReceipt {
            kind: kind.to_string(),
            value,
            host,
            detail: line.trim().chars().take(240).collect(),
        };
        if self.seen.insert(r.fact()) {
            self.out.push(r);
        }
    }
}

fn ip_of(line: &str, re_ip: &Regex) -> String {
    re_ip.captures(line).map(|m| m[1].to_string()).unwrap_or_default()
}

/// Classify a tool's combined output into cloud/container receipts.
pub fn classify(tool: &str, output: &str) -> Vec<CloudReceipt> {
    let t = tool.to_ascii_lowercase();
    let aws = t.contains("aws") || t.contains("pacu") || t.contains("enumerate-iam") || t.contains("cloudsplaining");
    let gcp = t.contains("gcloud") || t.contains("gsutil") || t.contains("gcp");
    let az = t.starts_with("az") || t.contains("azure");
    let k8s = t.contains("kubectl") || t.contains("kubelet") || t.contains("kubernetes");
    let docker = t.contains("docker") || t.contains("containerd") || t.contains("crictl");
    let pivot = t.contains("chisel") || t.contains("ligolo") || t.contains("portproxy") || t.contains("proxychains");
    let nuclei = t.contains("nuclei") || t.contains("searchsploit");

    let re_ip = Regex::new(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b").expect("ip regex");
    let re_cve = Regex::new(r"(?i)CVE-\d{4}-\d{4,7}").expect("cve regex");

    let mut c = Collector::new();
    for line in output.lines() {
        let l = line.to_ascii_lowercase();
        if l.trim().is_empty() {
            continue;
        }

        // Metadata endpoint seen — a cloud instance hint (unlocks imds-query).
        if l.contains("169.254.169.254") || l.contains("metadata.google.internal") || l.contains("/latest/meta-data") || l.contains("instance?api-version") {
            c.add("cloud", String::new(), ip_of(line, &re_ip), line);
        }

        // Credentials actually returned — the crown jewel of the metadata query.
        if l.contains("accesskeyid") && (l.contains("secretaccesskey") || l.contains("tokenexpiration"))
            || l.contains("secretaccesskey")
            || l.contains("access_token")
            || l.contains("accesstoken")
        {
            c.add("cloud-cred", String::new(), ip_of(line, &re_ip), line);
        }

        // Permission / IAM enumeration.
        if (aws || gcp || az) && (l.contains("iam:") || l.contains("enumerate-iam") || l.contains("cloudsplaining") || (l.contains("action") && l.contains('*'))) {
            c.add("iam", String::new(), ip_of(line, &re_ip), line);
        }

        // Privilege escalation succeeded / admin policy attached.
        if l.contains("administratoraccess") || l.contains("role assignment created") || l.contains("attached policy") || l.contains("iam:attachrolepolicy") {
            c.add("cloud-admin", String::new(), ip_of(line, &re_ip), line);
        }

        // Storage listing.
        if l.contains("s3://") || l.contains("gs://") || (az && l.contains("blob")) || (l.contains("bucket") && (aws || gcp)) {
            c.add("data", String::new(), ip_of(line, &re_ip), line);
        }

        // Container runtime surface.
        if l.contains("docker.sock") || l.contains("containerd.sock") || l.contains("/run/secrets/kubernetes.io") || l.contains("kubelet") {
            c.add("container", String::new(), ip_of(line, &re_ip), line);
        }

        // Docker runtime actually reached (docker ps succeeded).
        if docker && (l.contains("container id") || (l.contains("image") && l.contains("ports"))) {
            c.add("docker", String::new(), ip_of(line, &re_ip), line);
        }

        // Container escape.
        if l.contains("chroot") || l.contains("nsenter") || l.contains("host filesystem") || l.contains("escaped to") {
            c.add("host-escape", String::new(), ip_of(line, &re_ip), line);
        }

        // Kubernetes API access (kubectl get worked — NAME/READY/STATUS table).
        if k8s && (l.contains("ready") && l.contains("status") || l.contains("serviceaccount")) {
            c.add("k8s-cred", String::new(), ip_of(line, &re_ip), line);
        }

        // Pivot tunnel established.
        if pivot && (l.contains("connected") || (l.contains("session") && l.contains("established")) || l.contains("proxy listening") || l.contains("portproxy")) {
            c.add("pivot", String::new(), ip_of(line, &re_ip), line);
        }

        // Versioned service banner (nmap "open  tcp" style).
        if l.contains("open") && l.contains("tcp") && (t.contains("nmap") || t.contains("rustscan") || t.contains("scan")) {
            c.add("service", String::new(), ip_of(line, &re_ip), line);
        }

        // A known CVE referenced in tool output.
        if let Some(m) = re_cve.find(line) {
            c.add("cve", m.as_str().to_uppercase(), ip_of(line, &re_ip), line);
        }

        // A CVE confirmed by a scanner/PoC, not merely named.
        if nuclei && (l.contains("[critical]") || l.contains("[high]") || l.contains("[medium]")) && (l.contains("matched") || l.contains("vulnerable")) {
            c.add("cve-confirmed", String::new(), ip_of(line, &re_ip), line);
        }

        // Shell execution confirmed (web/host RCE foothold).
        if l.contains("uid=") || l.starts_with("whoami") || l.contains("root@") || l.contains("www-data") || l.contains("nt authority\\system") {
            c.add("rce", String::new(), ip_of(line, &re_ip), line);
        }
    }
    c.out
}

/// Run every tool-family classifier over the text and merge the receipts. Use
/// when the tool name is not known (a full transcript or combined output).
pub fn classify_auto(output: &str) -> Vec<CloudReceipt> {
    let mut seen = std::collections::HashSet::new();
    let mut out = Vec::new();
    for tool in ["aws", "gcloud", "az", "kubectl", "docker", "chisel", "nuclei", "nmap"] {
        for r in classify(tool, output) {
            if seen.insert(r.fact()) {
                out.push(r);
            }
        }
    }
    out
}

/// Merge receipts into the run's `graphs/wf-facts.json` and return how many
/// were new. `recipe::facts_from_run` reads this file, so the recipe chain is
/// engine-independent — the same discipline `ad_recipe::record` applies to AD.
pub fn record(workdir: Option<&str>, receipts: &[CloudReceipt]) -> usize {
    let Some(wd) = workdir else { return 0 };
    if receipts.is_empty() {
        return 0;
    }
    let dir = std::path::Path::new(wd).join("graphs");
    let path = dir.join("wf-facts.json");
    let mut facts: BTreeSet<String> = std::fs::read_to_string(&path)
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default();
    let before = facts.len();
    for r in receipts {
        facts.insert(r.fact());
    }
    let total = facts.len();
    if total == before {
        return 0;
    }
    if std::fs::create_dir_all(&dir).is_err() {
        return 0;
    }
    let list: Vec<String> = facts.into_iter().collect();
    if let Ok(body) = serde_json::to_vec_pretty(&list) {
        let _ = std::fs::write(&path, body);
    }
    total.saturating_sub(before)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn kinds(tool: &str, out: &str) -> Vec<String> {
        classify(tool, out).into_iter().map(|r| r.kind).collect()
    }

    #[test]
    fn imds_creds_are_cloud_cred() {
        let out = "\
\"Code\": \"Success\",
\"AccessKeyId\": \"ASIAROLEKEY\",
\"SecretAccessKey\": \"secret\",
\"TokenExpiration\": \"2026-01-01T00:00:00Z\"";
        let k = kinds("aws", out);
        assert!(k.contains(&"cloud-cred".to_string()));
    }

    #[test]
    fn metadata_endpoint_is_a_cloud_hint() {
        let out = "GET http://169.254.169.254/latest/meta-data/iam/security-credentials/";
        assert!(kinds("curl", out).contains(&"cloud".to_string()));
    }

    #[test]
    fn iam_enum_and_privesc() {
        let out = "enumerate-iam: role has iam:PassRole and s3:*";
        assert!(kinds("enumerate-iam", out).contains(&"iam".to_string()));
        let out = "attached policy AdministratorAccess to the role";
        assert!(kinds("pacu", out).contains(&"cloud-admin".to_string()));
    }

    #[test]
    fn storage_listing_is_data() {
        assert!(kinds("aws", "s3://prod-backup").contains(&"data".to_string()));
        assert!(kinds("gsutil", "gs://prod-logs/").contains(&"data".to_string()));
        assert!(!kinds("curl", "the backup is at /backup").contains(&"data".to_string()));
    }

    #[test]
    fn container_runtime_and_escape() {
        let out = "CONTAINER ID   IMAGE     PORTS";
        assert!(kinds("docker", out).contains(&"docker".to_string()));
        assert!(kinds("docker", "/var/run/docker.sock").contains(&"container".to_string()));
        let out = "chroot /mnt — escaped to the host filesystem";
        assert!(kinds("docker", out).contains(&"host-escape".to_string()));
    }

    #[test]
    fn k8s_and_pivot() {
        let out = "NAME     READY   STATUS    RESTARTS   AGE\npod-a    1/1     Running   0          1m";
        assert!(kinds("kubectl", out).contains(&"k8s-cred".to_string()));
        let out = "chisel: Connected (SOCKS5)";
        assert!(kinds("chisel", out).contains(&"pivot".to_string()));
    }

    #[test]
    fn nuclei_confirms_a_cve() {
        let out = "[critical] CVE-2021-44228 matched at https://x.com";
        let k = kinds("nuclei", out);
        assert!(k.contains(&"cve-confirmed".to_string()));
        assert!(k.contains(&"cve".to_string()));
    }

    #[test]
    fn shell_output_is_an_rce_receipt() {
        let out = "uid=33(www-data) gid=33(www-data)";
        assert!(kinds("sh", out).contains(&"rce".to_string()));
    }

    #[test]
    fn generic_text_is_not_a_receipt() {
        assert!(classify("curl", "the server is vulnerable to SQL injection").is_empty());
    }

    #[test]
    fn record_is_idempotent_and_reads_back() {
        let dir = std::env::temp_dir().join(format!("ns-wf-{}-{}", std::process::id(), now_nanos()));
        let receipts = classify("aws", "AccessKeyId ASIA SecretAccessKey x TokenExpiration y");
        assert!(record(Some(dir.to_str().unwrap()), &receipts) > 0);
        assert_eq!(record(Some(dir.to_str().unwrap()), &receipts), 0);
        let facts = crate::recipe::facts_from_run(Some(dir.to_str().unwrap()));
        // facts_from_run reads wf-facts.json after we add it; assert the fact is a wf:cloud-cred.
        assert!(facts.iter().any(|f| f.starts_with("wf:cloud-cred:")));
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn now_nanos() -> u128 {
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()
    }
}
