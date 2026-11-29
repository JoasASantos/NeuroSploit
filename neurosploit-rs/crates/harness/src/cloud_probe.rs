//! Deterministic cloud metadata and misconfiguration probe.
//!
//! Tests IMDS reachability, S3/Azure/GCP bucket ACLs, cloud metadata
//! endpoints, and common cloud misconfigurations. Read-only, non-destructive.

use regex::Regex;
use std::future::Future;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CloudProvider {
    Aws,
    Azure,
    Gcp,
}

#[derive(Debug, Clone)]
pub struct CloudTarget {
    pub provider: CloudProvider,
    pub resource_type: String,
    pub name: String,
    pub url: String,
}

#[derive(Debug, Clone, Default)]
pub struct CloudFacts {
    pub provider: Option<CloudProvider>,
    pub imds_accessible: bool,
    pub targets: Vec<CloudTarget>,
    pub loot: Vec<String>,
    pub evidence: String,
}

fn sq(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

pub fn imds_v1_command(timeout: u64) -> String {
    format!("curl -s -m {} http://169.254.169.254/latest/meta-data/", timeout)
}

pub fn imds_v2_token_command(timeout: u64) -> String {
    format!(
        "curl -s -m {} -X PUT -H 'X-aws-ec2-metadata-token-ttl-seconds: 21600' http://169.254.169.254/latest/api/token",
        timeout
    )
}

pub fn azure_imds_command(timeout: u64) -> String {
    format!(
        "curl -s -m {} -H 'Metadata:true' 'http://169.254.169.254/metadata/instance?api-version=2021-02-01'",
        timeout
    )
}

pub fn gcp_metadata_command(timeout: u64) -> String {
    format!(
        "curl -s -m {} -H 'Metadata-Flavor: Google' 'http://metadata.google.internal/computeMetadata/v1/'",
        timeout
    )
}

pub fn s3_bucket_acl_command(bucket: &str) -> String {
    format!("curl -sI https://{}.s3.amazonaws.com/", sq_bare(bucket))
}

pub fn azure_blob_anon_command(account: &str, container: &str) -> String {
    format!(
        "curl -sI 'https://{}.blob.core.windows.net/{}?restype=container&comp=list'",
        sq_bare(account),
        sq_bare(container)
    )
}

pub fn gcs_bucket_command(bucket: &str) -> String {
    format!("curl -sI https://storage.googleapis.com/{}/", sq_bare(bucket))
}

fn sq_bare(s: &str) -> String {
    s.replace(['\'', '"', ';', '&', '|', '$', '`', '(', ')', '{', '}'], "")
}

pub fn parse_imds_response(output: &str) -> Option<CloudProvider> {
    if output.is_empty() {
        return None;
    }
    if output.contains("ami-id") || output.contains("instance-id") || output.contains("meta-data") {
        return Some(CloudProvider::Aws);
    }
    if output.contains("\"compute\"") && output.contains("\"azEnvironment\"") {
        return Some(CloudProvider::Azure);
    }
    if output.contains("computeMetadata") || output.contains("instance/") {
        return Some(CloudProvider::Gcp);
    }
    None
}

pub fn parse_http_status(headers: &str) -> Option<u16> {
    for line in headers.lines() {
        let t = line.trim();
        if t.starts_with("HTTP/") {
            let parts: Vec<&str> = t.split_whitespace().collect();
            if parts.len() >= 2 {
                if let Ok(code) = parts[1].parse::<u16>() {
                    return Some(code);
                }
            }
        }
    }
    None
}

pub fn extract_cloud_targets(recon: &str) -> Vec<CloudTarget> {
    let mut targets = Vec::new();
    let mut seen = std::collections::HashSet::new();

    let s3_subdomain = Regex::new(r"([a-zA-Z0-9][a-zA-Z0-9._-]*)\.s3\.amazonaws\.com").unwrap();
    let s3_uri = Regex::new(r"s3://([a-zA-Z0-9._-]+)").unwrap();
    let s3_path = Regex::new(r"://s3\.amazonaws\.com/([a-zA-Z0-9._-]+)").unwrap();

    for cap in s3_subdomain.captures_iter(recon) {
        let name = cap[1].to_string();
        seen.insert(format!("s3:{}", name));
        targets.push(CloudTarget {
            provider: CloudProvider::Aws,
            resource_type: "s3-bucket".into(),
            name: name.clone(),
            url: format!("https://{}.s3.amazonaws.com/", name),
        });
    }
    for pat in &[&s3_uri, &s3_path] {
        for cap in pat.captures_iter(recon) {
            let name = cap[1].to_string();
            if seen.insert(format!("s3:{}", name)) {
                targets.push(CloudTarget {
                    provider: CloudProvider::Aws,
                    resource_type: "s3-bucket".into(),
                    name: name.clone(),
                    url: format!("https://{}.s3.amazonaws.com/", name),
                });
            }
        }
    }

    let azure_re = Regex::new(r"([a-zA-Z0-9]+)\.blob\.core\.windows\.net/([a-zA-Z0-9_-]+)").unwrap();
    for cap in azure_re.captures_iter(recon) {
        let account = cap[1].to_string();
        let container = cap[2].to_string();
        let key = format!("azure:{}:{}", account, container);
        if seen.insert(key) {
            targets.push(CloudTarget {
                provider: CloudProvider::Azure,
                resource_type: "blob-container".into(),
                name: format!("{}/{}", account, container),
                url: format!("https://{}.blob.core.windows.net/{}", account, container),
            });
        }
    }

    let gcs_patterns = [
        Regex::new(r"storage\.googleapis\.com/([a-zA-Z0-9._-]+)").unwrap(),
        Regex::new(r"gs://([a-zA-Z0-9._-]+)").unwrap(),
        Regex::new(r"([a-zA-Z0-9._-]+)\.storage\.googleapis\.com").unwrap(),
    ];
    for pat in &gcs_patterns {
        for cap in pat.captures_iter(recon) {
            let name = cap[1].to_string();
            if seen.insert(format!("gcs:{}", name)) {
                targets.push(CloudTarget {
                    provider: CloudProvider::Gcp,
                    resource_type: "gcs-bucket".into(),
                    name: name.clone(),
                    url: format!("https://storage.googleapis.com/{}/", name),
                });
            }
        }
    }

    targets
}

pub async fn probe_cloud<F, Fut>(
    host: &str,
    recon: &str,
    timeout_secs: u64,
    runner: F,
) -> CloudFacts
where
    F: Fn(String) -> Fut,
    Fut: Future<Output = Option<String>>,
{
    let mut facts = CloudFacts::default();
    let mut evidence_lines: Vec<String> = Vec::new();

    let imds_v1_out = runner(imds_v1_command(timeout_secs)).await;
    if let Some(ref out) = imds_v1_out {
        if let Some(provider) = parse_imds_response(out) {
            facts.imds_accessible = true;
            facts.provider = Some(provider.clone());
            match provider {
                CloudProvider::Aws => {
                    facts.loot.push(format!(
                        "cloud:imds-v1:{} \u{2014} IMDSv1 accessible (credential theft risk)", host
                    ));
                    evidence_lines.push(format!("[IMDS-v1] AWS metadata accessible on {}", host));
                }
                _ => {
                    facts.loot.push(format!(
                        "cloud:imds-accessible:{} \u{2014} cloud metadata endpoint reachable", host
                    ));
                    evidence_lines.push(format!("[IMDS] metadata accessible on {}", host));
                }
            }
        }
    }

    if facts.provider.is_none() {
        let azure_out = runner(azure_imds_command(timeout_secs)).await;
        if let Some(ref out) = azure_out {
            if parse_imds_response(out) == Some(CloudProvider::Azure) {
                facts.imds_accessible = true;
                facts.provider = Some(CloudProvider::Azure);
                facts.loot.push(format!(
                    "cloud:imds-accessible:{} \u{2014} Azure IMDS reachable", host
                ));
                evidence_lines.push(format!("[IMDS] Azure metadata accessible on {}", host));
            }
        }
    }

    if facts.provider.is_none() {
        let gcp_out = runner(gcp_metadata_command(timeout_secs)).await;
        if let Some(ref out) = gcp_out {
            if parse_imds_response(out) == Some(CloudProvider::Gcp) {
                facts.imds_accessible = true;
                facts.provider = Some(CloudProvider::Gcp);
                facts.loot.push(format!(
                    "cloud:imds-accessible:{} \u{2014} GCP metadata endpoint reachable", host
                ));
                evidence_lines.push(format!("[IMDS] GCP metadata accessible on {}", host));
            }
        }
    }

    let targets = extract_cloud_targets(recon);
    for target in &targets {
        match target.provider {
            CloudProvider::Aws => {
                let cmd = s3_bucket_acl_command(&target.name);
                if let Some(ref headers) = runner(cmd).await {
                    if let Some(status) = parse_http_status(headers) {
                        if status == 200 {
                            facts.loot.push(format!(
                                "cloud:s3-public:{} \u{2014} S3 bucket allows anonymous listing",
                                target.name
                            ));
                            evidence_lines.push(format!(
                                "[S3] bucket {} returned HTTP 200 (anonymous access)", target.name
                            ));
                        } else {
                            evidence_lines.push(format!(
                                "[S3] bucket {} returned HTTP {}", target.name, status
                            ));
                        }
                    }
                }
            }
            CloudProvider::Azure => {
                let parts: Vec<&str> = target.name.splitn(2, '/').collect();
                if parts.len() == 2 {
                    let cmd = azure_blob_anon_command(parts[0], parts[1]);
                    if let Some(ref headers) = runner(cmd).await {
                        if let Some(status) = parse_http_status(headers) {
                            if status == 200 {
                                facts.loot.push(format!(
                                    "cloud:azure-blob-public:{} \u{2014} anonymous access",
                                    target.name
                                ));
                                evidence_lines.push(format!(
                                    "[Azure] blob {}/{} returned HTTP 200", parts[0], parts[1]
                                ));
                            }
                        }
                    }
                }
            }
            CloudProvider::Gcp => {
                let cmd = gcs_bucket_command(&target.name);
                if let Some(ref headers) = runner(cmd).await {
                    if let Some(status) = parse_http_status(headers) {
                        if status == 200 {
                            facts.loot.push(format!(
                                "cloud:gcs-public:{} \u{2014} GCS bucket allows anonymous listing",
                                target.name
                            ));
                            evidence_lines.push(format!(
                                "[GCS] bucket {} returned HTTP 200 (anonymous access)", target.name
                            ));
                        }
                    }
                }
            }
        }
    }
    facts.targets = targets;

    facts.evidence = evidence_lines.join("\n");
    facts
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_imds_v1_command() {
        let cmd = imds_v1_command(5);
        assert!(cmd.contains("-m 5"));
        assert!(cmd.contains("169.254.169.254/latest/meta-data/"));
    }

    #[test]
    fn test_imds_v2_token_command() {
        let cmd = imds_v2_token_command(3);
        assert!(cmd.contains("-X PUT"));
        assert!(cmd.contains("X-aws-ec2-metadata-token-ttl-seconds"));
    }

    #[test]
    fn test_azure_imds_command() {
        let cmd = azure_imds_command(5);
        assert!(cmd.contains("Metadata:true"));
        assert!(cmd.contains("api-version=2021-02-01"));
    }

    #[test]
    fn test_gcp_metadata_command() {
        let cmd = gcp_metadata_command(5);
        assert!(cmd.contains("Metadata-Flavor: Google"));
        assert!(cmd.contains("metadata.google.internal"));
    }

    #[test]
    fn test_s3_bucket_acl_command() {
        let cmd = s3_bucket_acl_command("my-bucket");
        assert!(cmd.contains("my-bucket.s3.amazonaws.com"));
        assert!(cmd.contains("-sI"));
    }

    #[test]
    fn test_azure_blob_anon_command() {
        let cmd = azure_blob_anon_command("myaccount", "mycontainer");
        assert!(cmd.contains("myaccount.blob.core.windows.net/mycontainer"));
        assert!(cmd.contains("restype=container"));
    }

    #[test]
    fn test_gcs_bucket_command() {
        let cmd = gcs_bucket_command("my-gcs-bucket");
        assert!(cmd.contains("storage.googleapis.com/my-gcs-bucket"));
    }

    #[test]
    fn test_parse_imds_aws() {
        let out = "ami-id\ninstance-id\nhostname\nlocal-ipv4";
        assert_eq!(parse_imds_response(out), Some(CloudProvider::Aws));
    }

    #[test]
    fn test_parse_imds_azure() {
        let out = r#"{"compute":{"azEnvironment":"AzurePublicCloud"}}"#;
        assert_eq!(parse_imds_response(out), Some(CloudProvider::Azure));
    }

    #[test]
    fn test_parse_imds_gcp() {
        let out = "computeMetadata/v1/\ninstance/\nproject/";
        assert_eq!(parse_imds_response(out), Some(CloudProvider::Gcp));
    }

    #[test]
    fn test_parse_imds_empty() {
        assert_eq!(parse_imds_response(""), None);
    }

    #[test]
    fn test_parse_imds_unknown() {
        assert_eq!(parse_imds_response("some random text"), None);
    }

    #[test]
    fn test_parse_http_status_200() {
        let headers = "HTTP/1.1 200 OK\r\nContent-Type: text/xml\r\n";
        assert_eq!(parse_http_status(headers), Some(200));
    }

    #[test]
    fn test_parse_http_status_403() {
        let headers = "HTTP/2 403 Forbidden\r\n";
        assert_eq!(parse_http_status(headers), Some(403));
    }

    #[test]
    fn test_parse_http_status_missing() {
        assert_eq!(parse_http_status("no status here"), None);
    }

    #[test]
    fn test_extract_s3_subdomain() {
        let recon = "found https://my-bucket.s3.amazonaws.com/file.txt";
        let targets = extract_cloud_targets(recon);
        assert_eq!(targets.len(), 1);
        assert_eq!(targets[0].provider, CloudProvider::Aws);
        assert_eq!(targets[0].name, "my-bucket");
    }

    #[test]
    fn test_extract_s3_uri() {
        let recon = "s3://data-lake/path/to/file";
        let targets = extract_cloud_targets(recon);
        assert_eq!(targets.len(), 1);
        assert_eq!(targets[0].name, "data-lake");
    }

    #[test]
    fn test_extract_s3_path_style() {
        let recon = "https://s3.amazonaws.com/company-assets/logo.png";
        let targets = extract_cloud_targets(recon);
        assert_eq!(targets.len(), 1);
        assert_eq!(targets[0].name, "company-assets");
    }

    #[test]
    fn test_extract_azure_blob() {
        let recon = "https://myaccount.blob.core.windows.net/images/photo.jpg";
        let targets = extract_cloud_targets(recon);
        assert_eq!(targets.len(), 1);
        assert_eq!(targets[0].provider, CloudProvider::Azure);
        assert_eq!(targets[0].name, "myaccount/images");
    }

    #[test]
    fn test_extract_gcs_url() {
        let recon = "https://storage.googleapis.com/pub-data/file.csv";
        let targets = extract_cloud_targets(recon);
        assert_eq!(targets.len(), 1);
        assert_eq!(targets[0].provider, CloudProvider::Gcp);
        assert_eq!(targets[0].name, "pub-data");
    }

    #[test]
    fn test_extract_gcs_uri() {
        let recon = "gs://ml-models/v2/weights.bin";
        let targets = extract_cloud_targets(recon);
        assert_eq!(targets.len(), 1);
        assert_eq!(targets[0].name, "ml-models");
    }

    #[test]
    fn test_extract_mixed() {
        let recon = "s3://bucket-a/file and https://store1.blob.core.windows.net/cont1/x gs://gcs-b/y";
        let targets = extract_cloud_targets(recon);
        assert_eq!(targets.len(), 3);
    }

    #[test]
    fn test_extract_dedup() {
        let recon = "s3://my-bucket/a s3://my-bucket/b https://my-bucket.s3.amazonaws.com/c";
        let targets = extract_cloud_targets(recon);
        assert_eq!(targets.len(), 1);
    }

    #[test]
    fn test_extract_empty() {
        assert!(extract_cloud_targets("nothing here").is_empty());
    }

    #[test]
    fn test_sq_bare_sanitizes() {
        assert_eq!(sq_bare("test;rm -rf"), "testrm -rf");
        assert_eq!(sq_bare("clean-name"), "clean-name");
    }

    #[tokio::test]
    async fn test_probe_cloud_imds_aws() {
        let facts = probe_cloud("10.0.0.1", "", 3, |cmd| async move {
            if cmd.contains("169.254.169.254/latest/meta-data") && !cmd.contains("PUT") {
                Some("ami-id\ninstance-id\nhostname".into())
            } else {
                None
            }
        }).await;
        assert!(facts.imds_accessible);
        assert_eq!(facts.provider, Some(CloudProvider::Aws));
        assert!(facts.loot.iter().any(|l| l.contains("imds-v1")));
    }

    #[tokio::test]
    async fn test_probe_cloud_azure_fallback() {
        let facts = probe_cloud("10.0.0.1", "", 3, |cmd| async move {
            if cmd.contains("Metadata:true") {
                Some(r#"{"compute":{"azEnvironment":"AzurePublicCloud"}}"#.into())
            } else {
                None
            }
        }).await;
        assert!(facts.imds_accessible);
        assert_eq!(facts.provider, Some(CloudProvider::Azure));
    }

    #[tokio::test]
    async fn test_probe_cloud_s3_public() {
        let recon = "found https://leaky-bucket.s3.amazonaws.com/data.csv";
        let facts = probe_cloud("10.0.0.1", recon, 3, |cmd| async move {
            if cmd.contains("leaky-bucket.s3.amazonaws.com") {
                Some("HTTP/1.1 200 OK\r\nContent-Type: text/xml\r\n".into())
            } else {
                None
            }
        }).await;
        assert_eq!(facts.targets.len(), 1);
        assert!(facts.loot.iter().any(|l| l.contains("s3-public:leaky-bucket")));
    }

    #[tokio::test]
    async fn test_probe_cloud_no_imds() {
        let facts = probe_cloud("10.0.0.1", "", 3, |_| async { None }).await;
        assert!(!facts.imds_accessible);
        assert!(facts.provider.is_none());
        assert!(facts.loot.is_empty());
    }
}
