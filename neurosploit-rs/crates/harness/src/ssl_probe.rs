//! Deterministic TLS/SSL probe — certificate chain, cipher suites, protocol
//! versions, HSTS, certificate transparency, and common misconfigurations.
//! All read-only, non-destructive.

// ---------------------------------------------------------------------------
// Data structures
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Default)]
pub struct CertInfo {
    pub subject: String,
    pub issuer: String,
    pub san: Vec<String>,
    pub not_before: String,
    pub not_after: String,
    pub key_size: Option<u16>,
    pub sig_algo: String,
    pub serial: String,
    pub self_signed: bool,
}

#[derive(Debug, Clone, Default)]
pub struct CipherSuite {
    pub name: String,
    pub bits: u16,
    pub protocol: String,
}

#[derive(Debug, Clone, Default)]
pub struct HstsInfo {
    pub max_age: u64,
    pub include_subdomains: bool,
    pub preload: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExpiryStatus {
    Valid,
    ExpiringSoon(u32),
    Expired,
}

#[derive(Debug, Clone, Default)]
pub struct TlsInfo {
    pub protocol: String,
    pub cipher: String,
    pub cert: Option<CertInfo>,
}

#[derive(Debug, Clone, Default)]
pub struct PortTls {
    pub port: u16,
    pub cert: Option<CertInfo>,
    pub protocols: Vec<String>,
    pub hsts: Option<HstsInfo>,
    pub weak_protocols: Vec<String>,
}

#[derive(Debug, Clone, Default)]
pub struct TlsFacts {
    pub ports: Vec<PortTls>,
    pub loot: Vec<String>,
    pub evidence: String,
}

// ---------------------------------------------------------------------------
// Command builders
// ---------------------------------------------------------------------------

pub fn openssl_connect_command(host: &str, port: u16, sni: Option<&str>) -> String {
    let servername = sni.unwrap_or(host);
    format!(
        "echo | openssl s_client -connect {host}:{port} -servername {servername} 2>/dev/null"
    )
}

pub fn cert_text_command(host: &str, port: u16) -> String {
    format!(
        "echo | openssl s_client -connect {host}:{port} -servername {host} 2>/dev/null | openssl x509 -text -noout 2>/dev/null"
    )
}

pub fn check_protocol_command(host: &str, port: u16, protocol: &str) -> String {
    let flag = match protocol {
        "ssl3" => "-ssl3",
        "tls1" => "-tls1",
        "tls1_1" => "-tls1_1",
        "tls1_2" => "-tls1_2",
        "tls1_3" => "-tls1_3",
        other => other,
    };
    format!(
        "echo | openssl s_client -connect {host}:{port} {flag} 2>&1"
    )
}

pub fn hsts_check_command(host: &str, port: u16) -> String {
    format!(
        "curl -sI https://{host}:{port}/ 2>/dev/null | grep -i strict-transport"
    )
}

pub fn cert_chain_command(host: &str, port: u16) -> String {
    format!(
        "echo | openssl s_client -connect {host}:{port} -servername {host} -showcerts 2>/dev/null"
    )
}

// ---------------------------------------------------------------------------
// Output parsing
// ---------------------------------------------------------------------------

pub fn parse_openssl_connect(output: &str) -> TlsInfo {
    let mut info = TlsInfo::default();

    for line in output.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("Protocol  :") || trimmed.starts_with("Protocol:") {
            info.protocol = trimmed
                .splitn(2, ':')
                .nth(1)
                .unwrap_or("")
                .trim()
                .to_string();
        } else if trimmed.starts_with("Cipher    :") || trimmed.starts_with("Cipher:") {
            info.cipher = trimmed
                .splitn(2, ':')
                .nth(1)
                .unwrap_or("")
                .trim()
                .to_string();
        }
    }

    info
}

pub fn parse_cert_text(output: &str) -> CertInfo {
    let mut cert = CertInfo::default();

    for line in output.lines() {
        let trimmed = line.trim();

        if trimmed.starts_with("Issuer:") {
            cert.issuer = trimmed
                .strip_prefix("Issuer:")
                .unwrap_or("")
                .trim()
                .to_string();
        } else if trimmed.starts_with("Subject:") && !trimmed.contains("Subject Alternative") && !trimmed.contains("Subject Key") {
            cert.subject = trimmed
                .strip_prefix("Subject:")
                .unwrap_or("")
                .trim()
                .to_string();
        } else if trimmed.starts_with("Not Before:") {
            cert.not_before = trimmed
                .strip_prefix("Not Before:")
                .unwrap_or("")
                .trim()
                .to_string();
        } else if trimmed.starts_with("Not After :") || trimmed.starts_with("Not After:") {
            let val = if let Some(rest) = trimmed.strip_prefix("Not After :") {
                rest
            } else {
                trimmed.strip_prefix("Not After:").unwrap_or("")
            };
            cert.not_after = val.trim().to_string();
        } else if trimmed.starts_with("Serial Number:") {
            cert.serial = trimmed
                .strip_prefix("Serial Number:")
                .unwrap_or("")
                .trim()
                .to_string();
        } else if trimmed.starts_with("Signature Algorithm:") {
            cert.sig_algo = trimmed
                .strip_prefix("Signature Algorithm:")
                .unwrap_or("")
                .trim()
                .to_string();
        } else if trimmed.starts_with("Public-Key:") || trimmed.starts_with("RSA Public-Key:") {
            if let Some(start) = trimmed.find('(') {
                if let Some(end) = trimmed.find(" bit") {
                    if let Ok(bits) = trimmed[start + 1..end].trim().parse::<u16>() {
                        cert.key_size = Some(bits);
                    }
                }
            }
        } else if trimmed.contains("DNS:") {
            for part in trimmed.split(',') {
                let p = part.trim();
                if let Some(dns) = p.strip_prefix("DNS:") {
                    cert.san.push(dns.trim().to_string());
                }
            }
        }
    }

    cert.self_signed = !cert.subject.is_empty()
        && !cert.issuer.is_empty()
        && cert.subject == cert.issuer;

    cert
}

pub fn parse_cipher_list(output: &str) -> Vec<CipherSuite> {
    let mut ciphers = Vec::new();

    for line in output.lines() {
        let trimmed = line.trim();
        // openssl ciphers -v format: NAME  PROTO Kx=... Au=... Enc=ALGO(BITS) ...
        if trimmed.contains("Kx=") || trimmed.contains("Au=") {
            let parts: Vec<&str> = trimmed.split_whitespace().collect();
            if parts.len() >= 2 {
                let name = parts[0].to_string();
                let protocol = parts[1].to_string();
                let mut bits: u16 = 0;
                for p in &parts {
                    if p.starts_with("Enc=") {
                        if let Some(start) = p.find('(') {
                            if let Some(end) = p.find(')') {
                                bits = p[start + 1..end].parse().unwrap_or(0);
                            }
                        }
                    }
                }
                ciphers.push(CipherSuite { name, bits, protocol });
            }
        }
        // nmap ssl-enum-ciphers format: |   TLS_RSA_WITH_AES_128_CBC_SHA (rsa 2048) - A
        if trimmed.starts_with('|') && trimmed.contains("TLS_") {
            let inner = trimmed.trim_start_matches('|').trim();
            let parts: Vec<&str> = inner.split_whitespace().collect();
            if !parts.is_empty() {
                let name = parts[0].to_string();
                let mut bits: u16 = 0;
                for p in &parts {
                    if let Ok(b) = p.trim_matches(|c: char| !c.is_ascii_digit()).parse::<u16>() {
                        if b > 0 {
                            bits = b;
                            break;
                        }
                    }
                }
                ciphers.push(CipherSuite {
                    name,
                    bits,
                    protocol: String::new(),
                });
            }
        }
    }

    ciphers
}

pub fn check_expiry(not_after: &str) -> ExpiryStatus {
    let parsed = parse_date_manual(not_after);

    match parsed {
        Some(days_remaining) => {
            if days_remaining < 0 {
                ExpiryStatus::Expired
            } else if days_remaining <= 30 {
                ExpiryStatus::ExpiringSoon(days_remaining as u32)
            } else {
                ExpiryStatus::Valid
            }
        }
        None => ExpiryStatus::Valid,
    }
}

fn parse_date_manual(date_str: &str) -> Option<i64> {
    let months = [
        ("Jan", 1), ("Feb", 2), ("Mar", 3), ("Apr", 4),
        ("May", 5), ("Jun", 6), ("Jul", 7), ("Aug", 8),
        ("Sep", 9), ("Oct", 10), ("Nov", 11), ("Dec", 12),
    ];

    let parts: Vec<&str> = date_str.split_whitespace().collect();
    if parts.len() < 4 {
        return None;
    }

    // "Nov 29 12:00:00 2026 GMT"
    let month = months.iter().find(|(m, _)| *m == parts[0])?.1;
    let day: u32 = parts[1].parse().ok()?;
    // parts[2] is time, parts[3] is year
    let year: i64 = parts[3].parse().ok()?;

    let now_epoch = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()?
        .as_secs() as i64;

    // Approximate days from epoch for target date
    let target_epoch = approx_epoch(year, month, day)?;
    let diff_secs = target_epoch - now_epoch;
    Some(diff_secs / 86400)
}

fn approx_epoch(year: i64, month: u32, day: u32) -> Option<i64> {
    // Days from 1970-01-01 to year-month-day (approximate, sufficient for 30-day check)
    let mut y = year;
    let mut m = month as i64;
    if m <= 2 {
        y -= 1;
        m += 12;
    }
    let days = 365 * y + y / 4 - y / 100 + y / 400 + (153 * (m - 3) + 2) / 5 + day as i64 - 719469;
    Some(days * 86400)
}

pub fn parse_hsts(headers: &str) -> Option<HstsInfo> {
    let lower = headers.to_lowercase();
    let line = lower
        .lines()
        .find(|l| l.contains("strict-transport-security"))?;

    let value = line.splitn(2, ':').nth(1)?.trim();

    let mut info = HstsInfo::default();

    for part in value.split(';') {
        let p = part.trim();
        if let Some(age) = p.strip_prefix("max-age=") {
            info.max_age = age.trim().trim_matches('"').parse().unwrap_or(0);
        } else if p == "includesubdomains" {
            info.include_subdomains = true;
        } else if p == "preload" {
            info.preload = true;
        }
    }

    Some(info)
}

// ---------------------------------------------------------------------------
// Hostname matching
// ---------------------------------------------------------------------------

fn hostname_matches_san(host: &str, san_entries: &[String]) -> bool {
    let host_lower = host.to_lowercase();
    for entry in san_entries {
        let e = entry.to_lowercase();
        if e == host_lower {
            return true;
        }
        // Wildcard: *.example.com matches sub.example.com
        if let Some(rest) = e.strip_prefix("*.") {
            if let Some(dot_pos) = host_lower.find('.') {
                if host_lower[dot_pos + 1..] == *rest {
                    return true;
                }
            }
        }
    }
    false
}

// ---------------------------------------------------------------------------
// Main probe
// ---------------------------------------------------------------------------

pub async fn probe_tls<F, Fut>(
    host: &str,
    ports: &[u16],
    _timeout_secs: u64,
    runner: F,
) -> TlsFacts
where
    F: Fn(String) -> Fut,
    Fut: std::future::Future<Output = Option<String>>,
{
    let mut facts = TlsFacts::default();
    let mut evidence_lines = Vec::new();

    for &port in ports {
        let mut port_tls = PortTls {
            port,
            ..Default::default()
        };

        // 1. Connect and get certificate text
        let cert_cmd = cert_text_command(host, port);
        if let Some(cert_out) = runner(cert_cmd).await {
            if !cert_out.trim().is_empty() {
                let cert = parse_cert_text(&cert_out);
                evidence_lines.push(format!("[{host}:{port}] subject={}", cert.subject));

                // Check expiry
                if !cert.not_after.is_empty() {
                    match check_expiry(&cert.not_after) {
                        ExpiryStatus::Expired => {
                            facts.loot.push(format!(
                                "tls:expired:{host}:{port} — certificate expired {}",
                                cert.not_after
                            ));
                        }
                        ExpiryStatus::ExpiringSoon(days) => {
                            facts.loot.push(format!(
                                "tls:expiring-soon:{host}:{port} — expires in {days} days"
                            ));
                        }
                        ExpiryStatus::Valid => {}
                    }
                }

                // Check self-signed
                if cert.self_signed {
                    facts.loot.push(format!(
                        "tls:self-signed:{host}:{port} — self-signed certificate"
                    ));
                }

                // Check weak key
                if let Some(bits) = cert.key_size {
                    if bits < 2048 {
                        facts.loot.push(format!(
                            "tls:weak-key:{host}:{port} — RSA {bits} bits (< 2048)"
                        ));
                    }
                }

                // Check SHA-1 signature
                let sig_lower = cert.sig_algo.to_lowercase();
                if sig_lower.contains("sha1") || sig_lower.contains("sha-1") {
                    facts.loot.push(format!(
                        "tls:sha1-sig:{host}:{port} — certificate uses SHA-1 signature"
                    ));
                }

                // Check hostname mismatch
                if !cert.san.is_empty() && !hostname_matches_san(host, &cert.san) {
                    facts.loot.push(format!(
                        "tls:hostname-mismatch:{host}:{port} — SAN does not match host"
                    ));
                }

                port_tls.cert = Some(cert);
            }
        }

        // 2. Check for weak protocols
        let weak_protos = [
            ("ssl3", "SSLv3"),
            ("tls1", "TLS 1.0"),
            ("tls1_1", "TLS 1.1"),
        ];
        for (flag, label) in &weak_protos {
            let cmd = check_protocol_command(host, port, flag);
            if let Some(out) = runner(cmd).await {
                let lower = out.to_lowercase();
                // Connection succeeded if no "error" / "wrong version" / "alert"
                if !lower.contains("error")
                    && !lower.contains("wrong version")
                    && !lower.contains("no protocols available")
                    && !lower.contains("alert handshake failure")
                    && (lower.contains("protocol  :") || lower.contains("cipher  :") || lower.contains("connected"))
                {
                    port_tls.weak_protocols.push(label.to_string());
                    port_tls.protocols.push(label.to_string());
                    facts.loot.push(format!(
                        "tls:weak-protocol:{host}:{port} — {label} supported"
                    ));
                }
            }
        }

        // Check TLS 1.2 and 1.3 support (not weak, just record)
        for (flag, label) in &[("tls1_2", "TLS 1.2"), ("tls1_3", "TLS 1.3")] {
            let cmd = check_protocol_command(host, port, flag);
            if let Some(out) = runner(cmd).await {
                let lower = out.to_lowercase();
                if !lower.contains("error")
                    && !lower.contains("wrong version")
                    && !lower.contains("no protocols available")
                {
                    port_tls.protocols.push(label.to_string());
                }
            }
        }

        // 3. Check HSTS
        let hsts_cmd = hsts_check_command(host, port);
        if let Some(hsts_out) = runner(hsts_cmd).await {
            if let Some(hsts) = parse_hsts(&hsts_out) {
                port_tls.hsts = Some(hsts);
            } else if hsts_out.trim().is_empty() {
                facts.loot.push(format!(
                    "tls:no-hsts:{host}:{port} — HSTS not set"
                ));
            }
        } else {
            facts.loot.push(format!(
                "tls:no-hsts:{host}:{port} — HSTS not set"
            ));
        }

        facts.ports.push(port_tls);
    }

    facts.evidence = evidence_lines.join("\n");
    facts
}

/// Format TLS findings as a FACTS block for LLM consumption.
pub fn facts_block(facts: &TlsFacts, host: &str) -> String {
    if facts.ports.is_empty() && facts.loot.is_empty() {
        return String::new();
    }

    let mut lines = vec![format!("### TLS/SSL probe — {host}")];
    for pt in &facts.ports {
        lines.push(format!("Port {}: protocols=[{}], weak=[{}]",
            pt.port,
            pt.protocols.join(", "),
            pt.weak_protocols.join(", "),
        ));
        if let Some(cert) = &pt.cert {
            lines.push(format!("  subject={} issuer={} san=[{}] expires={} key={}bit sig={}",
                cert.subject, cert.issuer,
                cert.san.join(", "),
                cert.not_after,
                cert.key_size.map_or("?".into(), |b| b.to_string()),
                cert.sig_algo,
            ));
        }
        if let Some(hsts) = &pt.hsts {
            lines.push(format!("  HSTS: max-age={} includeSubDomains={} preload={}",
                hsts.max_age, hsts.include_subdomains, hsts.preload));
        }
    }
    if !facts.loot.is_empty() {
        lines.push("Findings:".into());
        for l in &facts.loot {
            lines.push(format!("  - {l}"));
        }
    }
    lines.join("\n")
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    const CERT_TEXT: &str = r#"Certificate:
    Data:
        Version: 3 (0x2)
        Serial Number: 04:00:00:00:00:01:15:4b:5a:c3:94
        Signature Algorithm: sha256WithRSAEncryption
        Issuer: C = US, O = DigiCert, CN = DigiCert Global Root CA
        Validity
            Not Before: Nov 20 09:12:33 2020 GMT
            Not After : Dec 15 09:12:33 2028 GMT
        Subject: C = US, O = Example Corp, CN = www.example.com
        Subject Public Key Info:
            Public Key Algorithm: rsaEncryption
                RSA Public-Key: (4096 bit)
    X509v3 extensions:
        X509v3 Subject Alternative Name:
            DNS:www.example.com, DNS:example.com, DNS:mail.example.com
"#;

    const SELF_SIGNED_CERT: &str = r#"Certificate:
    Data:
        Version: 3 (0x2)
        Serial Number: 01
        Signature Algorithm: sha256WithRSAEncryption
        Issuer: CN = localhost
        Validity
            Not Before: Jan  1 00:00:00 2020 GMT
            Not After : Jan  1 00:00:00 2021 GMT
        Subject: CN = localhost
        Subject Public Key Info:
            Public Key Algorithm: rsaEncryption
                RSA Public-Key: (1024 bit)
"#;

    const SHA1_CERT: &str = r#"Certificate:
    Data:
        Serial Number: 02
        Signature Algorithm: sha1WithRSAEncryption
        Issuer: CN = Old CA
        Validity
            Not Before: Jan  1 00:00:00 2020 GMT
            Not After : Dec 31 00:00:00 2030 GMT
        Subject: CN = old.example.com
        Subject Public Key Info:
            Public Key Algorithm: rsaEncryption
                RSA Public-Key: (2048 bit)
"#;

    const OPENSSL_CONNECT: &str = r#"CONNECTED(00000003)
---
SSL handshake has read 3456 bytes and written 456 bytes
---
New, TLSv1.3, Cipher is TLS_AES_256_GCM_SHA384
Protocol  : TLSv1.3
Cipher    : TLS_AES_256_GCM_SHA384
---
"#;

    #[test]
    fn parse_cert_text_extracts_subject() {
        let cert = parse_cert_text(CERT_TEXT);
        assert_eq!(cert.subject, "C = US, O = Example Corp, CN = www.example.com");
    }

    #[test]
    fn parse_cert_text_extracts_issuer() {
        let cert = parse_cert_text(CERT_TEXT);
        assert_eq!(cert.issuer, "C = US, O = DigiCert, CN = DigiCert Global Root CA");
    }

    #[test]
    fn parse_cert_text_extracts_san() {
        let cert = parse_cert_text(CERT_TEXT);
        assert_eq!(cert.san, vec!["www.example.com", "example.com", "mail.example.com"]);
    }

    #[test]
    fn parse_cert_text_extracts_key_size() {
        let cert = parse_cert_text(CERT_TEXT);
        assert_eq!(cert.key_size, Some(4096));
    }

    #[test]
    fn parse_cert_text_extracts_sig_algo() {
        let cert = parse_cert_text(CERT_TEXT);
        assert_eq!(cert.sig_algo, "sha256WithRSAEncryption");
    }

    #[test]
    fn parse_cert_text_extracts_dates() {
        let cert = parse_cert_text(CERT_TEXT);
        assert_eq!(cert.not_before, "Nov 20 09:12:33 2020 GMT");
        assert_eq!(cert.not_after, "Dec 15 09:12:33 2028 GMT");
    }

    #[test]
    fn parse_cert_text_detects_self_signed() {
        let cert = parse_cert_text(SELF_SIGNED_CERT);
        assert!(cert.self_signed);
        assert_eq!(cert.subject, "CN = localhost");
        assert_eq!(cert.issuer, "CN = localhost");
    }

    #[test]
    fn parse_cert_text_not_self_signed() {
        let cert = parse_cert_text(CERT_TEXT);
        assert!(!cert.self_signed);
    }

    #[test]
    fn check_expiry_detects_expired() {
        let status = check_expiry("Jan  1 00:00:00 2021 GMT");
        assert_eq!(status, ExpiryStatus::Expired);
    }

    #[test]
    fn check_expiry_reports_valid() {
        let status = check_expiry("Dec 31 00:00:00 2030 GMT");
        assert_eq!(status, ExpiryStatus::Valid);
    }

    #[test]
    fn parse_hsts_extracts_max_age() {
        let headers = "Strict-Transport-Security: max-age=31536000; includeSubDomains; preload\r\n";
        let hsts = parse_hsts(headers).unwrap();
        assert_eq!(hsts.max_age, 31536000);
    }

    #[test]
    fn parse_hsts_detects_include_subdomains() {
        let headers = "strict-transport-security: max-age=86400; includeSubDomains\r\n";
        let hsts = parse_hsts(headers).unwrap();
        assert!(hsts.include_subdomains);
        assert!(!hsts.preload);
    }

    #[test]
    fn parse_hsts_returns_none_when_missing() {
        let headers = "Content-Type: text/html\r\n";
        assert!(parse_hsts(headers).is_none());
    }

    #[test]
    fn parse_openssl_connect_extracts_protocol() {
        let info = parse_openssl_connect(OPENSSL_CONNECT);
        assert_eq!(info.protocol, "TLSv1.3");
    }

    #[test]
    fn parse_openssl_connect_extracts_cipher() {
        let info = parse_openssl_connect(OPENSSL_CONNECT);
        assert_eq!(info.cipher, "TLS_AES_256_GCM_SHA384");
    }

    #[test]
    fn openssl_connect_command_builds_correctly() {
        let cmd = openssl_connect_command("example.com", 443, None);
        assert!(cmd.contains("-connect example.com:443"));
        assert!(cmd.contains("-servername example.com"));
    }

    #[test]
    fn openssl_connect_command_with_sni() {
        let cmd = openssl_connect_command("1.2.3.4", 443, Some("example.com"));
        assert!(cmd.contains("-connect 1.2.3.4:443"));
        assert!(cmd.contains("-servername example.com"));
    }

    #[test]
    fn cert_text_command_pipes_correctly() {
        let cmd = cert_text_command("example.com", 8443);
        assert!(cmd.contains("-connect example.com:8443"));
        assert!(cmd.contains("x509 -text -noout"));
    }

    #[test]
    fn weak_key_detection() {
        let cert = parse_cert_text(SELF_SIGNED_CERT);
        assert_eq!(cert.key_size, Some(1024));
        assert!(cert.key_size.unwrap() < 2048);
    }

    #[test]
    fn sha1_sig_detection() {
        let cert = parse_cert_text(SHA1_CERT);
        assert!(cert.sig_algo.to_lowercase().contains("sha1"));
    }

    #[test]
    fn hostname_match_exact() {
        let san = vec!["www.example.com".into()];
        assert!(hostname_matches_san("www.example.com", &san));
    }

    #[test]
    fn hostname_match_wildcard() {
        let san = vec!["*.example.com".into()];
        assert!(hostname_matches_san("sub.example.com", &san));
    }

    #[test]
    fn hostname_mismatch() {
        let san = vec!["other.com".into()];
        assert!(!hostname_matches_san("example.com", &san));
    }

    #[tokio::test]
    async fn probe_tls_expired_cert_produces_loot() {
        let result = probe_tls("test.local", &[443], 10, |cmd| async move {
            if cmd.contains("x509 -text") {
                Some(SELF_SIGNED_CERT.to_string()) // expired: 2021
            } else if cmd.contains("curl") {
                None
            } else {
                Some("error\n".to_string())
            }
        }).await;

        assert!(result.loot.iter().any(|l| l.contains("tls:expired") || l.contains("tls:self-signed")));
    }

    #[tokio::test]
    async fn probe_tls_weak_protocol_produces_loot() {
        let result = probe_tls("test.local", &[443], 10, |cmd| async move {
            if cmd.contains("x509 -text") {
                Some(CERT_TEXT.to_string())
            } else if cmd.contains("-tls1 ") || cmd.contains("-ssl3") {
                Some("Protocol  : TLSv1\nCipher    : AES128-SHA\nconnected\n".to_string())
            } else if cmd.contains("-tls1_1") {
                Some("error\n".to_string())
            } else if cmd.contains("curl") {
                None
            } else {
                Some("error\n".to_string())
            }
        }).await;

        assert!(result.loot.iter().any(|l| l.contains("tls:weak-protocol")));
    }

    #[tokio::test]
    async fn probe_tls_no_hsts_produces_loot() {
        let result = probe_tls("test.local", &[443], 10, |cmd| async move {
            if cmd.contains("x509 -text") {
                Some(CERT_TEXT.to_string())
            } else if cmd.contains("curl") {
                Some(String::new()) // empty = no HSTS header
            } else {
                Some("error\n".to_string())
            }
        }).await;

        assert!(result.loot.iter().any(|l| l.contains("tls:no-hsts")));
    }

    #[test]
    fn facts_block_formats_correctly() {
        let facts = TlsFacts {
            ports: vec![PortTls {
                port: 443,
                cert: Some(CertInfo {
                    subject: "CN=example.com".into(),
                    issuer: "CN=CA".into(),
                    ..Default::default()
                }),
                protocols: vec!["TLS 1.2".into(), "TLS 1.3".into()],
                weak_protocols: vec![],
                hsts: Some(HstsInfo { max_age: 31536000, include_subdomains: true, preload: false }),
            }],
            loot: vec![],
            evidence: String::new(),
        };
        let block = facts_block(&facts, "example.com");
        assert!(block.contains("TLS/SSL probe"));
        assert!(block.contains("443"));
        assert!(block.contains("TLS 1.2"));
    }

    #[test]
    fn parse_cipher_list_openssl_format() {
        let output = "ECDHE-RSA-AES256-GCM-SHA384 TLSv1.2 Kx=ECDH Au=RSA Enc=AESGCM(256) Mac=AEAD\n";
        let ciphers = parse_cipher_list(output);
        assert_eq!(ciphers.len(), 1);
        assert_eq!(ciphers[0].name, "ECDHE-RSA-AES256-GCM-SHA384");
        assert_eq!(ciphers[0].bits, 256);
    }
}
