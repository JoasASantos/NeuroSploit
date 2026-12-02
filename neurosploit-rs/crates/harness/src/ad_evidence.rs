//! Deterministic Active Directory evidence extraction.
//!
//! Web findings are wire-validated with HTTP replay; AD/host actions are not.
//! This module turns the output of the AD tools the agents already run
//! (netexec/nxc, impacket GetUserSPNs/GetNPUsers/secretsdump, certipy) into
//! high-confidence typed receipts. Each receipt becomes a fact
//! `ad:<kind>:<principal>@<host>` that enters the exploration graph, so the AD
//! chain can progress on *facts* (TGT obtained, admin on host, DCSync done)
//! instead of only on the model's prose. Recipes in [`crate::ad_recipe`] gate
//! their next step on these facts.
//!
//! The classifier is deliberately conservative: it keys off tool family AND a
//! distinctive marker (`Pwn3d!`, `$krb5tgs$`, `DRSUAPI`, `.pfx`/`ESCx`, …), so
//! generic attack text does not masquerade as a confirmed AD receipt.

use regex::Regex;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdReceipt {
    /// tgt | tgs | asrep | ldapbind | smbadmin | dcsync | adcs | delegation | cred
    pub kind: String,
    /// `DOMAIN\user` or `user@REALM` (or empty).
    pub principal: String,
    /// IPv4 / hostname of the target host (may be empty).
    pub host: String,
    /// Trimmed evidence line (bounded).
    pub detail: String,
}

impl AdReceipt {
    /// Stable fact string that enters the exploration graph / recipe engine.
    pub fn fact(&self) -> String {
        let p = if self.principal.is_empty() { "-" } else { self.principal.as_str() };
        let h = if self.host.is_empty() { "-" } else { self.host.as_str() };
        format!("ad:{}:{}@{}", self.kind, p, h)
    }
}

struct Collector {
    out: Vec<AdReceipt>,
    seen: std::collections::HashSet<String>,
}

impl Collector {
    fn new() -> Self {
        Self { out: Vec::new(), seen: std::collections::HashSet::new() }
    }
    fn add(&mut self, kind: &str, principal: String, host: String, line: &str) {
        let r = AdReceipt {
            kind: kind.to_string(),
            principal,
            host,
            detail: line.trim().chars().take(240).collect(),
        };
        if self.seen.insert(r.fact()) {
            self.out.push(r);
        }
    }
    fn add_line(&mut self, kind: &str, line: &str, re_principal: &Regex, re_ip: &Regex) {
        let principal = re_principal
            .captures(line)
            .map(|c| c[1].to_string())
            .unwrap_or_default();
        let host = re_ip
            .captures(line)
            .map(|c| c[1].to_string())
            .unwrap_or_default();
        self.add(kind, principal, host, line);
    }
}

/// Classify a tool's combined output into AD receipts (deduplicated by fact).
pub fn classify(tool: &str, output: &str) -> Vec<AdReceipt> {
    let t = tool.to_ascii_lowercase();
    let smb = t.contains("nxc") || t.contains("netexec") || t.contains("crackmapexec") || t.contains("smb");
    let imp = t.contains("impacket") || t.contains("secretsdump") || t.contains("getuserspns")
        || t.contains("getnpusers") || t.contains("rubeus") || t.contains("ticketer");
    let certipy = t.contains("certipy");
    let ldap = t.contains("ldap") || t.contains("bloodhound");

    let re_principal = Regex::new(r"([A-Za-z0-9_.\-]+\\[A-Za-z0-9_.$\-]+|[A-Za-z0-9_.\-]+@[A-Za-z0-9_.\-]+)")
        .expect("principal regex");
    let re_ip = Regex::new(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b").expect("ip regex");
    let re_ntlm = Regex::new(r"^([A-Za-z0-9_.\-$]+):\d+:[a-fA-F0-9]{32}:[a-fA-F0-9]{32}:::")
        .expect("ntlm regex");
    let re_tgs = Regex::new(r"\*([A-Za-z0-9_.\-]+)\$([A-Za-z0-9_.\-]+)\$").expect("tgs regex");
    let re_esc = Regex::new(r"(?i)\bESC\d+\b").expect("esc regex");
    let re_cve = Regex::new(r"(?i)CVE-\d{4}-\d{4,7}").expect("cve regex");
    let re_suid = Regex::new(r"-rws[rwx-]{6}").expect("suid regex");

    let mut c = Collector::new();
    for line in output.lines() {
        let l = line.to_ascii_lowercase();
        if l.trim().is_empty() {
            continue;
        }

        if smb && l.contains("pwn3d!") {
            c.add_line("smbadmin", line, &re_principal, &re_ip);
            continue;
        }
        if (ldap || smb) && l.contains("[+]")
            && (l.contains("ldap") || l.contains("389") || l.contains("bloodhound") || l.contains("directory"))
        {
            c.add_line("ldapbind", line, &re_principal, &re_ip);
        }
        if l.contains("krb5tgs") || l.contains("got tgs") || l.contains("$krb5tgs$") || l.contains("requesting tgs") {
            let host = re_ip.captures(line).map(|m| m[1].to_string()).unwrap_or_default();
            match re_tgs.captures(line) {
                Some(m) => c.add("tgs", format!("{}@{}", &m[1], &m[2]), host, line),
                None => c.add_line("tgs", line, &re_principal, &re_ip),
            }
        }
        if l.contains("krb5asrep") || l.contains("as-rep") || l.contains("got as-rep") {
            c.add_line("asrep", line, &re_principal, &re_ip);
        }
        if l.contains("got tgt") || l.contains("ticket cache")
            || (l.contains("tgt") && (l.contains("saved") || l.contains(".ccache") || l.contains("krb5cc")))
        {
            c.add_line("tgt", line, &re_principal, &re_ip);
        }
        if imp && l.contains("[+]")
            && (l.contains("drsuapi") || l.contains("dcsync") || l.contains("ntds")
                || l.contains("krbtgt") || l.contains("sam") || l.contains("dumping"))
        {
            c.add_line("dcsync", line, &re_principal, &re_ip);
        }
        if certipy && (l.contains("got certificate") || l.contains(".pfx") || l.contains("esc") || l.contains("certificate")) {
            let esc = re_esc.find(line).map(|m| m.as_str().to_uppercase()).unwrap_or_default();
            let host = re_ip.captures(line).map(|m| m[1].to_string()).unwrap_or_default();
            c.add("adcs", esc, host, line);
        }
        if l.contains("unconstrained delegation") || l.contains("constrained delegation")
            || l.contains("allowedtodelegate") || l.contains("msds-allowedtodelegateto")
        {
            c.add_line("delegation", line, &re_principal, &re_ip);
        }
        if let Some(m) = re_ntlm.captures(line) {
            let host = re_ip.captures(line).map(|x| x[1].to_string()).unwrap_or_default();
            c.add("cred", m[1].to_string(), host, line);
        }

        // --- host privilege-escalation receipts (linpeas/winpeas, sudo, getsystem) ---
        if l.contains("nt authority\\system") {
            c.add_line("system", line, &re_principal, &re_ip);
        }
        if l.contains("nopasswd") && (l.contains("(all)") || l.contains("(root)")) {
            c.add_line("sudo", line, &re_principal, &re_ip);
        }
        if l.contains("seimpersonateprivilege") && l.contains("enabled") {
            c.add_line("seimpersonate", line, &re_principal, &re_ip);
        }
        if l.contains("alwaysinstallelevated") && (l.contains(" 1") || l.contains("enabled") || l.contains("= 1")) {
            c.add_line("alwaysinstallelevated", line, &re_principal, &re_ip);
        }
        if l.contains("unquoted service path") {
            c.add_line("unquotedsvc", line, &re_principal, &re_ip);
        }
        if l.contains("cve-2021-4034")
            || l.contains("pwnkit")
            || l.contains("cve-2022-0847")
            || l.contains("dirty pipe")
            || l.contains("cve-2021-3156")
            || l.contains("baron samedit")
            || l.contains("cve-2023-4911")
            || l.contains("looney tunables")
        {
            let cve = re_cve.find(line).map(|m| m.as_str().to_uppercase()).unwrap_or_default();
            let host = re_ip.captures(line).map(|m| m[1].to_string()).unwrap_or_default();
            c.add("kernelcve", cve, host, line);
        }
        if re_suid.is_match(line) {
            c.add_line("suid", line, &re_principal, &re_ip);
        }
    }
    c.out
}

/// Run every tool-family classifier over the text and merge the receipts. Use
/// when the tool name is not known (e.g. a full agent transcript or the combined
/// recon/tool output). Family-gated checks run once per family; host-privesc
/// checks are family-independent and dedupe on their fact string.
pub fn classify_auto(output: &str) -> Vec<AdReceipt> {
    let mut seen = std::collections::HashSet::new();
    let mut out = Vec::new();
    for tool in ["netexec", "impacket", "certipy", "ldap"] {
        for r in classify(tool, output) {
            if seen.insert(r.fact()) {
                out.push(r);
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn kinds(tool: &str, out: &str) -> Vec<String> {
        classify(tool, out).into_iter().map(|r| r.kind).collect()
    }

    #[test]
    fn auto_classifier_merges_tool_families() {
        let out = "\
SMB         10.0.0.5   445  DC01  [+] CORP\\alice:Passw0rd (Pwn3d!)
[*] Dumping Domain Credentials (domain\\uid:rid:lmhash:nthash)
[+] DRSUAPI approach worked
";
        let k: Vec<String> = classify_auto(out).into_iter().map(|r| r.kind).collect();
        assert!(k.contains(&"smbadmin".to_string()));
        assert!(k.contains(&"dcsync".to_string()));
    }

    #[test]
    fn netexec_admin_and_ldap_bind() {
        let out = "\
SMB         10.0.0.5   445  DC01  [+] CORP.LOCAL\\alice:Passw0rd (Pwn3d!)
LDAP        10.0.0.5   389  DC01  [+] CORP.LOCAL\\alice:Passw0rd
";
        let r = classify("netexec", out);
        assert!(r.iter().any(|x| x.kind == "smbadmin" && x.principal.contains("alice")));
        assert!(r.iter().any(|x| x.kind == "ldapbind"));
        assert!(r.iter().any(|x| x.host == "10.0.0.5"));
    }

    #[test]
    fn kerberoast_hash_yields_tgs_user_realm() {
        let out = "$krb5tgs$23$*svc_sql$CORP.LOCAL$deadbeef$cafebabe";
        let r = classify("impacket-GetUserSPNs", out);
        let t = r.iter().find(|x| x.kind == "tgs").expect("tgs");
        assert_eq!(t.principal, "svc_sql@CORP.LOCAL");
    }

    #[test]
    fn secretsdump_is_dcsync_and_ntlm_is_cred() {
        let out = "\
[*] Dumping Domain Credentials (domain\\uid:rid:lmhash:nthash)
[+] DRSUAPI approach worked
Administrator:500:aad3b435b51404eeaad3b435b51404ee:31d6cfe0d16ae931b73c59d7e0c089c0:::
";
        let k = kinds("impacket-secretsdump", out);
        assert!(k.contains(&"dcsync".to_string()));
        assert!(k.contains(&"cred".to_string()));
    }

    #[test]
    fn certipy_esc_is_adcs() {
        let out = "[*] Got certificate for CORP\\alice\n[!] ESC1 - Enrollee supplies subject";
        let r = classify("certipy", out);
        // Two receipts are expected: the certificate retrieval and the ESC template.
        assert!(r.iter().any(|x| x.kind == "adcs"));
        let a = r
            .iter()
            .find(|x| x.kind == "adcs" && x.principal == "ESC1")
            .expect("adcs ESC1 template");
        assert_eq!(a.principal, "ESC1");
    }

    #[test]
    fn generic_text_is_not_a_receipt() {
        assert!(classify("curl", "the server is vulnerable to SQL injection").is_empty());
    }

    #[test]
    fn host_privesc_receipts() {
        let r = classify("bash", "root ALL=(ALL) NOPASSWD: ALL\nuid=0(root)");
        assert!(r.iter().any(|x| x.kind == "sudo"));
        let r = classify("cmd", "nt authority\\system");
        assert!(r.iter().any(|x| x.kind == "system"));
        let r = classify("winpeas", "SeImpersonatePrivilege        Enabled");
        assert!(r.iter().any(|x| x.kind == "seimpersonate"));
        let r = classify("linpeas", "[-] CVE-2021-4034 PwnKit is likely exploitable");
        assert!(r.iter().any(|x| x.kind == "kernelcve" && x.principal == "CVE-2021-4034"));
        let r = classify("find", "-rwsr-xr-x 1 root root 123 /usr/bin/passwd");
        assert!(r.iter().any(|x| x.kind == "suid"));
        let r = classify("winpeas", "AlwaysInstallElevated set to 1");
        assert!(r.iter().any(|x| x.kind == "alwaysinstallelevated"));
    }
}
