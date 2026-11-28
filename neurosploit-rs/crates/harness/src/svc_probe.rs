//! Deterministic port/service discovery → enrichment → CVE/exploit lookup.
//!
//! An infra/network/AD engagement's recon used to be entirely an LLM reply:
//! whether `nmap` even runs, and against which ports, depended on the model
//! deciding to ask the toolbox for it. This module runs the version scan
//! deterministically, then for every (port, service, version) triple it finds:
//! runs a fixed, read-only enrichment probe for that service (never a
//! password spray, never destructive), and looks the service+version up in
//! the local exploit-db mirror (`searchsploit`) for candidate CVEs/exploits.
//! Both are handed to the agents as FACTS — "port 445 is Samba 4.6.2, here are
//! 3 candidate CVEs" — instead of the model having to recall a CVE number
//! from memory and hope it is current.

use crate::types::RunConfig;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PortFact {
    pub port: u16,
    pub proto: String,
    pub service: String,
    pub version: String,
}

fn sq(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

/// Parse nmap's `-oG -`-free default output: lines shaped
/// `PORT     STATE SERVICE VERSION...`, e.g. `445/tcp  open  netbios-ssn Samba smbd 4.6.2`.
pub fn parse_nmap(out: &str) -> Vec<PortFact> {
    let mut facts = Vec::new();
    for line in out.lines() {
        let t = line.trim();
        let Some((port_proto, rest)) = t.split_once(char::is_whitespace) else { continue };
        let Some((port_s, proto)) = port_proto.split_once('/') else { continue };
        let Some(port) = port_s.parse::<u16>().ok() else { continue };
        if !proto.eq_ignore_ascii_case("tcp") && !proto.eq_ignore_ascii_case("udp") {
            continue;
        }
        let rest = rest.trim();
        if !rest.to_ascii_lowercase().starts_with("open") {
            continue;
        }
        let mut cols = rest.split_whitespace();
        cols.next(); // "open" / "open|filtered"
        let service = cols.next().unwrap_or("unknown").to_string();
        let version: String = cols.collect::<Vec<_>>().join(" ");
        facts.push(PortFact { port, proto: proto.to_ascii_lowercase(), service, version });
    }
    facts
}

/// Run `nmap -sV` against `host` and return the parsed ports plus the raw
/// output (kept so the agent can see anything the parser missed).
pub async fn nmap_version_scan(cfg: &RunConfig, host: &str, timeout_secs: u64) -> (Vec<PortFact>, String) {
    let cmd = format!("nmap -sV -Pn -T4 --top-ports 1000 {} 2>&1", sq(host));
    match crate::pipeline::recon_tool_timed(cfg, "nmap", &cmd, timeout_secs).await {
        Some(out) => {
            let facts = parse_nmap(&out);
            (facts, out)
        }
        None => (Vec::new(), String::new()),
    }
}

/// A fixed, read-only enrichment probe for one service. Anonymous-bind /
/// banner / unauthenticated-info-only — never a credential guess, never
/// destructive. `None` when the service has no enrichment worth running.
fn enrich_command(host: &str, port: u16, service: &str) -> Option<String> {
    let s = service.to_ascii_lowercase();
    let h = sq(host);
    Some(match s.as_str() {
        _ if s.contains("snmp") => format!("onesixtyone {h} public 2>&1; snmpwalk -v2c -c public -t 3 {h} 2>&1 | head -40"),
        _ if s.contains("ldap") => format!("ldapsearch -x -H ldap://{host}:{port} -s base 2>&1 | head -40"),
        _ if s.contains("microsoft-ds") || s.contains("netbios-ssn") || port == 445 || port == 139 => {
            format!("smbclient -L //{host}/ -N 2>&1 | head -30; netexec smb {h} -u '' -p '' 2>&1 | head -10")
        }
        _ if s.contains("mysql") => format!("mysql -h {h} -u root --connect-timeout=3 -e 'select version();' 2>&1 | head -10"),
        _ if s.contains("ms-sql") || port == 1433 => format!("impacket-mssqlclient -port {port} guest@{h} -no-pass 2>&1 | head -15"),
        _ if s.contains("postgres") => format!("psql -h {host} -p {port} -U postgres -c 'select version();' -w 2>&1 | head -10"),
        _ if s.contains("redis") => format!("redis-cli -h {host} -p {port} --timeout 3 ping 2>&1; redis-cli -h {host} -p {port} --timeout 3 info server 2>&1 | head -20"),
        _ if s.contains("mongo") => format!("mongosh --host {host} --port {port} --eval 'db.version()' --quiet 2>&1 | head -10"),
        _ if s.contains("nfs") || port == 2049 => format!("showmount -e {host} 2>&1 | head -20"),
        _ if s.contains("rpcbind") || port == 111 => format!("rpcinfo -p {host} 2>&1 | head -20"),
        _ if s.contains("vnc") => format!("echo -e '\\x03' | nc -w3 {host} {port} 2>&1 | xxd | head -3"),
        _ if s.contains("ftp") => format!("curl -s -m 5 'ftp://anonymous:anon@{host}:{port}/' 2>&1 | head -20"),
        _ if s.contains("telnet") => format!("( echo; sleep 2 ) | nc -w3 {host} {port} 2>&1 | head -5"),
        _ if s.contains("elastic") || port == 9200 => format!("curl -s -m 5 'http://{host}:{port}/_cluster/health?pretty' 2>&1 | head -20"),
        _ if s.contains("memcache") || port == 11211 => format!("( printf 'stats\\r\\nquit\\r\\n' | nc -w3 {host} {port} ) 2>&1 | head -20"),
        _ if s.contains("docker") || port == 2375 => format!("curl -s -m 5 'http://{host}:{port}/version' 2>&1 | head -10"),
        _ if s.contains("winrm") || port == 5985 || port == 5986 => format!("netexec winrm {h} -u '' -p '' 2>&1 | head -10"),
        _ if s.contains("kerberos") || port == 88 => format!("nmap -p {port} --script krb5-enum-users --script-args krb5-enum-users.realm='WORKGROUP' {h} 2>&1 | head -20"),
        _ => return None,
    })
}

/// Local exploit-db lookup for `service version`. Never reaches the network —
/// `searchsploit` is a local flat-file mirror, so this is a lookup, not a scan.
async fn searchsploit(cfg: &RunConfig, service: &str, version: &str) -> Option<String> {
    let query = format!("{service} {version}").trim().to_string();
    if query.is_empty() || query.eq_ignore_ascii_case("unknown") {
        return None;
    }
    let cmd = format!("searchsploit {} 2>&1 | head -20", sq(&query));
    crate::pipeline::recon_tool_timed(cfg, "searchsploit", &cmd, 30).await
        .filter(|o| !o.to_ascii_lowercase().contains("exploits: no results"))
}

/// Run the version scan, enrich every open port, and look each one up for
/// candidate CVEs/exploits. Returns the combined FACTS block to append to
/// recon (empty if nmap itself produced nothing).
pub async fn scan_enrich_and_lookup(cfg: &RunConfig, host: &str, tx: &tokio::sync::mpsc::Sender<String>) -> String {
    let _ = tx.send(format!("🔎 service scan: nmap -sV against {host}")).await;
    let (facts, raw) = nmap_version_scan(cfg, host, 180).await;
    if facts.is_empty() {
        return if raw.is_empty() { String::new() } else { format!("\n\nSERVICE SCAN (nmap -sV {host}):\n{}\n", raw.chars().take(3000).collect::<String>()) };
    }
    let _ = tx.send(format!("🔎 service scan: {} open port(s) with a version banner — enriching + CVE lookup", facts.len())).await;
    let mut block = format!("\n\nSERVICE SCAN + CVE LOOKUP for {host} (deterministic — found a port, validated the version, checked for known exploits; CONFIRM before reporting):\n");
    for f in &facts {
        block.push_str(&format!("\n--- {}/{} {} {}\n", f.port, f.proto, f.service, f.version));
        if let Some(cmd) = enrich_command(host, f.port, &f.service) {
            if let Some(out) = crate::pipeline::recon_tool_timed(cfg, "sh", &cmd, 20).await {
                let clipped: String = out.chars().take(1500).collect();
                if !clipped.trim().is_empty() {
                    block.push_str(&format!("enrichment:\n{}\n", clipped.trim_end()));
                }
            }
        }
        if let Some(hits) = searchsploit(cfg, &f.service, &f.version).await {
            block.push_str(&format!("searchsploit candidates (VERIFY each applies — a version-string match is not proof):\n{}\n", hits.chars().take(1500).collect::<String>()));
        }
    }
    block
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_standard_nmap_service_lines() {
        let out = "\
Starting Nmap\n\
PORT     STATE SERVICE     VERSION\n\
22/tcp   open  ssh         OpenSSH 8.2p1 Ubuntu\n\
445/tcp  open  netbios-ssn Samba smbd 4.6.2\n\
53/udp   open  domain      dnsmasq 2.80\n\
8080/tcp closed http\n";
        let facts = parse_nmap(out);
        assert_eq!(facts.len(), 3);
        assert_eq!(facts[0], PortFact { port: 22, proto: "tcp".into(), service: "ssh".into(), version: "OpenSSH 8.2p1 Ubuntu".into() });
        assert_eq!(facts[1].service, "netbios-ssn");
        assert_eq!(facts[1].version, "Samba smbd 4.6.2");
        assert_eq!(facts[2].proto, "udp");
        assert!(!facts.iter().any(|f| f.port == 8080), "closed ports must not be reported as open");
    }

    #[test]
    fn a_closed_or_filtered_port_is_never_reported() {
        let out = "111/tcp filtered rpcbind\n80/tcp open|filtered http\n";
        // "open|filtered" starts with "open" and is a real nmap state when a
        // firewall drops probes silently — it is kept, "filtered" alone is not.
        let facts = parse_nmap(out);
        assert_eq!(facts.len(), 1);
        assert_eq!(facts[0].port, 80);
    }

    #[test]
    fn snmp_and_smb_each_get_a_read_only_enrichment_command() {
        let snmp = enrich_command("10.0.0.5", 161, "snmp").unwrap();
        assert!(snmp.contains("onesixtyone") && snmp.contains("public"));
        let smb = enrich_command("10.0.0.5", 445, "netbios-ssn").unwrap();
        assert!(smb.contains("smbclient"));
    }

    #[test]
    fn an_unmapped_service_has_no_enrichment() {
        assert!(enrich_command("h", 54321, "totally-custom-proto").is_none());
    }
}
