//! Dependency-gated Active Directory chain recipes.
//!
//! An AD compromise is a sequence of mutually dependent steps. This module
//! encodes that chain as recipes whose each step **requires** certain typed
//! receipts ([`crate::ad_evidence::AdReceipt`]) to already exist as facts, and
//! **produces** new ones. [`plan`] returns only the steps that are runnable now
//! (all prerequisites satisfied) and not already done — the same
//! "release a step only when the fact it depends on exists" discipline the
//! planner todolist uses, but over AD receipts instead of web findings.
//!
//! It plans; it never executes. Execution stays with the agents/tools, and
//! `high_impact` marks steps (ADCS abuse, delegation abuse, DCSync, trust) that
//! an operator-checkpoint layer should gate.

use serde::Serialize;
use std::collections::BTreeSet;

#[derive(Debug, Clone, Serialize)]
pub struct AdStep {
    pub id: &'static str,
    pub name: &'static str,
    /// Receipt kinds that must already be present (all of them).
    pub requires: Vec<&'static str>,
    /// Receipt kinds this step should yield.
    pub produces: Vec<&'static str>,
    pub tool_hint: &'static str,
    pub rationale: &'static str,
    /// High-impact steps a checkpoint layer should require explicit allow for.
    pub high_impact: bool,
}

pub fn recipes() -> Vec<AdStep> {
    vec![
        AdStep {
            id: "smb-auth",
            name: "Validate credentials / find admin hosts",
            requires: vec![],
            produces: vec!["ldapbind", "smbadmin"],
            tool_hint: "netexec smb <host> -u <user> -p '<pass>' (and ldap)",
            rationale: "Confirm the creds work and where they are local/domain admin before chaining.",
            high_impact: false,
        },
        AdStep {
            id: "kerberoast",
            name: "Kerberoast service accounts",
            requires: vec!["ldapbind"],
            produces: vec!["tgs"],
            tool_hint: "impacket-GetUserSPNs -request -dc-ip <dc> '<domain>/<user>:<pass>'",
            rationale: "With LDAP read, request TGS for SPNs and crack offline for a new principal.",
            high_impact: false,
        },
        AdStep {
            id: "asreproast",
            name: "AS-REP roast (no-preauth) accounts",
            requires: vec!["ldapbind"],
            produces: vec!["asrep"],
            tool_hint: "impacket-GetNPUsers -dc-ip <dc> '<domain>/' -usersfile users.txt",
            rationale: "Find accounts without Kerberos pre-auth and crack their AS-REP.",
            high_impact: false,
        },
        AdStep {
            id: "adcs-enum",
            name: "Enumerate vulnerable ADCS templates/CA",
            requires: vec!["ldapbind"],
            produces: vec!["adcs"],
            tool_hint: "certipy find -vulnerable -u <user>@<domain> -p '<pass>' -dc-ip <dc>",
            rationale: "Find ESC1-16 paths (enrollee SAN, Any Purpose, agent, web relay).",
            high_impact: false,
        },
        AdStep {
            id: "delegation-enum",
            name: "Find Kerberos delegation abuse paths",
            requires: vec!["ldapbind"],
            produces: vec!["delegation"],
            tool_hint: "bloodhound-python / netexec ldap --find-delegation",
            rationale: "Unconstrained/constrained/RBCD delegation can mint service tickets.",
            high_impact: false,
        },
        AdStep {
            id: "adcs-abuse",
            name: "Abuse ADCS template to obtain a credential/TGT",
            requires: vec!["adcs"],
            produces: vec!["tgt", "cred"],
            tool_hint: "certipy req -template <ESCx> ... then certipy auth -pfx <cert>",
            rationale: "Request a cert as a privileged principal and authenticate with it.",
            high_impact: true,
        },
        AdStep {
            id: "delegation-abuse",
            name: "Abuse delegation with getST",
            requires: vec!["delegation"],
            produces: vec!["smbadmin"],
            tool_hint: "impacket-getST -spn <spn> -impersonate <admin> ...",
            rationale: "Mint a service ticket impersonating an admin, then use it on the target.",
            high_impact: true,
        },
        AdStep {
            id: "dcsync",
            name: "DCSync domain credentials",
            requires: vec!["smbadmin"],
            produces: vec!["dcsync", "cred"],
            tool_hint: "impacket-secretsdump -just-dc-ntlm '<domain>/<user>:<pass>@<dc>'",
            rationale: "With replication rights / DC admin, dump krbtgt and domain hashes.",
            high_impact: true,
        },
        AdStep {
            id: "trust-hunt",
            name: "Cross-domain / forest trust abuse",
            requires: vec!["dcsync"],
            produces: vec!["forest"],
            tool_hint: "bloodhound / impacket-getST cross-domain, trust-key forgery",
            rationale: "Use collected trust keys/tickets to pivot into a trusted domain.",
            high_impact: true,
        },
        AdStep {
            id: "sudo-root",
            name: "sudo NOPASSWD → root",
            requires: vec!["sudo"],
            produces: vec!["system"],
            tool_hint: "sudo -i / sudo su (or the specific sudo-allowed binary)",
            rationale: "A NOPASSWD sudo rule grants root without a password.",
            high_impact: true,
        },
        AdStep {
            id: "suid-abuse",
            name: "SUID binary → root",
            requires: vec!["suid"],
            produces: vec!["system"],
            tool_hint: "GTFOBins for the SUID binary (e.g. /usr/bin/find . -exec sh -p -i \\;)",
            rationale: "A writable/abusable SUID binary runs as root.",
            high_impact: true,
        },
        AdStep {
            id: "seimpersonate-abuse",
            name: "SeImpersonate → SYSTEM",
            requires: vec!["seimpersonate"],
            produces: vec!["system"],
            tool_hint: "PrintSpoofer / GodPotato / SweetPotato",
            rationale: "SeImpersonatePrivilege allows token impersonation to SYSTEM.",
            high_impact: true,
        },
        AdStep {
            id: "kernel-exploit",
            name: "Kernel CVE → root/SYSTEM",
            requires: vec!["kernelcve"],
            produces: vec!["system"],
            tool_hint: "Build and run the local kernel exploit (PwnKit/DirtyPipe/…)",
            rationale: "A local kernel privilege-escalation CVE is exploitable at this version.",
            high_impact: true,
        },
        AdStep {
            id: "unquoted-service",
            name: "Unquoted service path → SYSTEM",
            requires: vec!["unquotedsvc"],
            produces: vec!["system"],
            tool_hint: "Place a binary in the unquoted path component",
            rationale: "An unquoted service path lets an attacker hijack the service binary.",
            high_impact: true,
        },
        AdStep {
            id: "always-install-elevated",
            name: "AlwaysInstallElevated → SYSTEM",
            requires: vec!["alwaysinstallelevated"],
            produces: vec!["system"],
            tool_hint: "msiexec /i malicious.msi /qn",
            rationale: "AlwaysInstallElevated runs MSI packages with SYSTEM rights.",
            high_impact: true,
        },
        AdStep {
            id: "dump-local",
            name: "Dump local secrets as SYSTEM/root",
            requires: vec!["system"],
            produces: vec!["cred"],
            tool_hint: "secretsdump -sam -security @127.0.0.1 / netexec lsassy / cat /etc/shadow",
            rationale: "With root/SYSTEM, dump local hashes/secrets for reuse.",
            high_impact: true,
        },
        AdStep {
            id: "cleartext-reuse",
            name: "Reuse the cleartext/recoverable password",
            requires: vec!["cleartext"],
            produces: vec!["cred", "smbadmin"],
            tool_hint: "Authenticate as the recovered principal across in-scope hosts (netexec/impacket/ssh)",
            rationale: "A cleartext/recoverable password is a credential; reuse it to widen the foothold.",
            high_impact: false,
        },
    ]
}

/// Receipt kinds present in a set of fact strings (`ad:<kind>:...`).
pub fn receipt_kinds(facts: &[String]) -> BTreeSet<String> {
    facts
        .iter()
        .filter_map(|f| f.strip_prefix("ad:"))
        .filter_map(|r| r.split(':').next())
        .filter(|k| !k.is_empty())
        .map(|k| k.to_string())
        .collect()
}

/// Read the `ad:` facts already in a run's exploration graph.
pub fn facts_from_run(workdir: Option<&str>) -> Vec<String> {
    let Some(wd) = workdir else { return Vec::new() };
    let graphs = std::path::Path::new(wd).join("graphs");
    let mut out = Vec::new();
    // Reactive keeps its state under /graph; the dual graph (written by both
    // engines) is flat. Read whatever exists so the recipes are not silently
    // tied to one engine.
    for (file, pointer) in [
        ("reactive-state.json", "/graph/exploration/nodes"),
        ("dual-graph.json", "/exploration/nodes"),
    ] {
        let Ok(raw) = std::fs::read_to_string(graphs.join(file)) else {
            continue;
        };
        let Ok(v) = serde_json::from_str::<serde_json::Value>(&raw) else {
            continue;
        };
        if let Some(nodes) = v.pointer(pointer).and_then(|x| x.as_array()) {
            out.extend(
                nodes
                    .iter()
                    .filter_map(|n| n.get("content").and_then(|c| c.as_str()))
                    .filter(|c| c.starts_with("ad:"))
                    .map(str::to_string),
            );
        }
    }
    // Facts recorded by the phased pipeline live in their own small file (it
    // does not maintain a dual graph during the run).
    if let Ok(raw) = std::fs::read_to_string(graphs.join("ad-facts.json")) {
        if let Ok(list) = serde_json::from_str::<Vec<String>>(&raw) {
            out.extend(list);
        }
    }
    out.sort();
    out.dedup();
    out
}

/// Merge classified receipts into the run's `graphs/ad-facts.json` and return
/// how many were new. Both engines and the phased pipeline read this file, so
/// the recipe chain is engine-independent.
pub fn record(workdir: Option<&str>, receipts: &[crate::ad_evidence::AdReceipt]) -> usize {
    let Some(wd) = workdir else { return 0 };
    if receipts.is_empty() {
        return 0;
    }
    let dir = std::path::Path::new(wd).join("graphs");
    let path = dir.join("ad-facts.json");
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

/// Prompt block with the next fact-gated AD/host steps. The harness injects
/// this automatically; the operator never has to run `adchain plan`.
pub fn prompt_block(workdir: Option<&str>) -> String {
    let mut facts = facts_from_run(workdir);
    facts.sort();
    facts.dedup();
    let steps = plan(&facts);
    if steps.is_empty() {
        return String::new();
    }
    let rows: Vec<String> = steps
        .iter()
        .take(10)
        .map(|s| {
            format!(
                "- {} — {}{} (requires: {})",
                s.id,
                s.name,
                if s.high_impact { " [high-impact]" } else { "" },
                if s.requires.is_empty() {
                    "none".to_string()
                } else {
                    s.requires.join(",")
                }
            )
        })
        .collect();
    format!(
        "\n\nAD / HOST NEXT STEPS (automatic, fact-gated; authorized scope only):\n{}\n",
        rows.join("\n")
    )
}

/// The next AD steps whose prerequisites are satisfied and whose products are
/// not all present yet. Empty when the chain has nothing runnable.
pub fn plan(facts: &[String]) -> Vec<AdStep> {
    let have = receipt_kinds(facts);
    recipes()
        .into_iter()
        .filter(|s| s.requires.iter().all(|r| have.contains(*r)))
        .filter(|s| !s.produces.iter().all(|p| have.contains(*p)))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ids(facts: &[&str]) -> Vec<&'static str> {
        let owned: Vec<String> = facts.iter().map(|s| s.to_string()).collect();
        plan(&owned).into_iter().map(|s| s.id).collect()
    }

    #[test]
    fn empty_state_only_offers_credential_validation() {
        let got = ids(&[]);
        assert_eq!(got, vec!["smb-auth"]);
    }

    #[test]
    fn ldapbind_unlocks_roasting_and_adcs() {
        let got = ids(&["ad:ldapbind:CORP\\u@10.0.0.5"]);
        assert!(got.contains(&"kerberoast"));
        assert!(got.contains(&"asreproast"));
        assert!(got.contains(&"adcs-enum"));
        assert!(!got.contains(&"dcsync"));
    }

    #[test]
    fn smbadmin_unlocks_dcsync_but_not_before() {
        assert!(!ids(&["ad:ldapbind:x@y"]).contains(&"dcsync"));
        let got = ids(&["ad:smbadmin:CORP\\a@10.0.0.5"]);
        assert!(got.contains(&"dcsync"));
    }

    #[test]
    fn produced_steps_are_not_offered_again() {
        // Once a step's products exist, it should not be re-planned.
        let got = ids(&["ad:ldapbind:x@y", "ad:tgs:svc@CORP"]);
        assert!(!got.contains(&"kerberoast"));
        assert!(got.contains(&"dcsync") || got.contains(&"adcs-enum"));
    }

    #[test]
    fn privesc_receipts_unlock_host_steps() {
        let got = ids(&["ad:sudo:-@-", "ad:suid:-@-"]);
        assert!(got.contains(&"sudo-root"));
        assert!(got.contains(&"suid-abuse"));
        let got = ids(&["ad:kernelcve:CVE-2021-4034@-"]);
        assert!(got.contains(&"kernel-exploit"));
        let got = ids(&["ad:system:-@-"]);
        assert!(got.contains(&"dump-local"));
    }

    #[test]
    fn record_merges_into_ad_facts_and_is_idempotent() {
        let dir = std::env::temp_dir().join(format!("ns-adrec-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let receipts = crate::ad_evidence::classify_auto(
            "SMB 10.0.0.5 445 DC01 [+] CORP\\alice:Passw0rd (Pwn3d!)",
        );
        assert_eq!(record(Some(dir.to_str().unwrap()), &receipts), receipts.len());
        assert_eq!(record(Some(dir.to_str().unwrap()), &receipts), 0);
        let facts = facts_from_run(Some(dir.to_str().unwrap()));
        assert!(facts.iter().any(|f| f.starts_with("ad:smbadmin:")));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn facts_from_run_reads_the_dual_graph_too() {
        let dir = std::env::temp_dir().join(format!("ns-adfacts-{}", std::process::id()));
        let g = dir.join("graphs");
        std::fs::create_dir_all(&g).unwrap();
        std::fs::write(
            g.join("dual-graph.json"),
            serde_json::json!({
                "assets": { "nodes": [], "edges": [] },
                "exploration": {
                    "nodes": [
                        { "id": "f1", "kind": "Fact", "content": "ad:sudo:-@-", "status": "Pending", "agent": "x", "created_at": 0, "metadata": {} },
                        { "id": "f2", "kind": "Fact", "content": "not-ad", "status": "Pending", "agent": "x", "created_at": 0, "metadata": {} }
                    ],
                    "edges": [], "anchors": [], "version": 1
                }
            })
            .to_string(),
        )
        .unwrap();
        let facts = facts_from_run(Some(dir.to_str().unwrap()));
        assert_eq!(facts, vec!["ad:sudo:-@-".to_string()]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn receipt_kinds_extracts_prefix() {
        let f = vec!["ad:adcs:ESC1@10.0.0.5".to_string(), "cred:x@y".to_string(), "ad:tgt:u@R".to_string()];
        let k = receipt_kinds(&f);
        assert!(k.contains("adcs"));
        assert!(k.contains("tgt"));
        assert!(!k.contains("cred"));
    }
}
