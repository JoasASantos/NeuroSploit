//! Operator checkpoints for high-impact actions.
//!
//! A complete red-team agent must be able to *plan* destructive/high-impact
//! moves (DCSync, ADCS abuse, delegation abuse, credential dumping,
//! persistence, lateral execution, phishing launch, destructive commands)
//! without *performing* them unsupervised. This module classifies an action and
//! decides whether it may run under the current enforcement mode.
//!
//! Enforcement is **off by default** (no behavior change). Enable with
//! `--checkpoints record|enforce` (env `NEUROSPLOIT_CHECKPOINTS`):
//! * `record` — allow, but log the high-impact action;
//! * `enforce` — block unless the action id is explicitly allowed
//!   (`NEUROSPLOIT_CHECKPOINT_ALLOW=ad.dcsync,...` or `*`, or
//!   `NEUROSPLOIT_CHECKPOINT_ALLOW_HIGH=1`).
//!
//! This is the safety rail that lets the same agent run in a lab (enforce) and
//! in a signed engagement (record/allow specific ids), without code changes.

use serde::Serialize;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub enum Enforcement {
    Off,
    Record,
    Enforce,
}

impl Enforcement {
    pub fn from_env() -> Self {
        match std::env::var("NEUROSPLOIT_CHECKPOINTS").ok().as_deref() {
            Some("enforce") => Enforcement::Enforce,
            Some("record") => Enforcement::Record,
            Some("off") | None => Enforcement::Off,
            Some(_) => Enforcement::Off,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Verdict {
    pub high_impact: bool,
    /// Stable action id (e.g. `ad.dcsync`) used by the allow-list.
    pub id: &'static str,
    pub reason: &'static str,
}

impl Verdict {
    fn low() -> Self {
        Self { high_impact: false, id: "benign", reason: "not a high-impact action" }
    }
    fn high(id: &'static str, reason: &'static str) -> Self {
        Self { high_impact: true, id, reason }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub enum GateDecision {
    Allow,
    /// Allowed but logged (record mode / allow-listed).
    Record(Verdict),
    Block(Verdict),
}

fn has(hay: &str, needles: &[&str]) -> bool {
    needles.iter().any(|n| hay.contains(n))
}

/// Classify an action (catalog tool + its args/command) into a high-impact
/// verdict. Conservative and explicit; unknown actions are low-impact.
pub fn classify(tool: &str, args: &str) -> Verdict {
    let t = tool.to_ascii_lowercase();
    let a = args.to_ascii_lowercase();
    let both = format!("{t} {a}");

    if (t.contains("secretsdump") && has(&a, &["-just-dc", "dcsync", "ntds", "krbtgt"]))
        || has(&both, &["dcsync", "ntds.dit", "krbtgt"])
    {
        return Verdict::high("ad.dcsync", "domain credential replication (DCSync/NTDS)");
    }
    if t.contains("certipy")
        && has(&a, &[" req", "template", " ca", "backup", "pfx", "esc", "manage-ca"])
    {
        return Verdict::high("ad.adcs-abuse", "ADCS certificate abuse / CA compromise");
    }
    if has(&both, &["getst", "impersonate", "s4u", "ticketer", "rubues", "rubeus"]) {
        return Verdict::high("ad.delegation-abuse", "Kerberos delegation ticket abuse");
    }
    if has(&both, &["mimikatz", "lsassy", "procdump", "comsvcs", "sekurlsa", "ntdsutil", "vssadmin create"]) {
        return Verdict::high("cred.dump", "local credential dumping / LSASS access");
    }
    if t.contains("evilginx") || (has(&both, &["phish"]) && has(&both, &["start", "launch", "campaign"])) {
        return Verdict::high("phish.launch", "phishing campaign launch");
    }
    if has(&both, &["schtasks", "crontab", "authorized_keys", "systemd", "new-service", "reg add", "wmic", "sc create"]) {
        return Verdict::high("persistence", "persistence mechanism installation");
    }
    if has(&t, &["psexec", "smbexec", "wmiexec", "atexec", "winrm", "evil-winrm", "wmiexec.py"]) {
        return Verdict::high("lateral.exec", "remote execution / lateral movement");
    }
    if has(&a, &["rm -rf", "drop table", "truncate table", "mkfs", "format c:", "shutdown", "reboot", "vssadmin delete", "del /f"]) {
        return Verdict::high("destructive", "destructive or service-disrupting command");
    }
    Verdict::low()
}

/// Pure decision: does `verdict` run under `mode` given whether its id is
/// explicitly allow-listed?
pub fn decide(mode: Enforcement, verdict: &Verdict, allowed: bool) -> GateDecision {
    if !verdict.high_impact {
        return GateDecision::Allow;
    }
    match mode {
        Enforcement::Off => GateDecision::Allow,
        Enforcement::Record => GateDecision::Record(verdict.clone()),
        Enforcement::Enforce if allowed => GateDecision::Record(verdict.clone()),
        Enforcement::Enforce => GateDecision::Block(verdict.clone()),
    }
}

/// Allow-list from env (`*`, a comma list of action ids, or ALLOW_HIGH=1).
pub fn allowlisted(id: &str) -> bool {
    if std::env::var("NEUROSPLOIT_CHECKPOINT_ALLOW_HIGH").ok().as_deref() == Some("1") {
        return true;
    }
    let list = std::env::var("NEUROSPLOIT_CHECKPOINT_ALLOW").unwrap_or_default();
    list.split(',').map(str::trim).any(|x| x == "*" || x == id)
}

/// Classify + decide using the current environment.
pub fn gate(tool: &str, args: &str) -> GateDecision {
    let v = classify(tool, args);
    decide(Enforcement::from_env(), &v, allowlisted(v.id))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dcsync_and_adcs_and_persistence_are_high_impact() {
        assert_eq!(classify("impacket-secretsdump", "-just-dc-ntlm corp/u:p@dc").id, "ad.dcsync");
        assert_eq!(classify("certipy", "req -template ESC1 -u a@b -p p").id, "ad.adcs-abuse");
        assert_eq!(classify("bash", "schtasks /create /tn x /tr y").id, "persistence");
        assert_eq!(classify("bash", "rm -rf /var/www").id, "destructive");
        assert!(!classify("nmap", "-sV 10.0.0.5").high_impact);
        assert!(!classify("curl", "https://t/login").high_impact);
    }

    #[test]
    fn off_allows_but_enforce_blocks_unless_allowlisted() {
        let v = classify("impacket-secretsdump", "-just-dc corp/u:p@dc");
        assert_eq!(decide(Enforcement::Off, &v, false), GateDecision::Allow);
        assert!(matches!(decide(Enforcement::Record, &v, false), GateDecision::Record(_)));
        assert!(matches!(decide(Enforcement::Enforce, &v, false), GateDecision::Block(_)));
        assert!(matches!(decide(Enforcement::Enforce, &v, true), GateDecision::Record(_)));
    }

    #[test]
    fn low_impact_is_always_allowed() {
        let v = classify("nuclei", "-u https://t");
        for m in [Enforcement::Off, Enforcement::Record, Enforcement::Enforce] {
            assert_eq!(decide(m, &v, false), GateDecision::Allow);
        }
    }
}
