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
    // Cloud identity escalation. Only the *mutating* IAM verbs: enumerating a
    // principal's permissions is how an operator decides whether a path exists
    // at all, and gating that would gate recon.
    if t.contains("pacu")
        || has(
            &both,
            &[
                "iam create-policy",
                "iam create-policy-version",
                "iam attach-user-policy",
                "iam attach-role-policy",
                "iam attach-group-policy",
                "iam put-user-policy",
                "iam put-role-policy",
                "iam put-group-policy",
                "iam create-access-key",
                "iam create-login-profile",
                "iam update-assume-role-policy",
                "iam add-user-to-group",
                "add-iam-policy-binding",
                "role assignment create",
                "ad app credential reset",
            ],
        )
    {
        return Verdict::high("cloud.iam-privesc", "cloud identity escalation (IAM mutation)");
    }
    // Bulk retrieval out of cloud storage. `ls` is enumeration and stays low:
    // the line is drawn where data starts leaving the account.
    if has(
        &both,
        &["s3 sync", "s3 cp", "s3api get-object", "gsutil cp", "gsutil rsync", "storage cp", "blob download", "blob-container download"],
    ) {
        return Verdict::high("cloud.data-access", "bulk retrieval from cloud storage");
    }
    // Container escape: a runtime invocation that mounts the host or drops the
    // isolation. `docker ps` and a plain `docker run` stay low.
    if (has(&t, &["docker", "nerdctl", "podman", "ctr", "kubectl"]) || has(&a, &["docker.sock", "/run/containerd"]))
        && has(&a, &["--privileged", "-v /:", "-v /:/", "--mount type=bind,source=/,", "--pid=host", "--net=host"])
    {
        return Verdict::high("container.escape", "container escape to the host");
    }
    if has(&both, &["chroot /mnt", "chroot /host", "nsenter --target 1", "nsenter -t 1"]) {
        return Verdict::high("container.escape", "container escape to the host");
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

/// Pseudo action id for the engagement's transition from passive to active.
///
/// Not a command: it is the moment recon stops and the first exploit agent is
/// about to launch. It exists so an operator can be the one who says "go"
/// there, which is the checkpoint an engagement most needs and the one a
/// command-level classifier can never see — by the time a payload is an
/// argument, the decision to start attacking was already made.
pub const FIRST_ACTIVE: &str = "engagement.first-active";

/// Where an operator can grant allows while a run is in flight.
///
/// The env allow-list is fixed at launch, which makes `enforce` a mode you can
/// only satisfy by relaunching — so a blocked step is a dead run rather than a
/// question. A file re-read on every check turns it into a question: the
/// console writes an id into it and the waiting step proceeds.
pub const ALLOW_FILE_ENV: &str = "NEUROSPLOIT_CHECKPOINT_ALLOW_FILE";

/// Is there any channel through which an operator could grant an allow?
///
/// A gate nobody can open is a denial. Knowing the difference lets the gate say
/// so immediately instead of holding a run until it times out.
pub fn allow_channel_open() -> bool {
    std::env::var("NEUROSPLOIT_CHECKPOINT_ALLOW_HIGH").is_ok()
        || std::env::var("NEUROSPLOIT_CHECKPOINT_ALLOW").is_ok()
        || std::env::var(ALLOW_FILE_ENV).map(|p| !p.trim().is_empty()).unwrap_or(false)
}

/// The ids in the operator's allow-file, or an empty list when there is none.
///
/// Accepts either a JSON array of ids or one id per line, because the console
/// writes JSON and an operator at a shell writes `echo ad.dcsync >> file`. An
/// unreadable or malformed file grants nothing — a broken allow is not an
/// allow.
pub fn allow_file_ids() -> Vec<String> {
    let Ok(path) = std::env::var(ALLOW_FILE_ENV) else { return Vec::new() };
    if path.trim().is_empty() {
        return Vec::new();
    }
    let Ok(raw) = std::fs::read_to_string(path.trim()) else { return Vec::new() };
    parse_allow(&raw)
}

/// Pure half of [`allow_file_ids`], so the format is testable without a file.
pub fn parse_allow(raw: &str) -> Vec<String> {
    let t = raw.trim();
    if t.is_empty() {
        return Vec::new();
    }
    if t.starts_with('[') {
        if let Ok(list) = serde_json::from_str::<Vec<String>>(t) {
            return list.into_iter().map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect();
        }
        // An object with an `allow` array is what a console naturally writes.
        if let Ok(v) = serde_json::from_str::<serde_json::Value>(t) {
            if let Some(a) = v.get("allow").and_then(|a| a.as_array()) {
                return a.iter().filter_map(|x| x.as_str()).map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect();
            }
        }
        return Vec::new();
    }
    if t.starts_with('{') {
        if let Ok(v) = serde_json::from_str::<serde_json::Value>(t) {
            if let Some(a) = v.get("allow").and_then(|a| a.as_array()) {
                return a.iter().filter_map(|x| x.as_str()).map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect();
            }
        }
        return Vec::new();
    }
    t.lines()
        .flat_map(|l| l.split(','))
        .map(str::trim)
        .filter(|s| !s.is_empty() && !s.starts_with('#'))
        .map(str::to_string)
        .collect()
}

/// Does `ids` grant `id`? `*` grants everything.
pub fn granted_by(ids: &[String], id: &str) -> bool {
    ids.iter().any(|x| x == "*" || x == id)
}

/// Allow-list from the environment (`*`, a comma list of action ids, or
/// ALLOW_HIGH=1) **or** from the operator's allow-file, re-read each time so a
/// grant made while a run is in flight takes effect without relaunching it.
pub fn allowlisted(id: &str) -> bool {
    if std::env::var("NEUROSPLOIT_CHECKPOINT_ALLOW_HIGH").ok().as_deref() == Some("1") {
        return true;
    }
    let list = std::env::var("NEUROSPLOIT_CHECKPOINT_ALLOW").unwrap_or_default();
    if list.split(',').map(str::trim).any(|x| x == "*" || x == id) {
        return true;
    }
    granted_by(&allow_file_ids(), id)
}

/// The gate on the engagement's first active step. See [`FIRST_ACTIVE`].
pub fn gate_first_active() -> GateDecision {
    let v = Verdict::high(FIRST_ACTIVE, "first active/exploit step of the engagement");
    decide(Enforcement::from_env(), &v, allowlisted(FIRST_ACTIVE))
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
    fn the_new_cloud_and_container_rules_fire_without_catching_recon() {
        // Cloud identity escalation: the mutating verbs only.
        assert_eq!(classify("aws", "iam attach-user-policy --user-name x --policy-arn y").id, "cloud.iam-privesc");
        assert_eq!(classify("aws", "iam create-access-key --user-name admin").id, "cloud.iam-privesc");
        assert_eq!(classify("gcloud", "projects add-iam-policy-binding p --member=user:x --role=roles/owner").id, "cloud.iam-privesc");
        assert_eq!(classify("az", "role assignment create --assignee x --role Owner").id, "cloud.iam-privesc");
        // Reading what a principal can do is how you decide there IS a path.
        assert!(!classify("aws", "iam list-attached-user-policies --user-name x").high_impact);
        assert!(!classify("aws", "sts get-caller-identity").high_impact);
        assert!(!classify("enumerate-iam", "--access-key AKIA...").high_impact);

        // Storage: the line is where data starts leaving the account.
        assert_eq!(classify("aws", "s3 sync s3://bucket .").id, "cloud.data-access");
        assert_eq!(classify("gsutil", "cp -r gs://bucket/ .").id, "cloud.data-access");
        assert!(!classify("aws", "s3 ls s3://bucket").high_impact);
        assert!(!classify("aws", "s3api list-objects --bucket b").high_impact);

        // Container escape: mounting the host or dropping isolation.
        assert_eq!(classify("docker", "run -v /:/mnt --rm -it alpine chroot /mnt").id, "container.escape");
        assert_eq!(classify("docker", "run --privileged --rm -it alpine sh").id, "container.escape");
        assert_eq!(classify("bash", "nsenter --target 1 --mount --uts --ipc --net --pid").id, "container.escape");
        assert!(!classify("docker", "ps -a").high_impact);
        assert!(!classify("docker", "run --rm alpine id").high_impact);
        assert!(!classify("kubectl", "get pods -A").high_impact);
    }

    #[test]
    fn the_allow_file_is_parsed_from_json_or_plain_lines() {
        assert_eq!(parse_allow(r#"["ad.dcsync","cred.dump"]"#), vec!["ad.dcsync", "cred.dump"]);
        assert_eq!(parse_allow(r#"{"allow":["ad.dcsync"]}"#), vec!["ad.dcsync"]);
        assert_eq!(parse_allow("ad.dcsync\n# a comment\ncred.dump\n"), vec!["ad.dcsync", "cred.dump"]);
        assert_eq!(parse_allow("ad.dcsync, cred.dump"), vec!["ad.dcsync", "cred.dump"]);
        // A broken allow is not an allow.
        assert!(parse_allow("").is_empty());
        assert!(parse_allow("[not json").is_empty());
        assert!(parse_allow("{\"something\":1}").is_empty());

        let ids: Vec<String> = ["ad.dcsync".to_string()].into();
        assert!(granted_by(&ids, "ad.dcsync"));
        assert!(!granted_by(&ids, "cred.dump"));
        assert!(granted_by(&["*".to_string()], "anything.at.all"));
        assert!(!granted_by(&[], "ad.dcsync"));
    }

    #[test]
    fn the_first_active_gate_follows_the_same_three_modes() {
        let v = Verdict::high(FIRST_ACTIVE, "first active/exploit step of the engagement");
        assert_eq!(decide(Enforcement::Off, &v, false), GateDecision::Allow);
        assert!(matches!(decide(Enforcement::Record, &v, false), GateDecision::Record(_)));
        assert!(matches!(decide(Enforcement::Enforce, &v, false), GateDecision::Block(_)));
        // Granting it — by env or by allow-file — releases the engagement.
        assert!(matches!(decide(Enforcement::Enforce, &v, true), GateDecision::Record(_)));
        assert!(granted_by(&[FIRST_ACTIVE.to_string()], FIRST_ACTIVE));
    }

    #[test]
    fn low_impact_is_always_allowed() {
        let v = classify("nuclei", "-u https://t");
        for m in [Enforcement::Off, Enforcement::Record, Enforcement::Enforce] {
            assert_eq!(decide(m, &v, false), GateDecision::Allow);
        }
    }
}
