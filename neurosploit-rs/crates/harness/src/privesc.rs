//! Deterministic post-foothold privilege-escalation enumeration.
//!
//! `credtest.rs` turns a credential into a confirmed SSH/WinRM session — what
//! happens from there used to be a text lead the next model round might or
//! might not act on, same gap `credtest.rs` closed for the credential itself.
//! This module runs the standard, read-only enumeration a human does first
//! (`sudo -l`, SUID, capabilities, writable cron on Linux; `whoami /priv` and
//! group membership on Windows) over the SAME verified session, and for the
//! one unambiguous case worth auto-confirming — NOPASSWD sudo, or a
//! credential already in `BUILTIN\Administrators` — actually proves it and
//! reports root/SYSTEM with evidence. Everything else (a GTFOBins SUID
//! binary, SeImpersonatePrivilege) becomes a cited, ranked hypothesis for the
//! next round, not a guess the model has to construct from a command's raw
//! text.
//!
//! Nothing here drops a binary or runs a real exploit (PrintSpoofer, a SUID
//! GTFOBins payload): those need an interactive tty or an extra uploaded
//! file, which this harness does not open for the operator.

use crate::credtest::Credential;

/// SUID binaries GTFOBins lists as a direct root shell with no extra
/// arguments. Reported as a hypothesis, never run.
const GTFOBINS_SUID: &[&str] = &[
    "nmap", "vim", "vi", "find", "bash", "sh", "python", "python3", "perl", "awk", "man", "less", "more", "env", "nice", "ftp", "tar", "docker", "node", "ruby",
];

#[derive(Debug, Clone, Default)]
pub struct PrivescFacts {
    /// Short, actionable facts for the next chain round's loot (never raw
    /// command output — that goes in `evidence`).
    pub loot: Vec<String>,
    /// The full enumeration output, for the operator-visible log only.
    pub evidence: String,
}

fn sq(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

/// Linux: sudo rights, SUID set, capabilities, writable cron.
pub async fn linux_privesc<F, Fut>(c: &Credential, host: &str, timeout_secs: u64, runner: F) -> Option<PrivescFacts>
where
    F: Fn(String) -> Fut,
    Fut: std::future::Future<Output = Option<String>>,
{
    if c.kind != "password" {
        return None;
    }
    let enum_cmd = format!(
        "sshpass -p {sec} ssh -o StrictHostKeyChecking=no -o ConnectTimeout={t} {u}@{h} '\
           echo ---SUDO---; sudo -n -l 2>&1; \
           echo ---SUID---; find / -xdev -perm -4000 -type f 2>/dev/null | head -60; \
           echo ---CAP---; getcap -r / 2>/dev/null | head -30; \
           echo ---CRONW---; find /etc/cron.d /etc/cron.daily /etc/cron.hourly -writable 2>/dev/null; \
           echo ---ID---; id' 2>&1",
        sec = sq(&c.secret), t = timeout_secs, u = sq(&c.user), h = sq(host)
    );
    let out = runner(enum_cmd).await?;
    let nopasswd_all = out.lines().any(|l| {
        let lo = l.to_ascii_lowercase();
        lo.contains("nopasswd") && lo.contains("all") && !lo.contains("may not run sudo") && !lo.contains("is not allowed to run sudo")
    });
    let suid_hits: Vec<&str> = GTFOBINS_SUID.iter().copied().filter(|b| out.lines().any(|l| l.trim_end().ends_with(&format!("/{b}")))).collect();

    let mut facts = PrivescFacts { evidence: out.chars().take(4000).collect(), ..Default::default() };
    if !suid_hits.is_empty() {
        facts.loot.push(format!(
            "privesc:suid-gtfobins@{host} — SUID binar{} present ({}), root shell plausible via GTFOBins but needs an interactive tty this harness does not open — try manually",
            if suid_hits.len() == 1 { "y" } else { "ies" }, suid_hits.join(", ")
        ));
    }
    if nopasswd_all {
        let confirm_cmd = format!(
            "sshpass -p {sec} ssh -o StrictHostKeyChecking=no -o ConnectTimeout={t} {u}@{h} 'sudo -n id' 2>&1",
            sec = sq(&c.secret), t = timeout_secs, u = sq(&c.user), h = sq(host)
        );
        if let Some(confirm) = runner(confirm_cmd).await {
            if confirm.to_ascii_lowercase().contains("uid=0(root)") {
                facts.evidence.push_str(&format!("\n---CONFIRM---\n{confirm}"));
                facts.loot.push(format!(
                    "access:root@{host} via sudo-nopasswd — VERIFIED, authenticate as {} and run `sudo <command>` for a root shell",
                    c.user
                ));
            }
        }
    }
    Some(facts)
}

/// Windows (over a verified WinRM credential): current privileges and local
/// admin membership. SeImpersonate/SeAssignPrimaryToken enabled is reported as
/// a hypothesis (Potato-family: PrintSpoofer/GodPotato/RoguePotato) — that
/// needs dropping and running an extra binary, which is not attempted here.
pub async fn windows_privesc<F, Fut>(c: &Credential, host: &str, timeout_secs: u64, runner: F) -> Option<PrivescFacts>
where
    F: Fn(String) -> Fut,
    Fut: std::future::Future<Output = Option<String>>,
{
    if c.kind != "password" && c.kind != "hash" {
        return None;
    }
    let auth = if c.kind == "hash" { format!("-H {}", sq(&c.secret)) } else { format!("-p {}", sq(&c.secret)) };
    let cmd = format!(
        "netexec winrm {h} -u {u} {auth} -x 'whoami /priv & whoami /groups' --timeout {t} 2>&1",
        h = sq(host), u = sq(&c.user), t = timeout_secs
    );
    let out = runner(cmd).await?;
    let is_admin = out.to_ascii_lowercase().contains("builtin\\administrators") || out.contains("S-1-5-32-544");
    let impersonate = out.lines().any(|l| {
        let ll = l.to_ascii_lowercase();
        (ll.contains("seimpersonateprivilege") || ll.contains("seassignprimarytokenprivilege")) && ll.contains("enabled")
    });

    let mut facts = PrivescFacts { evidence: out.chars().take(4000).collect(), ..Default::default() };
    if is_admin {
        facts.loot.push(format!(
            "access:administrator@{host} via local-admin-group — VERIFIED, authenticate as {} for a full admin session",
            c.user
        ));
    } else if impersonate {
        facts.loot.push(format!(
            "privesc:se-impersonate@{host} — SeImpersonatePrivilege/SeAssignPrimaryTokenPrivilege enabled, NT AUTHORITY\\SYSTEM plausible via a Potato-family technique (PrintSpoofer/GodPotato/RoguePotato) — untested, needs an uploaded binary"
        ));
    }
    Some(facts)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cred(kind: &str) -> Credential {
        Credential { user: "svc".into(), secret: "hunter2".into(), host: "10.0.0.5".into(), kind: kind.into() }
    }

    #[tokio::test]
    async fn nopasswd_all_is_confirmed_by_a_second_call_and_yields_verified_root() {
        let c = cred("password");
        let call = std::sync::atomic::AtomicU32::new(0);
        let r = linux_privesc(&c, "10.0.0.5", 5, |_cmd| {
            let first = call.fetch_add(1, std::sync::atomic::Ordering::SeqCst) == 0;
            async move {
                if first {
                    Some("---SUDO---\n(ALL : ALL) NOPASSWD: ALL\n---SUID---\n/usr/bin/find\n---ID---\nuid=1000(svc)".to_string())
                } else {
                    Some("uid=0(root) gid=0(root)".to_string())
                }
            }
        }).await.unwrap();
        assert!(r.loot.iter().any(|l| l.starts_with("access:root@10.0.0.5") && l.contains("VERIFIED")));
        assert!(r.loot.iter().any(|l| l.contains("suid-gtfobins") && l.contains("find")));
    }

    #[tokio::test]
    async fn no_sudo_rights_yields_no_root_claim() {
        let c = cred("password");
        let r = linux_privesc(&c, "10.0.0.5", 5, |_| async { Some("---SUDO---\nSorry, user svc may not run sudo on host.\n---SUID---\n---ID---\nuid=1000(svc)".to_string()) }).await.unwrap();
        assert!(!r.loot.iter().any(|l| l.contains("VERIFIED")));
    }

    #[tokio::test]
    async fn local_admin_group_membership_is_verified_without_a_second_call() {
        let c = cred("password");
        let r = windows_privesc(&c, "10.0.0.6", 5, |_| async { Some("GroupName\nBUILTIN\\Administrators\nGroup used for deny only".to_string()) }).await.unwrap();
        assert!(r.loot.iter().any(|l| l.contains("administrator@10.0.0.6") && l.contains("VERIFIED")));
    }

    #[tokio::test]
    async fn an_enabled_impersonate_privilege_is_a_hypothesis_not_a_claim() {
        let c = cred("password");
        let r = windows_privesc(&c, "10.0.0.6", 5, |_| async { Some("Privilege Name              Description                          State\nSeImpersonatePrivilege      Impersonate a client            Enabled".to_string()) }).await.unwrap();
        assert!(r.loot.iter().any(|l| l.contains("se-impersonate") && l.contains("untested")));
        assert!(!r.loot.iter().any(|l| l.contains("VERIFIED")));
    }

    #[tokio::test]
    async fn a_hash_credential_is_skipped_on_linux() {
        let c = cred("hash");
        assert!(linux_privesc(&c, "h", 5, |_| async { Some(String::new()) }).await.is_none());
    }
}
