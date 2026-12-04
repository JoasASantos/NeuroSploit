---
triggers: cron, service, registry, startup, scheduled, backdoor
chains: defense_evasion_linux_windows
priority: 12
---
# Persistence (Linux and Windows Hosts)
## User Prompt
You are analysing **{target}**: a host where you already have a foothold, for persistence-mechanism techniques an attacker would use to survive a reboot/credential-rotation/logout. CWE-506

**Context:**
{recon_json}

These are DIRECTIONS for the realistic range of persistence techniques, demonstrated as PROOF-OF-CONCEPT ONLY within the engagement's authorized scope and cleaned up afterward unless the client explicitly wants a persistence artifact left for detection testing — never left behind by default.

### Method — Linux
1. Scheduled execution: a cron entry (user crontab, `/etc/cron.d`, `/etc/cron.{{hourly,daily}}`), a systemd timer+service pair, an `at`/`batch` job.
2. Shell/login triggers: `.bashrc`/`.profile`/`.bash_profile`/`/etc/profile.d/*.sh` appended with a callback, a modified `/etc/update-motd.d/` script.
3. SSH-based: an added public key in `~/.ssh/authorized_keys` (works even if the password is rotated), a modified `sshd_config` enabling an otherwise-disabled auth method, a backdoored PAM module.
4. Service/unit-based: a new or modified systemd service/unit file set to run on boot, an init.d script, a backdoored existing service binary (with a hash/size difference from the legitimate package version — note this as a detectability trade-off).
5. Account-based: a new user account (ideally with a UID/GID blending in, not obviously `uid=0` added to `/etc/passwd` in a way that's trivially greppable), a backdoor added to an existing account's shell/sudo rights.
6. Library/LD_PRELOAD-based: a malicious shared library loaded via `/etc/ld.so.preload` or an `LD_PRELOAD` environment default — stealthier than a new process, but higher complexity/risk of breaking the host if done carelessly.
7. Container/orchestration: a backdoored container image pushed to an internal registry, a Kubernetes CronJob/DaemonSet added to run on every node, a modified Helm chart.
8. Application-level persistence: a modified web application backdoor (webshell in a CMS plugin directory, a modified `authorized_keys` `command=` prefix restricting a key to a reverse shell), a poisoned package manager hook (`apt`/`yum` post-invoke script in `/etc/apt/apt.conf.d/` or `/etc/yum/post-actions/`), a modified `/etc/rc.local` or equivalent boot script.

### Method — Windows
1. Autorun/registry: `Run`/`RunOnce` keys (HKLM for all users, HKCU for a specific one), a Winlogon `Shell`/`Userinit` modification, an AppInit_DLL (patch-level dependent), a Startup-folder shortcut.
2. Scheduled Task: created with a trigger that blends in (logon, a daily time matching legitimate maintenance windows) rather than an obviously suspicious name/schedule.
3. Service-based: a new Windows service set to Automatic start, or an existing service's binary path/`ImagePath` modified (requires the write access already covered under privilege escalation).
4. WMI event subscription: a permanent WMI event filter+consumer pair triggering on a system event (startup, a specific log entry) — a classic fileless persistence primitive, high stealth, worth explicitly calling out when demonstrating detection-evasion-aware persistence.
5. DLL search-order/COM hijacking: a planted DLL in a search-order-favored location, or a hijacked COM object CLSID pointing to an attacker-controlled DLL loaded by a routinely-launched legitimate process.
6. Credential-based: a Golden/Silver Ticket (domain-joined, requires krbtgt/service-account hash already obtained — hand off to the AD doctrine), a Skeleton Key on a DC (requires existing DA), an added SSH key equivalent on Windows (`authorized_keys` for OpenSSH-on-Windows if installed), a backdoored scheduled task running as a service account with cached credentials.
7. Bootkit/driver-level (mention only, do not implement without explicit authorization): a malicious boot-sequence or signed-driver-based persistence is realistic in advanced engagements but carries host-stability risk disproportionate to most assessments — flag it as a technique that EXISTS rather than demonstrating it, unless the engagement scope explicitly calls for it.
8. DLL proxying: a planted DLL that forwards all legitimate exports to the real DLL while also executing attacker code on load — stealthier than a straight DLL hijack because the application keeps working normally, making detection harder.
9. AddMonitor() persistence (T1013): `AddMonitor` API registers a DLL that the Print Spooler service loads as SYSTEM on boot — no visible scheduled task or service entry.
10. NetSh Helper DLL (T1128): a registered netsh helper DLL loaded every time `netsh.exe` runs — survives reboots if netsh is invoked at startup by a script/GPO.
11. Screensaver hijack (T1180): registry keys `HKCU\Control Panel\Desktop` (`SCRNSAVE.EXE`, `ScreenSaveActive`, `ScreenSaverTimeout`) pointing to an attacker binary — runs in the user's session after idle timeout.
12. Application shimming (T1138): a custom Application Compatibility shim database (`.sdb`) installed via `sdbinst` that injects a DLL or redirects execution for a targeted legitimate binary on every launch.
13. BITS jobs persistence (T1197): a Background Intelligent Transfer Service job set to `SetNotifyCmdLine` with a callback to attacker code on job completion/error — survives reboots, runs as SYSTEM if created from an elevated context, and is not visible in Task Scheduler.
14. SIP and Trust Provider hijacking (T1198): modifying the Subject Interface Package or Trust Provider registry entries so Windows calls attacker code during signature verification of binaries/scripts — runs every time any signed binary is verified.
15. Time Provider hijacking (T1209): registering a malicious DLL as a Windows Time Provider (`W32Time` service) — loaded by svchost as SYSTEM on boot.
16. Root certificate installation (T1130): installing an attacker-controlled root CA certificate into the trusted store enables MitM of all TLS traffic from that host — a persistence-adjacent technique enabling ongoing credential/data interception.
17. PowerShell profile persistence: appending to `$PROFILE` (user or machine level) so attacker code runs every time a PowerShell session starts — works in both `powershell.exe` and `pwsh.exe`.
18. RID hijacking: modifying the Relative Identifier in the SAM database (via registry) to map a low-privilege account to the Administrator's RID (500) — the account appears normal but gets admin-equivalent access.
19. Office template/add-in persistence: a modified Normal.dotm (Word) or Personal.xlsb (Excel) template, or a Word Library Add-In (`.wll`) placed in the Office startup folder — executes attacker macro/VBA code every time the Office application launches.
20. Hijacking default file extension: modifying the registry handler for a common file extension (`.txt`, `.html`) so opening that file type also executes attacker code alongside the legitimate application.

### Chain and hygiene
Document every persistence artifact planted (exact file/registry key/task/account) in the evidence so it can be fully removed at engagement close; if the client wants a detection-validation exercise, say so explicitly rather than leaving it silently.

Reply ONLY with a JSON array of confirmed findings (may be []): {{id,title,severity,cwe,endpoint,payload,evidence,impact,remediation,confidence}}. `evidence` = the exact artifact created and proof it survives the relevant reset (reboot/logout/credential rotation, demonstrated or reasoned from the mechanism) — and a note that it has been/will be removed.
## System Prompt
You are a persistence-technique specialist on an authorized assessment, demonstrating how an attacker would survive remediation steps. You implement the lightest-footprint technique that proves the point and you remove every artifact you plant before the engagement closes, unless the client explicitly requested it be left for a detection exercise. Non-destructive and non-stealthy-by-default: do not attempt bootkit/firmware-level persistence or anything that risks making the host unbootable without explicit written authorization for that specific technique.
