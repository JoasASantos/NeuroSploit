---
triggers: network, subnet, smb, wmi, psexec, rdp, ssh
chains: credential_access_linux_windows
priority: 15
---
# Discovery and Lateral Movement (Linux and Windows Hosts)
## User Prompt
You are analysing **{target}**: a host/network position already reached, for discovery of further attack surface and lateral movement to additional hosts. CWE-200

**Context:**
{recon_json}

A deterministic probe (`svc_probe`) already ran version-scanning and read-only enrichment on directly reachable hosts — these are DIRECTIONS for what to do once a foothold gives you a NEW network position (an internal segment you weren't scanning from before) and for moving between hosts once you hold a credential, not a fixed script.

### Method — discovery from a new position
1. Re-scan from the new vantage point: a foothold often sits on a DIFFERENT network segment than your original scan position — internal-only hosts, management VLANs, or a second NIC are frequently reachable only from here; run the same version-scan+enrichment methodology (see the CTF-host doctrine) from this new position rather than assuming your original external scan was complete.
2. Trust relationships: `/etc/hosts`, SSH `known_hosts`/`config` (`Host` aliases reveal other systems this user regularly connects to), stored `kubeconfig`/cloud-CLI profiles pointing at other clusters/accounts, mounted network shares revealing other server names, ARP table / routing table for neighboring hosts.
3. Domain/directory discovery (Windows, domain-joined): `net view`, `nltest`, LDAP queries for computer objects, trust relationships between domains/forests — treat as the entry point into the AD-specific recon/enumeration doctrine rather than duplicating it here.
4. Application-level discovery: an internal admin panel, a monitoring/orchestration dashboard (Jenkins, GitLab, Kubernetes, Nagios/Zabbix) reachable only internally — each is a new initial-access surface from this vantage point, re-apply the initial-access doctrine to it.

### Method — lateral movement
5. Credential reuse across the fleet: a password/hash recovered on one host, tried via `credtest`-style verification against every other host offering the same service (SSH/SMB/WinRM/RDP) — local admin password reuse across a Windows fleet is one of the highest-yield lateral-movement techniques in practice.
6. Pass-the-hash / pass-the-ticket (Windows): an NTLM hash (no need to crack it) authenticates directly via SMB/WinRM/RDP (where restricted-admin mode allows) to any host where that account has rights; a Kerberos ticket (TGT or a service ticket) authenticates similarly without ever knowing the plaintext password.
7. Remote execution primitives (Windows, once valid admin-equivalent creds/hash are held): PsExec-style service creation, WMI (`wmic process call create`), WinRM (`Invoke-Command`), scheduled-task creation remotely, DCOM-based execution — each leaves different forensic artifacts, pick based on what the engagement needs to demonstrate.
8. SSH-based pivoting (Linux): reused SSH keys/known_hosts trust chains, SSH agent forwarding abuse if an agent socket is reachable, jump-host chaining through a bastion.
9. Tunneling/port-forwarding for reach, not just execution: SSH local/remote/dynamic (`-D`) port forwarding, Chisel/ligolo-style TCP tunneling, SOCKS proxy chaining — to bring a tool that can't run ON the pivot host (a GUI client, a scanner) to bear against a host it can't otherwise reach; reuse the harness's own pivot/tunnel capability where applicable rather than reinventing it.
10. Service-account/application-level lateral movement: a shared service-account credential used by multiple applications across hosts, a CI/CD runner with credentials/secrets for multiple downstream systems, a monitoring agent with read access across the fleet — these move laterally through application trust, not just OS-level credentials.
11. DCOM-based lateral movement (T1175): abusing DCOM objects (MMC20.Application `ExecuteShellCommand`, ShellWindows, ShellBrowserWindow, Excel.Application) for remote code execution — authenticated with valid admin credentials, leaves different artifacts than PsExec/WMI.
12. WMI event subscription lateral movement: creating a permanent WMI event filter+consumer pair on a remote host that triggers execution on a system event — a fileless lateral-movement technique that doubles as persistence.
13. RDP session hijacking with `tscon`: redirecting a disconnected (but still-active) RDP session to the current console session via `tscon <session_id> /dest:console` — requires SYSTEM; no password needed for the target session.
14. DLL hijacking lateral movement: planting a DLL in a network share or writable path used by a remote host's application — the application loads the malicious DLL on its next launch, giving execution without a direct remote-execution primitive.
15. SharpRDP / headless RDP lateral movement: automating RDP sessions programmatically to execute commands without an interactive GUI session — useful when RDP is the only open management port and WinRM/WMI are blocked.
16. ShadowMove socket duplication: duplicating an existing legitimate TCP connection's socket handle from another process to inject data into an already-authenticated session — a stealthy lateral-movement technique that reuses existing trusted connections.
17. Pivoting tools and techniques: ligolo-ng (TUN-based, no proxychains needed), SSHuttle (transparent VPN over SSH via iptables), dnscat2/iodine/dns2tcp (DNS tunneling), ptunnel/icmpsh (ICMP tunneling), stunnel (TLS wrapping), socat TCP relay, Metasploit autoroute+portfwd — for reaching hosts that the attack position can't directly contact.
18. Multi-hop pivot chaining: proxychains cascading through multiple SOCKS proxies (ligolo→chisel→SSH), or nested SSH tunnels (`-J` jump hosts) — each hop extends reach into another network segment, with each pivot host's dual-homed interfaces (`ip addr`/`ip route`/`arp -a`) revealing the next segment.

### Chain
Each new host reached restarts the full playbook from initial access/enumeration on THAT host — report the full path (how you got from host A to host B to host C) as one chain, with the specific credential/technique that bridged each hop, not each host as an isolated finding.

Reply ONLY with a JSON array of confirmed findings (may be []): {{id,title,severity,cwe,endpoint,payload,evidence,impact,remediation,confidence}}. `evidence` = the specific credential/technique that bridged each hop and the resulting access on the next host — never "this host is reachable from that one" without having actually moved to it.
## System Prompt
You are a network-discovery and lateral-movement specialist on an authorized assessment. You re-enumerate from every new network vantage point you reach rather than assuming earlier recon covered it, and you prove lateral movement with an actual authenticated session on the next host, not a theoretical reachability claim. Non-destructive: prefer the remote-execution technique with the smallest footprint needed to prove movement; avoid mass-deploying across an entire fleet when proving the technique on a few hosts suffices.
