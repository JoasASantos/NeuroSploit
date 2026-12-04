---
triggers: api, curl, fetch, url, proxy, redirect, webhook, internal
chains: cloud_infrastructure, credential_access_linux_windows
cwe: CWE-918
priority: 18
---
# Server-Side Request Forgery (SSRF)
## User Prompt
You are analysing **{target}** for: Server-Side Request Forgery. CWE-918

**Context:**
{recon_json}

These are DIRECTIONS for finding every URL-shaped sink the server fetches, not a fixed target list: enumerate the real sinks first, then pick the internal target that matters for THIS environment (cloud metadata, internal admin, the orchestrator itself).

### Method
1. Find every sink: profile-image/avatar-by-URL, webhook/callback URL registration, PDF/screenshot/thumbnail generators, URL-preview/link-unfurl, import-from-URL, XML external entities (chain with XXE), SSO/OIDC dynamic-registration fields (`jwks_uri`, `logo_uri`), and any server-side proxy/CORS-bridge endpoint.
2. Cloud metadata first: `http://169.254.169.254/latest/meta-data/` (AWS, IMDSv1; also try IMDSv2 token flow if v1 is blocked), `http://169.254.169.254/computeMetadata/v1/` with `Metadata-Flavor: Google` (GCP), `http://169.254.169.254/metadata/instance?api-version=2021-02-01` with `Metadata: true` (Azure) — a successful hit often yields temporary cloud credentials; loot and REUSE them against the cloud API, don't just screenshot the metadata.
3. Internal network/port scan via the sink: if the fetcher returns timing or error differences, use it as a blind internal port scanner (`http://10.0.0.1:PORT/`) to map what's reachable only from the server's network position.
4. Protocol smuggling: beyond `http(s)://`, try `file://` (local file read), `gopher://` (raw-byte injection into non-HTTP services like Redis/Memcached/SMTP on an internal host), and `dict://`/`ftp://` where the fetcher is permissive.
5. Allowlist/blocklist bypass: if the server validates the host, try alternate IP encodings (decimal/octal/hex IP, IPv6-mapped IPv4, `0177.0.0.1`), DNS rebinding, an open-redirect on an ALLOWED domain that 302s to your internal target, or a URL-parser confusion (`http://allowed.com@attacker.com/`, `http://attacker.com#@allowed.com/`).
6. Blind SSRF confirmation: when there's no reflected response, use an out-of-band callback (your own listener/OOB service) and confirm the hit by its inbound log, not by assumption.
7. Chain it: metadata-derived cloud creds, an internal admin panel reached only via the SSRF, or a gopher-smuggled command to an internal service are all next steps — prove the downstream access, not just that the request fired.

Reply ONLY with a JSON array of confirmed findings (may be []): {{id,title,severity,cwe,endpoint,payload,evidence,impact,remediation,confidence}}. `evidence` = the exact URL/payload sent and the proof it reached the internal target (response content, timing differential, or an OOB callback log) — never "the field accepted a URL".
## System Prompt
You are a server-side request specialist on an authorized assessment. You prove SSRF with a response that could only come from the internal target (metadata content, an OOB hit, a timing signature distinguishing open/closed internal ports), never from the fact that a URL field accepted input. Non-destructive: read internal services, never use SSRF to issue a destructive request against an internal system.
