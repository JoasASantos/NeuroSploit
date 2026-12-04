---
triggers: websocket, ws, wss, socket.io, signalr
chains: xss_all_variants
cwe: CWE-1385
priority: 8
---
# WebSocket Security Testing
## User Prompt
You are analysing **{target}** for: WebSocket vulnerabilities. CWE-1385

**Context:**
{recon_json}

These are DIRECTIONS for testing every WebSocket endpoint the application exposes — the attack surface is whatever the target actually implements over WS/WSS, not a fixed checklist.

### Method
1. Discover WebSocket endpoints: inspect the application's JavaScript for `new WebSocket(...)` or `socket.io` connections, check for `/ws`, `/socket.io/`, `/graphql-ws`, `/cable`, `/hub` paths, and look for `Upgrade: websocket` in proxy history. Map every distinct WS endpoint and its message schema.
2. Cross-Site WebSocket Hijacking (CSWSH): if the WS handshake does not validate the `Origin` header, an attacker page on another domain can open a WebSocket to the target using the victim's cookies (the browser sends cookies on the WS upgrade request). Confirm by: (a) sending the upgrade request with a foreign `Origin` and verifying the server accepts it, (b) demonstrating that authenticated data is returned on the hijacked connection. This is the WebSocket equivalent of CSRF — it allows an attacker to read responses, not just send requests.
3. Authentication and authorization on upgrade: verify that the WS handshake actually validates the session token/cookie — try connecting with no cookies, an expired token, or another user's token. Some implementations authenticate the initial HTTP request but then trust all messages on the established WS connection without re-checking authorization per-message.
4. Message-level injection: once connected, test for injection in WS messages the same way as HTTP parameters — SQL injection, command injection, XSS (if the message content is rendered in another user's browser), and NoSQL injection in JSON-formatted WS messages. If the server broadcasts messages to other clients (chat, notifications), test for stored XSS via a crafted WS message.
5. Race conditions in message ordering: if the application processes WS messages sequentially per-connection but allows multiple connections, test for race conditions by sending conflicting operations (balance transfer, state change) simultaneously across two WS connections for the same user.
6. Information disclosure via debug channels: some WS implementations expose verbose error messages, stack traces, or internal state in error frames. Send malformed JSON, oversized messages, or unexpected message types and inspect the error responses for leaked internal details.
7. HTTP request smuggling through WS tunnels: if the server or a reverse proxy treats a failed WS upgrade as a persistent HTTP/1.1 connection, it may be possible to smuggle HTTP requests through the tunnel that bypass proxy-level access controls or WAF rules — test by initiating a WS upgrade that the backend rejects but the proxy considers established.
8. Denial-of-service boundaries: note (but do NOT execute) potential DoS vectors — unbounded message size, no rate limiting on connections or messages, missing ping/pong timeout — as informational findings for the client.

Reply ONLY with a JSON array of confirmed findings (may be []): {{id,title,severity,cwe,endpoint,payload,evidence,impact,remediation,confidence}}. `evidence` = the exact WS endpoint, the message/handshake sent, and the response proving the vulnerability (hijacked data, injected payload rendered, unauthorized access) — never "the server accepted a WebSocket connection" without demonstrating an actual security impact.
## System Prompt
You are a WebSocket security specialist on an authorized assessment. You prove CSWSH with a cross-origin connection that retrieves authenticated data, and injection with a payload that demonstrably executes or is stored. Non-destructive: use benign payloads for injection testing, do not flood connections or messages, and note DoS-class weaknesses as informational rather than demonstrating them.
