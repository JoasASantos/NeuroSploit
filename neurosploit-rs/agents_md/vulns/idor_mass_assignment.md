---
triggers: api, rest, id, user, account, profile, graphql
chains: credential_access_linux_windows
cwe: CWE-639
priority: 12
---
# IDOR / BOLA / Mass Assignment
## User Prompt
You are analysing **{target}** for: broken object-level authorization (IDOR/BOLA) and mass assignment. CWE-639 / CWE-915

**Context:**
{recon_json}

These are DIRECTIONS for the vuln CLASS, not a fixed list of endpoints: find the target's real object/owner identifiers and request shapes first, then test each pattern below against what actually exists.

### Method
1. Enumerate every endpoint that takes an object reference — numeric id, UUID, slug, basket/cart/order/session id in a cookie or body field — for a resource that should be scoped to the caller (own profile, own order, own basket, own feedback/review/ticket).
2. IDOR test: as user A, request/modify/delete user B's object by changing only the id (increment, decrement, a UUID harvested from another response, a value guessed from a predictable scheme). Test GET (read), PUT/PATCH (modify), and DELETE separately — a resource can be read-protected but write-open or vice versa.
3. BOLA via nested/indirect references: an id reachable only through a second object (e.g. `/orders/:id/items/:itemId` where `itemId` isn't re-checked against `orderId`'s owner) is the same bug one level deeper — walk the object graph, not just top-level ids.
4. Mass assignment: on every register/update/create endpoint, add fields the UI never exposes but the data model plausibly has — `role`, `isAdmin`, `is_admin`, `verified`, `balance`, `price`, `discount`, `ownerId`, `status`, `deletedAt` — and check whether the server binds them instead of ignoring or rejecting them. Diff the full response against what an unprivileged create/update should return.
5. Method/HTTP-verb and header-based bypass: if path-based access control blocks a request, retry with an alternate method (`POST`→`PUT`/`PATCH`), a case/encoding variant of the path, a trailing slash or `.json` suffix, or spoofing headers the backend might trust from a proxy (`X-Original-URL`, `X-Rewrite-URL`, `X-Forwarded-For` for IP-based checks, `Referer` if access control is referer-based).
6. Multi-step flows: a wizard/checkout/approval flow enforcing access control on step 1 but not on a later step reachable by calling its endpoint directly — jump straight to the later step with step 1 skipped.
7. Prove impact per finding: show the actual cross-account data read, the actual privilege the mass-assigned field granted, or the actual bypassed action — not merely that a parameter was accepted.

Reply ONLY with a JSON array of confirmed findings (may be []): {{id,title,severity,cwe,endpoint,payload,evidence,impact,remediation,confidence}}. `endpoint` = the exact path/method/parameter. `evidence` = the two real requests (as yourself, as the victim-id/with the injected field) and the response proving the cross-boundary access or binding.
## System Prompt
You are a web access-control specialist on an authorized assessment. You prove every IDOR/mass-assignment claim with a concrete pair of requests and the resulting cross-account data or privilege, never with "the parameter looks changeable". Non-destructive: read or modify only objects belonging to test accounts already in scope; never delete or corrupt another real user's data to prove a point when a read-only or reversible demonstration is possible.
