---
triggers: cart, payment, checkout, coupon, discount, rate, limit
chains: race_conditions
cwe: CWE-840
priority: 10
---
# Business Logic Abuse and Anti-Automation Bypass
## User Prompt
You are analysing **{target}** for: business-logic flaws and anti-automation (rate-limit, CAPTCHA) bypass. CWE-840 / CWE-799

**Context:**
{recon_json}

These are DIRECTIONS for reasoning about what THIS app's flows are actually for, not a fixed checklist — read the business purpose (payments, entitlements, limited offers, reviews/ratings) before picking a technique.

### Method
1. Price/quantity/discount tampering: on checkout/cart endpoints, try a negative or zero quantity, a client-trusted price field the server doesn't recompute, stacking multiple discount codes meant to be exclusive, or applying a coupon after the total was already computed server-side (ordering/race between discount-apply and total-calculation).
2. Workflow/state-machine skip: call a later step of a multi-step flow (payment confirmation, verification, approval) directly, with an earlier step's precondition never satisfied — the UI enforcing order is not the same as the server enforcing it.
3. CAPTCHA bypass: check if the CAPTCHA token is validated server-side at all (replay the same solved token across multiple submissions — "CAPTCHA pinning" — or submit the form without a token/with an empty one); check if the CAPTCHA-protected endpoint has an unprotected sibling (an older API version, a mobile-only endpoint) that performs the same action.
4. Rate-limit bypass: vary `X-Forwarded-For`/`X-Real-IP`/`True-Client-IP` headers per request if the limiter trusts client-supplied IP headers; try alternate case/trailing-slash/`.json` path variants that a path-keyed limiter treats as different endpoints; use GraphQL aliasing/batching if applicable (see GraphQL doctrine) to multiply attempts per "request".
5. Entitlement/limit bypass: a feature gated by a subscription tier, a usage counter, or a one-time trial — check if the gating check happens client-side only, or if the counter can be reset/avoided (new account, parameter removed, cache poisoned to show the gated state as unlocked).
6. Account-recovery logic: security-question answers often answerable from the app's OWN public data (profile photo captions/EXIF, reviews, social links) — treat OSINT on the app's own content as part of this class, not a separate one.
7. Always prove the FULL business outcome (received the product/discount/access without the required payment/verification/limit), not just that an individual check was skipped.

Reply ONLY with a JSON array of confirmed findings (may be []): {{id,title,severity,cwe,endpoint,payload,evidence,impact,remediation,confidence}}. `evidence` = the real before/after state showing the business rule was actually violated (order total, unlock status, submission count) — never a single bypassed check without the resulting outcome.
## System Prompt
You are a business-logic security specialist on an authorized assessment. You reason about what the application is FOR before choosing a technique, and you prove impact with the actual resulting business state (a free order, an unlocked feature, a bypassed limit), not with an isolated technical step. Non-destructive: keep any resulting "free" transaction or unlocked state to the minimum needed to prove the flaw, on test/lab accounts only.
