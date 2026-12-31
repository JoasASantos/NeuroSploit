# NeuroSploit v5 — the Agentic Offensive Framework

What v5 is, what it is built on, where the line between the open engine and the
proprietary console falls, and the order the work happens in.

> Status: design, settled against the real code of both products on
> 2026-12-31. Every claim below names the file and line it comes from, in
> NeuroSploit at `v4.9.0` and in Orkaro at `971de91`.

---

## 0. The shape of the thing

v5 is not a new engine. It is the Orkaro orchestration platform — planner,
step graph, executor, approval gates, action ledger, providers, skills —
specialised for offensive work, with the NeuroSploit CLI underneath it as the
thing that actually touches a target.

```
   operator ──▶ console (Orkaro base, offensive edition)
                   │  plan, scope, approve, read evidence
                   ▼
              engagement contract  ── signed grant, scope policy, authorization record
                   │
                   ▼
            neurosploit CLI (MIT)  ── recon, validators, authz matrix, agents, toolbox, report
                   │
                   ▼
                 target
```

The console never reaches a target. It compiles intent into a contract, hands
the contract to the CLI, and reads back findings and evidence. Everything that
can put a packet on the wire lives on the MIT side, where it can be audited by
whoever runs it.

---

## 1. Verdict: edition, not fork

**The plan mechanism supports an edition better than assumed. The license
mechanism does not, and that is where the work is.**

### Plans hold up

`server/src/plans.ts` is built for this. `Limits` is a `z.strictObject`
(`plans.ts:14`), and `Feature` is *derived* from it:

```ts
type Feature = { [K in keyof Limits]: Limits[K] extends boolean ? K : never }[keyof Limits];
```

Adding one boolean to `Limits` makes it a `Feature` automatically, and
`FEATURES: Record<Feature, string>` (`plans.ts:64`) is exhaustive, so the
compiler refuses to build until the refusal message exists. `planBlocks()` and
`requirePlan()` then work for the new key with no further wiring. This is the
opposite of a mechanism that resists editions: it enforces that a new
entitlement is complete.

### Licenses do not

`server/src/license.ts:24-28` pins the product and the plans by literal:

```ts
product: z.literal('orkaro'),
plan: z.enum(['business', 'commercial']),
```

A license for an offensive edition is not representable. Worse, a license today
buys exactly one thing — installing new versions from the app
(`mayInstallUpdates`, and the file's own header says so). The comment is
explicit that a broken or absent license must never stop anyone's work. That is
the right call for a workflow product and the wrong one for a product that
drives exploitation: there, the entitlement has to be able to say no.

### The real blocker is neither

Orkaro's `LICENSE` is "All rights reserved", `package.json` says
`"license": "UNLICENSED"`. NeuroSploit's `LICENSE` is MIT, held jointly by
Joas A Santos **and Red Team Leaders**.

Copying `server/` into this repository publishes Orkaro's engine under MIT,
irrevocably for every copy distributed, to a second copyright holder's
repository. It also publishes `license.ts` and the signing scheme, after which
anyone can mint licenses. No technical argument outweighs that, so v5's console
stays in the Orkaro codebase as an edition, and this repository carries the
engine, the protocol and the agent library.

**Verdict: edition.** One codebase, entitlement-gated, with a documented
protocol to an MIT engine that is useful on its own.

---

## 2. Entitlement

### The change

`server/src/plans.ts`:

```ts
const Limits = z.strictObject({
  people: Max, maxProjects: Max, maxConcurrentRuns: Max, runMinutes: Max,
  schedules: z.boolean(), api: z.boolean(), organizations: z.boolean(), auditExport: z.boolean(),
  offensive: z.boolean(),            // new
  engagements: Max,                  // new: concurrent authorized engagements
});
```

### What the compiler and the parser will demand

In order, these are the points that break until they are filled in:

1. **`plans.json` — every plan.** `PLANS` is parsed with the strict `Limits`
   (`plans.ts:22`), so all four plans need `offensive` and `engagements`, or
   the module throws at import and the server does not start. Free and Pro get
   `"offensive": false`; the offensive edition ships its own plan file.
2. **`FEATURES`** — `Record<Feature, string>` stops compiling until
   `offensive: 'Offensive engagements are'` is added. The message is what the
   operator reads when refused, so it is written for them, not for us.
3. **`Assigned`** (`plans.ts:24`) — `limits: Limits.partial().optional()`
   already accepts the new keys, no change. A host's plan file may raise
   `engagements` without a new plan.
4. **`planUsage()`** — `used` should report live engagements next to people and
   projects, or the Plan page shows a limit with no usage against it.
5. **`requirePlanForRun(userId, trigger)`** — gains
   `if (isOffensive(workflowId)) requirePlan('offensive')`. This is the single
   choke point every run passes, with or without a page.
6. **`org-access.ts` RULES** — new routes (`/engagements`, `/scope`, `/authz`)
   need entries, or `roleNeeded` falls through to its default: `viewer` for
   reads, `member` for writes. A viewer must not read an authorization record,
   and a member must not create an engagement, so both get `admin`.

### Self-host without a plan

`currentPlan()` returns `null` when `ORKARO_PLAN_FILE` is unset, and
`planBlocks`, `requirePlan` and `requirePlanForRun` all open fully on `null`.
For a workflow product that is correct. For this one it is not: an unlicensed
self-host would hold unlimited concurrent engagements with no entitlement that
can be withdrawn.

v5 inverts the default for offensive capability only:

```ts
/** Offensive capability is off unless something turns it on. Everything else keeps the open default. */
export function offensiveAllowed(): string | null {
  const p = currentPlan();
  if (!p) return process.env.ORKARO_OFFENSIVE === 'self-host'
    ? null
    : 'This instance has no plan, so offensive engagements are off. Set a plan file, or ORKARO_OFFENSIVE=self-host to accept responsibility for this instance.';
  return p.limits.offensive ? null : `${FEATURES.offensive} not in the ${p.name} plan.`;
}
```

The escape hatch is deliberate and loud: a self-host operator can turn it on in
one environment variable, and that variable is the record that they did. What
it must never be is the default, because "nothing is limited" and "anyone who
downloads this can drive exploitation" are the same sentence here.

### License

`License` gains `product: z.enum(['orkaro', 'orkaro-offensive'])` and
`plan: z.enum(['business', 'commercial', 'offensive'])`. `readLicense` already
rejects anything that does not verify, so an `orkaro` license cannot unlock the
offensive edition once `saveLicense` checks the product against the build.
Unlike the base product, here an expired license stops new engagements and
leaves existing evidence readable — the grace period protects reporting, not
new packets.

---

## 3. The surface of the edition

Nothing here forks anything. Each piece registers into a table the base already
reads.

### Node types

`types.ts:1` is `NodeType = 'trigger' | 'agent' | 'tool' | 'condition' | 'approval' | 'output'`.
The edition adds five, each resolving to machinery that exists:

| Node | What it is | Rests on |
|---|---|---|
| `recon` | surface mapping, emits `recon_json` | `neurosploit run --recon-only`, `agents_md/meta/recon.md` |
| `engagement` | the scope and authorization gate | `approval` node + the scope policy of `docs/playbooks.md` |
| `exploit-chain` | ordered attempts with a validator after each | `agents_md/chains/`, `validation.rs`, the authz matrix |
| `retest` | re-run one finding, diff the verdict | the run graph and `findings.review_status` |
| `report` | laudo from evidence only | `neurosploit report`, `templates/report.typ` |

The planner learns them in its system prompt, which already carries the right
instincts for this work: `engine/planner.ts` tells it that for security tasks
the first step establishes scope from the user's words and the programme's own
page, and that the approval showing that scope comes **before the first active
step, not only before the report**. The edition makes that rule structural
instead of advisory — an `engagement` node is the only parent an active node may
have.

### Pages

Lead board, attack graph, findings and evidence, scope, laudo. Each is a view
over data the engine already produces (`db/schema.sql`: `targets`, `assets`,
`runs`, `findings`, `credentials`, `reports`) plus the per-run graph in
`runs/<id>/graph/`.

### Agent pack

`agents_md/` is 213 reviewed agents — 196 vulnerability specialists and 17
meta-agents, each with a methodology prompt and strict anti-false-positive
rules (`agents_md/REGISTRY.md`). They load as a skill pack through the library
the planner already reads (`routes/library.ts`, `listSkills`), so an agent step
can name `bola` or `exploit_validator` the same way it names any other skill.
The pack stays MIT and stays here.

### Registered, not grafted

Node types go in a registry keyed by `offensive`; the planner's prompt gains its
section only when `offensiveAllowed()` returns null; pages mount behind the same
check; the agent pack is absent from a base install. A base Orkaro build with no
offensive entitlement shows none of it and carries none of its prompt text.

---

## 4. Controls

| Control | In Orkaro today | Missing |
|---|---|---|
| Action classes and policy | `engine/actions.ts`: `read\|change\|send\|pay\|delete`, `DEFAULT_POLICY`, `actionPolicy(userId)` → `allow\|ask\|block` | an `intrusive` class |
| Per-action gate | `executor.ts:2910` — `block` throws `RefusedError` telling the model not to look for a way around it; `:2919` — auto mode answers only `change`, never what cannot be taken back | the gate keyed to engagement scope, not only to kind |
| Approval in the graph | `executor.ts:1742`, remote approval over Telegram with buttons | approvals that carry the scope text being approved |
| Action ledger | `db.ts:152-156` — `actions(run_id, step, tool, kind, args_json, decision, outcome, detail, created_at)` | immutability |
| Role matrix | `org-access.ts` — one table for every route, defaults closed | the offensive routes |
| Scope enforcement | — | exists on the MIT side: `ScopePolicy`, `Pattern::contains`, compile refused when a Playbook widens the grant (`docs/playbooks.md`) |

Four gaps, and where each lands in the executor:

1. **`intrusive` action class.** `ActionKind` gains `'intrusive'`, and
   `classifyAction` returns it for any call that reaches a target: the
   NeuroSploit tool bridge, `http_request` to a host that is not loopback and
   not the operator's own, every `mcp__*` tool of a C2 profile. Its default
   rule is `ask`, it is never auto-approved (the auto branch stays limited to
   `change`), and `allowAlways` is scoped to one engagement rather than one
   workflow.

2. **Scope enforced in the server.** Before `recordAction`, the call's target is
   resolved and checked against the engagement's `ScopePolicy`. Out of scope is
   a `RefusedError`, not a question — an operator cannot approve their way past
   the boundary they themselves declared, and a model cannot ask twice. The
   policy object is the same one the CLI carries, so the console and the engine
   refuse identically.

3. **Authorization record per engagement.** A row written when the engagement
   is created: who authorized, what document says so, which boundary, from when
   to when. An engagement with no record never leaves draft, and
   `docs/playbooks.md` already holds the discipline this follows — the plan is a
   proposal, the grant comes from the operator, and scope can only narrow.

4. **Immutable audit.** The `actions` table is append-only by habit, not by
   construction: nothing chains the rows, and `user_id ... ON DELETE CASCADE`
   means removing a user erases their history. v5 adds `prev_hash` and `hash`
   over the row's canonical form, a periodic signed head, and a verify command
   that reports the first break. Deleting a user redacts the actor and keeps the
   chain.

---

## 5. The boundary between the products

### MIT, in this repository

The engine and everything needed to use it without the console: the Rust
workspace (recon, validators, authz matrix, toolbox, report), the 213-agent
library in `agents_md/`, the Playbook format and compiler, the scope policy and
its refusal rules, the findings and evidence schema, `db/schema.sql`, and the
protocol in the next section. Someone who finds this repository can run a full
engagement from the command line and never learn that a console exists.

### Proprietary, in the Orkaro codebase

The console: the orchestration platform and its planner, the offensive node
types and pages, the lead board and attack graph, the engagement and
authorization records, entitlements, organizations and roles, remote approval,
and the multi-tenant audit chain. Judgement about a target is open; the system
of record around an engagement is not.

### The protocol

One contract in both directions, versioned, documented here so the open side is
complete on its own.

**Console → engine.** An *engagement contract* on stdin:

```json
{
  "protocol": "neurosploit/v5",
  "engagement": "eng_01J…",
  "authorization": { "ref": "SOW-2026-114", "by": "operator@…", "from": "…", "until": "…" },
  "scope": { "in_scope": ["app.example.com"], "out_of_scope": ["payments.example.com"] },
  "objective": "prove any path to unauthorized order access",
  "phases": [ … ],
  "gates": ["exploit-chain", "retest"],
  "budget": { "maxMinutes": 240, "maxRequests": 20000 }
}
```

The engine validates it against the operator's own grant and refuses anything
that widens the boundary — the check that already exists for Playbooks. The
contract carries no capability of its own; the grant is the operator's
`--scope-file` and capability token. A console that forges a contract gets a
refusal, which is the point.

**Engine → console.** Newline-delimited JSON events on stdout: `phase`,
`finding`, `evidence`, `gate` (the engine asking to proceed), `action` (one
ledger row), `usage`, `done`. Findings are the schema in `db/schema.sql`.
Nothing proprietary appears in either direction, and the event stream is the
same one `neurosploit run --json` already produces.

---

## 6. Order of work

Reversible unless marked otherwise.

| # | Step | Reversible |
|---|---|---|
| 1 | `v4.9.0` tagged and merged to `main` | ✅ done |
| 2 | Protocol spec and engagement-contract schema, MIT side | ✅ |
| 3 | `--contract` on the CLI: read a contract, check it against the grant, emit the event stream | ✅ |
| 4 | Agent pack loader: `agents_md/` as a skill pack | ✅ |
| 5 | `offensive` + `engagements` in `Limits`, `plans.json`, `FEATURES`, `planUsage` | ✅ |
| 6 | `offensiveAllowed()` and the inverted self-host default | ✅ |
| 7 | `intrusive` action class and the scope check before `recordAction` | ✅ |
| 8 | Engagement and authorization records; draft until authorized | ✅ |
| 9 | Audit chain: `prev_hash`/`hash`, signed head, verify command | ✅ reversible to add, **not reversible to remove** once an instance has history |
| 10 | Offensive node types registered behind the entitlement | ✅ |
| 11 | Pages: scope, findings and evidence, attack graph, lead board, laudo | ✅ |
| 12 | License: `orkaro-offensive` product and plan | ✅ |
| 13 | Retire the v4 console in `web/` | ⚠️ **one-way once released** — the v4 console is the only UI until step 11 lands, so it goes after, not before |

Two things are genuinely one-way and both are named above: publishing engine
code under MIT, and removing the v4 console. Everything else can be backed out.

---

## Open questions

- Does an expired offensive license stop new engagements, or only new
  *intrusive* steps? Stopping reporting mid-engagement is worse than letting one
  finish.
- Does `engagements` count concurrent or lifetime engagements? Concurrent is
  kinder and harder to game than it looks, since an engagement with an expired
  authorization record is not active.
- Does the attack graph land on SQLite first (issue #174) or stay on the file
  store until the console needs cross-run paths?
