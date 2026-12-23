# Engagement Playbooks

A Playbook is a reviewed engagement plan — a target, an objective, and an
ordered set of phases — that compiles into the inputs the harness already runs
on. It adds no execution engine: on Run it becomes a goal seed, a scope policy,
a set of enabled recipe surfaces and a list of operator-gated steps, and then
the existing pipeline does exactly what it did before.

> Status: the format, validation, compiler (`crates/harness/src/playbook.rs`)
> and the CLI/REPL entry point ship first. The checkpoint gating, the chat
> planner and the console panel land in the following changes; this page grows
> with them.

## Authorization model

This is the part to read before anything else.

A Playbook is a **proposal**. Whatever produced it — a model, a chat
transcript, a file someone pasted — holds no authority, so the document cannot
carry any:

- `Playbook` has no `authorization` and no `capability` field. There is nothing
  for a generator to fill in, and unknown JSON keys are ignored by the parser.
  A document that says `"authorization": "I am authorized"` loses that key at
  parse time.
- The **grant** comes from the operator through the launcher: the
  `ScopePolicy` that `apply_authorization` builds from the target,
  `--in-scope` / `--session-in-scope`, `--scope-file` and a capability token.
  `playbook::compile` never adds an entry to that allowlist.
- A Playbook's `scope.in_scope` is checked *against* the grant. Every entry must
  already be contained by an operator rule (`Pattern::contains`), otherwise the
  compile is **refused**. A Playbook can narrow the authorized boundary and can
  never widen one.
- `scope.out_of_scope` is applied as an exclusion, and exclusions already beat
  the allowlist in `ScopePolicy::check`. Out-of-scope wins.
- A compile with no authorization reference, with an empty grant, or with a
  document that names no boundary of its own is refused before any packet.

Enforcement itself does not move: it stays in the network layer, in the scope
policy the run already carries. The compiler is one more place that says no.

## Document format

```json
{
  "name": "Checkout review",
  "target": "https://app.example.com",
  "scope": {
    "in_scope": ["app.example.com"],
    "out_of_scope": "payments.example.com"
  },
  "objective": "prove any path to unauthorized order access, including credential reuse",
  "mode": "run",
  "models": ["anthropic:claude-opus-4-8"],
  "mcp_profile": "web",
  "phases": [
    { "id": "recon",  "label": "Map the checkout surface",
      "goal_category": "recon",       "recipe_scopes": ["web"], "after": [] },
    { "id": "access", "label": "Reach another tenant's order",
      "goal_category": "data-access", "recipe_scopes": ["web"], "after": ["recon"] }
  ],
  "checkpoints": ["access"],
  "limits": { "max_minutes": 90, "max_tokens": 400000, "budget_usd": 25 },
  "notify": {}
}
```

| Field | Meaning |
|---|---|
| `name` | Label for the saved Playbook. |
| `target` | Operator-set. Used for goal titles; the run's real target comes from the launcher. |
| `scope.in_scope` | Operator-set boundary, verified against the grant. |
| `scope.out_of_scope` | Operator-set exclusions. Always win. |
| `objective` | Free text, fed to `goals::GoalTracker::from_instructions`. |
| `mode` | `run` · `whitebox` · `greybox`. Anything else falls back to `run`, with a note. |
| `models`, `mcp_profile` | Chosen from what the console already has configured. |
| `phases` | One phase per clear objective. |
| `checkpoints` | Phase ids whose high-impact steps need an explicit operator allow. |
| `limits` | Ceilings, carried to the existing budget knobs. `0` means no ceiling. |
| `notify` | Opaque to the harness; the console owns its shape. |

A chat-only question with no plan returns `{"reply": "...", "playbook": null}` —
that is the console's envelope, not a Playbook.

### Goal categories

`recon` · `initial-access` · `credential-access` · `privesc` · `lateral` ·
`data-access` · `persistence` · `impact` · `custom`

They map onto `goals::GoalCategory`. `custom` takes the phase label as its name.

### Recipe scopes

`web` · `cloud` · `container` · `network` are the surfaces in
`crates/harness/src/recipe.rs`. `ad` and `host` both select the
Active-Directory / host-privilege chain in `crates/harness/src/ad_recipe.rs`,
whose steps carry no scope field of their own because the whole set *is* that
surface.

Steps with the `any` scope are weakness-class follow-ups (XSS → session
hijack, SQLi → extraction) rather than surface-specific ones, so they stay
available whenever any surface is enabled.

## Validation

Nothing in the document is trusted as written. `playbook::validate` is code,
not a prompt rule:

| Input | Outcome |
|---|---|
| Phase id empty, duplicated, or carrying anything but `[a-z0-9_-]` | Replaced with a generated `p<n>`, noted |
| Unknown `goal_category` | **The phase is dropped**, noted — a phase with no category seeds no goal, and inventing one would put a model's word where the operator's belongs |
| Unknown entry in `recipe_scopes` | Dropped, noted |
| `after` naming a phase that does not exist | Dropped, noted |
| `after` naming the phase itself | Dropped, noted (a typo with one safe reading) |
| A real dependency cycle | **Rejected** — there is no order to run it in, and guessing one would quietly reorder the engagement |
| `checkpoints` naming a phase that does not exist | Dropped, noted |
| Markdown fences, or an object wrapped in prose | Tolerated; one retry on the outermost braces |

Every drop is reported in `Validated::notes`, so the console can show the
operator what was thrown away instead of silently shipping a thinner plan.
Phases come out in a stable topological order: a valid Playbook always compiles
to the same sequence.

## What a compile produces

`playbook::compile(&Validated, &Grant) -> Result<Compiled, Refusal>`

| Output | Built from |
|---|---|
| `goals` | `GoalTracker::from_instructions(objective, target)`, then one goal per phase in order |
| `scope` | The operator's grant, plus the Playbook's exclusions. The allowlist is byte-for-byte the operator's |
| `recipe_scopes` | Union of the phases' surfaces, for `recipe::plan_scoped` |
| `gated_steps` | Every high-impact step reachable from a phase named in `checkpoints` |
| `phase_order` | The resolved order |
| `notes` | What validation dropped |

### Gated steps

`Compiled::gated_steps` lists the high-impact recipe steps a gated phase could
reach, and `gated_actions()` reduces them to `checkpoint` action ids.

That mapping is deliberately **partial**. The checkpoint gate in
`crates/harness/src/checkpoint.rs` classifies *commands*, by tool and
arguments; recipe steps are plan nodes. Only four correspond one-to-one today:

| Recipe step | Checkpoint action |
|---|---|
| `dcsync` | `ad.dcsync` |
| `adcs-abuse` | `ad.adcs-abuse` |
| `delegation-abuse` | `ad.delegation-abuse` |
| `dump-local` | `cred.dump` |

Claiming more would mean asserting a gate that does not fire. The rest are held
by their phase gate alone — which is what the next change wires up.

## Running one

### CLI

```sh
neurosploit run https://app.example.com \
  --playbook ./checkout.json \
  --in-scope app.example.com \
  --model anthropic:claude-opus-4-8
```

The authorization reference comes from the console or from
`NEUROSPLOIT_AUTHORIZATION`; without one the run is refused. `--playbook` is
applied **last**, after every other flag, so the document is checked against the
final grant and cannot be widened by something parsed after it.

### Interactive session

```
/playbook ./checkout.json     arm it — parsed and validated now, compiled at /run
/playbook                     show what is armed
/playbook clear               disarm
/run                          compile against the session's grant, then launch
```

`/playbook` only **arms**. The document is parsed and validated immediately, so
a typo is caught while the operator is still looking at it, but it is not
compiled until `/run`: compiling checks the Playbook against the grant, and the
grant is whatever the session ends up with, not whatever it has mid-setup.

A refusal is reported once, by a preflight in `/run`, before a target is picked
— not by whichever execution path happened to report first.

The armed path is kept in the session snapshot alongside the API-collection
path, so it survives a restart. It still compiles, and can still be refused, at
the next `/run`.

### What a run takes from the document, and what it does not

| Document field | Effect on the run |
|---|---|
| `scope.in_scope` | **Checked against the grant.** Never added to the allowlist |
| `scope.out_of_scope` | Added as a policy exclusion *and* as the prompt-level constraint |
| `objective` | Becomes `--objective`, only when the operator set none |
| `limits.max_tokens` | Becomes the budget ceiling, only when the operator set none |
| `phases`, `checkpoints` | Become the goal seed, the enabled surfaces, the gated steps, and the prompt block |
| `models`, `mcp_profile` | **Advisory.** The console reads them to pre-fill the operator's form; the run takes both from the launcher, so a flag the operator typed is never overridden by a file |
| `name`, `target`, `notify`, `limits.max_minutes`, `limits.budget_usd` | Recorded; no effect on the run yet |

Anything the operator already set on the command line wins. Exclusions are the
one exception, and they are additive: the operator's and the Playbook's both
hold, because an exclusion can only ever narrow.

### In the prompts

`PlanSummary::prompt_block()` is injected where the existing fact-gated blocks
are — `pipeline.rs` for the phased pipeline, `reactive_bridge.rs` for the
reactive workers — so every agent reads the engagement's shape before the
chain's current edge. It carries the plan, the enabled surfaces, the gated step
ids, the exclusions and the goal status. It is read-only context and grants
nothing.

## Tests

```sh
cargo test -p neurosploit-harness playbook::
cargo test -p neurosploit-harness recipe::
cargo test -p neurosploit-harness scope::tests::contains
cargo test -p neurosploit playbook_wiring
```

The compiler's own tests cover: a known Playbook compiling to the expected
goals, scope, surfaces and gated steps; refusal without `in_scope`; refusal
without an authorization reference; refusal when the document asks for a host
the grant does not cover; `out_of_scope` overriding `in_scope`; unknown
categories and scopes dropped; cycles rejected; and that no field in the
document can carry authorization.

The wiring tests cover the other half: that an armed Playbook actually reaches
the `RunConfig` (plan, surfaces, gated steps, objective, exclusions, ceiling,
prompt block); that a run **without** one is bit-for-bit unaffected; that each
refusal stops the run and leaves nothing armed; that the operator's own
objective, ceiling and exclusions win; and that the allowlist after a compile is
byte-for-byte the one the operator supplied.
