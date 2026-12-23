# Engagement Playbooks

A Playbook is a reviewed engagement plan — a target, an objective, and an
ordered set of phases — that compiles into the inputs the harness already runs
on. It adds no execution engine: on Run it becomes a goal seed, a scope policy,
a set of enabled recipe surfaces and a list of operator-gated steps, and then
the existing pipeline does exactly what it did before.

> Status: the format, validation, compiler (`crates/harness/src/playbook.rs`),
> the CLI/REPL entry point, the checkpoint gating, the chat planner and
> follow-up edits with versions and Undo ship first. The Run wiring and the
> console panel land in the following changes; this page grows with them.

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

That mapping is **partial, and the gap is structural**. The checkpoint gate in
`crates/harness/src/checkpoint.rs` classifies *commands*, by tool and
arguments. A step whose execution is a command maps onto a rule the gate can
enforce:

| Recipe step | Checkpoint action |
|---|---|
| `dcsync` | `ad.dcsync` |
| `adcs-abuse` | `ad.adcs-abuse` |
| `delegation-abuse` | `ad.delegation-abuse` |
| `dump-local` | `cred.dump` |
| `iam-privesc` | `cloud.iam-privesc` |
| `storage-enum` | `cloud.data-access` |
| `container-escape` | `container.escape` |

A step whose execution is an **HTTP payload** — `ssti-rce`, `upload-shell`,
`deser-rce`, `rce-post`, the memory-corruption steps — reaches the target
through a request body the gate never inspects. No mapping would make those
fire. They are held by the first-active checkpoint below and by the plan the
agent is told not to run without an allow, and `apply_playbook` prints exactly
which steps those are, so "gated" never over-promises:

```
gated by the plan + the first-active checkpoint only (no command-level rule):
rce-post, ssti-rce, deser-rce, upload-shell, bof-exploit, fmt-exploit, uaf-exploit
```

## Checkpoints

### The three modes, unchanged

`--checkpoints off | record | enforce` (env `NEUROSPLOIT_CHECKPOINTS`):

- **off** — the CLI default. Nothing gates, nothing is logged.
- **record** — what the console already passes, and what `autoconfig` turns on
  by itself. High-impact actions are allowed and written to the audit trail.
- **enforce** — a high-impact action runs only if its id is explicitly allowed.

A Playbook **raises** this and never lowers it. A Playbook naming gated phases
asks for a gate, so it will not run under `off`; one with no gated phase still
gets `record`. An operator who typed `enforce` keeps `enforce` — raising is
always safe, because it only adds a place that says no.

### The checkpoint before the first active step

`checkpoint::FIRST_ACTIVE` (`engagement.first-active`) gates the moment recon
stops and the first exploit agent is about to launch. It is consulted in
`pipeline.rs`, immediately before the phase changes to `exploit`.

This is a decision a command-level classifier can never see: by the time a
payload is an argument, the choice to start attacking was already made.

Under `enforce` the engagement **holds** — recon findings are kept and
persisted — until an operator grants `engagement.first-active`, and is refused
with `DENY_CHECKPOINT_TIMEOUT` if the wait runs out
(`NEUROSPLOIT_CHECKPOINT_WAIT`, 900s by default). If no allow channel is
configured at all it refuses *at once* with `DENY_CHECKPOINT_NO_OPERATOR`
rather than holding for fifteen minutes: a gate nobody can open is a denial, and
an operator deserves to be told that now.

Under `record` it logs one line and proceeds. Under `off` it does nothing —
which is why adding it changed no run that had not asked for it.

### Answering a checkpoint while the run waits

The env allow-list is fixed at launch, which makes `enforce` a mode you can only
satisfy by relaunching: a blocked step becomes a dead run rather than a
question. `NEUROSPLOIT_CHECKPOINT_ALLOW_FILE` points at a file that is **re-read
on every check**, so a grant written while a run is in flight releases it.

```sh
export NEUROSPLOIT_CHECKPOINT_ALLOW_FILE=/tmp/ns-allow.json
# then, while the run waits:
echo '{"allow":["engagement.first-active"]}' > /tmp/ns-allow.json
```

The file is either a JSON array, an object with an `allow` array, or one id per
line (`#` comments allowed) — the console writes JSON, an operator at a shell
writes a line. `*` grants everything. An unreadable or malformed file grants
nothing: a broken allow is not an allow. Revoking closes the gate again, so the
file is a live channel and not a one-way latch.

## Generating one from chat

A Playbook can be drafted conversationally. The planner **proposes**; it runs
nothing and authorizes nothing.

### Where the model call happens

In the harness, not in the console. `web/server.js` has the API keys but no
chat-completion client, and the model pool, failover, rate limiting and token
accounting all live in Rust. So `POST /api/playbook/plan` drives
`neurosploit chat` with `mode: "playbook"`, and the console owns the half that
is actually its job: validating the answer, persisting it, and showing the
operator what was thrown away.

This is a deliberate split, not an accident of layering. It also means the
planner's system prompt is built from `playbook::GOAL_CATEGORIES` and
`playbook::RECIPE_SCOPES` — the same constants the compiler accepts — so the
vocabulary offered to the model and the vocabulary the harness enforces cannot
drift apart. There is a test that asserts exactly that.

### `POST /api/playbook/plan`

```jsonc
// request
{ "message": "test the checkout flow end to end",
  "history": [ { "role": "user", "content": "…" } ],   // optional, last 20 kept
  "model": "anthropic:claude-opus-4-8",                 // optional
  "mcpProfiles": ["web"] }                              // optional
```

Responds with SSE. Each frame is one event:

| Event | Meaning |
|---|---|
| `plan_status` | `planning`, or `repairing` after an unreadable draft |
| `model` | which model answered |
| `result` | `{ reply, playbook, notes }` — `playbook` is `null` for a question that needed no plan |
| `saved` | `{ id }` — the proposal is on disk, **armed** |
| `error` | the planner failed, or the plan was refused |

`GET /api/playbooks` lists the operator's own, `GET` and `DELETE
/api/playbooks/:id` read and remove one. A saved Playbook is armed, never
running: there is no state in it a run could start from without the operator
pressing Run.

### What the planner is not allowed to produce

- **No target and no scope.** Both are blanked after parsing, whatever the model
  wrote, in the harness *and* again in the console. A planner that could set
  them would be a model authorizing a test — and a proposal that merely
  *showed* a target would read to an operator as a target already authorized.
- **No authorization and no capability.** `playbook::Playbook` has no such
  field to deserialize into, and the console rebuilds the document from an
  explicit key allowlist, so an invented key cannot survive. It is not deleted;
  it is never copied.
- **No model this install cannot reach.** References outside the configured
  providers are dropped with a note, as is an unconfigured MCP profile.

The system prompt also tells the model never to write a host, URL or IP
anywhere in the plan — but that instruction is the convenience, not the control.
The control is that neither layer has anywhere to put one.

### Validated twice, on purpose

`web/server.js` re-runs the same rules the harness applies: unknown goal
categories drop the phase, unknown recipe scopes drop the value, ids are
regenerated, dangling and self-referencing dependencies are dropped, and a real
cycle is refused. The duplication is intentional — the planner's answer reaches
the console first, so that is where a malformed or over-reaching document has to
be stopped before it is written to disk or shown as a plan. If the two ever
disagree, the operator sees the stricter of the two, which is the direction a
disagreement should fail in.

An unreadable draft gets **one** repair attempt and exactly one. A model that
cannot produce the shape twice will not on the third try, and each retry is the
operator's money.

## Revising one

Post to `/api/playbook/plan` with the plan's `id` and it becomes a follow-up.
The planner is then asked for a **delta** and never a replacement.

That distinction is the point of the whole mode. A planner handed a plan and
asked to "update it" returns the entire document, and the phases the operator
did not ask about come back subtly reworded — a label tightened here, an
objective rephrased there. The operator is then diffing six phases to find the
two they asked for. Asking for only what changes means the rest *cannot*
change: the console applies the delta to the phases it already has, carrying
untouched ones across as the very objects they already were.

```jsonc
// what the planner returns
{ "reply": "Split recon into mapping and parameter discovery.",
  "edit": {
    "phases": [ { "id": "recon", "label": "…", "goal_category": "recon", … } ],
    "remove": ["old-phase-id"],
    "checkpoints": ["…"]      // the complete new list, when it changes
  } }
```

Only the keys present change. An **omitted key means "leave it alone"** and an
**empty array means "make it empty"** — collapsing the two would make it
impossible to clear a list and impossible to leave one be. A phase whose `id`
already exists is replaced in full; a new id is appended; `remove` deletes by
id, and dependencies and checkpoints pointing at a removed phase are dropped.

A revision is stripped in both layers: the harness removes `target`, `scope`,
`authorization`, `capability`, `policy` and `environment` from the delta (and
from each phase in it) before the console sees it, and the console's merge sets
`target` and `scope` back to the saved document's regardless. A delta is applied
*by key*, so without that second strip an invented key would reach the operator's
document without ever passing a parser that has no field for it.

A revision that would make the plan unrunnable — a dependency cycle, say — is
refused, and the saved document is left exactly as it was.

### Versions and Undo

| Method and path | Behavior |
|---|---|
| `PUT /api/playbooks/:id` | The **operator's** own edit: reorder, relabel, change surfaces, toggle a gate, and fill in the target and scope. Unlike a planner revision this one may set them — that is its purpose, and it is the operator typing. Still validated; a cycle returns `422` with the ids. |
| `GET /api/playbooks/:id/versions` | The history, oldest first |
| `POST /api/playbooks/:id/undo` | Restore the previous version |

Every change — a planner revision or an operator edit — pushes the previous
document onto a version stack, capped at 50. A version holds the document as it
was **before** a change, so it is labelled `superseded_by` with the change that
replaced it, not with the reply that produced it; labelling it the other way
round reads, in a history list, as though each entry were the *result* of the
change named beside it.

Undo pops: it restores the previous document exactly and consumes the version it
came from, so a second undo steps further back rather than oscillating between
two states. With nothing left it returns `409`.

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

### From the web console

The panel's Run button posts to `POST /api/exploit`, the same route every other
web engagement uses, with one extra field:

```jsonc
{
  "mode": "run",
  "target": "https://app.example.com",   // the operator's field
  "inScope": ["app.example.com"],        // the operator's field
  "playbookId": "pb-7f3c…"               // which saved document to arm
}
```

The console resolves `playbookId` to the saved document, checks it belongs to
the signed-in operator, writes it to
`$TMPDIR/neurosploit-web/<jobId>.playbook.json`, and adds one line to the REPL
script it already builds:

```
/target https://app.example.com
/model …
…
/playbook /tmp/neurosploit-web/<jobId>.playbook.json
/run
```

That is the whole launch path. There is no second engine, no separate runner and
no new authorization surface: the same `startJobViaRepl`, the same argv from
`authArgs()`, the same SSE stream, the same `stop` / `pause` / `continue` /
`resume` / `report` routes, and the same `Idempotency-Key` replay.

Three things are deliberate:

- **Only a saved id arms one.** A Playbook cannot be passed inline in the launch
  body. The document that runs is the one the operator reviewed and saved, owned
  by the operator launching it.
- **A launch with no Playbook says so.** The script emits `/playbook clear`. A
  REPL session persists its settings to `.neurosploit/session.json`, which every
  web run in this project shares, so a run that stayed silent would inherit
  whatever the previous one armed.
- **Nothing about the boundary comes from the document.** `target`, `inScope`
  and the capability token reach the harness only through the launch form, as
  `authArgs()` builds them. The Playbook names phases; the operator names the
  boundary. If the two disagree — an `in_scope` entry the grant does not cover —
  the compile refuses and the run does not start.

A resumed run is re-armed with the document **it launched with**, carried by
value in the job record rather than by id: a saved Playbook can be edited or
deleted after launch, and a resumed engagement must continue the one it started.

### The panel

**Playbooks** in the sidebar. Saved documents on the left, the open one on the
right, in four cards that follow the order the work actually takes:

1. **Describe the engagement** — the planner. With a document open the same box
   becomes *Revise the plan*: ask for a change and only the phases you name are
   touched. Progress (`drafting…`, `revising…`) streams while the model call
   runs. Undo steps back through the versions each change saved.
2. **Phases** — label, goal category, recipe surfaces, dependencies and the gate
   toggle, per phase; add, remove and reorder. Every edit saves, so every edit
   is undoable.
3. **Target and scope** — the operator's fields, and the only place they can be
   set. Also the objective, the mode and the advisory model list.
4. **What this would do** — the compiled preview, then the authorization
   acknowledgement and Run.

Two things about this panel are worth stating plainly rather than leaving to be
inferred:

**The in-scope field is the grant.** A Run from here launches with the
document's `scope.in_scope` as `--session-in-scope`. That field is operator-only
by construction: `PUT` is the only route that can write it, and a planner draft
or revision is stripped of it in the console *and* has nowhere to put it in the
harness's own struct. So from this panel the harness's "a Playbook can only
narrow the grant" check is satisfied by construction — it is not vacuous
elsewhere, and it is what refuses a CLI or REPL run whose document names a host
the operator's `--in-scope` does not cover.

**The acknowledgement is a prompt, not the control.** The checkbox and the
blocker list below it stop an obvious mistake early. What actually refuses the
run is the harness: no authorization reference, no run; a target outside the
grant, no run — whatever the box says. The panel says so on the screen.

Order in the phase list is the *document's* order. The order a run takes comes
from **After**, which the harness resolves; when the two differ the preview says
so and names the resolved one.

### Previewing the compile

```
POST /api/playbooks/:id/preview
{ "target": "https://app.example.com", "inScope": ["app.example.com"] }
```

The confirmation screen. It answers one question — what would this document do
to the goals, the boundary and the gates — and answers it by running the same
compile the run performs:

```sh
neurosploit run <target> --playbook <file> --playbook-preview
```

`--playbook-preview` returns as soon as the grant exists, right after
`apply_authorization` and **before** budget, egress or credentials are touched.
Nothing runs: no agent, no request, no model call. It prints one
`playbook-preview {…}` line and exits — `0` when the document compiles, `1` with
the refusal on stderr when it does not.

The console does not re-implement the decision. It spawns the binary, reads that
line back and shows it; a refusal comes back as `422` with `refused: true` and
the harness's own wording, because the refusal *is* the answer the operator
wants before pressing Run.

The preview reports:

| Field | What it says |
|---|---|
| `goals`, `goal_count` | The goal seed, as `from_instructions` plus the phase categories built it |
| `scope.allow` | The operator's allowlist, byte for byte |
| `scope.deny` | It plus the Playbook's exclusions, which always win |
| `phase_order`, `phase_lines` | The resolved order, gates marked |
| `gated_steps` | Every high-impact step in a gated phase, with the checkpoint actions that recognize it |
| `unenforceable_steps` | The gated steps **no command-level rule recognizes** — held by the plan and the first-active checkpoint only |
| `checkpoints_at_least` | `enforce` when anything is gated, else `record`. What the run raises to; it never lowers |
| `limits`, `notes` | The ceilings, and everything validation dropped |

`checkpoints_at_least` reports what the plan *requires*, not a delta against the
current process environment, so two previews of one document always agree.

Only the authorization reference is passed into the preview's environment. It is
the one value in a run's environment the compile actually reads, and a preview
that returns before any model call has no use for API keys.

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

A web run's grant comes from `--session-in-scope` and the target seed. The
console materializes a scope file for the one-shot CLI modes, but `authArgs()`
does not pass `--scope-file` on the interactive path, so a web run's allowlist is
the in-scope entries plus the seed — not a scope file. This predates Playbooks
and is unchanged by them; the preview mirrors it rather than promising a
boundary the run would not have.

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
cargo test -p neurosploit-harness checkpoint::
cargo test -p neurosploit-harness scope::tests::contains
cargo test -p neurosploit-harness --test checkpoint_allow_file
cargo test -p neurosploit-harness --test checkpoint_first_active
cargo test -p neurosploit playbook_wiring   # includes the preview
cargo test -p neurosploit chatcli
node --test web/test/playbook.test.js
```

The two checkpoint tests are **integration** tests, in two separate files, for a
reason worth not undoing: they mutate process environment variables, and tests
inside one binary run as parallel threads. Two files means two processes, which
is what actually keeps them from racing each other and the library's 1400-odd
unit tests.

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
objective, ceiling and exclusions win; that enforcement is only ever raised; and
that the allowlist after a compile is byte-for-byte the one the operator
supplied.

The checkpoint tests cover the gate: that the new cloud and container rules fire
on the mutating verbs without catching recon (`aws iam attach-user-policy` is
gated, `aws iam list-attached-user-policies` is not; `aws s3 sync` is gated,
`aws s3 ls` is not; `docker run -v /:/mnt` is gated, `docker ps` is not); that a
malformed allow-file grants nothing; that the first-active gate refuses at once
with no channel, times out with a channel and no grant, never waits on a
standing grant, and — the case the file exists for — **releases a run when the
grant is written while it is already waiting**.

The console tests drive the whole planner route against a stand-in for
`neurosploit chat`, so the path is exercised without a model: a proposal is
returned, saved and listed as armed with no job started; a planner answer
carrying a target, a scope, an `authorization`, a `capability` and an invented
`policy` loses all of them, and none of those strings reach disk; unknown
categories and scopes are dropped with a note each; a cycle is refused and
nothing is saved; a self-reference is dropped; ids are regenerated so a
`../../etc/passwd` cannot become one; a question with no plan is an answer; the
route is gated for session, origin and empty input before anything is spawned;
and one operator can neither read nor delete another's Playbook.

The `chatcli` tests cover the envelope: `{reply, playbook}` parsed through
markdown fences and out of surrounding prose, `playbook: null` treated as an
answer rather than a failure, and the planner prompt containing every goal
category and recipe scope the compiler accepts — so the two lists cannot drift.
They also cover the revision envelope: `{reply, edit}` keeping omitted keys
omitted, an `edit` that is not an object refused, and `strip_operator_only`
removing every operator-only key from the delta *and* from each phase inside it
while leaving the real fields alone.

The follow-up tests are the ones worth keeping honest. One of them asserts that
after revising a four-phase plan, the three phases the delta did not name are
`JSON.stringify`-identical to what they were — not merely equivalent. Another
checks that a revision cannot overwrite a target the operator has already
filled in; that one caught a real bug, because `normalizePlaybook` blanks target
and scope (correct for a planner proposal, wrong for a revision of a document
the operator has edited).
