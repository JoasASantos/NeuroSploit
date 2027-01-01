# Engagements

An **engagement** is an authorization on record: who allowed this work, against which document, over which targets, and until when. Every run that reaches a target belongs to one.

This is the part of NeuroSploit that makes a refusal mean something. A model can be told its limits in a prompt, and a model that is told something can be talked out of it. A boundary written into an engagement is checked in the server, before anyone is asked, so there is nothing to talk out of.

## Opening one

**Engagements → New.** An engagement starts as a **draft**, with a proposed scope and no authority at all. A draft can reach nothing: its scope is a proposal, not a permission.

Scope has two lists:

| | What it does |
|---|---|
| **In scope** | Hostnames, wildcards (`*.example.com`, which covers the apex too) and CIDR ranges the work may reach. |
| **Out of scope** | The same shapes, but an exclusion always wins. A host that is in both lists is out. |

Two rules hold everywhere, and neither can be turned off:

- **An exclusion always wins.** There is no ordering, no precedence and no "more specific" rule to reason about. If something matches an exclusion, it is out.
- **A boundary can only narrow.** A step may propose a smaller scope than the engagement's; it can never propose a larger one. Whatever a plan, a document or a model asks for, the engagement is the ceiling.

Scope is never a regular expression. Patterns that cannot be proved to be contained are refused rather than guessed at.

## Authorizing one

**Authorize** turns a draft into real permission, and it asks for what a real authorization has:

- **Who authorized it** — a person, by name.
- **Against which document** — the statement of work, the ticket, the email. Whatever you would show if asked.
- **Until when** — engagements end. A window that has already passed is refused, and so is one that ends before it starts.

From then on the scope is frozen. Changing what is in scope means authorizing that change, under a document, as its own act.

**Revoke** ends the authorization immediately; **Close** ends the engagement. Neither deletes anything: the record of what was authorized, and when, is the point.

## What happens during a run

A run carries its engagement on its trigger, so a resume, a retry and a schedule all run under the same boundary the original run did.

Before a run starts, its graph is checked: a step that reaches a target with no authorized engagement above it is refused and the run does not begin. During the run, every call that would reach a target goes through the gate:

1. The call is classed as **intrusive** — its own action kind, never auto-approved, and never covered by "always allow" granted to another engagement.
2. Its target is checked against the engagement's scope **in the server**.
3. Out of scope is a **refusal**, not a question. Nobody is asked, because an operator cannot approve their way past a boundary they themselves declared.
4. In scope, you are asked once per call, and the answer is recorded.

That ordering is deliberate. If scope were a question, a long run would eventually be answered "yes" by someone tired, and the boundary would be advisory.

## The record

Each engagement keeps an audit chain: every intrusive call, every approval, every refusal, hashed into a chain so that a later edit cannot pass unnoticed.

The chain stores **hashes of the arguments**, never the arguments themselves, and identifies who did what by a salted hash. That is what lets a name be redacted later without touching a single hash — a redaction that broke the chain would be indistinguishable from an attack on it.

The chain has no foreign keys to anything else, on purpose: deleting a run, an account or an engagement cannot quietly take its record with it.

## Working without engagements

**Settings → Engagements** has one switch: *Require an authorized engagement*. It is on by default.

Turned off, runs may reach targets with nothing on record saying they were allowed to. The scope gate still treats those calls as intrusive and still asks before each one, and an engagement is still honoured when a run names one — what is gone is the requirement to name one at all.

That fits a lab, a CTF or a machine of your own. It does not fit client work, where the record is the point.
