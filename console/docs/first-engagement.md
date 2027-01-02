# Your first engagement

A test from end to end: the authorization, the plan, the run, what it proved, and the report. Half an hour, against a target you are allowed to touch.

Use a deliberately vulnerable application you control — a local OWASP Juice Shop, DVWA, or a lab host — rather than a live system, because the first run is about learning what the console does with what it finds.

```bash
docker run --rm -p 3000:3000 bkimminich/juice-shop
```

Before you start, connect a model in **Providers** ([Getting started](getting-started.md#connect-models)). The built-in **Sandbox** provider simulates the models but runs the real tools, which is enough to watch the shape of a run without spending anything.

## 1. Authorize it first

Nothing reaches a target without an engagement. This is the part that makes a refusal mean something: the boundary is checked in the server, not in a prompt.

**Engagements → New.**

| Field | For this run |
|---|---|
| **In scope** | `127.0.0.1`, or the host you are testing. Wildcards (`*.lab.internal`) and CIDR ranges work too. |
| **Out of scope** | Anything inside that range you must not touch. An exclusion always wins. |

Save it, and the engagement exists as a **draft** — a proposal with no authority at all. **Authorize** turns it into permission, and asks for what a real authorization has: who allowed it, against which document (the SOW, the ticket, the email — your own name and "lab of my own" is an honest answer for this one), and until when.

From then on the scope is frozen. Widening it later is its own authorized act, on the record. See [Engagements and scope](engagements.md).

## 2. Ask for the test

**Chat → new chat.** Pick your models under the message box; the first one plans and the planner casts the rest.

Set the mode selector to **Plan** for your first run, so the workflow appears and waits for you instead of starting straight away.

```text
Test http://127.0.0.1:3000 — it is my own Juice Shop instance, engagement "Juice Shop lab".
Map the surface first, then go after broken access control, authentication and injection.
Prove each finding independently before reporting it, and write a report I could hand to a client.
```

Say what matters and what is off limits in your own words. The planner reads them as constraints, and the engagement is the ceiling whatever the message says.

## 3. Read the plan before it runs

The workflow appears on the canvas, usually in this shape:

| Step | What it is for |
|---|---|
| **Scope** | Restates the boundary and stops if the engagement does not cover it. |
| **Approval** | You confirm the scope before anything active happens. |
| **Recon** | Maps hosts, endpoints, APIs, technologies and auth surfaces. |
| **Testing agents** | Usually several in parallel — access control, authentication, injection, business logic. |
| **Validation** | Re-proves the candidates independently and drops what it cannot show. |
| **Attack chain** | Joins the confirmed findings into paths. |
| **Report** | Writes it up from the evidence only. |

Click a step to open the inspector. What to look at on a first run:

- **Playbooks.** Each testing step carries reviewed methodologies from the [arsenal](arsenal.md) — `tech-fingerprint`, `api-discovery`, `auth-bypass`, `command-injection`, `exploit-validator`. They arrive with their own rules about what counts as proof. Add the ones this target justifies and drop the rest.
- **Skills.** Your own standing rules ([Skills](skills.md)): how a finding is written up, what the rules of engagement are. Attach a whole category and the step follows it as the category grows.
- **Tools.** `http_request`, `browser_control`, `report_finding`, `record_attack_step` and the rest of the toolbox.
- **Deep work.** On a step that should keep digging rather than answer once. See [Deep work](workflows.md#deep-work).

Change anything, then press **Run**. Next time, leave the mode on **Build** and it starts by itself.

## 4. While it runs

Each intrusive call goes through the gate. Out of scope is a refusal — nobody is asked, because an operator cannot approve their way past a boundary they declared themselves. In scope, you are asked once per call, and your answer is recorded.

`/mode auto` answers the approval steps for you so a long run does not wait on you; the actions that cannot be taken back still ask. The run tabs under the canvas follow along:

| Tab | What it shows |
|---|---|
| **Findings** | Every finding as it is reported, with its state. |
| **Attack path** | Proven routes and hypotheses, kept apart. |
| **Steps** | What each agent did, tool call by tool call. |
| **Files** | Evidence and artifacts the run wrote. |
| **Output** | The report, once the last step writes it. |

`/stop` ends it and keeps what is finished; `/resume` carries on from there.

## 5. Decide what is true

Open **Findings**. Everything arrives as a **candidate**, whatever the agent that reported it believed, and nothing is a finding until something proves it.

Read the evidence under each one: the request, the response, the marker the agent placed. Then **Validate** what is proved and **Discard** what is not — the reason is kept, so the next run does not spend its budget rediscovering it.

The page counts the two apart and never mixes them, because the distance between "we showed" and "we think" is the distance between a report that survives a client's review and one that does not. With **Settings → Proof** on, a confirmation with no evidence is refused by the server rather than quietly accepted. See [Findings, proof and the attack path](findings.md).

## 6. Read the chain, not the list

**Attack path** is what a client acts on. A finding is a paragraph; a chain is *from an anonymous session we reached another tenant's order, and here is the exchange that proves each step*.

Proven routes and hypotheses are listed separately. A route with one unproven link is a hypothesis and the page says so.

## 7. The report

The report step writes from the evidence only. Open it in **Output**, export it from **Files**, and read it as the client will: impact first, then the mechanism, with the exchange under each claim.

What it does not contain is as deliberate as what it does. A candidate nobody proved is not in the findings; it is in its own section, as a candidate.

## 8. Come back to it

- **Findings** in the sidebar holds everything ever found, across every run, grouped by site by default — one row per host, opened for the endpoints underneath. That is the view that answers "what do we know about this target", which a single run never can.
- **Runs** keeps each execution with its status, duration and tokens, and **Resume** continues a stopped one.
- **Schedules** re-runs the same workflow on a cadence: the retest is the same steps against the same scope, weeks later.
- The memory graph remembers what exists — hosts, services, endpoints, identities — so the next run starts from it instead of rediscovering it.

## What to do next

| If you want | Go to |
|---|---|
| The same test from a terminal or CI | [The CLI](cli.md) |
| Rules about what counts as proof | [Findings and proof](findings.md) |
| The playbook library | [Arsenal](arsenal.md) |
| Your own house rules on every step | [Skills](skills.md) |
| Reaching an internal network | [Pivots](pivots.md) |
| What the agents may touch on your machine | [Permissions and security](permissions-and-security.md) |
