# NeuroSploit documentation

NeuroSploit is an agentic offensive framework: you describe an engagement in a chat, a planner designs a
workflow of specialist agents, and it runs inside the boundary you authorized — reporting only what it
can demonstrate.

## What it is

A self-hosted console (a Node.js server and a React interface) and a Rust engine. The console plans,
gates and records; the engine and the tools on your machine put the packets on the wire. Everything that
reaches a target passes the same three checks, in the same order, every time:

1. **Is it authorized?** A run belongs to an engagement, and an engagement holds the boundary somebody
   signed for. See [Engagements and scope](engagements.md).
2. **Is this target inside it?** The server decides, before anyone is asked to approve. An exclusion
   always wins, and a boundary can only be narrowed — nothing a model reads can widen it.
3. **Has it been recorded?** Every intrusive call goes into an append-only chain that redaction cannot
   break. See [Permissions and security](permissions-and-security.md).

What comes out is a report that says what was proved, and says plainly what was not.

## What makes it different from a scanner

A scanner tells you what it saw. This tells you what it could do, and shows you.

| | |
|---|---|
| **Candidates, not claims** | Everything an agent reports arrives as a candidate. Confirming is a separate act, subject to rules you set: evidence that proves it, and however many agents must each reproduce it. See [Findings and the attack path](findings.md). |
| **Chains, not lists** | One finding is a paragraph; the chain through it — from anonymous to the database — is what a client acts on. The attack path separates what was proved from what is still a hypothesis, and never merges the two. |
| **Playbooks, not prompts** | 532 reviewed methodologies, one per class of finding, each with its own rules about what counts as proof. The planner picks from them; you can aim it with `/skill`. See [Skills and playbooks](skills.md). |
| **Memory across runs** | What an engagement learns is remembered. The next run against the same estate opens knowing what the last one found, and something that used to be there and is not any more is itself a finding. See [Memory](memory.md). |
| **Your own tools** | The built-ins are a floor, not a ceiling. Agents run nmap, ffuf, sqlmap, impacket — whatever is installed — through the terminal, with every host the command names checked against the engagement first. See [The toolbox](toolbox.md). |

## Main concepts

| Concept | What it is |
|---|---|
| **Engagement** | The authorization: who allowed this work, against which document, until when, and over which hosts. Nothing intrusive runs without one. See [Engagements and scope](engagements.md). |
| **Chat** | A conversation with its own workflow, runs and totals. `/skill` aims a playbook, `@` a file or artefact, `$` a secret, `#` an earlier chat. See [The chat](chat.md). |
| **Workflow** | The graph the planner designs: recon, engagement, exploit-chain, retest and report steps, plus conditions, approvals and outputs. See [Workflows](workflows.md). |
| **Run** | One execution. Independent branches run at once; each step gets what it depends on. See [Runs and results](runs.md). |
| **Finding** | Something an agent says it can do, with the exchange that proves it. Candidate until reproduced. See [Findings and the attack path](findings.md). |
| **Attack path** | What was reached from what. Read whole, or per finding. |
| **Arsenal and vault** | Your payloads and scripts (`@name`), and your credentials (`$name`). A secret's value never reaches the agent that uses it. See [Arsenal and vault](arsenal.md). |
| **Pivot** | A compromised host that makes another network reachable. Scope is checked on the far end, never on the pivot. See [Pivots](pivots.md). |
| **Playbook** | A reviewed methodology for one class of finding. Put one on the work with `/skill <name>`, or a whole class with `/skill <group>`. |

## The shape of an engagement

1. Open an engagement and record who authorized it. Attach the signed document if you have one.
2. Describe the work in the chat. Name the target and what you want proved.
3. The planner designs the workflow and picks playbooks. Aim it with `/skill` where you know better.
4. It runs. Intrusive steps ask you, unless you turned that off. Findings appear as they are reported.
5. Re-prove what matters, drop what nobody could reproduce, and write the report from the confirmed
   findings only.

## Where to start

- [Getting started](getting-started.md) — install, sign in, connect a model.
- [Your first engagement](first-engagement.md) — a test end to end: authorize, plan, run, prove, report.
- [Engagements and scope](engagements.md) — the boundary, and how it is enforced.
- [Findings and the attack path](findings.md) — what this instance is willing to call a finding.
- [Chat commands](commands.md) — `/skill` to aim a playbook, `/deep` to keep digging, and the rest.
- [The CLI](cli.md) — the same engine from a terminal, a CI job or an MCP client.
- [The toolbox](toolbox.md) — what the engine can run and what this machine has.

## Licence

NeuroSploit is free software under the GNU Affero General Public License v3.0. Releases up to v4.9.0 were
MIT; that grant is not withdrawn. Change NeuroSploit and offer it to others over a network, and they are
entitled to your source. Run it yourself, for yourself or for a client you are testing, and it asks
nothing of you. See [Permissions and security](permissions-and-security.md#license).
