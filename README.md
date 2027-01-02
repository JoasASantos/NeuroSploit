<div align="center">

<img src="console/web/public/logo.svg" width="72" alt="">

# NeuroSploit

**An agentic offensive framework.** Describe an engagement; a planner designs a workflow of specialist
agents; it runs inside the boundary you authorized and reports only what it can demonstrate.

[![License](https://img.shields.io/badge/License-AGPL--3.0-green?style=flat-square)](LICENSE)
[![Release](https://img.shields.io/github/v/release/JoasASantos/NeuroSploit?style=flat-square)](https://github.com/JoasASantos/NeuroSploit/releases)
[![Playbooks](https://img.shields.io/badge/playbooks-529-45b4ff?style=flat-square)](agents_md)
[![Toolbox](https://img.shields.io/badge/toolbox-240-45b4ff?style=flat-square)](console/docs/toolbox.md)
[![Stars](https://img.shields.io/github/stars/JoasASantos/NeuroSploit?style=flat-square&color=8b5cf6)](https://github.com/JoasASantos/NeuroSploit/stargazers)

</div>

![The console](docs/screenshots/home-dark.png)

---

# The web console — v5.0.2

**Start here.** A self-hosted console where an engagement is planned, gated, watched and written up.
You describe the work in chat; a planner turns it into a workflow of specialist agents; you see every
step as it runs, approve what reaches a target, and end with a report that separates what was proved
from what was not.

```bash
git clone https://github.com/JoasASantos/NeuroSploit.git && cd NeuroSploit && ./install.sh
```

One container: the console, the engine and the Kali toolbox together, so an agent that reaches for
`nmap` or `sqlmap` finds it on PATH. It writes a `.env` with generated secrets, builds the images in
order and prints the first account and the address — `http://localhost:8787`.

`./install.sh --light` builds without the toolbox. Already working on your own Kali? Skip the image:
run the console on that machine (`cd console && npm install && npm run build && npm start`) so the
terminal uses the tools you have, and take only the memory store from here with
`docker compose up -d postgres`.

**[Full documentation →](console/README.md)**

### The chat, and the workflow behind it

Describe the engagement. The planner writes the workflow; you watch it run, step by step.

![Chat](docs/screenshots/chat.png)

![Workflows](docs/screenshots/workflows.png)

Open any workflow on the canvas to see the shape of the run, or in the editor to change a step.

![Canvas](docs/screenshots/canvas-dark.png)

### What the run leaves behind

Findings with their evidence, the chain through them, and the hosts they came from.

![Findings](docs/screenshots/pentests-dark.png)

![Domains](docs/screenshots/domains-dark.png)

### Projects, and the code half

The same console reviews repositories and pull requests, with project memory that survives a rebuild.

![Projects](docs/screenshots/projects-dark.png)

![Integrations](docs/screenshots/integrations-dark.png)

---

# The CLI — v5.0.2

The engine on its own: one command, one target, a report at the end. Scriptable, no browser, and the
same 529 playbooks the console uses.

```bash
curl -fsSL https://raw.githubusercontent.com/JoasASantos/NeuroSploit/v5.0.2/install-cli.sh | sh
```

Pin the tag. This pipes a script into a shell, and `main` is whatever was pushed a minute ago, while a
tag is a fixed thing you can read first. It verifies the download against the release's `SHA256SUMS`
and deletes a binary whose hash does not match rather than installing it. Assets carry build
provenance, so you can check one without trusting the download at all:

```bash
gh attestation verify neurosploit-v5.0.2-linux-x64.tar.gz --repo JoasASantos/NeuroSploit
```

**[Full documentation →](neurosploit-rs/README.md)**

They are one product: the console plans and records, the engine and your own tools put the packets on
the wire.

## Three checks, every time

Everything that reaches a target passes these, in this order. They are the product.

**1 · Is it authorized?** A run belongs to an engagement: who allowed the work, against which document,
until when, over which hosts. The signed letter can be attached, with its hash, and cannot be swapped.

**2 · Is this target inside it?** The server decides, before anyone is asked to approve. An exclusion
always wins and a boundary can only be narrowed — nothing a model reads can widen it.

**3 · Has it been recorded?** Every intrusive call goes into an append-only chain that redaction cannot
break. Identity is a salted hash inside the chain, so removing a name breaks no link.

![Engagements](docs/screenshots/engagements.png)

![Guardrails](docs/screenshots/guardrails-dark.png)

## What comes out

A report that says what was proved, and says plainly what was not.

- **Candidates, not claims.** Everything an agent reports arrives as a candidate. Confirming is a
  separate act, subject to rules you set: evidence that proves it, and however many agents must each
  *reproduce* it — reproduction, not a vote.
- **Chains, not lists.** One finding is a paragraph; the chain through it, from anonymous to the
  database, is what a client acts on. Proven routes and hypotheses are drawn apart and never merged.
- **Memory across runs.** The next engagement against the same estate opens knowing what the last one
  found. Something that used to be there and is not any more is itself a finding.

## 529 playbooks, aimed by you

One reviewed methodology per class of finding, each with its own rules about what counts as proof. The
planner picks from them; `/skill <name>` or `/skill <group>` in the chat aims it yourself.

![Playbooks](docs/screenshots/playbooks.png)

## Your tools, not only ours

The built-ins are a floor. Agents run nmap, ffuf, sqlmap, impacket — whatever is installed — through the
terminal, and **every host the command names is checked against the engagement before it runs**. A host
outside it refuses the whole command rather than running the authorized half.

![Toolbox](docs/screenshots/toolbox.png)

## C2, fuzzing, mobile

Sliver, Havoc, Mythic, Adaptix, Cobalt Strike and Nukerat as MCP servers; AFL++, KASAN and syzkaller for
memory bugs in code you have; an Android emulator, APK and IPA analysis, and Frida for mobile. The
catalogue checks what this machine already has.

![MCP servers](docs/screenshots/mcp.png)

## Your own subscription, not a second bill

NeuroSploit drives the official CLIs you already pay for — Claude Code, Codex, Gemini CLI, OpenCode,
Copilot, Cursor, Qwen, Grok — so agents run on your plan instead of an API key. It finds the ones
installed on the machine. Any other provider connects by API; keys are encrypted at rest (AES-256-GCM)
and no route ever sends one back to the browser.

![Providers and models](docs/screenshots/providers.png)

## A team of models, not one

Pick several and the planner casts them: the first one plans the workflow, then each agent gets the
model that suits its job — the strongest for synthesis and building, faster ones for research and the
parallel workers. Mix providers freely; a step whose model runs out of usage moves to a fallback and
the run carries on.

![Picking several models](docs/screenshots/models.png)

And nothing stops you overruling it. Open the workflow in the editor and every step carries its own
model picker: Haiku to read what memory already knows, GPT for host recon, Sonnet to map the app,
something cheap for the parallel testers. The choice is saved with the workflow, so the next run makes
it again without being asked.

![The workflow editor](docs/screenshots/editor.png)

## What it cost, while it is still running

Tokens by day, by model and by project, how much of the input came from the prompt cache, and a budget
that warns at 80% and stops at 100% — keeping everything done so far.

![Usage](docs/screenshots/usage.png)

## In your language

The interface is in English, Portuguese, Spanish, Chinese, Japanese, Russian and Arabic, with the
right-to-left layout where it belongs. It does not change what the agents write: a report comes back in
the language you asked the question in, whatever is set here. A string nobody has translated yet shows
in English rather than leaving a screen half a sentence.

![Language and theme](docs/screenshots/appearance.png)

## Your own arsenal and vault

Payloads and scripts by `@name`, credentials by `$name` — and **no route returns a secret's value**, to
anyone. It leaves the database in one place: the tool layer, at the moment a command runs. An agent that
never holds a secret cannot log one.

![Arsenal](docs/screenshots/arsenal.png)

## Documentation

![Documentation in the console](docs/screenshots/docs.png)

The console serves its own at `/docs`; the same pages are in [`console/docs/`](console/docs):

[Engagements and scope](console/docs/engagements.md) ·
[Findings and the attack path](console/docs/findings.md) ·
[Memory](console/docs/memory.md) ·
[Pivots](console/docs/pivots.md) ·
[The toolbox](console/docs/toolbox.md) ·
[Arsenal and vault](console/docs/arsenal.md) ·
[Permissions and security](console/docs/permissions-and-security.md)

## Use it on what you are allowed to use it on

NeuroSploit is built for authorized testing and its design assumes it: the boundary is checked on the
server rather than suggested in a prompt, and nothing intrusive runs without an authorization on record.
That is a control, not a statement about you. Testing a system you have no permission to test is a crime
in most countries, and nothing here changes that.

[SECURITY.md](SECURITY.md) · [CONTRIBUTING.md](CONTRIBUTING.md)

## Licence

**AGPL-3.0-only.** Releases up to v4.9.0 were MIT; that grant is not withdrawn. Change NeuroSploit and
offer it to others over a network, and they are entitled to your source. Run it yourself, for yourself
or for a client you are testing, and it asks nothing of you.

**Joas A Santos** and contributors.
