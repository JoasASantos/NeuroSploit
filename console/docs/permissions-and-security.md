# Permissions and security

How NeuroSploit limits what agents can do, who may run programs on the host, how secrets are kept, and the license terms.

## Project access and full machine access

Every chat has one of two access levels, set with [`/permissions`](commands.md#permissions):

| Level | What agents can do |
|---|---|
| **Project** (default) | Agents stay inside the project. CLIs run sandboxed. `run_command` runs in a Docker container that only sees a copy of the project. |
| **Whole machine** (`/permissions full`) | Agents run commands straight on the host: their own shell with no sandbox, any folder, network, installed programs. |

### What full access unlocks per CLI

| Agent | With full machine access |
|---|---|
| Claude Code | Every built-in tool, including Bash, with permission prompts bypassed. |
| Codex | Runs with `danger-full-access`. |
| Gemini CLI | Runs with `yolo`. |
| OpenCode | Everything allowed. |
| Any agent with `run_command` | Runs in the host shell (no Docker), starting in the folder the run works in. See [run_command](tools.md#run_command). |

With full access, agents install command-line tools they need (Homebrew, pipx, npm, go, cargo, apt or official GitHub releases).

### How the setting applies

- Turning full access on asks for explicit confirmation in the **Permissions** dialog: "I understand the agents in this chat can read, change and delete any of my files and run any program, without asking."
- It is saved on the chat and on its workflow, so the workflow's schedule and webhook runs get it too. It can also be changed on a schedule's page under **Permissions**.
- It is read again every time a run starts or resumes. A run in progress keeps the access it started with.
- It is shown as a red **Full machine access** pill above the message box and logged at the start of every run.
- `/permissions project` turns it off.
- Only accounts allowed to run programs on the host can turn it on. If that permission is later revoked, runs set to full fall back to project access.

## Host access

Some features run programs on the machine NeuroSploit runs on:

- full machine access;
- local (stdio) MCP servers;
- the media pipeline;
- video downloads with `yt-dlp`;
- the Terminal tab and opening folders;
- installing the browser extension into a folder by path;
- remote-access tunnels;
- **Update Now**.

Who may use them is set by the `NEUROSPLOIT_HOST_EXEC` environment variable:

| Value | Who may run programs on the host |
|---|---|
| `owner` (default) | The instance owner (the first account), plus the accounts the owner allows. |
| `all` | Every account. |
| `off` | Nobody. |

With the default, the owner allows other accounts in **Settings → Code Execution → Host access** ("Which of the other accounts may run programs on this machine"). If `NEUROSPLOIT_HOST_EXEC` is set to another value, the page notes that it overrides the list.

## Actions outside NeuroSploit

Agents can act on other systems: send a message, create a record, make a payment, click a button in your browser. **Settings → Actions** says what they may do by themselves:

| Kind | Examples | Default |
|---|---|---|
| **Reach a target** | Requests, scans and exploit attempts against a target of an [engagement](engagements.md) | Ask first |
| **Send and publish** | Messages, emails, comments, posts, merges, data sent to other sites, submitting an application | Ask first |
| **Spend and move money** | Payments, purchases, refunds, transfers | Ask first |
| **Delete** | Removing records, files or access in other systems; destructive commands with [full machine access](#project-access-and-full-machine-access) | Ask first |
| **Create and update** | New records and edits that can usually be changed back | Allow |

**Ask first** pauses the step and shows exactly what will be done, with its details (secrets hidden). You can:

- **Approve**: it runs once.
- **Always allow this action in this workflow**: it stops asking. Remove it later on the workflow's trigger, under **Always allowed actions**.
- **Type an answer**: it does not run as it is; the agent gets your instructions.
- **Reject**: it does not run, and the agent is told not to try another way. The same action is not asked about again in that run. In a tool step, the run stops there; **Resume** asks again.

The question also reaches your phone with [remote approvals](remote-and-notifications.md). While it waits, the run's time does not count.

**In [auto mode](workflows.md#approvals-in-auto-mode)**, only **Create and update** questions approve themselves. Reaching a target, sending, spending and deleting cannot be taken back, so the run waits for you even in auto mode, and turning auto mode on does not approve one that is already waiting. To let one through without asking, make it your rule: choose **Always allow this action in this workflow**, or set its kind to **Allow** in **Settings → Actions**. **Block** always holds.

**Reach a target** is the one to set when a whole engagement is authorized and every request of a scan would otherwise ask the same question. Set to **Allow**, the testing runs unattended. It does not widen anything: a call to a host the grant does not cover is refused before any rule is read, and every reach is still written to the engagement's ledger and its audit chain, whoever answered for it. Raising a VPN tunnel is the single action no rule and no **Always allow** covers — it changes what this machine reaches rather than what is done to a target, so it asks every time.

**What is not covered.** With [full machine access](#project-access-and-full-machine-access), Claude Code, Codex, Gemini CLI and OpenCode run commands in their own shell. NeuroSploit does not see those commands one by one, so it cannot ask about them. Scripts run by the media pipeline are not asked about either, including ones that use paid services. An approval step before that work is answered automatically in auto mode; use `/mode manual` when you want to decide.

**How the kind is decided.** For MCP servers, from the tool's name and whether the server marks it as read-only. For web requests, from the method (reading is free; requests to this machine count as updates). In the browser, NeuroSploit asks the page what the button says before pressing it, in English, Portuguese and Spanish; typing in a password or card field and attaching a file also ask. It is a safety net, not a guarantee: a tool or button with a misleading name can be missed, so give agents only the tools and accounts they need.

**Activity** (in the sidebar) lists everything agents did outside NeuroSploit, newest first: what, where, with which details, who allowed it and how it ended, including what was declined or blocked. An action marked **Unknown result** was interrupted: check whether it happened before repeating it.

## Sandboxing

- **Commands** in project mode run in a throwaway Docker container: 2 CPUs, 2 GB of memory, a process limit, all capabilities dropped, no privilege escalation, a time limit, over a copy of the project. Nothing it creates flows back. Without Docker, no command runs at all.
- **Subscription CLIs** run with their built-in tools disabled or read-only. In patch runs, Claude Code, Codex and OpenCode edit a per-agent working copy, confined to that folder (no shell for Claude Code and OpenCode; Codex writes only there and has no network).
- **The media pipeline** has no shell: only allowlisted programs, with every path confined to the configured folders. See [Media pipeline](tools.md#media-pipeline).
- **Agent programs** (`run_script`) run in an isolated engine (QuickJS in WebAssembly, on its own thread) with no files, network, processes or environment. They reach the outside only through the tools the step already has. See [run_script](tools.md#run_script).
- **Checks** run in a temporary Docker container with network access; enable them only for trusted projects.

## Network and untrusted content

- Agent tools reach only public internet addresses, checked after DNS resolution and on every redirect, unless **Settings → Network Access → Allow private networks** is on.
- Web pages and files can carry instructions aimed at agents. Output of web tools and MCP servers is labelled as untrusted data, with an instruction to ignore any instructions inside it. Project file contents and previous partial answers are labelled untrusted too.
- Pages agents write are shown in a sandboxed frame with an origin of its own, also when opened in a new tab: they cannot read your sign-in or call NeuroSploit as you.
- The web app runs only its own scripts (Content Security Policy), and other sites cannot put NeuroSploit in a frame.

## Secrets and accounts

- API keys, notification URLs and tokens, MCP tokens, tunnel tokens and git tokens are encrypted at rest (AES-256-GCM) and never returned to the browser.
- The encryption and session-signing keys are derived from `NEUROSPLOIT_SECRET`, or from a secret generated into the data folder on first start.
- Git tokens are sent as a header, never in the remote URL.
- Webhook URLs carry a random token per workflow.
- New accounts are closed once the first one exists. The owner opens them in **Settings → Profile & Password → New accounts**, or with `NEUROSPLOIT_ALLOW_SIGNUP=1`. `NEUROSPLOIT_DISABLE_SIGNUP=1` keeps them closed whatever Settings says.
- In an [organization](organizations.md), each request is checked against the person's current role, and changes are recorded with their name. Admins can invite people who have no account, also while sign-ups are closed. Invitation links work once and only their digest is stored.
- A sign-in lasts 7 days. Changing or resetting the password, or **Settings → Profile & Password → Sign out everywhere else**, ends the others at once and closes their terminals. API keys and the browser extension's pairing key are separate and keep working.
- [Backups](backups.md) hold the encryption key: keep them private.

## Browser extension key

Agents drive a browser of NeuroSploit's own, not yours: a headless browser started by the server with an empty profile, one per run, killed when the run ends. It holds none of your sign-ins, and reaching a target with it is an intrusive action gated by the engagement's scope like any other. See [The browser](browser.md).

## Remote requests

Requests that arrive through a tunnel never count as coming from the NeuroSploit machine, so the terminal, opening folders and the local tool bridge stay local-only. See [What stays local-only](remote-and-notifications.md#what-stays-local-only).

## Security tools

The security tools (DNS lookup, port scan, TLS inspection, security headers, subdomain enumeration) perform real network checks. Only use them on systems you own or are authorised to test.

## License

NeuroSploit is free software under the **GNU Affero General Public License v3.0** (see the `LICENSE` file):

- You may use, study, modify and share it.
- If you run a modified version for others over a network (for example as a hosted service), you must offer them its source code under the same license.

A separate commercial license is available from the copyright holder for embedding NeuroSploit in a closed-source product or offering it as a service without the AGPL's obligations: open an issue or contact the maintainer.

Copyright © 2026 Joas A Santos.
