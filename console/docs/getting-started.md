# Getting started

Install NeuroSploit, sign in, connect a model and run your first workflow.

## Requirements

- Node.js 22.18 or newer, for a checkout you run by hand. NeuroSploit uses the built-in `node:sqlite` module and TypeScript type stripping. The Docker image carries its own Node, so this only applies if you install by hand.
- macOS, Linux or Windows.
- Optional: Docker, for [project checks](runs.md#code-tab-and-checks) and the sandboxed `run_command` tool. Without Docker, nothing runs on the host in project mode; those features are simply unavailable.
- Optional: the command-line tools of the subscriptions you want to use (Claude Code, Codex, Gemini CLI, OpenCode and others).

## Install with Docker (recommended)

One container holds the console, the engine and the Kali toolbox, so an agent that reaches for
`nmap`, `sqlmap` or `metasploit` finds it on PATH instead of waiting for a container to start.

```bash
git clone https://github.com/JoasASantos/NeuroSploit.git
cd NeuroSploit
./install.sh
```

What it does, in order:

1. **Secrets.** Writes a `.env` with a generated `NEUROSPLOIT_SECRET` and a password for the first
   account, and prints them once.
2. **The toolbox image.** Builds `neurosploit-kali:local` from `Dockerfile.kali`. The first build
   pulls Kali and installs the tools, which takes a while.
3. **The console.** Builds `neurosploit:local` on top of it: the API, the built web app and the Rust
   engine.
4. **Start.** Brings up PostgreSQL and the console, and waits for `http://127.0.0.1:8787` to answer.

The order matters — the console image is `FROM neurosploit-kali:local`, and `docker compose build`
on its own does not honour that. After the first run, `docker compose up -d` is enough.

Everything NeuroSploit keeps — the database, the encryption key, uploads, project code and memory
— lives in the `neurosploit-data` volume, so it survives restarts and rebuilds. The offensive
memory graph and the attack path go to PostgreSQL instead (`NEUROSPLOIT_PG_URL`, built for you
from `POSTGRES_*`), so they outlive a console rebuilt from scratch. Unset that variable and they
fall back to SQLite in `/data`.

### Without the toolbox

```bash
./install.sh --light
```

Builds on `node:26-slim` instead of Kali: a much smaller image, and the offensive terminal has
nothing to run. `run_tool` executes on the machine the console is on, and no command is sent into
a separate toolbox container — so "no toolbox in the image" means no `nmap`, `sqlmap` or
`metasploit` for the agent.

### Already on your own Kali

Then do not use the image. Run the console on that machine, so the terminal uses the toolbox you
already have:

```bash
cd console && npm install && npm run build && npm start
```

And take only the memory store from Docker:

```bash
docker compose up -d postgres
export NEUROSPLOIT_PG_URL=postgres://neurosploit:<the password in .env>@127.0.0.1:5432/neurosploit
```

| Variable | Effect |
|---|---|
| `NS_PORT` | Port on the host (default `8787`). |
| `NS_BIND_ADDR` | `127.0.0.1` by default; `0.0.0.0` exposes it on your network. |
| `NEUROSPLOIT_ADMIN_EMAIL` | The first account (default `admin@neurosploit.local`). |
| `NEUROSPLOIT_SECRET` | Derives the encryption key. Change it and stored provider keys stop opening. |
| `TZ` | Time zone schedules run in, e.g. `America/Sao_Paulo`. |
| `NS_BASE` | What the console image sits on: `neurosploit-kali:local` or `node:26-slim`. |
| `NEUROSPLOIT_PG_URL` | Where the memory graph goes. Unset, it is SQLite in `/data`. |

Raw-socket scans (`nmap -sS`, `-sU`, `-O`, `masscan`) need `NET_RAW`, which the compose file grants.
Without it the toolbox can still run, but only connect scans.

## The CLI alone

No console, no Docker — just the engine:

```bash
curl -fsSL https://raw.githubusercontent.com/JoasASantos/NeuroSploit/v5.0.2/install-cli.sh | sh
```

It verifies the download against the release's `SHA256SUMS` and refuses a binary whose hash does not
match.

## Install by hand

```bash
npm install
npm run dev          # API on :8787, web on http://localhost:5173
```

Open `http://localhost:5173`. In development mode the web app runs on port 5173 and talks to the API on 8787.

For production, build the web app once and let the API serve it:

```bash
npm run build
npm start            # everything on http://127.0.0.1:8787
```

Other scripts:

| Command | What it does |
|---|---|
| `npm run typecheck` | Type-checks the server and the web app. |
| `npm test` | Runs the server tests (no API keys needed; they use the Sandbox provider). |
| `npm run reset-password -w server -- <email>` | Resets an account's password. |

## Run the console alone, without the toolbox

From `console/`. A much smaller image (no Kali, no pentest tools) for using the console as an agent
workspace only — the offensive tools will not be on PATH.

```bash
docker compose up -d --build      # http://localhost:8787
docker compose logs neurosploit | grep -A3 "admin account created"
```

Everything NeuroSploit keeps (the SQLite database, project code and memory, uploads and the encryption key) lives in the `neurosploit-data` volume, so it survives restarts and rebuilds. The image includes the Claude Code, Codex, OpenCode and Gemini CLIs (build with `--build-arg INSTALL_CLIS=false` to leave them out). Sign in to them inside the container:

```bash
docker compose exec -it neurosploit claude auth login
docker compose exec -it neurosploit codex login --device-auth
docker compose exec -it neurosploit opencode auth login
docker compose exec -it neurosploit gemini
```

Set `TZ` (for example `TZ=America/Sao_Paulo`) so schedules use your time zone. To reset a password inside the container:

```bash
docker compose exec neurosploit node server/src/admin.ts reset-password admin@neurosploit.local
```

## Ports and environment variables

| Port | Used for |
|---|---|
| `8787` | The API and, in production, the web app. Bound to `127.0.0.1` by default. |
| `5173` | The web app in development mode (`npm run dev`). |
| `8788` (default) | The remote-access port that tunnels forward to. It is `PORT + 1`, and moves to the next free port if that one is taken (for example to `8789` when Docker Desktop holds 8788). See [Remote access](remote-and-notifications.md#remote-access). |

| Variable | Default | Purpose |
|---|---|---|
| `PORT` / `HOST` | `8787` / `127.0.0.1` | API bind address. |
| `NEUROSPLOIT_REMOTE_PORT` | `PORT + 1` | Port for tunnels. |
| `NEUROSPLOIT_DATA_DIR` | `./data` | SQLite database and generated secret key. |
| `NEUROSPLOIT_SECRET` | generated file | Derives the API-key encryption and session-signing keys. |
| `NEUROSPLOIT_ALLOW_SIGNUP` | off | `1` lets anyone who can open the sign-in page create an account. |
| `NEUROSPLOIT_DISABLE_SIGNUP` | off | `1` keeps sign-ups closed once an account exists, whatever Settings says. |
| `NEUROSPLOIT_ADMIN_EMAIL` / `NEUROSPLOIT_ADMIN_PASSWORD` | `admin@neurosploit.local` / random | The first-run admin account. |
| `NEUROSPLOIT_PUBLIC_URL` | none | Base URL used in notification links. |
| `NEUROSPLOIT_HOST_EXEC` | `owner` | Who may run programs on the host: `owner` (the first account), `all`, or `off`. See [Permissions](permissions-and-security.md#host-access). |

## First sign-in and accounts

On its first start NeuroSploit creates an admin account and prints its email and a random password in the server log, under "NeuroSploit admin account created". The password is shown only once.

1. Open NeuroSploit and sign in with those credentials.
2. Go to **Settings → Profile & Password** and change the password.

Lost it? Run `npm run reset-password -w server -- admin@neurosploit.local`.

New accounts are closed. To work with other people, create an [organization](organizations.md) and invite them. To let other people in, the owner turns on **Settings → Profile & Password → New accounts → Allow sign-ups**, and turns it off when they have joined. The first account is the instance owner: by default only the owner may use features that run programs on the host. See [Host access](permissions-and-security.md#host-access).

## Connect models

Open **Providers** ("Providers & models"). You do not need a key to explore: the built-in **Sandbox** provider simulates models and still runs the real tools.

### Subscriptions through their CLIs

The **Bring your own subscription** section lists the supported CLIs (Claude Code, Codex, Gemini CLI, Cursor Agent, GitHub Copilot CLI, OpenCode, Qwen Code, Grok CLI) and shows for each one:

- **CLI installed**, with the install command if it is missing.
- **Signed in with your account.** **Sign in** starts the CLI's own browser sign-in.
- **Connected to NeuroSploit.** Press **Connect** and its models appear in every model picker.

**Re-scan** checks the machine again. Built-in CLI tools stay disabled or read-only; NeuroSploit bridges its own tools in.

For Claude Code there is an extra switch, **Load my Claude Code settings and skills**. On, Claude Code runs with `--setting-sources user` and the Skill tool, so skills in `~/.claude/skills` are available to agents (your user settings, permissions and hooks apply too). Off, it runs clean and isolated.

**Claude login**, on the Claude Code card once it is connected, switches between Claude accounts. Each folder in `~/.claude-profiles` is one account; add one by signing in to a new folder:

```bash
mkdir -p ~/.claude-profiles/work
CLAUDE_CONFIG_DIR=~/.claude-profiles/work claude auth login
```

The switch applies to every step that starts after it; a step already running finishes on the login it started with. NeuroSploit never moves on to another account by itself: if the chosen profile is gone or signed out, the call fails. Profiles use their own sign-in, so `ANTHROPIC_API_KEY`, `ANTHROPIC_AUTH_TOKEN` and `ANTHROPIC_BASE_URL` are ignored for them. Set `NEUROSPLOIT_CLAUDE_PROFILES_DIR` to keep the folders elsewhere. The `neurosploit` command line uses whichever login `CLAUDE_CONFIG_DIR` points to.

### API providers

For Amazon Bedrock, see [its own page](bedrock.md).

Pick one of the **Popular APIs** tiles, or **Add provider** for the full list of more than 35 presets (OpenAI, Anthropic, Gemini, xAI, OpenRouter, Azure OpenAI, Mistral, DeepSeek, Groq, local Ollama, LM Studio, vLLM and more). The **Custom provider** takes a URL and a key and detects the API style (OpenAI or Anthropic).

Keys are encrypted at rest (AES-256-GCM) and never sent back to the browser.

### Checking which models work

Each connected provider has **Test models**, which sends every model a one-line prompt. Models that answer are marked verified; models the account or plan cannot use are marked unavailable and hidden from pickers and from the planner. NeuroSploit also learns this from real runs.

### Default models

In **Settings → Models**:

- **Default agent model**: used by any agent without an explicit model.
- **Chat planner model**: used to plan when no model is picked in the chat.
- **Default effort**: Low, Medium or High, for steps that do not set their own.
- **Fallback Models**: the order of models to switch to when a model runs out of usage. See [Usage limits](workflows.md#fallback-models-and-usage-limits).

## Your first run

1. Open **Chat** and start a new chat.
2. In the model menu under the message box, pick one or more models. The first one plans; the planner gives each agent the best fit from the models you picked.
3. Leave the mode selector on **Plan** for the first one, so the workflow waits for you before it runs.
4. Type the test, naming the target and the authorization:

   ```text
   Test http://127.0.0.1:3000 — my own Juice Shop instance. Map the surface,
   then go after broken access control and injection. Prove each finding
   independently before reporting it.
   ```

5. Press Enter. The planner streams its reasoning and the workflow appears on the canvas: scope, an approval, recon, testing agents in parallel, validation, the attack chain, the report.
6. Open a step to see what it carries — the [playbooks](arsenal.md) it follows, your own [skills](skills.md), its tools — and change what the target does not justify. Then press **Run**.
7. Watch the **Findings** and **Attack path** tabs fill while it works. Every finding arrives as a candidate; you decide what is proved.
8. Ask for more in the same chat (`Also test the API under /rest`). NeuroSploit edits only the steps concerned and reruns only what changed. See [Follow-ups](chat.md#follow-ups-change-the-workflow-instead-of-rebuilding-it).

Nothing reaches a target outside an authorized [engagement](engagements.md), and that is checked in the server rather than asked of a model.

**[Your first engagement](first-engagement.md)** walks the same path in full: the authorization, the plan, the run, deciding what is true, and the report.

### Not only targets

The same chat builds anything the planner can plan — a script, a document, a page, a scheduled report. A request with no target in it simply produces a workflow with no engagement on it.

Next: [Your first engagement](first-engagement.md), then [The chat](chat.md) and [Workflows](workflows.md). For the terminal, CI and MCP clients, [The CLI](cli.md).
