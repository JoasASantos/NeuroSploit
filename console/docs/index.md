# NeuroSploit documentation

NeuroSploit turns a request typed in a chat into a team of AI agents, wires them into a workflow on a live canvas, and runs it while you watch.

## What NeuroSploit is

NeuroSploit is a self-hosted web app (a Node.js server and a React interface) for multi-agent workflows. You describe a goal in the chat. A planner model designs a workflow: agents with roles, instructions, tools and skills, plus triggers, conditions, approval steps and outputs. NeuroSploit then runs the workflow, streaming every agent's tokens, tool calls and hand-offs onto the canvas.

Each agent can use a different model. Models come from API keys (OpenAI, Anthropic, Gemini, OpenRouter, local Ollama and many more) or from subscriptions you already pay for, driven through their official command-line tools: Claude Code, Codex, Gemini CLI, OpenCode, Cursor Agent, GitHub Copilot CLI, Qwen Code and Grok CLI. One workflow can mix them.

NeuroSploit is free software under the GNU Affero General Public License v3.0. See [License](permissions-and-security.md#license).

## Main concepts

| Concept | What it is |
|---|---|
| **Chat** | A conversation (a *session*) with its own workflow, runs and token totals. You type requests here. See [The chat](chat.md). |
| **Planner** | The model that turns your message into a workflow, or into an edit of the current one. By default it is the first model picked in the chat's model menu. |
| **Workflow** | A graph of steps on a canvas: trigger, agent, tool, condition, approval and output. You can edit it in the visual editor. See [Workflows](workflows.md). |
| **Run** | One execution of a workflow. Independent branches run at the same time; each agent gets the outputs it depends on. See [Runs and results](runs.md). |
| **Results** | The final output, files the agents wrote (Code tab), media and other files (Files tab), logs and token usage. |
| **Project** | A folder in the chat sidebar whose chats share one codebase and one memory. See [Projects](chat.md#projects). |
| **Delivery contract** | What a workflow must hand over, checked item by item at the end. See [Reliable results](quality.md). |
| **Schedule** | A workflow that runs by itself at set times, or when something it watches changes. See [Schedules and webhooks](schedules.md). |

The flow is always the same:

1. You write a request in the chat.
2. The planner designs a workflow (or changes the existing one).
3. NeuroSploit runs it. Approval steps wait for you unless auto mode is on.
4. You review the results, then ask for changes, run it again, or put it on a schedule.

## Where to go next

Get started

- [Getting started](getting-started.md): install NeuroSploit, sign in, connect models and run a first workflow.

Using NeuroSploit

- [The chat](chat.md): Ask, Plan and Build modes, follow-ups, the queue, references, attachments, dictation and skills.
- [Chat commands](commands.md): every slash command and its options.
- [Workflows](workflows.md): the canvas, step types, agent settings, approvals, Resume and Redo.
- [Runs and results](runs.md): watching a run, how steps are checked and repaired, previews and dev servers, the Files, Code, Terminal and Tokens tabs, costs and limits, languages and stacks, persistence and alerts.
- [Requirements in a file](requirements.md): a `REQUIREMENTS.md` whose every item is checked.
- [Reliable results](quality.md): the delivery contract, learned rules, automatic model choice, estimates, and changing one part of a result.
- [Schedules, events and webhooks](schedules.md): running workflows on a timetable, when something new appears, or from another system.

Tools and integrations

- [Agent tools](tools.md): web, downloads, commands, scripts that make many tool calls, the media pipeline, image generation and browser control.
- [Skills](skills.md): reusable instructions invoked with `/name`.
- [MCP servers](mcp.md): giving agents the tools of Model Context Protocol servers.
- [The browser](browser.md): the headless browser agents drive, and how to send it through a proxy.
- [Remote access and notifications](remote-and-notifications.md): notification channels, remote approvals and tunnels.

Administration

- [Permissions and security](permissions-and-security.md): project versus full machine access, host access, rules for actions outside NeuroSploit, sandboxing and the license.
- [Organizations and roles](organizations.md): share projects, workflows and providers with other people.
- [Backups](backups.md): save everything NeuroSploit keeps, and restore it.
- [Updates](updates.md): the update notice, Update Now and manual updates.

Reference

- [Troubleshooting](troubleshooting.md): common problems and how to fix them.
