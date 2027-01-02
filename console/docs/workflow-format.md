# Workflow files

A workflow file (`.neurosploit.json`) holds a whole workflow: its steps and how they connect, each agent's model, effort, tools, skills and workers, approvals, the trigger and schedule, the default model, permissions and approval mode. Use it to:

- **Back up or move** a workflow to another NeuroSploit.
- **Share** one with a teammate, in a repository or a gist.
- **Write one elsewhere** — by hand, or by asking an AI to produce it — and import it.

Everything imported stays editable: change any model, step or setting in the editor afterwards.

## Export and import

- **Export:** Workflows → **…** on a card → **Export file** (downloads `<name>.neurosploit.json`) or **Copy as JSON**. In the workflow editor, **Export** in the top bar does the same.
- **Import:** Workflows → **Import**, then drop a file, paste JSON or give an https link (GitHub and gist pages are read as raw files). **Check file** shows what will happen before anything is saved:
  - which model each step gets on your account,
  - skills the file brings (added to your library) and skills you don't have,
  - tools that are not available here (removed from the steps) and MCP servers to connect.

What is never in a file: API keys, tokens, provider ids, the webhook token, run history and results.

Safety on import: a schedule is imported **paused** (turn it on in Schedules after checking the workflow), and whole-machine access is kept only if your account may grant it (otherwise agents stay in the project).

## A complete example

```json
{
  "$schema": "https://raw.githubusercontent.com/JoasASantos/NeuroSploit/main/docs/schema/neurosploit-workflow.v1.json",
  "format": "neurosploit.workflow",
  "version": 1,
  "name": "Weekly competitor brief",
  "description": "Research competitors every Monday, write a brief, approve, notify the team.",
  "defaults": {
    "model": { "provider": "cli-claude", "model": "sonnet" },
    "access": "project",
    "mode": "manual"
  },
  "steps": [
    {
      "id": "start",
      "type": "trigger",
      "mode": "schedule",
      "schedule": { "every": "weekly", "days": ["Mon"], "time": "09:00" },
      "input": "Acme, Globex and Initech"
    },
    {
      "id": "research",
      "type": "agent",
      "label": "Researcher",
      "instruction": "Find this week's news, launches and pricing changes for each competitor. Cite every source.",
      "model": { "provider": "cli-claude", "model": "opus" },
      "effort": "medium",
      "tools": ["web_fetch", "download"],
      "workers": [
        { "name": "Pricing scout", "instruction": "Check each pricing page.", "effort": "low" },
        { "name": "News scout", "instruction": "Search news from the last 7 days.", "effort": "low" }
      ],
      "after": ["start"]
    },
    {
      "id": "write",
      "type": "agent",
      "label": "Writer",
      "instruction": "Write a one-page brief: what changed, why it matters, what we should do.",
      "skills": ["house-style"],
      "effort": "high",
      "outputFormat": "markdown",
      "after": ["research"]
    },
    {
      "id": "ok",
      "type": "approval",
      "question": "Send this brief to the team?",
      "choices": ["Send it", "Hold it"],
      "after": ["write"]
    },
    { "id": "send", "type": "output", "kind": "notification", "title": "Competitor brief", "after": ["ok"] }
  ],
  "skills": [
    {
      "name": "house-style",
      "title": "House style",
      "instructions": "Short sentences. Lead with the conclusion. No jargon."
    }
  ]
}
```

## Top level

| Field | Required | What it is |
|---|---|---|
| `format` | yes | Always `"neurosploit.workflow"`. |
| `version` | yes | Format version, `1`. A newer NeuroSploit reads older versions; an older NeuroSploit refuses newer files. |
| `name` | yes | Workflow name. |
| `description` | | One line shown on the card. |
| `defaults` | | See [Defaults](#defaults). |
| `steps` | yes | The steps, in any order; wiring comes from each step's `after`. |
| `skills` | | Skills written inline: imported into the library of whoever lacks them. |
| `requires` | | Informational: `skills`, `tools` and `mcp` servers the workflow uses (written on export). |
| `$schema`, `exportedAt`, `generator` | | Editor validation and provenance; ignored on import. |

## Defaults

| Field | What it is |
|---|---|
| `model` | The model for every agent and worker that names none (and for those whose model you don't have). |
| `fallbacks` | The exporter's fallback list, for reference; your own fallbacks (Settings) are what runs use. |
| `access` | `"project"` (default) or `"full"` (whole machine, see [Permissions](permissions-and-security.md)). |
| `mode` | `"manual"` (approvals wait for you) or `"auto"` (they approve themselves, see [/mode](commands.md#mode)). |

## Models

A model is `{ "provider": "<provider kind>", "model": "<model id>" }` — the kind of provider, never an account's own ids. On import each one is matched to your providers: same kind first, then any provider that lists that model id. When nothing matches, the step uses `defaults.model` (if you have it) or your default model, and **Check file** says so.

Provider kinds: `anthropic`, `openai`, `google`, `openrouter`, `groq`, `xai`, `azure`, `bedrock`, `ollama`, `custom-openai`, and the CLIs `cli-claude` (Claude Code), `cli-codex` (Codex CLI), `cli-gemini`, `cli-opencode`, `cli-cursor`, `cli-copilot`, `cli-qwen`, `cli-grok`. The string form `"anthropic/claude-sonnet-5-5"` is accepted too.

## Steps

Every step has `id` (unique in the file), `type`, `label` (optional) and `after` (the ids it waits for; it sees their results). A step with no `after` starts from the trigger. `position` (`{ "x": 0, "y": 0 }`) keeps the canvas layout; without it the workflow is laid out automatically.

| Type | Fields |
|---|---|
| `trigger` | `mode`: `manual` · `schedule` · `event` · `webhook`. `schedule` (see below), `event`: `{ "source": "web", "url": "…", "everyMinutes": 10, "maxPerDay": 24 }`, or `"source": "folder"` with `path` and `pattern`, or `"source": "tool"` with `tool` and `args`; `contract` (see below), `input` (what each run starts with), `limits`: `{ "maxMinutes": 180, "maxTokens": 10000000 }`. One per workflow; added if missing. |
| `agent` | `instruction`, `agentName`, `model`, `effort` (`low` · `medium` · `high`), `tools`, `skills` (names, or `cat:<Category>` for a whole category of your library), `agents` (names of NeuroSploit playbooks), `workers`, `outputFormat` (`markdown` · `html` · `json` · `code` · `text`), `maxSteps` (tool-call rounds), `continueOnError`, `deep` (`{ "rounds": 10, "dry": 2 }`: [deep work](workflows.md#deep-work), up to 50 rounds; `dry` is how many rounds without news end it, up to 10. What the step leaves out comes from Settings → Run limits → Deep work). |
| `tool` | `tool` (a tool name) and `params` (may use `{{input}}`). Runs the tool directly, no model. |
| `condition` | `mode: "llm"` and `value` (a yes/no question about the results before it). Later steps wait for `"<id>:true"` or `"<id>:false"`. |
| `approval` | `question` and optional `choices`. The person approves, rejects, picks a choice or types an answer. |
| `output` | `kind` (`preview` · `report` · `notification` · `webhook`) and `title`. |

**Workers** are parallel sub-agents of one agent: `{ "name", "instruction", "effort", "model" }`. The agent combines their reports.

**Tools** are the names listed in [Agent tools](tools.md) (`web_fetch`, `download`, `browser_control`, `run_media_pipeline`, `generate_image`, …). MCP tools are `mcp__<server>__<tool>`, or `mcp__<server>__*` for all of a server's tools.

**Schedule** is one of:

```json
{ "every": "once", "at": "2027-01-15T14:00" }
{ "every": "interval", "minutes": 30 }
{ "every": "hourly", "time": "00:15" }
{ "every": "daily", "time": "09:00" }
{ "every": "weekdays", "time": "08:00" }
{ "every": "weekly", "days": ["Mon", "Thu"], "time": "09:00" }
{ "every": "monthly", "dayOfMonth": 1, "time": "09:00" }
```

### Delivery contract

`contract` on the trigger lists what the workflow must hand over. It is [checked at the end of each run](quality.md#the-check-at-the-end).

```json
"contract": [
  {
    "id": "report",
    "title": "Price comparison of the five competitors",
    "kind": "research",
    "path": "report.md",
    "criteria": ["covers all five competitors", "every price links to its source"],
    "step": "writer"
  }
]
```

`kind` is `file`, `code`, `research`, `data`, `document`, `action` or `other`. `path` (a file or a pattern with `*`), `step` (a step `id`) and `optional` are optional.

## Writing one with an AI

Give the AI this page (or the [JSON Schema](https://raw.githubusercontent.com/JoasASantos/NeuroSploit/main/docs/schema/neurosploit-workflow.v1.json)) and describe the workflow. Ask for a single JSON object. Then paste it in **Import → Paste JSON** and use **Check file** to see what needs fixing before you import.
