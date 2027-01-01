# Workflows

A workflow is a graph of steps on a canvas; this page explains each step type, the agent settings, approvals, and how to recover a run with Resume and Redo.

## The canvas and the editor

The chat shows the workflow of the current chat on a live canvas. To edit a workflow in full, open it in the **Workflows** list (or from the chat) in the visual editor:

- A drag-and-drop palette with every step type.
- An inspector for the selected step.
- Auto-layout and autosave.
- Branch handles on condition and approval steps.
- A model choice per agent and per worker.

### Build it by talking

The editor has a chat at the bottom. Describe what you want ("every Monday, research my competitors and write one page") and the steps appear on the canvas. Then keep going: "use a cheaper model for the research", "ask me before sending", "add a review at the end".

- Each message changes only what you asked for, says what changed, and the last change has **Undo**.
- **Nothing runs** until you press **Run**. A schedule you ask for is set but stays off; turn it on in the Trigger.
- The canvas is read-only while a message is being worked on. You can leave the page: the result is there when you come back.
- The conversation is kept with the workflow. Name a skill with `/name` to use it.

Click any step on a run canvas to see its task, full response, each worker's output, every tool call with arguments and results, the model, the time and the tokens.

In step instructions you can use `{{input}}` (the run's input) and `{{node-label}}` (the output of another step, by its label).

## Import and export

Every workflow can be saved as a `.neurosploit.json` file (Workflows → **…** → **Export file** or **Copy as JSON**) and imported into any NeuroSploit (Workflows → **Import**). The file carries the full setup — models, effort, tools, skills, workers, approvals, trigger, defaults — and can be written by hand or by an AI. See [Workflow files](workflow-format.md).

## Step types

| Step | Purpose |
|---|---|
| **Trigger** | Starts a run manually, on a schedule, when something it watches changes, or via webhook. Also holds the [delivery contract](quality.md#the-delivery-contract). |
| **Agent** | A model with its own instruction, model, tools, skills and workers. |
| **Tool** | Runs one deterministic tool with fixed parameters (HTTP, DNS, TLS, scans…). |
| **Condition** | Branches on an LLM judgement, a keyword or a regular expression. |
| **Approval** | Pauses until a person approves, rejects or answers. |
| **Output** | Delivers the result: notification, report, web preview or webhook. |

### Trigger

| Setting | Values |
|---|---|
| **Mode** | **Manual**, **Schedule**, **Event** or **Webhook**. |
| Schedule | **Enabled** switch and the timing. See [Schedules](schedules.md). |
| Event | **Watching** switch, what to watch and how often. See [Events](schedules.md#events-act-when-something-is-new). |
| **Delivery contract** | What the workflow must hand over, and what makes each item right. See [Reliable results](quality.md). |
| **Webhook URL** | Shown in Webhook mode, with a button that copies a ready `curl` command. See [Webhooks](schedules.md#webhooks). |
| **Default input** | Available to steps as `{{input}}`. |
| **Run limits** | Time (hours), tokens (millions) and cost (USD, estimated at API prices) for this workflow only. Overrides **Settings → Run Limits** for long productions, up to 24 h and 200M tokens. Presets: **3 h · 10M** and **6 h · 25M**; **Use defaults** clears them. |

### Agent

| Setting | What it does |
|---|---|
| **Agent name** and **Model** | Who the agent is and which model runs it. Without a model, the default agent model is used. |
| **Instruction** | The task. Supports `{{input}}` and `{{node-label}}`. |
| **System prompt** | Optional persona or rules. |
| **Output format** | **Markdown**, **HTML / Web** (renders live in the embedded browser while it streams), **JSON** or **Code** (one fenced block per file, with its path, so the files form a project tree). |
| **Tools** | The tools the agent may call. See [Agent tools](tools.md), [MCP servers](mcp.md). |
| **Skills** | Skills from your library to attach. See [Skills](skills.md). |
| **Workers** | Sub-agents that tackle parts of the task; the agent then synthesises their reports. Each worker has a name, a sub-task and its own model. With two or more workers, choose **Parallel** or **Sequential**. |
| **Effort** | **Default (Settings)**, **Low** (quick, simple work), **Medium** (balanced) or **High** (hard reasoning, final results). |

Under **Advanced**:

| Setting | Default | What it does |
|---|---|---|
| **Temperature** | auto | Ignored by models that do not support it. |
| **Max steps** | 8 | Maximum tool-calling rounds (1–20). |
| **Max tokens** | auto | Output token cap. |
| **Retries on failure** | 2 | Extra attempts (0–3) after 5 s, then 20 s, for errors that may not repeat. |
| **Continue on error** | off | If the step still fails, the next steps run anyway and are told it failed. |

Effort is passed to Claude Code (`--effort`), Codex (`model_reasoning_effort`), Claude models (through Anthropic's API or Amazon Bedrock) and OpenAI/OpenRouter reasoning models. Providers without an effort setting ignore it.

### Tool

Pick a **Tool** and fill in its parameters. Parameters accept `{{input}}`. The security tools (`port_scan`, `subdomain_enum`, `tls_inspect`, `security_headers`, `dns_lookup`) show a reminder: only run them against systems you own or are authorised to test.

### Condition

| Mode | Field |
|---|---|
| **LLM judge** | A yes/no question, and an optional **Judge model**. |
| **Contains** | Text to look for. |
| **Regex** | A pattern. |

Connect the ✓ handle for the true path and the ✕ handle for the false path.

### Approval

Set the **Question for the reviewer**. The planner can also give an approval step a list of choices (up to six). See [Approvals](#approvals).

### Output

| Setting | Values |
|---|---|
| **Kind** | **Notification**, **Report**, **Web preview** or **Webhook (POST JSON)**. |
| **Title** | The result's title. |
| **Webhook URL** | For the Webhook kind (Slack, Discord, Teams, your API…). |

When the output step finishes, it shows **View result** (or **Open preview** for a web preview). See [Runs and results](runs.md#view-result).

## Approvals

When a run reaches an approval step it waits, and the run's status becomes *waiting*. The prompt appears on the canvas step, in the run card in the chat and in the run panel.

- **Choices.** If the step has choices, click one to approve with that answer.
- **Typed answers.** Type your own answer or extra instructions in the field. The button changes from **Approve** to **Send**; Enter sends it.
- **Approve** continues without an answer. **Reject** takes the rejected branch.

The answer reaches the next steps first, above the context they would get anyway, as "The person's answer to …".

You can also decide away from the screen: on Telegram with buttons, or through a confirmation page linked from Slack, Discord, ntfy or a webhook. See [Remote approvals](remote-and-notifications.md#remote-approvals).

### Approvals in auto mode

With `/mode auto` on (or **Approvals: Automatic** on a schedule), approval steps approve themselves. The answer they pass on is, in order:

1. what you answered to the same question in an earlier run of this chat (or of this workflow, for runs outside a chat), such as a link or a file name;
2. otherwise, the first choice of the step;
3. otherwise, a note telling the next steps that you are away and that they should decide on their own, go on, and say what they chose.

This is about approval steps. Before an agent sends, pays for or deletes something outside NeuroSploit, the run still waits for you, unless you allowed that action: see [Actions outside NeuroSploit](permissions-and-security.md#actions-outside-neurosploit).

The run log records each auto-approval and which answer it used. See [/mode](commands.md#mode).

## Blocked steps

An agent that cannot do its step (an input that does not exist, a folder or program it cannot reach) is told not to pretend or hand a placeholder to the next steps. Instead it starts its answer with `BLOCKED:` followed by what is missing and what you must do. A JSON answer of the form `{"status": "blocked", "reason": "…"}` counts too.

NeuroSploit also treats a step as blocked when the facts say it did not finish, whatever its answer claims:

- its last command (a script, FFmpeg…) failed or timed out and was never run again successfully;
- for a **tool** step, the program it ran exited with an error.

Agents are also told to check that what they were asked to produce exists before finishing, and to answer `BLOCKED:` when a review or QA they run fails.

### Agents that work on the same project

Each agent that works on project files has its own copy, taken from the work finished when it started. Steps running at the same time do not see each other's half-done changes.

When a step finishes, its changes are merged into the project line by line, as git does with a branch:

- **Different files, or different parts of a file**: both changes are kept. The log says which files were merged.
- **The same lines**: the agent that finished last gets both versions and combines them. If it cannot, the run stops, says which file, and keeps both versions marked in **Code**.

Steps that come later start from the merged project. If a run stops, a step goes on in the copy it had. Workers of one agent share that agent's copy.

This needs `git` on the machine; without it, two changes to one file always go to the agent to combine. It does not apply to agents working directly on your machine with [full access](permissions-and-security.md) outside a project: connect those in order when they touch the same files.

Two steps running in parallel that each hand back a page or an unnamed snippet are not treated as editing the same file; only files a step names itself (for example a code block titled `index.html`) can conflict.

A blocked step stops the run, which is reported as failed rather than completed, with the message "Blocked: *reason* — fix this, then press Resume (finished steps are kept)." Fix what it asked for, then use **Resume**.

## When a step fails

A failed step stops the run: no later step starts, even one that also waits on other steps that finished. Steps already running finish. The run log says "Stopped: *step* failed, so no later step starts."

Before the run stops, NeuroSploit tries to fix the failure itself, once per step:

1. **Auto-fix.** For a tool step, your default model reads the error and the tool's description and corrects the step's settings (for example, a flag the program does not accept). For an agent step whose last command failed, the agent runs again with the error in hand.
2. **Auto-repair.** If that is not enough, a repair agent looks for the cause with the step's own tools, plus the whole machine when [full access](permissions-and-security.md) is on. It can read a program's `--help`, install a missing package, create a missing folder or correct the settings. It never edits skill files or your own files, never uses paid generation services, and says what you must do when only you can fix it (a login, credits, a decision). It appears as an **Auto-repair** worker on the step.

When either fix works, the step runs again. A tool step's corrected settings are saved to the workflow, so later runs don't hit the same error. If the retry of a paid tool step fails again, it may be charged twice. Everything the fixes did is in the run log.

## Resume

**Resume** (on the run card of a failed or stopped run, or `/resume`) continues the run:

- Finished steps keep their results.
- Failed and skipped steps run again.
- An interrupted step continues from its checkpoint: it gets a summary of its saved tool calls and the files it already produced, even after a model change.
- For the same step and worker, identical media scripts, FFmpeg jobs, image generations and MCP actions can reuse recorded successes instead of running again.

A manual Resume starts the time budget and the interruption count afresh.

## Redo from a step

When a run finished but a step did the wrong thing, use **Redo from a step…** on the run card of a finished run:

1. Optionally type instructions for the selected agent ("Optional instructions for the selected agent").
2. Choose the step. It and every step that depends on it run again; earlier steps are kept.

Redo clears the saved tool calls of the selected step and its dependents, so it can repeat paid actions.

## Fallback models and usage limits

When a model runs out (plan usage limit, quota, credits, rate limit, too many requests, overloaded), the step switches to a fallback model and carries on from its checkpoint. The same happens when a model cannot be used at all: its account is signed out, or the model is turned off or not on your plan.

- Set the order in **Settings → Models → Fallback Models**. The first model that is not on the exhausted provider is used; then your default model, then the other models the workflow uses.
- Fallbacks that cannot be used at all (not signed in, not on the plan) are skipped and the next one is tried.
- The log says, for example, "*model* (*provider*) hit a usage limit — switching to *model* (*provider*)".
- Without fallback models, the log says the model "hit a usage limit and no fallback model is set (Settings → Fallback models)".

### Automatic resume after a usage limit

If every model has run out, or the ones left cannot be used, the run shows **Paused**, keeps its finished work and plans an automatic resume. The run's message says: "*N* step(s) ran out of usage — finished work is saved; NeuroSploit resumes this run by itself at *time* (Stop to call it off)."

- The time comes from the provider's message when it gives one ("try again in 2 hours", "resets 3pm"), plus one minute. Otherwise NeuroSploit waits 30 minutes, doubling on each attempt up to 4 hours.
- On resume, steps that had switched to a fallback go back to their own model.
- A step set to continue on error is waited for too, instead of being skipped.
- NeuroSploit tries this up to 8 times before leaving the run failed.
- **Stop** (or `/stop`) cancels the planned resume. A manual **Resume** replaces it.

## Deep work

A normal step does its task once. With **Deep work** on, an agent goes round after round and only stops when there is nothing new left to find. Use it when a first answer is too shallow: exhaustive research, bug hunting, security testing within an authorized scope, data audits, or improving something until it stops getting better.

Turn it on in one of three ways:

- Type `/deep <what to do>` in the chat, or ask for exhaustive work in your own words.
- Select an agent in the editor and switch on **Deep work**.
- Set `"deep": { "rounds": 10, "dry": 2 }` on the step in a [workflow file](workflow-format.md).

How it works:

1. Each round is told what was found, what was tried and which leads are open, and looks for something else.
2. Findings are saved the moment they are made, with their proof. Repeats are refused.
3. After each round an independent agent checks the new findings: **Confirmed**, **Unproven** or **Rejected**. Only confirmed ones are stated as fact in the result.
4. The rounds end after a set number in a row without a new confirmed finding, at the maximum number of rounds, or before another round would pass the run's time, token or cost limit. The step then writes its result.

Open the step on the canvas to follow the rounds and read the findings. **Finish after this round** ends it early and writes the result with what is there. A stop, a restart or a used-up plan loses nothing: the run goes on in the same round.

### How far it goes

Two numbers decide how much a deep step does, in **Settings → Run limits → Deep work**:

| | Default | At most | What it does |
|---|---|---|---|
| **Rounds at most** | 10 | 50 | How many rounds one deep step may run before it writes its result. |
| **Stop after rounds with nothing new** | 2 | 10 | How many rounds in a row without a new confirmed finding end the work. Raise it to keep trying new approaches after empty rounds. |

They are the defaults for everything: `/deep`, the planner (it plans with your numbers and says so in its reply), and a step whose **Deep work** is simply on. One step may still ask for other numbers — in the editor, or with `"rounds"` and `"dry"` in a workflow file — and only what the step states overrides the settings.

Deep work takes much longer and costs much more than a normal step. The default run limits (45 minutes, 2 million tokens) allow only a few rounds, so set **Run limits** on the trigger; the planner does it for you when you use `/deep`.
