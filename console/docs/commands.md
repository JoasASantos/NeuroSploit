# Chat commands

Slash commands control the chat itself (permissions, approvals, the current run) and are handled by NeuroSploit without calling the planner.

## Typing a command

Type `/` at the start of the message box. A menu lists NeuroSploit's commands next to your [skills](skills.md).

- **↑ / ↓** move through the menu; **Enter** or **Tab** picks the highlighted entry; **Escape** closes it.
- **Inline completion.** While you type, the rest of a matching command can appear faded after the cursor, marked `Tab`. Press **Tab**, or **→** with the cursor at the end, to accept it.
- **Option menu.** As soon as you type the full name of a command that takes choices (for example `/mode`), the options appear, each with a description. **↑ / ↓** move, **Enter** or **Tab** runs the highlighted option. If what you typed already names an option exactly, Enter runs that one.

A message that starts with anything other than the commands below is sent to the planner as usual. Every `/name` in it that matches one of your skills, anywhere in the message, invokes that skill.

## Reference

| Command | What it does |
|---|---|
| `/help` | Lists the chat commands and the chat's current permissions. |
| `/skill <name>` | Put a reviewed [playbook](arsenal.md) on this work — one, several, or a whole class. See [/skill](#skill). |
| `/permissions [project\|full]` | Keep agents in the project, or give them the whole machine. |
| `/mode [auto\|manual]` | Auto: approval steps approve themselves; sending, paying and deleting still ask. Manual: they wait for you. |
| `/deep <what to do>` | Deep work: the step that investigates works in rounds until nothing new turns up. How many rounds, and how many empty ones end it, are in Settings → Run limits → Deep work. See [Deep work](workflows.md#deep-work). |
| `/stop` | Stops the run in this chat. Finished steps are kept. |
| `/resume` | Continues the last stopped or failed run from where it was. |
| `/new` | Starts a fresh chat and workflow. |
| `/btw [question]` | Quick status: runs, server health and the browser extension. |
| `/<skill-name>` | Invokes one of your skills. |
| `!<command>` | Runs a shell command on this machine, in the chat's folder. See [Shell commands](#shell-commands). |

## /help

Lists every command with its usage, and ends with the permissions of the current chat ("project" or "whole machine").

```text
/help
```

## /skill

Aims the playbook library at this work. The library holds 532 reviewed methodologies, one per class of finding, each with its own rules about what counts as proof; the planner picks from it on its own, and `/skill` is how you pick instead.

```text
/skill bola test the order API of https://app.example.com
/skill jwt-none, auth-bypass the login flow on staging
/skill vulns go after anything the tenant isolation work touched
/skill group:recon map the estate before anything active
```

| What you type | What it does |
|---|---|
| `/skill <name>` | That playbook, in full, on the steps that do that kind of testing. |
| `/skill <a>, <b>` | Several. A comma says the next word is another playbook, so a name that matches nothing is reported rather than silently dropped. |
| `/skill <class>` | A whole class — `vulns`, `recon`, `infra`, `code`, `mobile`, `ai`, `container`, `chains`, `meta` — and the planner picks inside it. |
| `/skill group:<class>` | The class, where a playbook has the same name. `recon` is both; `group:recon` says which one you meant. |

The list ends where your sentence begins: `/skill bola sqli on staging` takes two playbooks and leaves the rest as the request. A playbook that hands off to another has its partner offered to the planner, never forced — the handoff is part of some engagements and not others.

A name of your own [skill](skills.md) inside `/skill` is left to the skills path, so the two libraries never fight over a word. `/skill` names playbooks; `/<your-skill>` invokes what you wrote.

Attached playbooks show on the step in the editor, where you can add and remove them by hand.

## /permissions

Sets what the agents of this chat may touch. See [Permissions and security](permissions-and-security.md).

| Option | Meaning |
|---|---|
| `project` | Agents stay in the project: sandboxed CLIs, commands in Docker. This is the default. |
| `full` | Whole machine: shell with no sandbox, any folder, network. Asks you to confirm. |

```text
/permissions            # opens the Permissions dialog to choose
/permissions full       # opens the dialog with "Whole machine" selected
/permissions project    # turns full access off right away
```

Notes:

- Turning on full access always goes through the **Permissions** dialog, where you must tick "I understand the agents in this chat can read, change and delete any of my files and run any program, without asking." before saving.
- The **Whole machine** option is disabled for accounts that may not run programs on the NeuroSploit host.
- The setting is saved on the chat and its workflow, so its schedule and webhooks get it too. A run already in progress keeps its current access; the change applies from the next run or resume.
- While full access is on, a red **Full machine access** pill sits above the message box. Click it to change the setting.
- The command also accepts a few synonyms: `machine`, `total`, `all`, `on`, `host` for full; `sandbox`, `off`, `default` for project.

You can set permissions before the chat exists: the choice is applied when your first message creates it.

## /mode

Controls approval steps in this chat's runs, and in its workflow's schedule and webhook runs.

| Option | Meaning |
|---|---|
| `auto` | Approval steps approve themselves. Runs keep going without you at the screen, except for [actions that cannot be taken back](permissions-and-security.md#actions-outside-neurosploit), which still ask. |
| `manual` | Approval steps wait for you to decide. This is the default. |

```text
/mode            # shows the current mode
/mode auto
/mode manual
```

Turning auto mode on also approves the steps that are waiting right now, except actions that cannot be taken back; the reply says how many of each. While auto mode is on, an amber **Auto mode** pill appears above the message box; click it to go back to manual.

What an auto-approved step answers is explained in [Approvals in auto mode](workflows.md#approvals-in-auto-mode).

## /deep

Deep work: the step that investigates goes round after round and stops only when nothing new turns up. Each round is told what was found, what was tried and which leads are open; each new finding is checked by an independent agent before it counts.

```text
/deep hunt for broken access control across every role on https://app.example.com
/deep keep working the SSRF at /api/fetch until you get internal access or rule it out
/deep enumerate this estate until no new host, service or endpoint appears
```

Use it when one pass is too shallow: a surface nobody has mapped, a lead that smells right but does not reproduce yet, a retest that has to be exhaustive rather than quick.

How many rounds, and how many empty rounds end it, come from **Settings → Run limits → Deep work** (10 and 2 by default, up to 50 and 10). `/deep` also raises the run's limits for you — a deep step does not fit in the default 45 minutes. One step can ask for other numbers in the editor or in a [workflow file](workflow-format.md).

It takes much longer and costs much more than a normal step. The whole of it is in [Deep work](workflows.md#deep-work).

## /stop

Stops the run in progress in this chat. Finished steps are kept, and `/resume` continues it. If no run is going, the reply says so.

Stopping also cancels an automatic resume that was planned for when a usage limit resets.

## /resume

Continues the last stopped or failed run of this chat. Finished steps are kept; failed and skipped steps run again; an interrupted step continues from its checkpoint. If the run is still going, the reply says so. This is the same as the **Resume** button on the run card. See [Resume](workflows.md#resume).

## /new

Opens a fresh chat with a new workflow. Permissions and mode of the new chat start at `project` and `manual`.

## /btw

Asks a quick question about your NeuroSploit instance without starting a workflow. NeuroSploit gathers the current state and asks your default model to answer in your language:

- NeuroSploit version, server uptime and memory use
- active runs, and the outcome of the last 10 runs
- number of skills and chats
- whether the browser extension is connected

```text
/btw
/btw what is running right now?
/btw is the extension connected?
```

If the model cannot answer, the raw status is shown instead.

## /your-skill-name

Any skill **you** wrote is invoked by its own name — as opposed to [`/skill`](#skill) above, which names a playbook from the library. For example:

```text
/pentest-report test https://app.example.com (my own staging) and write the report
/rules-of-engagement retest the three findings from last month
/brand-voice write the announcement for our new opening hours
```

The planner attaches the skill to the agents that need it. See [Skills](skills.md).

## Shell commands

Start a message with `!` to run a shell command on the machine NeuroSploit runs on, without a workflow:

```text
!ls -la
!npm test
!df -h
```

- It runs in the chat's folder: the same one the Terminal tab opens (the project repository, else the folder holding the run's files, else the media output folder). `cd` sticks for the chat's next command.
- The output streams into the chat while it runs; **Stop** ends it. The result stays in the chat with its exit code and time, and can be copied or run again.
- You can also ask in plain words ("run npm test", "how much disk space do I have?"): the planner answers with the command and it runs right away. Commands that can delete, overwrite or push (`rm -rf`, `sudo`, `git push --force`, `curl … | sh`…) wait for you to click **Run**.
- Same rule as the Terminal tab: only for accounts that may run programs on the host (Settings → Code Execution), and only from the machine itself, never through a tunnel. Not available in Ask or Plan mode.
- Output is capped at 200 KB and a command stops after 10 minutes.

