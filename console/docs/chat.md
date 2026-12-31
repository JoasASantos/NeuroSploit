# The chat

The chat is where you ask for work: the planner turns each message into a workflow, or into a change to the current one, and runs it.

## Anatomy of the chat

- **Sidebar.** Your chats (sessions) and project folders. Each chat has its own workflow, runs and token totals, and shows what it is doing: a spinner while it is **Planning** or **Running**, an amber dot for **Needs you** (an approval is waiting), and green, red or grey for a last run that **Completed**, **Failed** or was **Stopped**. The list refreshes every few seconds.
- **Messages.** Your requests, the planner's replies, change summaries and a run card for every run.
- **Message box.** Type a request, `/` for [commands](commands.md) and [skills](skills.md), `@` for files and other chats, `!` for a [shell command](commands.md#shell-commands). Under it: the model menu, the mode selector (**Ask**, **Plan**, **Build**) and the **Checks** switch.
- **Workspace.** The canvas and the run panel tabs (Output, Preview, Files, Code, Steps, Logs, Tokens, Terminal). See [Runs and results](runs.md).

Press Enter to send, Shift+Enter for a new line.

## Picking models

Each chat remembers its own models: open another chat and the menu shows the ones that chat uses. A new chat starts with the ones you picked last.

The model menu takes several models (a *team*). The first one plans. The planner assigns every agent and worker the best fit from the team: the strongest models for architecture, building and integration, faster ones for research, data and parallel work. If you pick no model, the **Chat planner model** from **Settings → Models** plans.

## Modes: Ask, Plan and Build

| Mode | What happens | Hint shown under the box |
|---|---|---|
| **Ask** | Discuss without running a workflow. | Discuss without running a workflow. Mention a file with @src/app.ts. |
| **Plan** | The workflow is designed but not started, so you can review and edit it first. Schedules created in Plan stay paused. | Review the workflow before running. Schedules stay paused. |
| **Build** (default) | The workflow is designed and started automatically. | Run automatically. Mention a project file with @src/app.ts. |

In **Ask** mode the planner answers from what it can look up, read-only: a short catalog of your workflows and, for this chat's workflow and any workflow your question names, the last run step by step with its results. Text files produced by that run are read when your question names them (for example "the report" or `relatorio.md`).

In **Plan** mode the reply has a **Run plan** button. After a run, the button reads **Run again**; for a scheduled workflow it reads **Run now**.

### Checks

In Plan and Build modes, the **Checks** switch runs project scripts in Docker after the agents finish (with network access, up to two AI repair attempts). Enable it only for trusted projects. See [Code tab and checks](runs.md#code-tab-and-checks).

## How the planner builds a workflow

The planner reads your message, the chat history, the current workflow, the last run's report, project memory and any referenced chats. It returns either:

- a **new workflow**: agents with roles, instructions, tools, skills and workers, plus triggers, conditions, approvals and outputs; or
- an **edit** of the current workflow; or
- a **patch**: once a chat has produced project files, a request for a fix or a feature becomes a short workflow that changes the existing project instead of rebuilding it. The reply is tagged as a patch ("Changes the existing project instead of rebuilding it").

The planner uses approval steps only for decisions you must make, not for material the agents can find themselves. It also sets an effort (low, medium, high) on each step and, for long pipelines, per-workflow run limits.

## Follow-ups change the workflow instead of rebuilding it

A message about the current workflow comes back as an edit of only the steps it concerns: steps are changed, added or removed, and every other step keeps its id and settings.

### Change summary and Undo

Each change appears as a **Workflow changes** card that lists every step with a tag:

| Tag | Meaning |
|---|---|
| `changed` | The step was modified; the changed fields are listed. |
| `added` | A new step. |
| `removed` | A step was deleted. |
| `rewired` | The step's connections changed. |

**Undo** puts the workflow back to how it was before that change. The undo itself is shown as a card titled **Undone**.

### Versions

Every change saves the previous workflow as a version first. That is what **Undo** restores. NeuroSploit keeps the 50 most recent versions of each workflow.

### Follow-up runs reuse unchanged steps

When a change is made after a run, the follow-up run keeps the results of every step that did not change (and of everything before it) and runs only the changed and added steps and what depends on them. The card says, for example, "Running only what changed: kept 4 finished step(s), running 2."

### What is already done is not made again

Say that something is ready ("the video is done, only make the thumbnails", "don't render it again") and the step that makes it is marked **ready**: it is not run again, steps that only fed it are skipped, and the steps after it use the files that exist. If a run is going, it stops and continues with only what is missing. The planner sees the files this chat's runs left on disk, including those of runs that failed later.

### Live adjustments

You do not have to wait for a run to finish before asking for a change. The change is planned right away:

- Steps that have not started yet pick it up in the current run.
- Steps that already ran are redone by a follow-up run when the current run ends, reusing every step that did not change.

When a change is waiting for the run to end, its card has **Apply now — don't wait for the run**: it stops the run and starts the follow-up right away, keeping every finished step.

## The queue

Only the planner makes messages wait. If you send a message while the planner is still working on the previous one, it goes into the **Queue**, shown above the message box. For each queued message you can:

- **Send now**: don't wait. The planner stops working on the previous message and answers both together (the interrupted message is marked "Interrupted to send your next message now").

- **Edit**: remove it from the queue and put it back in the box.
- **Remove** it from the queue.

On your own past messages, **Send again** sends the prompt again (queued if the chat is busy) and **Edit** puts it in the box to change and send.

## References with @

Type `@` in the message box to pick from:

- **Project files.** Mention a file by path, for example `@src/app.ts`. Up to four exact paths are included, capped at 6,000 characters each.
- **Other chats.** Chats in the same project are listed first, then other recent chats that have runs. The referenced chat's memory and latest result are given to the planner and the agents. Example: `implement the screens from @Architecture`.

Use the arrow keys and Enter or Tab to pick, Escape to close the list.

## Attachments

Attach files with the paperclip button, by dragging them onto the box, or by pasting. Up to 20 files per message, 25 MB each.

- Text, code and data files, PDF, Word, Excel, PowerPoint, OpenDocument, RTF, notebooks and ZIP archives are read to text and passed to the workflow.
- Images and other media are stored with their metadata.

Each attachment chip shows its size, or "failed" with the reason. Remove one with its X before sending.

## Dictation

If your browser supports speech recognition, a microphone button appears next to the paperclip. Dictation writes as you speak: words appear in the box right away and are replaced by the final text as recognition settles. It keeps listening through pauses until you press the microphone again. Text already in the box stays; the dictated text goes after it. Sending the message stops dictation. Recognition uses your browser's language.

## Skills with /name

Type `/` to see NeuroSploit's commands and your skills. Pick a skill (for example `/brand-voice`) and the planner attaches it to the agents that need it. See [Skills](skills.md).

## Language

Workflows, step instructions, replies and results follow the language you write in.

## Projects

A project folder in the chat sidebar groups chats that share one codebase and one memory.

- **Shared code.** Every run in any of the project's chats commits the files it added, changed or deleted to the project. A new chat starts from that code, so a request becomes a patch of the existing project.
- **Memory.** After each run, a short note records what was decided and delivered. When notes pile up they are folded into a project brief, checked against the actual code. The planner and every agent read the brief, pinned notes and the newest notes. You can pin, archive, edit or add notes, or consolidate on demand.
- **Guidelines.** Optional instructions that apply to every chat in the project.
- **Linked folder.** To continue a project you already have, set **Folder** when you create the project (or later in its settings) and pick the folder with **Choose…** or type its path. NeuroSploit imports its text files, and from then on:
  - what runs and Code-tab edits change is written back to the folder;
  - edits made in the folder outside NeuroSploit (your editor, `git pull`) are picked up before the next run, or at once with **Sync now** on the Project page;
  - the Terminal and the Preview's dev servers run in that folder.

  Dependencies and build output (`node_modules`, `dist`, `.venv`…), entries in `.gitignore`, binary files, files over 400 KB and secrets (`.env`, keys) are not imported. NeuroSploit never writes outside the folder. Linking works only in a browser on the computer NeuroSploit runs on, for an account allowed to run programs on the host. Clearing the field unlinks the folder; the files stay in the project and on disk.
- **Git.** Each project is a git repository: every run, edit and revert becomes a commit. You can push to GitHub or any HTTPS remote, on demand or after every change, or import an existing repository. On GitHub you can also [open, review and merge pull requests](pull-requests.md).
- **The Project page** shows the chats, the memory, the shared code, a timeline of every change with a side-by-side diff, and **Download .zip**. In the timeline you can revert a change or a single file, or select an older entry and use **Compare with current** to preview a full restore.
