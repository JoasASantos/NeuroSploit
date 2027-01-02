# Skills

A skill is a named, reusable set of instructions (and optionally tools) that you can invoke with `/name` in the chat or attach to any agent.

## What a skill contains

Open **Skills** and click **New skill**, or open an existing one:

| Field | Meaning |
|---|---|
| **Title** | A readable name, for example "Brand voice". |
| **Command** | The name you type after `/`, for example `brand-voice`. |
| **Description** | One line shown in the `/` menu. |
| **Category** | Groups skills on the page (for example Content, Security). |
| **Instructions** | Markdown added to the system prompt of the agents that use the skill. |
| **Tools this skill enables** | Tools the agent gets along with the skill. |
| **Color** | The skill's color in the menu and on chips. |

### Adapt this skill

For a skill loaded from a folder, **Adapt this skill** lets you change it without editing its files. Your changes win over the skill's text and survive reloading the `SKILL.md`:

- **Replace text**: pairs of text to swap, such as a channel name.
- **Adjustments**: instructions that take precedence over the skill, for example "Skip the QA step".

## Adding skills

| Action | What it does |
|---|---|
| **New skill** | Write one from scratch. |
| **Upload** | Upload `.md` files, or `.zip` archives containing several skills. You can also drag and drop files onto the page. |
| **From folder** | Import a skill folder (one with a `SKILL.md`) or a folder of skills (each subfolder with its own `SKILL.md`). The skills stay linked to their folders. Only the instance owner can link folders on the NeuroSploit machine. |
| **Add starter skills** | Shown on an empty library. Adds five starter skills: `/brand-voice`, `/seo-audit`, `/pentest-report`, `/code-review` and `/modern-ui`. |

For a folder-linked skill, **Reload** re-reads its `SKILL.md` after you change it on disk.

**Categories.** The library is grouped by category. The arrow next to a category hides or shows its skills (remembered in your browser); clicking the name shows only that category. In the skill editor and in **From folder**, the **Category** field lists your categories as you type; type a new name and pick **Create category "…"** to add one.

Example: import the skills you already use with Claude Code:

```text
From folder → /Users/you/.claude/skills/my-skill
```

## Invoking a skill

Type `/` in the chat box and pick the skill, or type its command anywhere in the message:

```text
/seo-audit https://example.com
```

The planner reads the whole skill (and those the current workflow already uses) before designing the steps, so everything the skill says to deliver gets a step that makes it: not only the main result, but also things like a publication text, thumbnails or a report. It attaches the skill to every agent step it applies to, and says in its reply what it left out. Skills used in a message appear as chips under the box.

The planner also knows your whole library and may attach a skill when it is clearly relevant, without being asked.

## Attaching a skill to an agent

In the editor, select an agent and use **Skills**: the library is grouped by category there, with a filter once you have more than eight skills. Click a skill to attach or detach it; each attached skill's instructions are added to that agent's system prompt.

**A whole category.** **Use all** on a category header attaches the category itself rather than the names in it, and the step shows it as one chip (`Reporting · 4`). It is resolved when the step runs, so a skill you file under that category next month reaches the step without you reopening the workflow. In a workflow file this is written `"skills": ["cat:Reporting"]`.

## Attaching a playbook to an agent

Below **Skills**, **Playbooks** holds NeuroSploit's own library — the reviewed methodologies in `agents_md/`, each with its own rules about what counts as proof. Search across all of them, or open a category and tick what the target justifies. The step is handed each one in full when it runs, and the field says how much of the step's budget (about 60 KB of playbook) is used; past it, each playbook is cut to fit, so a few relevant ones beat many.

Attached playbooks show on the node, so you can see what a step actually follows without opening it. The planner attaches them too, two to six per step.

## Scripts shipped with skills

A skill folder can contain a `scripts/` folder of Python scripts. When the [media pipeline](tools.md#media-pipeline) is on:

- The `scripts/` folder of every skill imported with its folder is added to the media pipeline's script folders, so agents can run those scripts with `run_media_pipeline`.
- For a skill installed for Claude Code, `~/.claude/skills/<name>/scripts` is added too, even if the skill was imported without its folder.
- The folders of imported skills are readable by agents (read-only), so they can consult the skill's references and configuration.

To link a skill created in NeuroSploit to a folder, set **Skill folder on this machine** in the skill editor: its `scripts/` then become runnable through `run_media_pipeline`.

## Skills in Claude Code

Separately from NeuroSploit's library, the Claude Code provider has a switch, **Load my Claude Code settings and skills** (**Providers**, open the Claude Code card). On, Claude Code agents run with `--setting-sources user` and the Skill tool, so skills in `~/.claude/skills` are available to them.
