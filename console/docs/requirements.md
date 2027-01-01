# Requirements in a file

Write what you need in a Markdown file, and every item becomes part of the [delivery contract](quality.md#the-delivery-contract): it is given to a step, checked at the end by an independent agent, and shown as delivered, not delivered or could not be checked. Keep the file in your repository, next to the code, as `REQUIREMENTS.md`.

The file is read by NeuroSploit itself, not by a model, so no item is lost, merged or reworded. A model only decides which step does each one.

## The format

```md
# Invoice importer

Anything outside the list is context for the agents.

## Requirements

- [ ] R1: Reads PDF invoices in Portuguese and English
  - The total equals the sum of the lines
  - A broken PDF gives a clear message and does not stop the others
- [ ] R2: Exports the result
  - file: exports/*.csv
  - kind: data
- [ ] R3: Dark theme (optional)
```

- **A requirement** is a top-level list item under a heading called **Requirements**, **Acceptance criteria** or **Deliverables**. Subheadings inside it are fine. Without such a heading, every checkbox in the file is a requirement.
- **Its checks** are the items nested below it. Write them so that someone else could test them.
- **`file:`** says where the result is (a path, or a pattern with `*`). **`kind:`** says [how it is proved](quality.md#the-delivery-contract): `file`, `code`, `research`, `data`, `document`, `action` or `other`. Both are optional.
- **`(optional)`** at the end means a run without it still completes.
- **The number** (`R1`, `FR-2`, `REQ-10`, `NFR3`) is kept in the results. Items without one get the next free number.
- A ticked box is still a requirement: it must keep working.

The items can be in any language. The limits are 200 requirements, 40 checks in each, 500 characters for a requirement and 600 for a check. A file that goes over them is refused with the line to fix; nothing is cut in silence.

## Using it

- **Chat:** attach the file and say what to do with it. It is recognised when "requirements" is in its name and it ends in `.md`. In a chat that already has project files, write `@REQUIREMENTS.md`.
- **Command line:** `wf create --requirements REQUIREMENTS.md`
- **API:** send its text as `requirements` to [`POST /workflows`](api.md), alone or with a `prompt`.
- **Claude Code and Codex:** ask them to create a workflow from your `REQUIREMENTS.md`; the [create_workflow tool](mcp-server.md) takes it.

## Changing it later

Send the new version of the file in the same chat: its items replace the earlier ones. A change asked for in the chat cannot remove or weaken a requirement. To do that by hand, use **Edit** next to **You will get**.

The check reads the files, sources and numbers. For software, reading is not the same as running: see [how code is proved](quality.md#the-delivery-contract).

A long list costs more to check: items are verified in groups of 12.
