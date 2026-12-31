# Reliable results

NeuroSploit checks that work was really delivered, learns from your corrections, and can pick the right model for each step. This page covers the delivery contract, learned rules, automatic model choice, estimates, and changing just one part of a result.

It works the same for any kind of work: code, research, documents, data, media, security or operations. Small requests stay light: a quick question or a short text gets an answer or a single agent, with no contract to check.

## The delivery contract

When the planner designs a workflow that matters, it also writes down what you will have in hand at the end: the **delivery contract**. It appears under **You will get** on the plan in the chat. Each item says what it is, how it is checked, which step makes it, and what makes it right.

| Kind | How it is proved |
|---|---|
| **Code** | It builds and its tests pass, in the toolchain of its [stack](runs.md#languages-and-stacks). What has a screen is [tried in a browser](#trying-the-app-in-a-browser). Code that was read but never built or run is **Not verified**, however right it looks. A page or text that needs no build is inspected instead. |
| **Research** | Every important claim has a source, and the source page says it. |
| **Data** | Totals and counts are computed again from the source data and compared. |
| **Document** | It covers every point asked for, in the format, length and language asked for. |
| **Action** | The change is read back from the other system. An agent saying it did it is not proof. |
| **File** | The file exists, was made or updated by this run, opens, and has the length, size or format asked for. |
| **Result** | It answers what was asked, completely. |

For work with many points, write them in a [requirements file](requirements.md): each one becomes an item here.

### Tests before the code

When a workflow must hand over software, its first coding step is preceded by **Acceptance tests**: an agent that writes the tests from the contract while there is no code to look at.

1. The tests go to the `acceptance/` folder and are locked. Other steps can read and run them; what they write over them is ignored.
2. They are run at once. Without the code they must fail. Tests that pass are sent back once, and if they still pass they do not count as proof.
3. They are run again at the end, item by item. An item whose test fails is **Failed**, whatever the verifying agent thinks; the step that owes it gets its chance to fix the code, and the tests are run again.

They run in a container, so Docker must be running. In a chat with [full access](permissions-and-security.md) and no Docker they run on your machine. Otherwise the tests are still written, but not run, and the check says so.

If a test is wrong, correct it in the **Code** tab (your own edits are never overridden) and press **Resume**. To work without this step, delete it from the workflow, or turn off **Settings → Quality → Write tests before the code**. A page delivered as a single HTML file has no tests step.

### Trying the app in a browser

When a run builds a site or an app, NeuroSploit opens it in a real browser before judging it:

1. **It starts the app.** Pages are served as they are. An app with servers (a frontend, an API) runs in containers, found the same way as in [Preview](runs.md#preview-and-dev-servers); `.neurosploit/launch.json` decides when there is one.
2. **It looks.** The first page is opened at desktop (1280×800) and phone (390×844) size. Errors, missing files, an empty page and content that does not fit are noted.
3. **It uses it.** The verifying agent clicks, types and fills in forms to try what each item promises, and takes screenshots.

The **Delivery** tab shows the screenshots and any errors, and items tried this way say **Proved by using it in a real browser**. The screenshots are evidence, so they are not listed among the run's files.

It needs Chrome, Edge, Brave or Chromium on the NeuroSploit machine (`NEUROSPLOIT_CHROME` sets the path; `off` turns it off). Apps with servers also need Docker, or [full access](permissions-and-security.md) in the chat. The Docker image of NeuroSploit has no browser. When the app cannot be opened, the tab says why and nothing is claimed about it.

The browser is not yours: it starts with an empty profile and reaches only the app and public addresses, not NeuroSploit, other programs on the machine or your network. The page cannot send data to other sites. An app's own server is not limited this way: in a container it has network access, as in the tests.

To turn this off, use **Settings → Quality → Try apps in a real browser**.

### Editing it

Click **Edit** next to **You will get**, or select the trigger in the editor (**Delivery contract**). You can add items, say what makes each one right (one check per line), point to a file or a pattern such as `reports/*.pdf`, and mark items **Optional**. Changes apply to the next runs, and to the check of a run still going. Use **Plan** mode to review the contract before anything runs. You can also ask in the chat: "also deliver a one-page summary".

### The check at the end

When every step has finished, an independent agent checks each item. It has only reading tools: the files the run made, the source files they were made from, web pages, and [programs](tools.md#run_script) to recompute numbers. It treats what the other agents say as claims, not proof. The **Delivery** tab shows the verdicts with the evidence:

| Verdict | Meaning |
|---|---|
| **Approved** | The check saw it, and it meets every criterion. |
| **Failed** | It is missing, wrong or incomplete; the item says how. |
| **Not verified** | There was no way to check it here (for example code with no toolchain to run it, or no access to a site). It does not fail the run; look at it yourself. |

If something is not delivered, the step that owes it gets one chance to finish it, without the rest of the workflow running again, and it is checked once more. If it is still missing, the run ends as failed with "Not delivered: …", and **Resume** does that step again. Optional items never fail a run.

The check uses your default model and counts towards the run's tokens and cost. Turn it off in **Settings → Quality → Delivery Check**. Each step is also checked on its own as it finishes: see [How a step is checked](runs.md#how-a-step-is-checked).

## Learned rules

Say it once. When you state a lasting preference or correct how work is done ("from now on, always cite sources", "our tables use snake_case"), NeuroSploit turns it into a rule, and the planner and every agent follow it from then on. The chat shows **From now on: …** with **Undo**. A change for one task ("make it shorter") does not become a rule.

A rule applies **everywhere**, to one **project**, or to one **workflow**. When you change your mind, the new rule replaces the old one.

After a run that needed repairs or failed, NeuroSploit may suggest a rule that would have avoided it ("when no licensed photo is found, generate the image"). Suggestions do nothing until you click **Keep as a rule**.

See, search, edit, add and remove rules in **Settings → Quality → Learned Rules**. Suggestions wait in their own tab, and you can select many rules to keep, widen or remove them at once. An agent reads up to 60 rules or about 6,000 characters: the workflow's first, then the project's, then the newest. Rules over that are marked **Not being read**. Turning learning off keeps the rules but stops using them. Rules are different from [project memory](chat.md#projects), which records what was decided and delivered in a project.

## Automatic model choice

NeuroSploit keeps a **track record** of each model in your own work, by kind of step (code, research, web pages, data, media, reviews, writing): how often it was right the first time, its typical cost and its typical time. The planner uses it when it assigns models.

With **Settings → Quality → Choose models automatically** on, each step runs on the cheapest model that has proved itself at that kind of work:

- A model needs at least 3 results of that kind, most of them right the first time.
- It chooses among your default and fallback models, or the list you set in **Models to choose from**.
- Now and then it tries a cheaper model that has no record yet.
- If the chosen model's result fails the check, the step goes back to the planned model.
- A model you pick by hand, in the editor or by asking in the chat, is never changed.

The run log says which model was chosen and why. The setting is off by default.

## Estimates

When there is enough history, the plan says what a run usually costs and how long it takes, from earlier runs of the same workflow or from similar steps. Costs are estimated at API prices (see [Tokens](runs.md#tokens)). To stop a run that spends too much, set **Dollars per run** in [Run limits](runs.md#run-limits).

## Change just one part

You do not have to run a workflow again to fix a paragraph or a function:

1. Open the result: a file in the **Code** tab, a text file in the **Files** tab (pencil button), or the final output (**Edit** in the **Output** tab).
2. Select the part to change.
3. Say what should be different ("shorter and more formal", "handle an empty list") and press Enter.
4. Compare **Now** and **Proposed**, then **Accept**, **Try again** or **Discard**. After accepting, **Undo** brings the old text back.

Only the selected part changes. It uses your default model and follows your rules. Files are saved where they are; if a file changed on disk since you opened it, NeuroSploit asks you to open it again instead of overwriting it.
