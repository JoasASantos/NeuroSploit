# Troubleshooting

Common problems, the messages NeuroSploit shows for them, and how to fix them.

## Installing and signing in

### I lost the admin password

The first start prints the admin email and a random password once, under "NeuroSploit admin account created". Reset it:

```bash
npm run reset-password -w server -- admin@neurosploit.local
```

With Docker:

```bash
docker compose exec neurosploit node server/src/admin.ts reset-password admin@neurosploit.local
```

### Node.js is too old

NeuroSploit needs Node.js 22.18 or newer. Run the setup script (`./setup.sh` or `setup.bat`), which installs a current Node if yours is older, or use `--force-node` / `-ForceNode` to install the latest anyway.

### "Sign-ups are disabled"

New accounts are closed once the first one exists. Ask the instance owner to turn on **Settings → Profile & Password → New accounts → Allow sign-ups**. If the switch says `NEUROSPLOIT_DISABLE_SIGNUP` overrides it, unset that variable on the server.

## Updates

### "NeuroSploit did not answer (it may be restarting). Try again in a moment."

The page received an HTML page instead of an API answer, which happens while the server restarts (for example during an update) or when the development proxy answers instead of the API. Wait a moment and try again.

### "Unexpected token '<'" during an update

This raw error means the page received HTML instead of an API answer, typically because the server restarted in the middle of an update. Older versions showed it as is; current versions run the update in a separate process, follow it through the restart, and show "NeuroSploit did not answer (it may be restarting)" instead. If you see it:

1. Reload the page.
2. Check `data/update-status.json` for the last step and any error.
3. If the update did not finish, update by hand (see [Updating by hand](updates.md#updating-by-hand)). After that, Update Now works normally.

### "There are local changes in NeuroSploit's files, so the update was not applied"

Update Now never overwrites your changes. Commit or stash them (`git stash`), then try again. The message lists the changed files.

### "This copy of NeuroSploit is not a git checkout, so it cannot update itself."

NeuroSploit was installed from a release archive. Download the new release, or run the setup script again.

### "Only an account that may run programs on this machine can update NeuroSploit."

Sign in as the instance owner, or ask the owner to allow your account in **Settings → Code Execution → Host access**.

### "The update is taking too long. Check data/update-status.json."

The window stopped following the update. Open `data/update-status.json` to see which step it is on, and the server log (`data/server.log` in production) for details.

## Browser extension

| Symptom | Fix |
|---|---|
| Badge **KEY** | The pairing key is missing, wrong, or was replaced. Copy it from **Settings → Browser Extension → Pairing key**, paste it in the extension's popup and click **Connect**; or install the folder or .zip again (they contain the key). |
| Badge **OFF** | Not connected. Check that NeuroSploit is running and that the popup's **Server URL** points to it (for example `ws://127.0.0.1:8787/ws/browser`). |
| Settings says "Extension not connected" | Click **Refresh**. Then check the badge as above. |
| The connected version is older than the one NeuroSploit ships | Versions before 0.3.0 cannot update themselves. Use **Install into a folder**, then **Load unpacked** once. |
| "Use Chrome or Edge to choose a folder, or download the .zip below." | Your browser has no folder picker and you are not on the NeuroSploit machine. Use Chrome or Edge, or the .zip. |
| "Writing a folder on this machine is for accounts with host access, from this machine." | Use **Choose a folder…** instead, or install from the NeuroSploit machine with an account that has host access. |

See [Browser extension](browser-extension.md).

## Remote access

| Message | Fix |
|---|---|
| "ngrok needs your authtoken (dashboard.ngrok.com → Your Authtoken)." | Paste your ngrok authtoken in the ngrok setup and start the tunnel again. |
| "*tool* is not installed. Install: …" | Install the tunnel tool with the command shown (for example `brew install ngrok`). |
| "You are connected remotely: you can stop the tunnel here, but start one from the machine NeuroSploit runs on." | Starting a tunnel is only possible from the NeuroSploit machine. |
| "Remote access is for accounts allowed to run programs on this machine" | Ask the owner for host access. |
| Approval links do not open on your phone | Set **Link address in notifications** to an address reachable from outside, or start a tunnel. Telegram buttons work without one. |

## Docker and checks

| Message | Fix |
|---|---|
| **Settings → Code Execution**: "Not available — start Docker (Docker Desktop on macOS) to let agents run code." | Start Docker. Until then, agents in project mode do not get `run_command`. |
| "Docker is not running, so checks could not run. Start Docker to validate projects." | Start Docker, then run the checks again (**Run checks** in the Code tab). |
| "Project checks did not run" | The run had **Checks** on but the check step did not finish. Look at the Logs tab, fix the cause, and resume. |

Without Docker, nothing runs on the host in project mode. To run commands directly on the host instead, see [Full machine access](permissions-and-security.md#project-access-and-full-machine-access).

## Runs

### A step is BLOCKED

The run failed with "Blocked: *reason* — fix this, then press Resume (finished steps are kept)." The agent could not do its step, for example because an input file does not exist or a folder is outside its reach. Do what the reason asks (provide the file, add the folder to the media pipeline settings, give the agent a tool), then click **Resume** or type `/resume`. See [Blocked steps](workflows.md#blocked-steps).

### "The delivery check found the task not done"

The step ended, but something its task asked for is missing, and the automatic fix and repair did not produce it. The message says what. Provide it or change the step's instruction, then **Resume**. If the check is wrong about what the step should deliver, make the instruction say exactly which files or results you expect. See [How a step is checked](runs.md#how-a-step-is-checked).

### "Not delivered: …"

Every step finished, but an item of the [delivery contract](quality.md#the-delivery-contract) is missing or wrong, and its step could not fix it. The **Delivery** tab shows what was looked at. **Resume** does that step again. If the item is not something you need, edit the contract: remove it, make it optional, or correct what makes it right.

### A run stopped to ask about an action

An agent wants to send, pay for or delete something. Answer in the chat, or change what needs asking in **Settings → Actions**. See [Actions outside NeuroSploit](permissions-and-security.md#actions-outside-neurosploit).

### Something a skill asks for was not made

Files such as a publication text or thumbnails come from their own steps. Look at the workflow: if no step makes them, ask in the chat, for example "add a final step that makes the thumbnails and publicacao.md as the skill says". Finished steps are reused. New workflows plan these steps from the skill's full text.

### A script stopped

An agent's [script](tools.md#run_script) that fails returns its error to the agent, which can correct it and try again. "Computed for more than 10 s without waiting for a tool" means an endless loop or too much data at once; "more than 300 tool calls" means the work must be split. To compare a step without scripts, turn them off in **Settings → Code Execution → Scripts**.

### Usage limits

| Message | Meaning |
|---|---|
| "*model* (*provider*) hit a usage limit — switching to *model* (*provider*)" | The step moved to a fallback model and carries on. Nothing to do. |
| "*model* hit a usage limit and no fallback model is set (Settings → Fallback models)" | Add fallback models in **Settings → Models → Fallback Models**. |
| "*N* step(s) ran out of usage — finished work is saved; NeuroSploit resumes this run by itself at *time* (Stop to call it off)." | Every model ran out. Wait, or click **Resume** after adding a fallback, or **Stop** to cancel the automatic resume. |

See [Fallback models and usage limits](workflows.md#fallback-models-and-usage-limits).

### "Stopped: Monthly budget is used up"

A budget you set in **Usage** reached 100%. Raise it there and press **Resume**. See [API keys and budgets](keys-and-budgets.md).

### "Stopped: this run reached its time limit", "used more than its budget of … tokens" or "estimated cost passed its budget"

The run hit its run limit. Raise it in **Settings → Run Limits**, or on the workflow trigger's **Run limits** for long productions (up to 24 h and 200M tokens). Then **Resume**: a manual resume starts the time budget afresh. Tokens and dollars already spent still count, so raise those limits before resuming.

### The estimated cost is missing or shows a "+"

A model in the run has no price; the Tokens tab names it. Add it in **Settings → Run Limits → Prices**. See [Tokens](runs.md#tokens).

### "Port … is already in use" when starting a server

Another program on this machine uses the port. Stop it, or change `port` (and the command) in `.neurosploit/launch.json`. See [Preview and dev servers](runs.md#preview-and-dev-servers).

### "A step was cut off 3 times before it could finish."

Automatic resumes kept interrupting the same step (for example the server kept restarting). Check the run log, then use **Resume** to try again.

### A model is missing from the pickers

Models the account or plan cannot use are hidden. On **Providers**, click **Test models** to check every model again. Make sure subscription CLIs show **CLI installed**, **Signed in with your account** and **Connected to NeuroSploit**.

## Media pipeline and downloads

| Message | Fix |
|---|---|
| "The media pipeline is turned off (Settings → Media pipeline)." | Turn on **Enable run_media_pipeline** in **Settings → Media Pipeline**. |
| "Path … is outside the allowed folders (…)" or "Path must stay inside the media output folders (…)" | The agent used a path outside the configured folders. Add the folder under **More output folders** (to write) or **Read-only folders** (to read), or have the agent use a path inside the output folder. |
| Argument "…" uses "..": paths must stay inside the output or script folders | Use paths without `..`. |
| "No script "…" in …. Available: …" | Put the script directly inside one of the **Script folders**, or import the skill that ships it. |
| "*program* is not installed on the host" | Install it (for example `ffmpeg`, `python3` or `uv`). The settings page shows which programs were found. |
| "This account can't run programs on this machine." | The owner can allow your account in **Settings → Code Execution → Host access**. |
| "yt-dlp is not installed on the NeuroSploit machine (brew install yt-dlp / pipx install yt-dlp)." | Install yt-dlp, or use `kind: "file"` for a direct file link. |
| "The server answered 403 … — the site blocks direct downloads; try opening it with browser_control" | Give the agent `browser_control` and connect the extension. |

### Low disk space

Long renders and video downloads need room. Agents can check with the media pipeline's `disk_free` program, which reports free and total GB of the output folder (or any path). If space is short, free some space or point **Output folder** or **More output folders** at a larger disk.

## Getting help from NeuroSploit itself

Type `/btw` in the chat for a quick status: running and recent runs, server uptime and memory, and whether the browser extension is connected. In **Ask** mode you can ask about a workflow's last run without starting a new one.
