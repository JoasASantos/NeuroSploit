# Runs and results

A run is one execution of a workflow; this page covers watching it, finding its results and files, and what survives a stop, a restart or running out of credits.

## Watching a run

While a run is going:

- The canvas animates: active edges glow, each agent streams its tokens, and tool calls appear with their arguments and results.
- A progress strip at the top of the canvas shows the status of every step.
- The run card in the chat shows the status, the run id, the elapsed time, a progress bar (`done/total steps`) and the token count. If a step waits for approval, the card shows the approval prompt.
- Click any step for its details: task, full response, each worker's output, every tool call, model, time and tokens.

Runs stream to the browser live, so you can close the tab and come back: the run continues on the server.

## How a step is checked

A step is done when its work exists, not when the model stops talking. After each agent step, NeuroSploit checks it:

1. **Its own report.** An answer that starts with `BLOCKED:` stops the run with that reason. See [Blocked steps](workflows.md#blocked-steps).
2. **Its last command.** A media program that ended with an error, and was not run again successfully, counts as a failure.
3. **The delivery check.** Your default model compares the task with the step's answer, the files it handed back and its commands. If something the task asked for is missing, the step is not done. An unclear check never blocks a step.

When a check fails, NeuroSploit tries to fix the step before stopping:

1. **Auto-fix**: the agent gets one more go, told what is missing. For a tool step, the default model corrects its settings.
2. **Auto-repair**: another agent, with the step's tools, looks for the cause, fixes it and has the result checked again. Its work appears in the step as **Auto-repair**.
3. If that does not solve it, the run stops there, so later steps do not build on missing work. **Resume** continues once the cause is fixed; finished steps are kept.

Steps set to **continue on error** do not stop the run. The Logs tab records every check and repair. When all steps are done, the workflow's [delivery contract](quality.md#the-delivery-contract) is checked as a whole.

## The run panel

| Tab | Contents |
|---|---|
| **Output** | The final result of the run. If the run failed: which steps failed and why, and the last result before it stopped. |
| **Delivery** | What was asked next to what was delivered, item by item: **Approved**, **Failed** or **Not verified**, with the evidence and how it was proved. See [Reliable results](quality.md). |
| **Preview** | HTML output rendered as it streams (desktop, tablet and mobile sizes, source view, open in a new tab), any HTML file the run saved, or your app running on its dev servers. See [Preview and dev servers](#preview-and-dev-servers). |
| **Files** | Every file the run saved on disk: renders, audio, images, scripts, reports. |
| **Code** | Files the agents wrote as code, in an editor. See [Code tab and checks](#code-tab-and-checks). |
| **Steps** | Each step with its status, output and tool calls. The calls an agent's [script](tools.md#run_script) made are folded inside it. |
| **Logs** | The run log: start and end, approvals, retries, fallbacks, resumes and errors. |
| **Tokens** | Token usage. See [Tokens](#tokens). |
| **Terminal** | A shell on the NeuroSploit machine, in the run's folder. See [Terminal](#terminal). |

## Preview and dev servers

The **Preview** tab shows one of these, picked with the selector at the top left:

- **Step output**: the page an agent wrote, live while it writes.
- **An HTML file of the run**: diagrams, cards or pages saved in the run's folders, rendered with the CSS, images and scripts beside them. **Fit 1920×1080** scales the page like a video frame; **Page** lays it out at the panel's width. HTML files also have **Preview / Source** in the Files and Code tabs.
- **A URL**: type an address (for example `localhost:5173`) in the bar and press Enter.

**Servers** lists the apps of the run's folder (a frontend, a backend…) with a ▶ button to start each one and ■ to stop it. When a server answers on its port, the preview opens it. The log icon shows its output. Servers keep running until you stop them or NeuroSploit stops.

The list comes from `.neurosploit/launch.json` in the run's folder (Claude Code's `.claude/launch.json` works too):

```json
{
  "servers": [
    { "name": "frontend", "command": "npm run dev", "cwd": "frontend", "port": 5174 },
    { "name": "backend", "command": "uvicorn main:app --reload --port 8710", "cwd": "backend", "port": 8710 }
  ]
}
```

| Field | Meaning |
|---|---|
| `name` | Label in the list. |
| `command` | Shell command that starts the server. |
| `cwd` | Folder to run it in, relative to the run's folder. It must stay inside that folder. |
| `port` | Port the server listens on. NeuroSploit waits for it to answer and passes it as `PORT`. |
| `url` | Page to open, if it is not `http://localhost:<port>`. |
| `env` | Extra environment variables. |

Without a file, NeuroSploit detects servers: `dev`, `start` or `serve` scripts in `package.json` (at the root and in `frontend`, `backend`, `web`, `client`, `server`, `api`, `app`), Django (`manage.py`), FastAPI and Flask (`main.py` or `app.py`), and a static `index.html`. **Edit this list** writes what it detected to `.neurosploit/launch.json` so you can change it.

Starting servers runs programs on this machine, so it works only in a browser on the computer NeuroSploit runs on, for an account allowed to run programs on the host (Settings → Code Execution).

## View result

When the output step finishes it shows **View result** (or **Open preview** for a web preview). It opens the step's details with the finished files shown by type:

- The main file is picked from what the step's answer names; failing that, a video first, then an image, then audio, then other files, larger and newer first.
- Video and audio get a player, images a preview, other files a link.
- The other files the answer named are listed below it, and every file of the run is one click away.
- Each file has **Copy path**, **Show in folder** and **Download**.

## Files tab

The Files tab lists everything the run produced on disk, grouped by folder, with the total count and size. While the run is going, new files appear as they are made.

- A follow-up run also lists the files of the runs it continues, because it reuses their finished steps.
- The run's folder path is shown at the top. Click it to copy the path.
- **Open** opens that folder in Finder, Explorer or the Linux file manager.
- **Filter** narrows the list by name.
- Each file has **Copy path** and **Download**.

Opening folders works only in a browser on the computer NeuroSploit runs on, for an account allowed to run programs on the host. Through a tunnel it is refused with "Opening folders works only on the computer NeuroSploit runs on".

## Code tab and checks

Every file an agent writes as a fenced code block with a path (for example `ts src/app.ts`) appears in a VS Code-style explorer with an editor (tabs, minimap, ⌘S to save). Your edits are saved per run, can be reverted, and the preview renders your edited version. In project chats, your edits carry over into the next patch.

- Patch runs mark added files (**A**) and changed files (**C**), can filter to just the changes, and show a side-by-side diff against the previous version.
- Video, audio and images from the media pipeline or MCP tools are listed under **Media**, with a player or image preview. They are never added to the project's files or git.
- **Run checks** runs the project's checks on saved files. If a check fails, **Fix errors** starts a separate run using the default model. **Review snapshot** shows the diff. In a linked project, **Apply file** publishes one reviewed file if the original has not changed.

**Checks** (the switch under the chat box) build and test the project in a temporary Docker container with network access, using the toolchain of its stack. A failing check can trigger up to two AI repair attempts. Missing Docker, unsupported projects and unresolved failures block automatic publication to the shared project. Checks do not roll back external effects of workflow tools.

### Languages and stacks

NeuroSploit detects each project's stack from its manifests, at the root and in its first-level folders (so `frontend/` with React and `backend/` with Rust are two stacks, built separately). The same detection drives the checks, the container agents run commands in (`run_command`), the instructions agents get, the Preview's dev servers, and the stack shown in the Code tab and on the Project page.

| Stack | Detected from | Checks | Container |
|---|---|---|---|
| Node / TypeScript (React, Next.js, Vue, Svelte, Angular, Express, NestJS…) | `package.json` | install (npm, pnpm, yarn), then `typecheck`, `lint`, `test`, `build` scripts, or `tsc --noEmit` | `node:22` |
| Bun · Deno | `bun.lock` · `deno.json` | `bun install` + scripts · `deno lint`, `deno check`, `deno test` | `oven/bun` · `denoland/deno` |
| Python (Django, FastAPI, Flask) | `pyproject.toml`, `requirements.txt`, `.py` files | compile all, `pytest` when there are tests | `python:3.13` |
| Go | `go.mod` | `go vet`, `go build`, `go test` | `golang:1.24` |
| Rust | `Cargo.toml` | `cargo build --all-targets`, `cargo test` | `rust` |
| C / C++ | `CMakeLists.txt`, `meson.build`, `Makefile`, loose `.c`/`.cpp` | CMake + Ninja build and `ctest`; Meson; `make` and `make test`; or a warnings/syntax pass | `gcc:14` |
| Java / Kotlin | `pom.xml`, `build.gradle(.kts)` | `mvn verify`; `gradle build` (Android projects are not built: no SDK in the container) | Maven / Gradle, JDK 21 |
| C# / F# (.NET, ASP.NET Core) | `*.csproj`, `*.fsproj`, `*.sln` | `dotnet build`, `dotnet test` | .NET 8 SDK |
| PHP (Laravel, Symfony) | `composer.json` | `composer install`, `composer test` or `php -l` | `composer:2` |
| Ruby (Rails) | `Gemfile` | `bundle install`, RSpec / Rails tests or `ruby -c` | `ruby:3.3` |
| Swift | `Package.swift` | `swift build`, `swift test` | `swift:6.0` |
| Dart / Flutter | `pubspec.yaml` | `pub get`, `analyze`, `test` | `dart` / Flutter |
| Elixir (Phoenix) | `mix.exs` | `deps.get`, `compile --warnings-as-errors`, `mix test` | `elixir:1.17` |
| Static site | `index.html` | local assets exist, script syntax | offline |

When you ask for software in a language, the planner names the language, standard, build system and test framework in each coding agent's instructions (for example "C++20 with CMake and GoogleTest"), and agents write the manifest, the conventional layout and tests for that toolchain. In an existing project, agents get its stack and its build, test and run commands, keep its conventions, and register new source files where the build needs them (a CMake target, a `.csproj`, a Cargo module).

## Terminal

The Terminal tab opens a shell on the machine NeuroSploit runs on, in the folder the run works in: the project's repository, else the folder holding the files the run made, else the media output folder, else your home folder. It stays alive while you switch tabs; closing the run panel ends it.

It is available only to a browser on that machine (not through a tunnel) and only for accounts allowed to run programs on the host.

## Tokens

The Tokens tab shows input and output tokens for the run, per step and per worker, and how much of the input came from the provider's prompt cache ("of which cached"). Cached input is billed at a fraction of fresh input.

It also shows the **estimated cost** in US dollars, for the run and per step; the run header shows it next to the tokens. The estimate uses API list prices: Anthropic's and OpenAI's prices are built in (standard tier, December 2026), and you can add prices for other models, or change these, in **Settings → Run Limits → Prices** (USD per million tokens for input, output and cached input; `*` matches any text, as in `gemini-3*`). Your prices are checked before the built-in ones. Runs from before costs were tracked are estimated from their saved tokens. Models with no price are not counted: the run log names them and the cost shows a `+`. Runs through a Claude Code or Codex subscription are estimated the same way — what the work would cost through the API, not your plan's bill.

The **Usage** page totals tokens per session, day and model across all runs.

## Run limits

**Settings → Run Limits** sets guard rails for every run, including scheduled ones:

| Setting | Default |
|---|---|
| **Tokens per run** | 2,000,000 fresh tokens |
| **Minutes per run** | 45 |
| **Runs at once** | 3 |
| **Dollars per run** | No limit. Estimated cost at API prices (see [Tokens](#tokens)). |

A run that goes over is stopped and marked failed, keeping what it finished. Extra runs wait for a free slot instead of failing. The time limit counts running time, not time waiting for an approval. A workflow can override these limits on its trigger. See [Trigger](workflows.md#trigger).

## Persistence and checkpoints

NeuroSploit saves each run's state as it goes, including the tool calls each step completed (its checkpoint).

| Event | What happens |
|---|---|
| **You stop a run** (`/stop` or cancel) | Finished steps are kept. **Resume** continues from where it was. |
| **A step fails** | The run fails; finished steps and the failed step's files are kept for inspection. **Resume** gives the step its earlier answer and files, so it completes what is missing instead of starting over. **Redo from a step** starts that step from scratch. |
| **The server restarts** | Runs that were going resume automatically from their last finished step, and an interrupted step continues from its checkpoint. A clean stop (Ctrl-C, `docker stop`, a reload in development) does not use up resume attempts. |
| **A step is cut off repeatedly** | If automatic resumes cut the same step off more than three times, the run stops with "A step was cut off 3 times before it could finish. Check the run log, then use Resume to try again." |
| **A model runs out of credits or usage** | The step moves to a fallback model. If every model has run out, finished work is saved and the run resumes by itself when the limit resets. See [Fallback models and usage limits](workflows.md#fallback-models-and-usage-limits). |

A run that writes code gives its steps file tools even when the project is new. Building and running that code needs Docker running, or full access (`/permissions full`); without either, the files are delivered and the contract says they were not tested.

Automatic resumes keep the run's time budget; a manual Resume starts it afresh.

## Sound and desktop alerts

NeuroSploit plays a short chime when the run you are viewing asks for approval or ends (a different tone for done and for failed). When the tab is in the background, it also shows a desktop notification.

Alerts are on by default and set per browser in **Settings → Notifications → Sound and desktop alerts in this browser**. **Test** plays the chime. Turning alerts on asks the browser for notification permission.

To be notified away from the screen, see [Notifications](remote-and-notifications.md).

## Agents that work at the same time

Agents side by side in a workflow, and the workers of one agent, share a **board**. Before starting a part of the work that a teammate could also pick up, an agent claims it. If someone else has it, or already finished it, the agent is told so, gets the result, and moves on. Agents also post findings and write to each other there; each one sees them after its next tool call.

- The board belongs to the run: a stop, a restart or a usage limit does not empty it. What a failed agent had claimed becomes free again.
- Two runs of the same project at the same time do not claim the same work either.
- A web page one agent has read in the last ten minutes is not downloaded again for another, even when they do not use the board.

The **Board** tab of the run shows who does what, what was found and how many duplicates were avoided. It only appears when there was something to share: steps that run one after the other do not need it.

The board works on what agents claim. An agent that describes the same task in other words is warned that it looks similar, not stopped: wrongly refusing work would leave a gap in the result.
