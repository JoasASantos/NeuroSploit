# Command line and TypeScript client

Both use the [API](api.md) with an [API key](api.md#api-keys). They live in the `sdk` folder of the repository, have no dependencies and need Node.js 20 or newer. They are not published on npm yet, so build them once:

```bash
npm run build:sdk
npm link ./sdk        # optional: makes the "wf" command available everywhere
```

Without `npm link`, use `node sdk/dist/cli.js` instead of `wf`.

## Command line

```bash
export WORKFLOWS_KEY='ak_…'
export WORKFLOWS_URL='http://127.0.0.1:8787'   # this is the default

wf create "Read the text I send and write a one-page summary"
wf run wf_… "The text"
```

| Command | What it does |
|---|---|
| `wf list` | Workflows. |
| `wf create "<request>"`, `wf create --file <file>` | Creates one from a request, or from a [workflow file](workflow-format.md). |
| `wf create --requirements <file.md>` | Creates one from a [requirements file](requirements.md): every item is checked. A request can be added after it. |
| `wf run <workflow> [input]` | Runs it and waits. `-` reads the input from stdin. |
| `wf runs [workflow]` | Latest runs. |
| `wf show <run>`, `wf follow <run>` | How a run is; wait for it. |
| `wf stop <run>`, `wf resume <run>` | Stop it; continue it keeping finished steps. |
| `wf files <run>`, `wf download <run> [folder]` | Lists or downloads its files. Files that already exist are kept. |

The result goes to stdout. Progress and the list of deliverables go to stderr, so `wf run … > result.md` saves only the result. `--json` prints JSON instead.

### In scripts and CI

| Exit code | Meaning |
|---|---|
| 0 | Completed, and no required deliverable failed its check. |
| 1 | The run failed or was stopped, or a required deliverable failed. |
| 2 | Wrong use, or the server could not be reached. |
| 3 | Waiting for your approval in the app. |

With `--strict`, a required deliverable that could not be verified also gives 1, and so does a workflow that defines no deliverables, since nothing was checked.

Use `--once` with something that names the job, such as the commit. If the script runs again, it gets the same run instead of paying for a second one:

```bash
wf run wf_… "$(git log -1 --format=%B)" --once "release-$(git rev-parse HEAD)" --strict > notes.md
```

## TypeScript client

```ts
import { Client, isProved } from 'workflows-client';

const workflows = new Client({ url: 'http://127.0.0.1:8787', key: process.env.WORKFLOWS_KEY! });

const w = await workflows.createWorkflow({ prompt: 'Read the text I send and write a one-page summary' });
const run = await workflows.run(w.id, { input: 'The text', onStep: (s) => console.log(s.name, s.status) });

if (run.status === 'waiting') console.log('Needs approval:', run.waiting_for[0].question);
else if (isProved(run)) console.log(run.output);
else console.log(run.status, run.error, run.deliverables.filter((d) => d.status !== 'passed'));
```

To use it in another project before it is on npm, install the folder: `npm install /path/to/neurosploit/sdk`.

| Method | What it does |
|---|---|
| `createWorkflow`, `listWorkflows`, `getWorkflow`, `getDefinition` | Create and read workflows. |
| `run(workflowId, options)` | Starts and follows until it is over or waits for you. |
| `startRun`, `followRun`, `getRun`, `listRuns` | The same in separate steps, for example to start in one request and read in another. |
| `stopRun`, `resumeRun` | Stop; continue keeping finished steps. |
| `listFiles`, `downloadFile` | What the run produced. |

- **Dropped connections** are retried. Starting a run sends an `Idempotency-Key`, so a retry never starts it twice. To be safe across restarts of your app too, pass your own `idempotencyKey`.
- **Errors** are an `ApiError` with the `code` and `status` listed in the [API page](api.md#errors); `unreachable` means no connection.
- **`signal`** stops waiting. It does not stop the run; use `stopRun` for that.
- **Keep the key on your server.** Do not use the client in a web page: anyone could read the key.

`sdk/example/server.mjs` is a complete small app: a page where someone sends a text and sees the answer with its proof.
