#!/usr/bin/env node
/** wf: the workflow API from a terminal or a script. */
import fs from 'node:fs';
import path from 'node:path';
import { Readable } from 'node:stream';
import { pipeline } from 'node:stream/promises';
import { parseArgs } from 'node:util';
import { ApiError, Client, isProved, type Run } from './index.ts';

const HELP = `wf: create and run workflows from a terminal

  wf list                          Workflows
  wf create "<request>"            Create a workflow from a request
  wf create --requirements <file.md> ["request"]
                                   ... from a requirements file: every item is checked
  wf create --file <file>          ... or from a workflow file
  wf run <workflow> [input]        Run it and wait for the result ("-" reads the input from stdin)
  wf runs [workflow]               Latest runs
  wf show <run>                    How a run is, or was
  wf follow <run>                  Wait for a run already started
  wf stop <run>  |  wf resume <run>
  wf files <run>                   Files it produced
  wf download <run> [folder]       Download the files it made or changed

Options
  --json          Print JSON
  --name <name>   Name for "create"
  --once <value>  For "run": the same value never starts a second run
  --no-wait       For "run": print the run id and leave
  --strict        Fail also when something could not be verified

Set WORKFLOWS_KEY to an API key, and WORKFLOWS_URL to the address (default http://127.0.0.1:8787).

Exit codes: 0 done, 1 failed or not delivered, 2 wrong use or no connection, 3 waiting for your approval in the app.`;

class Usage extends Error {}
const MARK = { passed: '✓', failed: '✗', not_verified: '?', pending: '…' } as const;
const note = (s: string) => process.stderr.write(`${s}\n`);

function report(run: Run) {
  if (run.output) console.log(run.output);
  note(`\n${run.workflow_name}: ${run.status}${run.error ? ` (${run.error})` : ''}  ${run.id}`);
  for (const d of run.deliverables) note(`  ${MARK[d.status]} ${d.requirement ? `${d.requirement} ` : ''}${d.title}: ${d.status.replace('_', ' ')}${d.missing || d.evidence ? `. ${d.missing || d.evidence}` : ''}`);
  if (run.status === 'completed' && !run.deliverables.length) note('  ? This workflow defines no deliverables, so nothing was verified.');
  for (const w of run.waiting_for) note(`  Waiting for you: ${w.question}\n  Answer it in the app, then: wf follow ${run.id}`);
}
function exitCode(run: Run, strict: boolean): number {
  if (run.status === 'waiting') return 3;
  if (run.status !== 'completed' || run.deliverables.some((d) => d.required && d.status === 'failed')) return 1;
  return strict && !isProved(run) ? 1 : 0;
}

/** Inside the folder whatever the name says: a name comes from what an agent wrote. */
function inside(folder: string, name: string): string {
  const root = path.resolve(folder);
  const file = path.resolve(root, name.replace(/^[/\\~]+/, ''));
  if (!file.startsWith(root + path.sep)) throw new Error(`Refused to write outside ${root}: ${name}`);
  return file;
}

async function main(argv: string[]): Promise<number> {
  let parsed;
  try {
    parsed = parseArgs({ args: argv, allowPositionals: true, options: { json: { type: 'boolean' }, strict: { type: 'boolean' }, 'no-wait': { type: 'boolean' }, name: { type: 'string' }, file: { type: 'string' }, requirements: { type: 'string' }, once: { type: 'string' }, help: { type: 'boolean', short: 'h' } } });
  } catch (e: any) {
    throw new Usage(e.message);
  }
  const { values: o, positionals: [command, ...args] } = parsed;
  if (o.help || !command || command === 'help') return console.log(HELP), 0;
  const need = (what: string) => args[0] ?? (() => { throw new Usage(`wf ${command} needs ${what}`); })();
  const key = process.env.WORKFLOWS_KEY;
  if (!key) throw new Usage('Set WORKFLOWS_KEY to an API key (Settings → API Keys)');
  const wf = new Client({ url: process.env.WORKFLOWS_URL || 'http://127.0.0.1:8787', key });
  const print = (v: unknown, text: () => void) => (o.json ? console.log(JSON.stringify(v, null, 2)) : text());
  const finish = (run: Run) => (print(run, () => report(run)), exitCode(run, !!o.strict));
  const onStep = (s: { name: string; status: string; error: string | null }) => note(`  ${s.name}: ${s.status}${s.error ? ` (${s.error})` : ''}`);

  switch (command) {
    case 'list': {
      const list = await wf.listWorkflows();
      print(list, () => list.forEach((w) => console.log(`${w.id}  ${w.name}`)));
      return 0;
    }
    case 'create': {
      const w = await wf.createWorkflow({ ...(o.file ? { definition: fs.readFileSync(o.file, 'utf8') } : o.requirements ? { requirements: fs.readFileSync(o.requirements, 'utf8'), ...(args[0] ? { prompt: args[0] } : {}) } : { prompt: need('a request, --requirements or --file') }), ...(o.name ? { name: o.name } : {}) });
      print(w, () => {
        console.log(`${w.id}  ${w.name}`);
        for (const d of w.deliverables) note(`  delivers: ${d}`);
        for (const x of w.warnings) note(`  note: ${x}`);
      });
      return 0;
    }
    case 'run': {
      const id = need('a workflow id');
      const input = args[1] === '-' ? fs.readFileSync(0, 'utf8') : args[1];
      const started = await wf.startRun(id, { ...(input === undefined ? {} : { input }), ...(o.once ? { idempotencyKey: o.once } : {}) });
      if (o['no-wait']) return print(started, () => console.log(started.id)), 0;
      note(`Started ${started.id}`);
      return finish(await wf.followRun(started.id, { onStep }));
    }
    case 'runs': {
      const { data } = await wf.listRuns(args[0] ? { workflow_id: args[0] } : {});
      print(data, () => data.forEach((r) => console.log(`${r.id}  ${r.status.padEnd(9)}  ${r.started_at?.slice(0, 16).replace('T', ' ')}  ${r.workflow_name}`)));
      return 0;
    }
    case 'show': {
      const run = await wf.getRun(need('a run id'));
      print(run, () => report(run));
      return 0;
    }
    case 'follow':
      return finish(await wf.followRun(need('a run id'), { onStep }));
    case 'stop':
    case 'resume': {
      const run = await (command === 'stop' ? wf.stopRun(need('a run id')) : wf.resumeRun(need('a run id')));
      print(run, () => console.log(`${run.id}  ${run.status}`));
      return 0;
    }
    case 'files': {
      const files = await wf.listFiles(need('a run id'));
      print(files, () => files.forEach((f) => console.log(`${String(f.size).padStart(10)}  ${f.name}${f.changed ? '' : '  (not changed)'}`)));
      return 0;
    }
    case 'download': {
      const id = need('a run id');
      const saved: string[] = [];
      for (const f of (await wf.listFiles(id)).filter((x) => x.changed)) {
        const to = inside(args[1] ?? '.', f.name);
        // Never over something already there: it may be the person's.
        if (fs.existsSync(to)) {
          note(`Kept ${to}: it already exists`);
          continue;
        }
        fs.mkdirSync(path.dirname(to), { recursive: true });
        await pipeline(Readable.fromWeb((await wf.downloadFile(id, f.name)).body as any), fs.createWriteStream(to, { flags: 'wx' }));
        saved.push(to);
      }
      print(saved, () => saved.forEach((s) => console.log(s)));
      return 0;
    }
    default:
      throw new Usage(`Unknown command "${command}"`);
  }
}

main(process.argv.slice(2)).then(
  (code) => { process.exitCode = code; },
  (e) => {
    note(e instanceof ApiError ? `${e.code}: ${e.message}` : e.message);
    if (e instanceof Usage) note('Run "wf help" to see how to use it.');
    process.exitCode = 2;
  },
);
