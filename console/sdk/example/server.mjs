/**
 * A small app that uses a workflow: a page with a text box; the server runs the workflow and shows the answer with
 * its proof. The key stays on the server.
 *
 *   WORKFLOWS_KEY=ak_… WORKFLOW=wf_… node sdk/example/server.mjs
 */
import http from 'node:http';
import { Client, isProved } from '../dist/index.js';

const { WORKFLOWS_KEY, WORKFLOWS_URL = 'http://127.0.0.1:8787', WORKFLOW, PORT = '3300' } = process.env;
if (!WORKFLOWS_KEY || !WORKFLOW) throw new Error('Set WORKFLOWS_KEY and WORKFLOW');
const workflows = new Client({ url: WORKFLOWS_URL, key: WORKFLOWS_KEY });
const esc = (s) => String(s).replace(/[&<>"]/g, (c) => `&#${c.charCodeAt(0)};`);

const page = (body) => `<!doctype html><meta charset="utf-8"><meta name="viewport" content="width=device-width"><title>Workflow example</title>
<style>body{font:16px/1.5 system-ui;max-width:40rem;margin:3rem auto;padding:0 1rem}textarea{width:100%;height:8rem;font:inherit}pre{white-space:pre-wrap}</style>${body}`;
const form = '<form method="post"><textarea name="input" aria-label="Your text" required></textarea><p><button>Run</button></p></form>';

http.createServer(async (req, res) => {
  res.setHeader('content-type', 'text/html; charset=utf-8');
  if (req.method !== 'POST') return res.end(page(form));
  try {
    let body = '';
    for await (const c of req) if ((body += c).length > 100_000) throw new Error('Too long');
    const run = await workflows.run(WORKFLOW, { input: new URLSearchParams(body).get('input') ?? '' });
    const proof = run.deliverables.map((d) => `<li>${esc(d.title)}: <b>${esc(d.status)}</b> ${esc(d.missing ?? d.evidence ?? '')}</li>`).join('');
    res.end(page(`<p><b>${run.status === 'waiting' ? 'Waiting for approval in the app' : isProved(run) ? 'Done and verified' : `${esc(run.status)}, not fully verified`}</b></p><pre>${esc(run.output ?? run.error ?? '')}</pre><ul>${proof}</ul><a href="/">Again</a>`));
  } catch (e) {
    console.error(e);
    res.statusCode = 502;
    res.end(page('<p>It did not work. Try again in a moment.</p><a href="/">Back</a>'));
  }
}).listen(Number(PORT), '127.0.0.1', () => console.log(`http://127.0.0.1:${PORT}`));
