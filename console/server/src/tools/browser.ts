import { IMAGE } from './tool-images.ts';
import type { ToolImpl } from './index.ts';
import { browserConnected, sendBrowserCommand } from '../browser-bridge.ts';
import fs from 'node:fs';
import path from 'node:path';
import { get } from '../db.ts';
import { mimeOf } from '../engine/artifacts.ts';

const MAX_ATTACH = 20_000_000;

/** A file of the run (written as code or saved on disk), by the name it has there. Never any other file of this machine. */
async function runFile(runId: string | undefined, userId: string | undefined, name: string) {
  if (!runId || !userId) throw new Error('Files can only be attached from a run');
  const { runOutputs } = await import('../engine/verify-contract.ts');
  const files = runOutputs(runId, userId);
  const hits = files.filter((f) => f.name === name);
  const found = hits.length ? hits : files.filter((f) => path.basename(f.name) === path.basename(name));
  if (found.length !== 1) throw new Error(found.length ? `Several files are called "${name}": ${found.slice(0, 8).map((f) => f.name).join(', ')}` : `This run has no file "${name}". It has: ${files.slice(0, 30).map((f) => f.name).join(', ') || 'none yet'}`);
  const [f] = found;
  if (f.size > MAX_ATTACH) throw new Error(`"${f.name}" is too large to attach (20 MB at most)`);
  return { name: path.basename(f.name), mime: mimeOf(f.name) || 'application/octet-stream', data: (f.content !== undefined ? Buffer.from(f.content) : fs.readFileSync(f.file!)).toString('base64') };
}

export function browserToolImpl(): ToolImpl | null {
  return {
    label: 'Browser control',
    category: 'web',
    def: {
      name: 'browser_control',
      description:
        'Control a browser tab via the NeuroSploit Browser Control extension. ' +
        'Open a page with navigate and read it with get_page_text. To act, list what can be used with elements (each has a ref, a role and its name), then click, type, form_input, press or scroll with that ref; target (the text a button or field shows) works too, and selector for anything else. Pages change: after an action, list the elements again. An element you name may take up to 4 seconds to appear: that is waited for. Embedded frames are included (their refs look like f12.e3). fill_form fills several fields in one call: prefer it to typing one by one. attach_file puts a file of this run in a file field. extract returns tables, or repeated items, as data. If a click opens a new tab, it becomes the current tab. If the page asks for confirmation, the answer is no and you are told the question; repeat the action with accept_dialog to say yes. wait_for waits for text or a selector to appear. form_input replaces a field, picks an option of a select by its text, and sets a checkbox (true/false). ' +
        "This run works in its own background tabs, kept in a tab group named after the workflow: without tabId, commands use the run's current tab (navigate opens one if there is none), never the tab the person is using. " +
        'tabs_create opens another background tab in the group. tabs_list shows the run\'s tabs (all: true for every open tab). ' +
        "To work on a page the person already has open (e.g. a site they are signed in to), find it with tabs_find (text: part of its title or address) and call use_tab with its tabId: it becomes this run's tab and stays where it is (never close it). navigate to a page that is already open in a tab uses that tab instead of opening another. " +
        'screenshot shows you the page as a picture. When something has no name to click (maps, canvas, images, custom widgets) or a click by name did nothing, use the real mouse: click, hover or drag with x and y, in pixels of the last screenshot, then take another one to see the result. ' +
        'When the task gives a link, open it with navigate and read it before acting. ' +
        'If a site shows a CAPTCHA or "are you human" check, do not try to solve it: say so and ask the person to do it in that tab.',
      parameters: {
        type: 'object',
        properties: {
          command: {
            type: 'string',
            enum: ['navigate', 'screenshot', 'elements', 'get_page_text', 'read_page', 'click', 'hover', 'drag', 'type', 'form_input', 'fill_form', 'attach_file', 'extract', 'press', 'scroll', 'wait_for', 'find', 'tabs_list', 'tabs_find', 'use_tab', 'tabs_create', 'tabs_close', 'execute_js', 'read_console'],
            description: 'The browser command to execute',
          },
          tabId: { type: 'number', description: "Target tab id (optional; defaults to this run's current tab)" },
          all: { type: 'boolean', description: 'For tabs_list: list every open tab, not just this run\'s tabs' },
          url: { type: 'string', description: 'URL for navigate/tabs_create' },
          ref: { type: 'string', description: 'Element ref from elements or find, e.g. "e12"' },
          target: { type: 'string', description: 'The text a button, link or field shows, e.g. "Sign in"' },
          x: { type: 'number', description: 'Horizontal position in the last screenshot, for click, hover and drag' },
          y: { type: 'number', description: 'Vertical position in the last screenshot' },
          to_x: { type: 'number', description: 'Where drag ends' },
          to_y: { type: 'number', description: 'Where drag ends' },
          button: { type: 'string', enum: ['left', 'right', 'middle'], description: 'Mouse button for click (default left)' },
          count: { type: 'number', description: '2 for a double click, 3 for a triple click' },
          selector: { type: 'string', description: 'CSS selector, when ref and target do not fit' },
          key: { type: 'string', description: 'Key for press: Enter (default), Escape, Tab, ArrowDown…' },
          to: { type: 'string', enum: ['top', 'bottom', 'element'], description: 'Where to scroll' },
          by: { type: 'number', description: 'Pixels to scroll (default: one screen)' },
          seconds: { type: 'number', description: 'How long wait_for waits, at most 20' },
          reload: { type: 'boolean', description: 'For navigate: load the page again if it is already open' },
          text: { type: 'string', description: 'Text for type, search text for find, words to filter elements by, text wait_for waits for, or part of a title/address for tabs_find' },
          value: { type: 'string', description: 'Value for form_input (replaces field content)' },
          fields: { type: 'array', items: { type: 'object' }, description: 'For fill_form: [{ "target": "Email", "value": "ana@example.com" }], with ref or selector instead of target if needed' },
          file: { type: 'string', description: 'For attach_file: the name of a file of this run' },
          rows: { type: 'string', description: 'For extract: CSS selector of the element that repeats. Without it, the tables of the page are returned' },
          columns: { type: 'object', description: 'For extract with rows: name → CSS selector inside each row, with @attribute for an attribute, e.g. { "price": ".price", "link": "a@href" }' },
          limit: { type: 'number', description: 'For extract: how many items at most (default 200, up to 1000)' },
          accept_dialog: { type: 'string', description: 'For click and press: the exact question the page asked, to answer yes to it' },
          dialog_text: { type: 'string', description: 'What to type when the question asks for text' },
          code: { type: 'string', description: 'JavaScript code for execute_js' },
          pattern: { type: 'string', description: 'Regex pattern for read_console filtering' },
          clear: { type: 'boolean', description: 'Clear console logs after reading (read_console) or clear field before typing (type)' },
          active: { type: 'boolean', description: 'For tabs_create: bring the new tab to the front (default: open it in the background)' },
        },
        required: ['command'],
      },
    },
    async run(args, _signal, opts) {
      if (browserConnected() && opts?.userId && !browserConnected(opts.userId)) {
        throw new Error('The connected browser extension belongs to another NeuroSploit account. Connect your own with your pairing key (Settings → Browser Extension).');
      }
      if (!browserConnected()) {
        throw new Error(
          'Browser extension is not connected. Install the NeuroSploit Browser Control extension, ' +
          'open the popup, and connect to this server at ws://127.0.0.1:8787/ws/browser with your pairing key (Settings → Browser Extension)'
        );
      }
      const { command, ...rest } = args;
      const cleanArgs: Record<string, any> = {};
      for (const [k, v] of Object.entries(rest)) {
        if (v !== undefined && v !== null && v !== '') cleanArgs[k] = v;
      }
      if (command === 'attach_file') Object.assign(cleanArgs, await runFile(opts?.runId, opts?.userId, String(args.file || '')));
      if (command === 'extract' && args.columns) cleanArgs.fields = args.columns;
      const timeout = ({ screenshot: 20000, navigate: 40000, wait_for: 30000, tabs_create: 40000, fill_form: 90000, attach_file: 60000 } as Record<string, number>)[command] || 45000;
      const runId = opts?.runId;
      const title = runId ? String(get('SELECT workflow_name FROM runs WHERE id=?', runId)?.workflow_name || 'NeuroSploit') : 'NeuroSploit';
      const out: any = await sendBrowserCommand(command, cleanArgs, timeout, runId ? { id: runId, title } : undefined);
      const pic = typeof out?.dataUrl === 'string' ? out.dataUrl.match(/^data:(image\/(?:png|jpeg|webp));base64,([A-Za-z0-9+/=]+)$/) : null;
      if (!pic) return out;
      const { dataUrl: _picture, ...about } = out;
      return { ...about, [IMAGE]: { mime: pic[1], data: pic[2] } };
    },
  };
}
