// The browser extension in a real Chrome, connected to the real bridge, on real pages.
import { DATA } from './helpers.ts';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import { after, before, test } from 'node:test';

const { findChrome, launchChrome } = await import('../src/browser/chrome.ts');
const { attachBrowserBridge, browserConnected, sendBrowserCommand } = await import('../src/browser-bridge.ts');
const { extensionFiles } = await import('../src/extension-install.ts');
const { recordedSteps } = await import('../src/extension-tasks.ts');
const { run: q } = await import('../src/db.ts');

const skip = !findChrome() && 'no Chrome here';
const PAGES: Record<string, string> = {
  '/form': `<!doctype html><title>Form</title><label>Name <input id="n"></label><label>City <select><option>Recife</option><option>Natal</option></select></label>
    <label>News <input type="checkbox" id="c"></label><label>Secret <input type="password"></label><label>CV <input type="file" id="f"></label><p id="got"></p>
    <a href="/other" target="_blank">Terms</a><button id="del">Delete item</button><button id="late">Load</button>
    <script>f.onchange = async () => got.textContent = f.files[0].name + ':' + await f.files[0].text();
    del.onclick = () => got.textContent = confirm('Delete this item?') ? 'deleted' : 'kept';
    late.onclick = () => setTimeout(() => { const b = document.createElement('button'); b.textContent = 'Arrived'; b.onclick = () => got.textContent = 'pressed'; document.body.append(b); }, 1200);</script>`,
  '/other': '<!doctype html><title>Terms</title><p>The terms</p>',
  '/host': '<!doctype html><title>Host</title><p>Outside</p><iframe src="//FRAME/inner" width="400" height="200"></iframe>',
  '/inner': '<!doctype html><label>Card holder <input id="h"></label><button onclick="o.textContent=\'paid by \'+h.value">Confirm</button><p id="o"></p>',
  '/table': '<!doctype html><table><tr><th>Item</th><th>Price</th></tr><tr><td>Pen</td><td>2</td></tr><tr><td>Book</td><td>9</td></tr></table><ul><li class="p"><a href="/a">A</a><b>1</b></li><li class="p"><a href="/b">B</a><b>2</b></li></ul>',
};
let chrome: Awaited<ReturnType<typeof launchChrome>>;
let site = '';
let extension = '';
const srv = http.createServer((req, res) => {
  const page = PAGES[(req.url || '').split('?')[0]];
  res.writeHead(page ? 200 : 404, { 'content-type': 'text/html' }).end(page?.replace('FRAME', `localhost:${(srv.address() as any).port}`));
});
const RUN = { id: 'run_x', title: 'Real' };
const go = (command: string, args: Record<string, unknown> = {}) => sendBrowserCommand(command, args, 20_000, RUN) as Promise<any>;
const text = async () => (await go('get_page_text')).text as string;

let connections = 0;
const seen = () => connections;
srv.on('upgrade', () => connections++);
/** Run something in the extension's own worker (Chrome has other extensions of its own). */
async function inExt(expression: string) {
  const { targetInfos } = await chrome.send('Target.getTargets');
  const worker = targetInfos.find((t: any) => t.type === 'service_worker' && t.url.startsWith(`chrome-extension://${extension}/`));
  const { sessionId } = await chrome.send('Target.attachToTarget', { targetId: worker.targetId, flatten: true });
  const r = await chrome.send('Runtime.evaluate', { expression, awaitPromise: true, returnByValue: true }, sessionId);
  assert.equal(r.exceptionDetails, undefined, r.exceptionDetails?.exception?.description);
  return r.result.value;
}

before(async () => {
  if (skip) return;
  await new Promise<void>((r) => srv.listen(0, '127.0.0.1', r));
  site = `http://127.0.0.1:${(srv.address() as any).port}`;
  attachBrowserBridge(srv);
  q("INSERT INTO users (id,email,name,password_hash,created_at) VALUES ('u_x','x@t','x','x',0)");
  const dir = path.join(DATA, 'extension');
  for (const f of extensionFiles('u_x', `${site.replace('http', 'ws')}/ws/browser`)) {
    fs.mkdirSync(path.dirname(path.join(dir, f.path)), { recursive: true });
    fs.writeFileSync(path.join(dir, f.path), f.data);
  }
  chrome = await launchChrome({ args: ['--enable-unsafe-extension-debugging'] });
  extension = (await chrome.send('Extensions.loadUnpacked', { path: dir })).id;
  for (let i = 0; i < 80 && !browserConnected('u_x'); i++) await new Promise((r) => setTimeout(r, 100));
  assert.ok(browserConnected('u_x'), 'the extension connects by itself');
}, { timeout: 40_000 });
after(async () => {
  await chrome?.close();
  srv.close();
  srv.closeAllConnections();
});

test('a whole form is filled in one call, and what failed is named', { skip }, async () => {
  await go('navigate', { url: `${site}/form` });
  const r = await go('fill_form', { fields: [{ target: 'Name', value: 'Ana' }, { target: 'City', value: 'Natal' }, { target: 'News', value: 'true' }] });
  assert.equal(r.filled, 3);
  const els = (await go('elements')).elements;
  assert.deepEqual(els.slice(0, 3).map((e: any) => e.value ?? e.checked), ['Ana', 'Natal', true]);
  await assert.rejects(go('fill_form', { fields: [{ target: 'Name', value: 'B' }, { target: 'Planet', value: 'x' }] }), /called "Planet"[\s\S]*1 of 2 fields were filled: Name/);
});

test('a file is attached as if the person chose it', { skip }, async () => {
  await go('attach_file', { target: 'CV', name: 'cv.txt', mime: 'text/plain', data: Buffer.from('héllo').toString('base64') });
  assert.match(await text(), /cv\.txt:héllo/);
});

test('something that appears a moment later is waited for', { skip }, async () => {
  await go('click', { target: 'Load' });
  await go('click', { target: 'Arrived' });
  assert.match(await text(), /pressed/);
});

test('a question of the page is answered no and reported; naming it answers yes', { skip }, async () => {
  const no = await go('click', { target: 'Delete item' });
  assert.deepEqual(no.dialogs, [{ type: 'confirm', message: 'Delete this item?', answer: 'no' }]);
  assert.match(await text(), /kept/);
  await go('click', { target: 'Delete item', accept_dialog: 'Delete this other item?' });
  assert.match(await text(), /kept/, 'another question is not answered yes');
  await go('click', { target: 'Delete item', accept_dialog: 'Delete this item?' });
  assert.match(await text(), /deleted/);
});

test('a link that opens a new tab: the run goes on there, and can go back', { skip }, async () => {
  const [first] = await go('tabs_list');
  const r = await go('click', { target: 'Terms' });
  assert.match(r.opened.url, /\/other$/);
  assert.match(await text(), /The terms/);
  await go('use_tab', { tabId: first.id });
  assert.match(await text(), /deleted/);
});

test('forms in a frame of another site can be read and used', { skip }, async () => {
  await go('navigate', { url: `${site}/host` });
  await go('wait_for', { seconds: 5 });
  assert.match(await text(), /Outside[\s\S]*Embedded frame: http:\/\/localhost/);
  const holder = (await go('elements')).elements.find((e: any) => e.name === 'Card holder');
  assert.match(holder.ref, /^f\d+\.e\d+$/);
  await go('type', { ref: holder.ref, text: 'Ana' });
  await go('click', { target: 'Confirm' });
  assert.match(await text(), /paid by Ana/);
  assert.equal((await go('describe', { target: 'Confirm' })).name, 'Confirm', 'the rules see it too');
});

test('tables and repeated items come back as data', { skip }, async () => {
  await go('navigate', { url: `${site}/table` });
  assert.deepEqual((await go('extract')).tables[0].items, [{ Item: 'Pen', Price: '2' }, { Item: 'Book', Price: '9' }]);
  assert.deepEqual((await go('extract', { rows: 'li.p', fields: { name: 'a', link: 'a@href', n: 'b' } })).items, [{ name: 'A', link: `${site}/a`, n: '1' }, { name: 'B', link: `${site}/b`, n: '2' }]);
});

test('a screenshot, and a click at its position with the real mouse', { skip }, async () => {
  await go('navigate', { url: `${site}/form`, reload: true });
  const s = await go('screenshot');
  assert.match(s.dataUrl, /^data:image\/png;base64,/);
  const at = JSON.parse((await go('execute_js', { code: `(() => { const r = del.getBoundingClientRect(); return { x: r.x + 5, y: r.y + 5, w: innerWidth } })()` })).result);
  const r = await go('click', { x: (at.x * s.width) / at.w, y: (at.y * s.width) / at.w });
  assert.equal(r.clicked, 'Delete item');
  assert.deepEqual(r.dialogs.map((d: any) => d.answer), ['no']);
});

test('a task shown by the person is recorded, without what is private', { skip }, async () => {
  // From the extension's own bar, on a tab the person opened, with real input.
  const { targetId } = await chrome.send('Target.createTarget', { url: `${site}/form?mine` });
  const { sessionId: page } = await chrome.send('Target.attachToTarget', { targetId, flatten: true });
  await new Promise((r) => setTimeout(r, 600));
  await inExt(`chrome.tabs.query({}).then((l) => startRecording(l.find((t) => t.url.endsWith('?mine')).id))`);
  const js = (expression: string) => chrome.send('Runtime.evaluate', { expression, returnByValue: true }, page);
  const typeIn = async (selector: string, t: string) => {
    await js(`document.querySelector('${selector}').focus()`);
    await chrome.send('Input.insertText', { text: t }, page);
  };
  await typeIn('#n', 'Ana');
  await typeIn('[type=password]', 'hunter2');
  const { x, y } = (await js(`(() => { const r = document.querySelector('#late').getBoundingClientRect(); return { x: r.x + 5, y: r.y + 5 }; })()`)).result.value;
  for (const type of ['mousePressed', 'mouseReleased']) await chrome.send('Input.dispatchMouseEvent', { type, x, y, button: 'left', clickCount: 1 }, page);
  await new Promise((r) => setTimeout(r, 400));
  const steps = await inExt('stopRecording()');
  const told = recordedSteps(steps);
  assert.match(told, /^1\. Open http.*\/form\?mine/);
  assert.match(told, /Type in "Name" \[textbox\]: "Ana"/);
  assert.match(told, /Type in "Secret" \[textbox\]: private, not recorded/);
  assert.match(told, /Click "Load" \[button\]/);
  assert.doesNotMatch(JSON.stringify(steps), /hunter2/);
  assert.equal(await inExt('recordingNow()'), null);
});

test('Chrome restarts the extension in the middle of a run: the next command waits for it', { skip }, async () => {
  const before = seen();
  await inExt('ws.close()');
  await new Promise((r) => setTimeout(r, 200));
  assert.equal((await go('tabs_list')).length > 0, true);
  assert.equal(seen(), before + 1, 'it really went away and came back');
});
