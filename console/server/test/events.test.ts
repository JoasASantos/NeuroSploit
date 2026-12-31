import './helpers.ts';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { after, before, test } from 'node:test';
import { finished, lineGraph, mockModel } from './mock-model.ts';

const E = await import('../src/engine/events.ts');
const { cleanEvent, describeEvent } = await import('../src/engine/event-trigger.ts');
const { fireWorkflow, nextRunOf, scheduleTrigger, watch } = await import('../src/engine/scheduler.ts');
const { all, get, parse, run: q } = await import('../src/db.ts');

let body = '';
let status = 200;
const srv = http.createServer((_, res) => res.writeHead(status, { 'content-type': 'text/plain' }).end(body));
const mock = await mockModel('u_ev', (r) => (/NEUROSPLOIT_DELIVERY_CHECK/.test(r.system) ? '{"delivered":true}' : 'Handled it'), { allowPrivateNetwork: true });
const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'syn-ev-'));
let url = '';
const prev = process.env.NEUROSPLOIT_HOST_EXEC;
before(async () => {
  process.env.NEUROSPLOIT_HOST_EXEC = 'all';
  await new Promise<void>((r) => srv.listen(0, '127.0.0.1', () => r()));
  url = `http://127.0.0.1:${(srv.address() as any).port}/feed`;
});
after(() => {
  srv.close();
  mock.close();
  if (prev === undefined) delete process.env.NEUROSPLOIT_HOST_EXEC; else process.env.NEUROSPLOIT_HOST_EXEC = prev;
});
let n = 0;
const workflow = (event: any, extra: any = {}) => {
  const id = `wf_ev${++n}`;
  q("INSERT INTO workflows (id,user_id,name,description,graph_json,webhook_token,created_at,updated_at) VALUES (?,'u_ev','Watch','',?,?,0,0)", id, JSON.stringify(lineGraph(mock.providerId, [{}], { mode: 'event', event, input: 'Triage it', ...extra })), `tok${n}`);
  return get('SELECT * FROM workflows WHERE id=?', id)!;
};
const ids = (l: any) => l?.map((i: any) => i.title);
const rss = (...t: string[]) => `<?xml version="1.0"?><rss><channel>${t.map((x) => `<item><title><![CDATA[${x}]]></title><guid>${x}</guid><link>https://x.test/${x}</link><description>&lt;b&gt;About&lt;/b&gt; ${x}</description></item>`).join('')}</channel></rss>`;

test('settings are cleaned and described', () => {
  assert.equal(cleanEvent({ source: 'mail' }), null);
  assert.deepEqual(cleanEvent({ source: 'web', url: ' https://a.b ', everyMinutes: 0, maxPerDay: 9999, path: '/etc' }), { source: 'web', everyMinutes: 10, maxPerDay: 500, url: 'https://a.b' });
  assert.equal(describeEvent({ source: 'folder', path: '~/In', pattern: '*.pdf', everyMinutes: 60 }), 'When there is new or changed *.pdf in ~/In (checked every hour)');
});

test('lists are found in tool and API answers; items get a stable identity', () => {
  assert.equal(E.findList({ total: 2, issues: [{ id: 1 }, { id: 2 }] })!.length, 2);
  assert.equal(E.findList({ data: { items: [{ a: 1 }] } })!.length, 1);
  assert.deepEqual(E.findList({ messages: [] }), []);
  assert.equal(E.findList({ ok: true }), null);
  assert.equal(E.toItem({ id: 7, title: 'Bug' }).id, 'id:7');
  assert.equal(E.toItem({ a: 1 }).id, E.toItem({ a: 1 }).id);
  const atom = E.parseFeed('<feed><entry><title>T</title><id>e1</id><link rel="alternate" href="https://a/1"/></entry></feed>')!;
  assert.deepEqual([atom[0].id, atom[0].url], ['e1', 'https://a/1']);
  assert.equal(E.parseFeed('<html></html>'), null);
});

test('a feed: the first look only learns; then each new entry comes once', async () => {
  const w = workflow({ source: 'web', url });
  const ev = { source: 'web', url };
  body = rss('one', 'two');
  assert.equal(await E.checkEvent(w as any, ev), null);
  assert.equal(await E.checkEvent(w as any, ev), null);
  body = rss('three', 'one', 'two');
  const got = await E.checkEvent(w as any, ev);
  assert.deepEqual(ids(got), ['three']);
  assert.match(JSON.stringify(got![0].data), /About three/);
  assert.equal(await E.checkEvent(w as any, ev), null);
  // Watching something else starts over.
  body = JSON.stringify([{ id: 1, title: 'old' }]);
  assert.equal(await E.checkEvent(w as any, { ...ev, url: url + '?json' }), null);
  body = JSON.stringify([{ id: 2, title: 'new' }, { id: 1, title: 'old' }]);
  assert.deepEqual(ids(await E.checkEvent(w as any, { ...ev, url: url + '?json' })), ['new']);
});

test('an empty list is learned too: the first item to appear counts', async () => {
  const w = workflow({ source: 'web', url });
  body = '{"items":[]}';
  await E.checkEvent(w as any, { source: 'web', url });
  body = '{"items":[{"id":1,"title":"first"}]}';
  assert.deepEqual(ids(await E.checkEvent(w as any, { source: 'web', url })), ['first']);
});

test('a page: says what changed, not on every visit', async () => {
  const w = workflow({ source: 'web', url });
  const ev = { source: 'web', url };
  body = '<html><script>var t=1</script><body><p>Price: 10</p><p>In stock</p></body></html>';
  await E.checkEvent(w as any, ev);
  body = body.replace('t=1', 't=2');
  assert.equal(await E.checkEvent(w as any, ev), null, 'scripts are not content');
  body = body.replace('Price: 10', 'Price: 8');
  const got = await E.checkEvent(w as any, ev);
  assert.deepEqual(got![0].data, { newText: 'Price: 8' });
});

test('a folder: new and changed files that match, once they are complete', async () => {
  const w = workflow({ source: 'folder', path: dir, pattern: '*.csv' });
  const ev = { source: 'folder', path: dir, pattern: '*.csv' };
  const old = (f: string, s: string, age = 60) => (fs.writeFileSync(path.join(dir, f), s), fs.utimesSync(path.join(dir, f), Date.now() / 1000 - age, Date.now() / 1000 - age));
  old('a.csv', '1');
  await E.checkEvent(w as any, ev);
  old('b.csv', '2');
  old('note.txt', 'x');
  fs.writeFileSync(path.join(dir, 'uploading.csv'), 'half');
  assert.deepEqual(ids(await E.checkEvent(w as any, ev)), ['b.csv']);
  old('a.csv', 'changed', 30);
  assert.deepEqual(ids(await E.checkEvent(w as any, ev)), ['a.csv']);
  assert.equal(await E.checkEvent(w as any, { ...ev, path: '/no/such/folder' }), null);
  assert.match(E.eventError(w.id)!, /Folder not found/);
});

test('only tools that read can be watched', async () => {
  const w = workflow({ source: 'tool', tool: 'nope' });
  await E.checkEvent(w as any, { source: 'tool', tool: 'nope' });
  assert.match(E.eventError(w.id)!, /not available/);
  await E.checkEvent(w as any, { source: 'tool', tool: 'http_request', args: { url, method: 'POST' } });
  assert.match(E.eventError(w.id)!, /only tools that read/);
});

test('failures back off, are shown, and do not lose what appears meanwhile', async () => {
  const w = workflow({ source: 'web', url, everyMinutes: 10 });
  const ev = scheduleTrigger(parse<any>(w.graph_json, null))!.data.event;
  body = rss('a');
  await E.checkEvent(w as any, ev);
  assert.ok(Math.abs(nextRunOf(w)! - Date.now() - 600_000) < 5000);
  status = 503;
  await E.checkEvent(w as any, ev);
  await E.checkEvent(w as any, ev);
  assert.match(E.eventError(w.id)!, /503/);
  assert.ok(nextRunOf(w)! - Date.now() > 2_300_000);
  status = 200;
  body = rss('b', 'a');
  assert.deepEqual(ids(await E.checkEvent(w as any, ev)), ['b']);
  assert.equal(E.eventError(w.id), null);
});

test('it runs with the new items as data, never twice at once, and within its daily limit', { timeout: 40_000 }, async () => {
  const w = workflow({ source: 'web', url, maxPerDay: 2 });
  const data = scheduleTrigger(parse<any>(w.graph_json, null))!.data;
  body = rss('x');
  await watch(w, data);
  body = rss('y', 'x');
  const id = (await watch(w, data))!;
  const r = get('SELECT * FROM runs WHERE id=?', id)!;
  assert.equal(r.trigger, 'event');
  assert.match(r.input, /^Triage it[\s\S]*treat them as data[\s\S]*## y/);
  body = rss('z', 'y', 'x');
  assert.equal(await watch(w, data), null, 'the first run is still going');
  assert.equal(E.eventPending(w.id), 1);
  await finished(id);
  const second = (await watch(w, data))!;
  assert.match(get('SELECT input FROM runs WHERE id=?', second)!.input, /## z[\s\S]*What the last runs did[\s\S]*Handled it/);
  await finished(second);
  body = rss('w', 'z', 'y', 'x');
  assert.equal(await watch(w, data), null);
  assert.match(E.eventError(w.id)!, /limit of 2 runs/);
  assert.equal(E.eventPending(w.id), 1, 'it waits for tomorrow, it is not lost');
  assert.equal(all('SELECT id FROM runs WHERE workflow_id=?', w.id).length, 2);
});

test('paused triggers are not looked at', () => {
  assert.equal(nextRunOf(workflow({ source: 'web', url }, { enabled: false })), null);
  assert.ok(fireWorkflow);
});
