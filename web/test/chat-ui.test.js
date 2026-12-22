'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { test } = require('node:test');
const { runInNewContext } = require('node:vm');

const browserApp = fs.readFileSync(path.join(__dirname, '..', 'public', 'app.js'), 'utf8');

function browserCode(start, end) {
  const from = browserApp.indexOf(start);
  const to = browserApp.indexOf(end, from);
  assert.ok(from >= 0 && to > from, `missing source slice ${start}`);
  return browserApp.slice(from, to);
}

test('chat process queue resumes the newly selected chat after an in-flight send is abandoned', async () => {
  const code = browserCode('async function chatProcessQueue()', 'async function chatSendMessage');
  let releaseFirst;
  let firstStartedResolve;
  const firstStarted = new Promise((resolve) => { firstStartedResolve = resolve; });
  const sent = [];
  const chat = {
    id: 'chat-a', streaming: false, queueBusy: false, stopPromise: null,
    queue: [
      { chatId: 'chat-a', qid: 1, message: 'for A', refs: [], options: { mode: 'ask' } },
      { chatId: 'chat-b', qid: 2, message: 'for B', refs: [], options: { mode: 'ask' } },
    ],
  };
  const chatProcessQueue = runInNewContext(`${code}\nchatProcessQueue`, {
    chat,
    chatUpdateQueueBadge() {},
    document: { querySelector() { return { remove() {} }; } },
    async chatSendMessage(message) {
      sent.push(message);
      if (message === 'for A') {
        firstStartedResolve();
        await new Promise((resolve) => { releaseFirst = resolve; });
      }
    },
  });

  const running = chatProcessQueue();
  await firstStarted;
  chat.id = 'chat-b';
  chat.streaming = false;
  releaseFirst();
  await running;
  for (let i = 0; i < 50 && (sent.length < 2 || chat.queueBusy); i++) await new Promise((resolve) => setImmediate(resolve));
  assert.deepEqual(sent, ['for A', 'for B']);
  assert.equal(chat.queue.length, 0);
  assert.equal(chat.queueBusy, false);
});

test('chat submit captures send options and queues one referenced bubble while streaming', async () => {
  const helpers = browserCode('function chatUpdateQueueBadge()', 'async function chatProcessQueue()');
  const submitFrom = browserApp.indexOf("$('#chatForm')?.addEventListener('submit'");
  assert.ok(submitFrom > 0);
  const submitCode = browserApp.slice(submitFrom);
  const inserted = [];
  const calls = [];
  let submit;
  const elements = {
    '#chatForm': { addEventListener(name, fn) { if (name === 'submit') submit = fn; } },
    '#chatBox': { value: 'queued prompt', style: {}, focus() {} },
    '#chatMode': { value: 'orchestrate' },
    '#chatTarget': { value: ' target.example ' },
    '#chatModel': { value: 'fixture-model' },
    '#chatTools': { checked: true },
    '#chatStream': { insertAdjacentHTML(_where, html) { inserted.push(html); }, scrollTop: 0 },
  };
  const chat = {
    id: 'chat-a', streaming: true, queue: [], queueSeq: 0, queueBusy: false,
    stopPromise: null, refs: ['ref-1'],
  };
  runInNewContext(`${helpers}\n${submitCode}`, {
    chat,
    $: (selector) => elements[selector] || null,
    esc: (value) => String(value).replace(/[&<>"]/g, (char) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' }[char])),
    renderChatRefs() { chat.refs = []; },
    chatSendMessage: async (...args) => { calls.push(args); },
    chatProcessQueue: async () => {},
  });

  await submit({ preventDefault() {} });
  assert.equal(calls.length, 0);
  assert.equal(chat.queue.length, 1);
  assert.deepEqual(JSON.parse(JSON.stringify(chat.queue[0])), {
    chatId: 'chat-a', qid: 1, message: 'queued prompt', refs: ['ref-1'],
    options: { mode: 'orchestrate', target: 'target.example', model: 'fixture-model', tools: true },
  });
  assert.deepEqual(chat.refs, []);
  assert.equal(elements['#chatBox'].value, '');
  assert.equal(inserted.length, 1);
  assert.match(inserted[0], /data-queued-id="1"/);
  assert.match(inserted[0], /queued prompt/);

  chat.streaming = false;
  elements['#chatBox'].value = 'direct prompt';
  await submit({ preventDefault() {} });
  assert.equal(calls.length, 1);
  assert.deepEqual(JSON.parse(JSON.stringify(calls[0])), [
    'direct prompt', [],
    { mode: 'orchestrate', target: 'target.example', model: 'fixture-model', tools: true },
  ]);
});
