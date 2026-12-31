// The task bar: type what to do; NeuroSploit plans it into a workflow and runs it, and progress shows here.
const $ = (id) => document.getElementById(id);
const params = new URLSearchParams(location.search);
let tabId = Number(params.get('tab')) || null;
let current = null;
/** Steps of a finished recording, not sent yet. */
let recorded = null;
let recording = false;

const input = $('prompt');
const fit = () => {
  input.style.height = 'auto';
  input.style.height = Math.min(input.scrollHeight, 96) + 'px';
  // A recording or a saved workflow can be sent without a text.
  $('send').disabled = recording || (!input.value.trim() && !recorded && !$('saved').value);
};
input.addEventListener('input', fit);
input.addEventListener('keydown', (e) => {
  if (e.key === 'Enter' && !e.shiftKey && !e.isComposing) {
    e.preventDefault();
    send();
  }
});
$('send').addEventListener('click', send);
$('chipX').addEventListener('click', () => { tabId = null; showTab(null); });

async function showTab(id) {
  let t = null;
  if (id) try { t = await chrome.tabs.get(id); } catch {}
  const usable = t && /^https?:/.test(t.url || '');
  $('chip').style.display = usable ? '' : 'none';
  $('noTab').style.display = usable ? 'none' : '';
  if (usable) $('chipText').textContent = t.title || t.url;
  else tabId = null;
}

function grow() {
  // Let the window follow the log, within reason.
  const want = Math.min(620, Math.max(200, document.body.scrollHeight + 40));
  if (Math.abs(window.outerHeight - want) > 24) window.resizeTo(window.outerWidth, want);
}

function render(task) {
  current = task;
  const log = $('log');
  log.innerHTML = '';
  if (!task) return;
  const add = (text, cls = '') => {
    const d = document.createElement('div');
    d.className = 'line ' + cls;
    d.textContent = text;
    log.appendChild(d);
  };
  add('› ' + task.prompt, 'dim');
  for (const u of task.updates) add((u.step ? `${u.text} · ${u.step}` : u.text) || '', u.stage === 'done' ? 'done' : u.stage === 'error' ? 'error' : '');
  log.scrollTop = log.scrollHeight;
  const busy = !['done', 'error'].includes(task.stage);
  $('dot').className = 'dot ' + (busy ? 'run' : task.stage === 'done' ? 'ok' : 'bad');
  $('stop').style.display = busy && task.runId ? '' : 'none';
  renderAsk(busy ? task.ask : null);
  $('open').style.display = task.sessionId || task.path ? '' : 'none';
  $('followRow').style.display = task.sessionId && !busy ? '' : 'none';
  grow();
}

let asked = '';
/** A step waits for the person: show what it wants, and answer from here. */
function renderAsk(ask) {
  $('ask').style.display = ask ? '' : 'none';
  if (!ask) return void (asked = '');
  if (asked === ask.nodeId + ask.question) return;
  asked = ask.nodeId + ask.question;
  $('askText').textContent = ask.question;
  $('askReply').value = '';
  $('askChoices').replaceChildren(...(ask.choices || []).map((c) => {
    const b = document.createElement('button');
    b.textContent = c;
    b.addEventListener('click', () => decide(true, c));
    return b;
  }));
}
function decide(ok, reply) {
  if (!current?.ask) return;
  chrome.runtime.sendMessage({ type: 'task:decide', id: current.id, runId: current.runId, nodeId: current.ask.nodeId, ok, reply: reply || $('askReply').value.trim() || undefined });
  $('ask').style.display = 'none';
}
$('askYes').addEventListener('click', () => decide(true));
$('askNo').addEventListener('click', () => decide(false));
$('askReply').addEventListener('keydown', (e) => e.key === 'Enter' && e.target.value.trim() && decide(true));
$('stop').addEventListener('click', () => current?.runId && chrome.runtime.sendMessage({ type: 'task:stop', id: current.id, runId: current.runId }));

$('open').addEventListener('click', () => (current?.sessionId || current?.path) && chrome.runtime.sendMessage({ type: 'open:neurosploit', path: current.path?.startsWith('/runs/') ? current.path : `/chat/${current.sessionId}` }));

function send() {
  const prompt = input.value.trim();
  const workflowId = $('saved').value || undefined;
  if (recording || (!prompt && !recorded && !workflowId)) return;
  const followUp = !recorded && !workflowId && $('followRow').style.display !== 'none' && $('follow').checked;
  const shown = prompt || (workflowId ? $('saved').selectedOptions[0].text : 'Workflow from what I recorded');
  chrome.runtime.sendMessage({ type: 'task:start', prompt, tabId, followUp, steps: recorded || undefined, workflowId }, (r) => {
    if (r?.error) {
      render({ prompt: shown, updates: [{ stage: 'error', text: r.error }], stage: 'error' });
      return;
    }
    input.value = '';
    setRecorded(null);
    $('saved').value = '';
    fit();
    render({ ...r.task, prompt: r.task.prompt || shown });
  });
}

// ---------------------------------------------------------------- show a task, or run a saved one

function setRecording(on, count = 1) {
  recording = on;
  $('record').classList.toggle('on', on);
  $('recordText').textContent = on ? 'Done' : 'Record a task';
  $('saved').style.display = on ? 'none' : '';
  $('steps').style.display = on || recorded ? '' : 'none';
  if (on) $('steps').textContent = `Recording: do the task in the page. ${count} step${count === 1 ? '' : 's'} so far. Passwords and card numbers are not recorded.`;
  fit();
}
function setRecorded(steps) {
  recorded = steps?.length > 1 ? steps : null;
  $('steps').style.display = steps ? '' : 'none';
  $('steps').textContent = !steps ? '' : recorded ? `${recorded.length} steps recorded. Say what the task is for (optional) and send: NeuroSploit makes a workflow for you to review.` : 'Nothing was recorded.';
  input.placeholder = recorded ? 'What is this task for? What changes each time?' : 'What should NeuroSploit do on this page?';
  fit();
  grow();
}
$('record').addEventListener('click', () => {
  if (recording) return chrome.runtime.sendMessage({ type: 'record:stop' }, (r) => { setRecording(false); setRecorded(r?.steps || []); input.focus(); });
  if (!tabId) return setNote('Open this bar on the page where the task starts.');
  chrome.runtime.sendMessage({ type: 'record:start', tabId }, (r) => {
    if (r?.error) return setNote(r.error);
    setRecorded(null);
    setRecording(true);
  });
});
function setNote(text) {
  $('steps').style.display = '';
  $('steps').textContent = text;
  grow();
}
$('saved').addEventListener('change', () => {
  input.placeholder = $('saved').value ? 'What should it work on? (optional)' : 'What should NeuroSploit do on this page?';
  fit();
});
chrome.runtime.sendMessage({ type: 'workflows:get' });

chrome.runtime.onMessage.addListener((msg) => {
  if (msg.type === 'record:changed' && recording) setRecording(true, msg.count);
  if (msg.type === 'workflows') $('saved').replaceChildren($('saved').options[0], ...msg.list.map((w) => new Option(w.name, w.id)));
  if (msg.type === 'task:changed') render(msg.task);
});

showTab(tabId);
chrome.runtime.sendMessage({ type: 'task:get' }, (r) => {
  if (r?.task) render(r.task);
  if (r?.recording != null) setRecording(true, r.recording);
});
