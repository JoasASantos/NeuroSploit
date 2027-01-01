const $ = (id) => document.getElementById(id);
const dot = $('dot');
const statusText = $('statusText');
const serverUrlInput = $('serverUrl');
const tokenInput = $('token');

function refresh() {
  chrome.runtime.sendMessage({ type: 'getStatus' }, (res) => {
    if (chrome.runtime.lastError || !res) {
      statusText.textContent = 'Extension error';
      return;
    }
    dot.classList.toggle('on', res.connected);
    statusText.textContent = res.connected ? 'Connected' : res.needsKey ? 'Paste your pairing key (NeuroSploit → Settings → Browser Extension)' : 'Disconnected';
    if (!serverUrlInput.value) serverUrlInput.value = res.serverUrl || '';
    $('taskArea').classList.toggle('hidden', !res.connected);
    // Not connected: show the connection settings right away.
    if (!res.connected) $('conn').open = true;
    $('version').textContent = `v${res.version}`;
    const up = $('update');
    up.classList.toggle('hidden', !res.updateAvailable);
    if (res.updateAvailable) {
      up.innerHTML = `Version ${res.updateAvailable} is available. In NeuroSploit → Settings → Browser Extension, use <b>Install into a folder</b> and load that folder once (chrome://extensions → Load unpacked): from then on it updates itself.`;
    }
  });
  chrome.runtime.sendMessage({ type: 'task:get' }, (r) => {
    const t = r?.task;
    const link = $('lastTask');
    link.classList.toggle('hidden', !t?.sessionId);
    if (t?.sessionId) link.onclick = () => chrome.runtime.sendMessage({ type: 'open:neurosploit', path: `/chat/${t.sessionId}` });
  });
}

chrome.storage.local.get(['serverUrl', 'token', 'watch'], (cfg) => {
  $('watch').checked = !!cfg.watch;
  serverUrlInput.value = cfg.serverUrl || 'ws://127.0.0.1:8787/ws/browser';
  tokenInput.value = cfg.token || '';
  refresh();
});

$('connectBtn').addEventListener('click', () => {
  chrome.runtime.sendMessage({ type: 'configure', serverUrl: serverUrlInput.value.trim(), token: tokenInput.value.trim() }, () => setTimeout(refresh, 1000));
});
$('disconnectBtn').addEventListener('click', () => chrome.runtime.sendMessage({ type: 'disconnect' }, refresh));
$('taskBtn').addEventListener('click', () => chrome.runtime.sendMessage({ type: 'task:open' }, () => window.close()));
$('openNeuroSploit').addEventListener('click', () => chrome.runtime.sendMessage({ type: 'open:neurosploit', path: '/chat' }));
$('watch').addEventListener('change', (e) => chrome.storage.local.set({ watch: e.target.checked }));
