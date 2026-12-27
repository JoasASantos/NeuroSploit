'use strict';
/* NeuroSploit — web console frontend. Vanilla JS, no build step. */

const $ = (sel, root = document) => root.querySelector(sel);
const $$ = (sel, root = document) => Array.from(root.querySelectorAll(sel));

const MODE_LABELS = {
  run: { label: 'Web app', target: 'Target URL', help: 'Subdomains and APIs are discovered automatically.', showRepo: false, placeholder: 'https://app.example.com' },
  whitebox: { label: 'Source code', target: 'Repository', help: 'GitHub URL, owner/repo or a local path.', showRepo: false, placeholder: 'owner/repo' },
  greybox: { label: 'App + code', target: 'Target URL', help: 'The running app. Add its repository below.', showRepo: true, placeholder: 'https://app.example.com' },
  host: { label: 'Host', target: 'Host or IP', help: 'A single Linux or Windows machine.', showRepo: false, placeholder: '10.0.0.10' },
  network: { label: 'Internal network', target: 'IP or range', help: 'Internal network without Active Directory.', showRepo: false, placeholder: '10.0.0.0/24' },
  ad: { label: 'Active Directory', target: 'Domain or DC', help: 'Domain controller or domain-joined host.', showRepo: false, placeholder: 'dc01.corp.local' },
  mobile: { label: 'Mobile / binary', target: 'File', help: '', showRepo: false, placeholder: '', showUpload: true },
  aitest: { label: 'AI / LLM', target: 'AI endpoint', help: 'Chat, agent or MCP endpoint. Tested against the OWASP LLM Top 10.', showRepo: false, placeholder: 'https://app.example.com/api/chat' },
  cloud: { label: 'Cloud', target: 'Cloud account', help: '', showRepo: false, placeholder: 'aws / gcp / azure', showCloudPicker: true },
};

const STEP_COUNT = 4;

const state = {
  theme: document.documentElement.getAttribute('data-theme') || 'dark',
  step: 0,
  mode: 'run',
  categories: [],
  selected: new Set(),
  customLeads: [],
  filter: 'all',
  catFilter: '',
  search: '',
  expandedCats: new Set(),
  providers: [],
  auth: { header: '', roles: [] },
  credsPath: '',
  collectionPath: '',
  collectionData: '',
  artifactPath: '',
  artifactMeta: null,
  // Engagement authorization: the grant, plus settings that may only narrow it.
  authz: { capability: '', inScope: '', environment: 'production', policyProfile: 'web', transport: '', oobDomain: '', oobHttp: '', oobDns: '', sms: '' },
  keys: [],
  runs: [],
  currentJob: null,
  currentDetailId: null,
  detailPoll: null,
  // Findings tables (live + past run) share one sort/filter model so the two
  // views can't drift into behaving differently.
  tables: {
    live: { sort: 'severity', dir: 1, query: '', sev: null },
    detail: { sort: 'severity', dir: 1, query: '', sev: null },
  },
  activeView: 'wizard',
};

// ---------------------------------------------------------------------------
// helpers
// ---------------------------------------------------------------------------

function esc(s) {
  return String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
}
// Quote a value as a JS string literal that is ALSO safe inside a
// double-quoted HTML attribute. esc() is not enough in an inline handler: the
// HTML parser entity-decodes the attribute BEFORE the JS engine parses it, so
// a value containing a quote would break out of the string literal (DOM XSS).
// Escape for JS first, then for the HTML attribute context.
function jsq(s) {
  const lit = "'" + String(s ?? '').replace(/\\/g, '\\\\').replace(/'/g, "\\'") + "'";
  return lit.replace(/&/g, '&amp;').replace(/"/g, '&quot;').replace(/</g, '&lt;');
}
// Remove the JWT stored by older consoles. The browser uses the HttpOnly cookie.
try { localStorage.removeItem('ns_token'); } catch { /* storage may be disabled */ }

async function apiFetch(path, opts) {
  const res = await fetch(path, { ...opts, credentials: 'same-origin' });
  if (res.status === 401 && !path.startsWith('/api/auth/')) {
    window.location.href = '/login.html';
    throw new Error('session expired');
  }
  return res;
}
async function api(path, opts) {
  const res = await apiFetch(path, opts);
  if (!res.ok) {
    const body = await res.json().catch(() => ({}));
    throw new Error(body.error || `${path} → ${res.status}`);
  }
  return res.headers.get('content-type')?.includes('json') ? res.json() : res.text();
}
function sevRank(sev) {
  const s = (sev || '').toLowerCase();
  if (s.includes('crit')) return 0;
  if (s.includes('high')) return 1;
  if (s.includes('med')) return 2;
  if (s.includes('low')) return 3;
  return 4;
}
function sevClass(sev) {
  return ['sev-critical', 'sev-high', 'sev-medium', 'sev-low', 'sev-info'][sevRank(sev)];
}
function renderSevProgressBar(targetEl, findings) {
  if (!targetEl || !findings?.length) { if (targetEl) targetEl.hidden = true; return; }
  const counts = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  for (const f of findings) {
    const r = sevRank(f.severity);
    if (r === 0) counts.critical++;
    else if (r === 1) counts.high++;
    else if (r === 2) counts.medium++;
    else if (r === 3) counts.low++;
    else counts.info++;
  }
  const total = findings.length;
  const segs = ['critical', 'high', 'medium', 'low', 'info']
    .filter(s => counts[s] > 0)
    .map(s => `<div class="sev-progress-seg seg-${s}" style="width:${(counts[s] / total * 100).toFixed(1)}%"></div>`)
    .join('');
  const legend = ['critical', 'high', 'medium', 'low', 'info']
    .filter(s => counts[s] > 0)
    .map(s => `<span class="sev-progress-legend-item"><span class="spl-dot" style="background:var(--sev-${s}-fg)"></span><span class="spl-count">${counts[s]}</span> ${s}</span>`)
    .join('');
  targetEl.innerHTML = `<div class="sev-progress">${segs}</div><div class="sev-progress-legend">${legend}</div>`;
  targetEl.hidden = false;
}
function show(el, on) { if (el) el.hidden = !on; }

// Failures used to surface through `alert()`, which blocks the page and hides
// the very screen the operator needs to fix. Toasts stay out of the way and
// let several messages stack during a run.
function toast(msg, kind = 'info', ms = 5000) {
  const root = $('#toasts');
  if (!root) return;
  const el = document.createElement('div');
  el.className = `toast toast-${kind}`;
  el.textContent = msg;
  el.addEventListener('click', () => el.remove());
  root.appendChild(el);
  if (ms) setTimeout(() => el.remove(), ms);
  return el;
}

function fieldError(id, msg) {
  const el = $(id);
  if (!el) return;
  el.textContent = msg || '';
  show(el, !!msg);
}
function clearFieldErrors() { $$('.field-error').forEach((el) => { el.textContent = ''; el.hidden = true; }); }

// ---------------------------------------------------------------------------
// view navigation
// ---------------------------------------------------------------------------

const ALL_VIEWS = ['homeView','dashView','wizardView','liveView','detailView','pentestsView','prreviewsView','issuesView','reposView','projectsView','domainsView','networksView','vaultView','guardrailsView','integrationsView','providersView','mcpserversView','workflowsView','settingsView','c2View','phishView','mcpView','toolboxView','chatView','playbooksView'];

// Every view has an address. Without one the console is a single page that
// forgets where you were on reload, cannot be linked to, and turns the back
// button into "leave the app" — a real cost in a tool where you routinely want
// to send a colleague the findings list or reopen the run you were reading.
// These are real paths rather than hashes, so the server serves index.html for
// anything that is not an API route or a file.
const ROUTES = {
  home: '/', dash: '/dashboard', wizard: '/new', live: '/live', detail: '/run',
  pentests: '/pentests', issues: '/findings', prreviews: '/pr-reviews', chat: '/chat',
  playbooks: '/playbooks', workflows: '/workflows',
  projects: '/projects', domains: '/assets', networks: '/assets/networks',
  repos: '/assets/repos', guardrails: '/scope', vault: '/credentials',
  integrations: '/integrations', providers: '/providers', mcpservers: '/mcp-servers',
  settings: '/settings', toolbox: '/toolbox',
  c2: '/c2', phish: '/phishing', mcp: '/mcp',
};
const VIEW_BY_PATH = Object.fromEntries(Object.entries(ROUTES).map(([v, p]) => [p, v]));

function viewFromPath(pathname) {
  return VIEW_BY_PATH[pathname.replace(/\/+$/, '') || '/'] || null;
}

/// `nav` is 'push' (a navigation), 'replace' (boot, or correcting the address
/// without adding a history entry) or 'none' (we are *responding* to history,
/// so writing to it would fight the back button).
function syncUrl(viewName, nav) {
  const path = ROUTES[viewName];
  if (!path || nav === 'none') return;
  const u = new URL(location.href);
  u.pathname = path;
  // ?run= belongs to the run views; carrying it elsewhere makes a stale link.
  if (!['detail', 'live'].includes(viewName)) u.searchParams.delete('run');
  if (u.href === location.href) return;
  try {
    history[nav === 'replace' ? 'replaceState' : 'pushState']({ view: viewName }, '', u);
  } catch { /* file:// and other non-history contexts */ }
}

window.addEventListener('popstate', () => {
  const v = viewFromPath(location.pathname);
  if (v && v !== state.activeView) switchView(v, 'none');
});

function switchView(viewName, nav = 'push') {
  state.activeView = viewName;
  syncUrl(viewName, nav);
  ALL_VIEWS.forEach(id => { const el = $(`#${id}`); if (el) el.hidden = true; });
  const target = $(`#${viewName}View`);
  if (target) target.hidden = false;
  $$('.sb-nav-item').forEach(btn => {
    const views = (btn.dataset.views || btn.dataset.view || '').split(' ');
    btn.classList.toggle('active', views.includes(viewName));
  });
  if (['toolbox', 'c2', 'phish', 'mcp'].includes(viewName)) { const adv = $('#sbAdv'); if (adv) adv.open = true; }
  if (typeof closeMenus === 'function') closeMenus();
  const runHist = $('#sbRunHistory');
  if (runHist) runHist.style.display = ['live','detail'].includes(viewName) ? '' : 'none';
  if (viewName === 'wizard') loadProjectOptions();
  if (viewName === 'pentests') { loadPentests(); loadDashboardStats(); }
  if (viewName === 'issues') loadIssues();
  if (viewName === 'repos') loadRepos();
  if (viewName === 'projects') loadProjects();
  if (viewName === 'domains') loadDomains();
  if (viewName === 'networks') loadNetworks();
  if (viewName === 'integrations') loadIntegrations();
  if (viewName === 'providers') loadProvidersView();
  if (viewName === 'mcpservers') loadMcpServersView();
  if (viewName === 'workflows') loadWorkflowsView();
  if (viewName === 'settings') loadSettings();
  if (viewName === 'prreviews') loadPrReviews();
  if (viewName === 'chat') loadChat();
  if (viewName === 'playbooks') loadPlaybooks();
  if (viewName === 'vault') loadVault();
  if (viewName === 'guardrails') loadGuardrails();
  if (viewName === 'c2') loadC2();
  if (viewName === 'phish') loadPhish();
  if (viewName === 'mcp') loadMcp();
  if (viewName === 'toolbox') loadToolbox();
  if (viewName === 'dash') renderDashboard();
  if (viewName === 'home') renderHome();
}

function timeAgo(ts) {
  if (!ts) return '';
  const secs = Math.max(0, Math.floor(Date.now() / 1000 - ts));
  if (secs < 60) return 'just now';
  const mins = Math.floor(secs / 60);
  if (mins < 60) return `${mins}m ago`;
  const hrs = Math.floor(mins / 60);
  if (hrs < 24) return `${hrs}h ago`;
  const days = Math.floor(hrs / 24);
  if (days < 30) return `${days}d ago`;
  return new Date(ts * 1000).toLocaleDateString();
}

// ---------------------------------------------------------------------------
// theme
// ---------------------------------------------------------------------------

function applyTheme() {
  document.documentElement.setAttribute('data-theme', state.theme);
  $('#btnThemeToggle').innerHTML = state.theme === 'dark' ? '<svg class="ico" viewBox="0 0 24 24" aria-hidden="true" focusable="false"><circle cx="12" cy="12" r="4"/><path d="M12 2.5v2M12 19.5v2M2.5 12h2M19.5 12h2M5.3 5.3l1.4 1.4M17.3 17.3l1.4 1.4M5.3 18.7l1.4-1.4M17.3 6.7l1.4-1.4"/></svg>' : '<svg class="ico" viewBox="0 0 24 24" aria-hidden="true" focusable="false"><path d="M20 14.5A8 8 0 0 1 9.5 4a8 8 0 1 0 10.5 10.5z"/></svg>';
  const themeLabel = state.theme === 'dark' ? 'Switch to light theme' : 'Switch to dark theme';
  $('#btnThemeToggle').title = themeLabel;
  $('#btnThemeToggle').setAttribute('aria-label', themeLabel);
  // xterm paints into a canvas and doesn't inherit CSS variables — it has to
  // be told the palette changed.
  if (term.xterm) term.xterm.options.theme = termColors();
}
$('#btnThemeToggle').addEventListener('click', () => {
  state.theme = state.theme === 'dark' ? 'light' : 'dark';
  localStorage.setItem('ns-theme', state.theme);
  applyTheme();
});

// ---------------------------------------------------------------------------
// wizard — step navigation
// ---------------------------------------------------------------------------

function goToStep(n) {
  state.step = Math.max(0, Math.min(STEP_COUNT - 1, n));
  $$('.step-tab').forEach((tab, i) => {
    tab.classList.toggle('active', i === state.step);
    tab.classList.toggle('done', i < state.step);
  });
  $$('.wizard-panel').forEach((panel) => show(panel, Number(panel.dataset.panel) === state.step));
  show($('#btnStepBack'), state.step > 0);
  show($('#btnStepNext'), state.step < STEP_COUNT - 1);
  show($('#btnLaunch'), state.step === STEP_COUNT - 1);
  if (state.step === STEP_COUNT - 1) renderReview();
  updateWizardSummary();
  // The stepper scrolls horizontally on a phone; advancing to a step that is
  // off-screen would look like nothing happened.
  const active = $('.step-tab.active');
  if (active?.scrollIntoView) active.scrollIntoView({ block: 'nearest', inline: 'center', behavior: 'smooth' });
}

// Errors land next to the field they belong to. A modal alert forced the
// operator to dismiss the message before they could see (or fix) the input it
// was about — and lost it entirely once dismissed.
function validateStep(n) {
  if (n !== 0) return true;
  clearFieldErrors();
  let firstBad = null;
  if (!$('#fieldName').value.trim()) {
    // A name is a label, not a decision: derive one from the target instead of blocking.
    const t = $('#fieldTarget').value.trim() || (state.artifactMeta && state.artifactMeta.name) || '';
    if (t) $('#fieldName').value = t.replace(/^https?:[/][/]/, '').replace(/[/]$/, '');
    else { fieldError('#errName', 'Enter a name.'); firstBad = firstBad || '#fieldName'; }
  }
  if (state.mode === 'mobile') {
    if (!state.artifactPath) {
      fieldError('#errUpload', 'Choose a file first.');
      show($('#errUpload'), true);
      firstBad = firstBad || '#fieldUploadFile';
    }
  } else if (!$('#fieldTarget').value.trim()) {
    fieldError('#errTarget', `Enter a ${MODE_LABELS[state.mode].target.toLowerCase()}.`);
    firstBad = firstBad || '#fieldTarget';
  }
  if (state.mode === 'greybox' && !$('#fieldRepo').value.trim()) {
    fieldError('#errRepo', 'Add the repository for this app.');
    firstBad = firstBad || '#fieldRepo';
  }
  if (firstBad) { $(firstBad).focus(); return false; }
  return true;
}

$('#btnStepNext').addEventListener('click', () => { if (validateStep(state.step)) goToStep(state.step + 1); });
$('#btnStepBack').addEventListener('click', () => goToStep(state.step - 1));
$$('.step-tab').forEach((tab) => tab.addEventListener('click', () => {
  const n = Number(tab.dataset.step);
  if (n <= state.step || validateStep(state.step)) goToStep(n);
}));

function updateWizardSummary() {
  const name = $('#fieldName').value.trim() || '(unnamed)';
  const target = $('#fieldTarget').value.trim() || '(not set)';
  const t = $('#fieldTarget').value.trim();
  void name; void target;
  $('#wizardSummary').innerHTML = `Step ${state.step + 1} of ${STEP_COUNT} · ${esc(MODE_LABELS[state.mode]?.label || state.mode)}${t ? ` · <span class="mono">${esc(t)}</span>` : ''}`;
}
$('#fieldName').addEventListener('input', () => { updateWizardSummary(); fieldError('#errName', ''); });
$('#fieldTarget').addEventListener('input', () => fieldError('#errTarget', ''));
$('#fieldRepo').addEventListener('input', () => fieldError('#errRepo', ''));

// mode tiles
function selectMode(mode) {
  state.mode = mode;
  $$('.mode-tile').forEach((t) => t.classList.toggle('selected', t.dataset.mode === mode));
  const cfg = MODE_LABELS[mode];
  $('#targetLabel').textContent = cfg.target;
  $('#targetHelp').textContent = cfg.help;
  show($('#targetHelp'), !!cfg.help);
  $('#fieldTarget').placeholder = cfg.placeholder;
  show($('#fieldRepoGroup'), cfg.showRepo);
  show($('#fieldCloudGroup'), !!cfg.showCloudPicker);
  show($('#fieldUploadGroup'), !!cfg.showUpload);
  show($('#fieldTargetGroup'), !cfg.showUpload);
  if (cfg.showCloudPicker) populateCloudPicker();
  updateWizardSummary();
}
$$('.mode-tile').forEach((tile) => tile.addEventListener('click', () => selectMode(tile.dataset.mode)));
$('#fieldTarget').addEventListener('input', updateWizardSummary);

// ---------------------------------------------------------------------------
// artifact upload (mobile / binary mode)
// ---------------------------------------------------------------------------

$('#fieldUploadFile')?.addEventListener('change', async (e) => {
  const file = e.target.files?.[0];
  const status = $('#uploadStatus');
  const err = $('#errUpload');
  show(err, false);
  if (!file) return;
  state.artifactPath = '';
  state.artifactMeta = null;
  status.textContent = `Uploading ${file.name}…`;
  try {
    const res = await apiFetch(`/api/upload?name=${encodeURIComponent(file.name)}`, { method: 'POST', body: file });
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || 'upload failed');
    state.artifactPath = data.path;
    state.artifactMeta = data;
    status.textContent = `${data.name} — ${data.kind}, ${(data.size / 1024 / 1024).toFixed(2)} MB, sha256 ${data.sha256.slice(0, 16)}…${data.warning ? ` — ⚠ ${data.warning}` : ''}`;
  } catch (ex) {
    status.textContent = '';
    err.textContent = ex.message;
    show(err, true);
  }
  updateWizardSummary();
});

async function populateCloudPicker() {
  const sel = $('#fieldCloudProvider');
  if (!sel) return;
  sel.innerHTML = '<option value="">Select a cloud provider…</option>';
  try {
    const integs = await api('/api/config/integrations');
    const clouds = [
      { id: 'aws', label: 'AWS' },
      { id: 'gcp', label: 'GCP' },
      { id: 'azure', label: 'Azure' },
    ];
    for (const c of clouds) {
      const cfg = integs.find(i => i.id === c.id);
      const on = cfg?.enabled;
      sel.innerHTML += `<option value="${c.id}" ${on ? '' : 'disabled'}>${c.label}${on ? ' (connected)' : ' (not configured)'}</option>`;
    }
  } catch { /* keep empty */ }
}
$('#fieldCloudProvider')?.addEventListener('change', (e) => {
  const v = e.target.value;
  if (v) {
    $('#fieldTarget').value = v;
    updateWizardSummary();
  }
});

// ---------------------------------------------------------------------------
// agents / lead board (step 3)
// ---------------------------------------------------------------------------

async function loadAgents() {
  // A failure here must not reject boot(): one dead endpoint used to abort
  // every later boot step and leave the sidebar empty all session.
  try {
    const data = await api('/api/agents');
    state.categories = data.categories || [];
  } catch {
    state.categories = state.categories || [];
  }
  renderBoard();
}

function renderBoard() {
  const root = $('#categories');
  root.innerHTML = '';
  populateCatFilter();
  for (const group of state.categories) {
    const selCount = group.agents.filter((a) => state.selected.has(a.id)).length;
    const card = document.createElement('div');
    // 412 leads across ~30 categories: expanded by default that is a wall of
    // switches you have to scroll past to reach anything. Collapsed keeps the
    // whole taxonomy on one screen; a search auto-expands what it matches.
    const open = state.expandedCats.has(group.category);
    card.className = 'cat-card' + (open ? '' : ' collapsed');
    card.dataset.category = group.category;
    card.innerHTML = `
      <div class="cat-head">
        <label class="switch">
          <input type="checkbox" class="cat-toggle" ${selCount === group.agents.length ? 'checked' : ''} />
          <span class="track"></span><span class="thumb"></span>
        </label>
        <span class="cat-name">${esc(group.category)}</span>
        <span class="cat-match" hidden></span>
        <span class="cat-count">${selCount} / ${group.agents.length}</span>
        <span class="caret">▾</span>
      </div>
      <div class="agent-rows"></div>
    `;
    const rows = card.querySelector('.agent-rows');
    for (const a of group.agents) {
      const row = document.createElement('div');
      row.className = 'agent-row';
      row.dataset.id = a.id;
      row.dataset.title = (a.title + ' ' + a.name).toLowerCase();
      row.innerHTML = `
        <label class="switch">
          <input type="checkbox" class="agent-toggle" data-id="${esc(a.id)}" ${state.selected.has(a.id) ? 'checked' : ''} />
          <span class="track"></span><span class="thumb"></span>
        </label>
        <span class="agent-title">${esc(a.title)}</span>
        ${a.cwe ? `<span class="agent-cwe">${esc(a.cwe)}</span>` : ''}
        ${String(a.id).startsWith('custom_') ? `<button class="agent-remove" data-remove="${esc(a.id)}" title="Remove this custom lead">✕</button>` : ''}
      `;
      rows.appendChild(row);
    }
    rows.querySelectorAll('.agent-remove').forEach((btn) => btn.addEventListener('click', (e) => {
      e.stopPropagation();
      const a = group.agents.find((x) => x.id === btn.dataset.remove);
      removeCustomAgent(btn.dataset.remove, a?.title);
    }));
    card.querySelector('.cat-head').addEventListener('click', (e) => {
      if (e.target.closest('.switch')) return;
      const nowCollapsed = card.classList.toggle('collapsed');
      if (nowCollapsed) state.expandedCats.delete(group.category);
      else state.expandedCats.add(group.category);
    });
    const catToggle = card.querySelector('.cat-toggle');
    // A partial selection (some but not all agents on) must look "partial",
    // not "off" — an unchecked master switch reads as "category disabled"
    // even when most of its agents are still on. Indeterminate = the middle
    // state; clicking it from there selects everything (browser default).
    catToggle.indeterminate = selCount > 0 && selCount < group.agents.length;
    catToggle.addEventListener('change', (e) => {
      const on = e.target.checked;
      for (const a of group.agents) { if (on) state.selected.add(a.id); else state.selected.delete(a.id); }
      renderBoard();
    });
    rows.querySelectorAll('.agent-toggle').forEach((input) => {
      input.addEventListener('change', (e) => {
        const id = e.target.dataset.id;
        if (e.target.checked) state.selected.add(id); else state.selected.delete(id);
        renderBoard();
      });
    });
    root.appendChild(card);
  }
  updateChips();
  applyFilters();
}

function allAgents() { return state.categories.flatMap((g) => g.agents); }

function updateChips() {
  const total = allAgents().length;
  $('#chipAll').textContent = total;
  $('#chipSelected').textContent = state.selected.size;
  $('#chipExcluded').textContent = total - state.selected.size;
}

function applyFilters() {
  const q = state.search.trim().toLowerCase();
  const cat = state.catFilter || '';
  const narrowing = !!q || state.filter !== 'all' || !!cat;
  $$('.agent-row').forEach((row) => {
    const isSel = state.selected.has(row.dataset.id);
    let visible = true;
    if (state.filter === 'selected') visible = isSel;
    if (state.filter === 'excluded') visible = !isSel;
    if (visible && q) visible = row.dataset.title.includes(q);
    row.classList.toggle('hidden-by-search', !visible);
  });
  let anyCardVisible = false;
  $$('.cat-card').forEach((card) => {
    if (cat && card.dataset.category !== cat) { card.style.display = 'none'; return; }
    const shown = $$('.agent-row', card).filter((r) => !r.classList.contains('hidden-by-search'));
    card.style.display = shown.length ? '' : 'none';
    if (shown.length) anyCardVisible = true;
    // A search that matches leads inside a collapsed category has to open it —
    // otherwise the hit count changes and nothing visibly happens.
    if (narrowing && shown.length) card.classList.remove('collapsed');
    else if (!narrowing && !state.expandedCats.has(card.dataset.category)) card.classList.add('collapsed');
    const count = card.querySelector('.cat-match');
    if (count) {
      count.textContent = narrowing ? `${shown.length} match${shown.length === 1 ? '' : 'es'}` : '';
      count.hidden = !narrowing;
    }
  });
  show($('#leadsEmpty'), !anyCardVisible);
}

// One place to pick a category: the select lists every category (with its
// selected/total count); choosing one shows just that card, "All" resets.
function populateCatFilter() {
  const sel = $('#catFilter');
  if (!sel) return;
  const cur = state.catFilter || '';
  sel.innerHTML = '<option value="">All categories</option>' + state.categories.map((g) => {
    const n = g.agents.filter((a) => state.selected.has(a.id)).length;
    return `<option value="${esc(g.category)}">${esc(g.category)} (${n}/${g.agents.length})</option>`;
  }).join('');
  sel.value = cur;
}
$('#catFilter')?.addEventListener('change', (e) => { state.catFilter = e.target.value; applyFilters(); });

$$('.chip').forEach((chip) => chip.addEventListener('click', () => {
  $$('.chip').forEach((c) => c.classList.remove('chip-active'));
  chip.classList.add('chip-active');
  state.filter = chip.dataset.filter;
  applyFilters();
}));
$('#leadSearch').addEventListener('input', (e) => { state.search = e.target.value; applyFilters(); });

function renderCustomLeads() {
  const root = $('#customLeadsList');
  root.innerHTML = state.customLeads.map((text, i) => `
    <div class="custom-lead-chip"><span>${esc(text)}</span><span class="x" data-i="${i}" title="Remove">✕</span></div>
  `).join('');
  // An empty list still occupied a gap the size of a card; hide it outright.
  show(root, state.customLeads.length > 0);
  $$('.custom-lead-chip .x', root).forEach((x) => x.addEventListener('click', () => {
    state.customLeads.splice(Number(x.dataset.i), 1);
    renderCustomLeads();
  }));
}

// `prompt()` gave a one-line box with no room to describe a lead, no way to
// see the wizard behind it, and no place to report a generation failure.
function setLeadMode(mode) {
  state.leadMode = mode;
  $$('#leadModeTabs .seg-tab').forEach((t) => t.classList.toggle('active', t.dataset.leadmode === mode));
  $$('[data-leadpanel]').forEach((p) => show(p, p.dataset.leadpanel === mode));
  $('#btnLeadGenerate').textContent = mode === 'own' ? 'Add lead' : 'Generate lead';
}
function openLeadModal() {
  $('#leadDesc').value = '';
  $('#leadName') && ($('#leadName').value = '');
  $('#leadOwn') && ($('#leadOwn').value = '');
  fieldError('#errLead', '');
  setLeadMode('describe');
  show($('#leadModal'), true);
  $('#leadDesc').focus();
}
function closeLeadModal() { show($('#leadModal'), false); }
$('#btnCustomLead').addEventListener('click', openLeadModal);
$('#btnCloseLead').addEventListener('click', closeLeadModal);
$('#btnLeadCancel').addEventListener('click', closeLeadModal);
$('#leadModal').addEventListener('click', (e) => { if (e.target.id === 'leadModal') closeLeadModal(); });

// Reactive engine info modal
$('#btnReactiveInfo')?.addEventListener('click', () => show($('#reactiveModal'), true));
$('#btnCloseReactive')?.addEventListener('click', () => show($('#reactiveModal'), false));
$('#btnReactiveClose2')?.addEventListener('click', () => show($('#reactiveModal'), false));
$('#btnEnableReactive')?.addEventListener('click', () => {
  $('#fieldReactive').checked = true;
  show($('#reactiveModal'), false);
});
$('#reactiveModal')?.addEventListener('click', (e) => { if (e.target.id === 'reactiveModal') show($('#reactiveModal'), false); });

// MCP profile info — link near the MCP Profile select
$('#fieldMcpProfile')?.parentElement?.querySelector('.field-help')?.insertAdjacentHTML('beforeend', ' <button class="btn-link" id="btnMcpProfileInfo">View profiles…</button>');
$('#btnMcpProfileInfo')?.addEventListener('click', () => show($('#mcpProfileModal'), true));
$('#btnCloseMcpProfile')?.addEventListener('click', () => show($('#mcpProfileModal'), false));
$('#btnMcpProfileClose')?.addEventListener('click', () => show($('#mcpProfileModal'), false));
$('#mcpProfileModal')?.addEventListener('click', (e) => { if (e.target.id === 'mcpProfileModal') show($('#mcpProfileModal'), false); });

$$('#leadModeTabs .seg-tab').forEach((t) => t.addEventListener('click', () => setLeadMode(t.dataset.leadmode)));
$('#leadDesc').addEventListener('keydown', (e) => {
  if (e.key === 'Enter' && (e.metaKey || e.ctrlKey)) $('#btnLeadGenerate').click();
});
$('#btnLeadGenerate').addEventListener('click', async () => {
  const mode = state.leadMode || 'describe';
  const btn = $('#btnLeadGenerate');
  const original = btn.textContent;
  // Mode B — the operator's own agent / system prompt, used verbatim.
  if (mode === 'own') {
    const md = $('#leadOwn').value.trim();
    const title = $('#leadName').value.trim();
    if (!md) { fieldError('#errLead', 'Paste your agent markdown or system prompt.'); return; }
    btn.disabled = true; btn.textContent = 'Adding…';
    try {
      const { agent } = await api('/api/leads/custom', {
        method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ title, markdown: md }),
      });
      await loadAgents();
      if (agent) state.selected.add(agent.id);
      renderBoard();
      closeLeadModal();
      toast(`Added and pinned: ${agent?.title || title || 'custom lead'}`, 'ok');
    } catch (e) {
      fieldError('#errLead', e.message);
    } finally {
      btn.disabled = false; btn.textContent = original;
    }
    return;
  }
  // Mode A — Claude writes the agent from a description.
  const text = $('#leadDesc').value.trim();
  if (!text) { fieldError('#errLead', 'Describe what the lead should test.'); return; }
  btn.disabled = true;
  btn.textContent = 'Generating…';
  try {
    const { agent } = await api('/api/leads/generate', {
      method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ description: text }),
    });
    await loadAgents(); // re-read agents_md/ so the new file appears in its category
    if (agent?.id) state.selected.add(agent.id);
    renderBoard();
    closeLeadModal();
    toast(`Generated and pinned: ${agent?.title || title || 'custom lead'}`, 'ok');
  } catch (e) {
    // Fall back to the old behavior — fold the raw text into --focus context
    // — so a missing/logged-out Claude CLI doesn't lose the operator's intent.
    state.customLeads.push(text);
    renderCustomLeads();
    closeLeadModal();
    toast(`Couldn't generate a skill (${e.message}) — kept as a focus hint instead.`, 'warn', 8000);
  } finally {
    btn.disabled = false;
    btn.textContent = original;
  }
});

// Delete a custom lead (the operator's own custom_* agent file) from the board.
async function removeCustomAgent(id, title) {
  if (!confirm(`Remove custom lead “${title || id}”? This deletes its agent file.`)) return;
  try {
    await api(`/api/leads/${encodeURIComponent(id)}`, { method: 'DELETE' });
    state.selected.delete(id);
    await loadAgents();
    renderBoard();
    toast('Custom lead removed', 'ok');
  } catch (e) {
    toast(`Could not remove: ${e.message}`, 'error');
  }
}
$('#btnExpandAll').addEventListener('click', () => {
  const anyCollapsed = $$('.cat-card').some((c) => c.classList.contains('collapsed'));
  state.expandedCats = anyCollapsed ? new Set(state.categories.map((g) => g.category)) : new Set();
  $$('.cat-card').forEach((c) => c.classList.toggle('collapsed', !anyCollapsed));
  $('#btnExpandAll').textContent = anyCollapsed ? 'Collapse all' : 'Expand all';
});
$('#btnSelectAll').addEventListener('click', () => {
  // Respects the current search/filter — selects only what's visible, so a
  // filtered view ("sql") + Select all pins just those leads, not all 412.
  const visible = state.search.trim() ? allAgents().filter((a) => (a.title + ' ' + a.name).toLowerCase().includes(state.search.trim().toLowerCase())) : allAgents();
  visible.forEach((a) => state.selected.add(a.id));
  renderBoard();
});
$('#btnClearAll').addEventListener('click', () => {
  const visible = state.search.trim() ? allAgents().filter((a) => (a.title + ' ' + a.name).toLowerCase().includes(state.search.trim().toLowerCase())) : allAgents();
  visible.forEach((a) => state.selected.delete(a.id));
  renderBoard();
});

// ---------------------------------------------------------------------------
// providers / model (step 4)
// ---------------------------------------------------------------------------

async function loadProviders() {
  try {
    state.providers = await api('/api/providers');
  } catch {
    state.providers = state.providers || [];
  }
  const sel = $('#fieldProvider');
  if (!sel) return; // wizard not present — nothing to populate, but boot continues
  sel.innerHTML = state.providers.map((p) => `<option value="${esc(p.key)}">${esc(p.label)} (${p.kind === 'cli' ? 'API or subscription' : 'API key only'})</option>`).join('');
  sel.addEventListener('change', onProviderChange);
  try {
    const cfg = await api('/api/config/settings');
    // Settings → Engine is the default for new runs; without this the wizard's
    // reactive checkbox stayed checked and every web run used the reactive
    // engine (no tool-recon / URL harvest) even when the operator chose phased.
    const rbox = $('#fieldReactive');
    if (rbox) {
      if (cfg.reactive === 'off') rbox.checked = false;
      else if (cfg.reactive === 'on') rbox.checked = true;
    }
    applyModelDefaults(cfg);
    if (cfg.defaultModel) {
      const parts = cfg.defaultModel.split(':');
      if (parts.length >= 2) {
        sel.value = parts[0];
        onProviderChange(parts.slice(1).join(':'));
        $('#fieldModelSelect').value = parts.slice(1).join(':');
        sanitizeModelSelect();
        // A stale custom id must not override the saved default provider/model.
        const cc = $('#fieldModelCustom');
        if (cc) cc.value = '';
        return;
      }
    }
  } catch {}
  onProviderChange();
}
/// Seed a new run from the saved routing defaults. These only ever pre-fill:
/// anything the operator already typed into the wizard wins, because a default
/// that overwrites a deliberate choice is worse than no default.
function applyModelDefaults(cfg) {
  if (!cfg) return;
  if (Array.isArray(cfg.fallbackModels) && cfg.fallbackModels.length && !state.extraModels?.length) {
    state.extraModels = cfg.fallbackModels.map((ref) => {
      const i = ref.indexOf(':');
      if (i < 0) return null;
      let model = ref.slice(i + 1);
      let authMode = 'api';
      if (model.endsWith(':sub')) { model = model.slice(0, -4); authMode = 'subscription'; }
      return { provider: ref.slice(0, i), model, authMode };
    }).filter(Boolean);
    if (typeof renderExtraModels === 'function') renderExtraModels();
  }
  if (cfg.budget) { const b = $('#fieldBudget'); if (b && !b.value) b.value = cfg.budget; }
  const tl = $('#fieldTokenLimit');
  if (tl && !Number(tl.value) && cfg.tokenLimit) tl.value = String(cfg.tokenLimit);
  // Temperature has no field of its own in the wizard: it lives in the extra
  // options bag the launcher reads, so that is where the default belongs.
  if (cfg.temperature !== '' && cfg.temperature !== undefined && cfg.temperature !== null
      && state.extra && state.extra.temperature === undefined) {
    const t = Number(cfg.temperature);
    if (Number.isFinite(t) && t >= 0 && t <= 2) {
      state.extra.temperature = t;
      if (typeof renderExtraOptions === 'function') renderExtraOptions();
    }
  }
}

function sanitizeModelSelect(prefer) {
  const ms = $('#fieldModelSelect');
  if (!ms) return;
  const opts = [...ms.options].map((o) => o.value);
  if (!opts.length) return;
  if (prefer && opts.includes(prefer)) { ms.value = prefer; return; }
  if (!opts.includes(ms.value)) ms.value = opts[0];
}

function onProviderChange(preferredModel) {
  const prefer = typeof preferredModel === 'string' ? preferredModel : '';
  const p = state.providers.find((x) => x.key === $('#fieldProvider').value) || state.providers[0];
  const modelSel = $('#fieldModelSelect');
  const prev = modelSel.value;
  modelSel.innerHTML = (p?.models || []).map((m) => `<option value="${esc(m)}">${esc(m)}</option>`).join('');
  sanitizeModelSelect(prefer || prev);
  // The seeded list is only a fallback — pull the provider's full live catalog
  // (OpenRouter, OpenAI, DeepSeek, Groq, Gemini, local runtimes, …).
  const provKey = p?.key;
  // If the operator typed a full `provider:model` for a DIFFERENT provider in
  // the custom field, it would silently win over the provider just selected.
  // Clear the override so the dropdown choice is what the run uses.
  const customEl = $('#fieldModelCustom');
  if (customEl && customEl.value.trim()) {
    const cv = customEl.value.trim();
    if (cv.includes(':') && cv.split(':')[0] !== provKey) customEl.value = '';
  }
  if (provKey) {
    // Capture the selection before the async fetch: if the operator changes the
    // model while the catalog is loading, the saved "prefer" must not overwrite
    // that newer choice (the model card and the select would disagree).
    const beforeFetch = modelSel.value;
    api(`/api/providers/${encodeURIComponent(provKey)}/models`).then((r) => {
      if ($('#fieldProvider')?.value !== provKey) return;
      const list = r.models || [];
      if (!list.length) return;
      const untouched = modelSel.value === beforeFetch;
      const keep = (untouched && prefer && list.includes(prefer)) ? prefer : modelSel.value;
      modelSel.innerHTML = list.map((m) => `<option value="${esc(m)}">${esc(m)}</option>`).join('');
      if (list.includes(keep)) modelSel.value = keep;
      sanitizeModelSelect();
      syncAiSummary();
    }).catch(() => {});
  }
  const subBtn = $('#authModeToggle button[data-mode="subscription"]');
  const supportsSub = p?.kind === 'cli';
  subBtn.disabled = !supportsSub;
  subBtn.title = supportsSub ? '' : `${p?.label} has no local CLI subscription mode — API key only.`;
  if (!supportsSub) setAuthMode('api');
  updateAuthModeHelp();
}
function setAuthMode(mode) {
  $$('#authModeToggle button').forEach((b) => b.classList.toggle('selected', b.dataset.mode === mode));
  state.authMode = mode;
  updateAuthModeHelp();
}
function updateAuthModeHelp() {
  const p = state.providers.find((x) => x.key === $('#fieldProvider').value);
  $('#authModeHelp').textContent = state.authMode === 'subscription'
    ? `Uses the locally logged-in ${p?.label || ''} CLI on this machine — no API key needed.`
    : `Uses the API key set for ${p?.label || 'this provider'} in Auth & Keys.`;
}
$$('#authModeToggle button').forEach((b) => b.addEventListener('click', () => { if (!b.disabled) setAuthMode(b.dataset.mode); }));
state.authMode = 'api';

// ---------------------------------------------------------------------------
// mix model — extra models with per-model auth mode
// ---------------------------------------------------------------------------
state.extraModels = [];

function renderExtraModels() {
  const container = $('#extraModels');
  if (!container) return;
  container.innerHTML = state.extraModels.map((em, i) => {
    const prov = state.providers.find((p) => p.key === em.provider) || state.providers[0];
    const supportsSub = prov?.kind === 'cli';
    return `<div class="field-row extra-model-row" data-idx="${i}">
      <div class="field-group">
        <select class="extra-provider" data-idx="${i}">${state.providers.map((p) => `<option value="${esc(p.key)}"${p.key === em.provider ? ' selected' : ''}>${esc(p.label)}</option>`).join('')}</select>
      </div>
      <div class="field-group">
        <select class="extra-model" data-idx="${i}">${(prov?.models || []).map((m) => `<option value="${esc(m)}"${m === em.model ? ' selected' : ''}>${esc(m)}</option>`).join('')}</select>
      </div>
      <div class="field-group">
        <div class="auth-mode-toggle mini">
          <button data-mode="api" class="${em.authMode === 'api' ? 'selected' : ''}" data-idx="${i}">API</button>
          <button data-mode="subscription" class="${em.authMode === 'subscription' ? 'selected' : ''}"${!supportsSub ? ' disabled' : ''} data-idx="${i}">Sub</button>
        </div>
      </div>
      <button class="btn btn-sm btn-danger extra-model-remove" data-idx="${i}" title="Remove">×</button>
    </div>`;
  }).join('');
  container.querySelectorAll('.extra-provider').forEach((sel) => sel.addEventListener('change', (e) => {
    const idx = Number(e.target.dataset.idx);
    const prov = state.providers.find((p) => p.key === e.target.value) || state.providers[0];
    state.extraModels[idx].provider = prov.key;
    state.extraModels[idx].model = prov.models?.[0] || '';
    if (prov.kind !== 'cli') state.extraModels[idx].authMode = 'api';
    renderExtraModels();
  }));
  container.querySelectorAll('.extra-model').forEach((sel) => sel.addEventListener('change', (e) => {
    state.extraModels[Number(e.target.dataset.idx)].model = e.target.value;
  }));
  container.querySelectorAll('.auth-mode-toggle.mini button').forEach((btn) => btn.addEventListener('click', () => {
    if (btn.disabled) return;
    const idx = Number(btn.dataset.idx);
    state.extraModels[idx].authMode = btn.dataset.mode;
    renderExtraModels();
  }));
  container.querySelectorAll('.extra-model-remove').forEach((btn) => btn.addEventListener('click', () => {
    state.extraModels.splice(Number(btn.dataset.idx), 1);
    renderExtraModels();
  }));
}

$('#btnAddModel')?.addEventListener('click', () => {
  const prov = state.providers.find((x) => x.key === $('#fieldProvider').value) || state.providers[0];
  state.extraModels.push({ provider: prov.key, model: prov.models?.[0] || '', authMode: 'api' });
  renderExtraModels();
});

function selectedModel() {
  const custom = $('#fieldModelCustom')?.value.trim() || '';
  return custom || $('#fieldModelSelect')?.value || '';
}

// Anything the operator types wins over the dropdown. A bare model id is
// prefixed with the chosen provider; a full "provider:model" is used verbatim.
function selectedModelRef() {
  const provider = $('#fieldProvider')?.value || '';
  const model = selectedModel();
  if (!model) return '';
  return model.includes(':') ? model : (provider ? `${provider}:${model}` : model);
}

function collectModels() {
  const ref = selectedModelRef();
  const models = [];
  if (ref) {
    const suffix = state.authMode === 'subscription' ? ':sub' : '';
    models.push(`${ref}${suffix}`);
  }
  for (const em of state.extraModels) {
    if (em.provider && em.model) {
      const suffix = em.authMode === 'subscription' ? ':sub' : '';
      models.push(`${em.provider}:${em.model}${suffix}`);
    }
  }
  return models;
}

// ---------------------------------------------------------------------------
// review (step 5)
// ---------------------------------------------------------------------------

/// What the budget controls add up to, in the operator's words. "unlimited"
/// is spelled out rather than left blank, because the absence of a cap is the
/// thing worth confirming before launching.
function budgetSummary() {
  const mode = $('#fieldBudget').value;
  const limit = Number($('#fieldTokenLimit').value) || 0;
  if (mode === 'unlimited' && !limit) return 'unlimited — full run, no cap';
  const parts = [mode, $('#fieldOrder').value];
  if (limit) parts.push(`${limit.toLocaleString()} tokens max`);
  parts.push(`${$('#fieldSampleRoute').value}/route`);
  return parts.join(' · ');
}

/// Gather the Scoping/Guardrails form into the object the server turns into a
/// scope YAML. A hard list is what makes it a boundary; without one the server
/// sends nothing and the run keeps its target+flags behaviour.
function collectScope() {
  const lines = (id) => ($(`#${id}`)?.value || '').split(/[\n,;]+/).map((x) => x.trim()).filter(Boolean);
  const hard = lines('scopeHard');
  const scope = {
    hard,
    exclude: lines('scopeExclude'),
    observeOnly: lines('scopeObserve'),
    allowDestructive: $('#scopeDestructive')?.checked || false,
    allowAccountCreation: $('#scopeAccounts') ? $('#scopeAccounts').checked : true,
    maxAccounts: $('#scopeMaxAccounts')?.value ?? '',
    rateLimit: $('#scopeRate')?.value ?? '',
    forbidden: lines('scopeForbidden'),
    notes: lines('scopeNotes'),
  };
  // Only meaningful when a boundary was actually drawn.
  return hard.length ? scope : undefined;
}

function renderReview() {
  const target = $('#fieldTarget').value.trim();
  const repo = $('#fieldRepo').value.trim();
  const provider = $('#fieldProvider').value;
  const model = selectedModel();
  const items = [
    { k: 'Engagement name', v: $('#fieldName').value.trim() || '(not set)' },
    { k: 'Mode', v: state.mode },
    { k: MODE_LABELS[state.mode].target, v: target || '(not set)', mono: true },
    ...(MODE_LABELS[state.mode].showRepo ? [{ k: 'Source repo', v: repo || '(not set)', mono: true }] : []),
    { k: 'Model', v: collectModels().join(', ') || '(not set)' },
    { k: 'Leads selected', v: `${state.selected.size} of ${allAgents().length}${state.selected.size === 0 ? ' — auto (recon-driven)' : ''}` },
    { k: 'Custom leads', v: String(state.customLeads.length) },
    { k: 'Votes / chain / recon', v: `${$('#fieldVotes').value} / ${$('#fieldChain').value} / ${$('#fieldRecon').value}` },
    { k: 'Max agents', v: $('#fieldMaxAgents').value || 'auto' },
    { k: 'Budget', v: budgetSummary() },
    { k: 'Egress', v: state.authz.transport || 'direct' },
    { k: 'Out-of-band', v: state.authz.oobDomain ? `*.${state.authz.oobDomain}` : 'none — blind classes stay leads' },
    { k: 'Hard scope', v: (() => { const sc = collectScope(); return sc ? `${sc.hard.length} host rule(s) · ${sc.rateLimit || '∞'} req/min${sc.allowDestructive ? ' · writes allowed' : ''}` : 'Target only'; })() },
    { k: 'Intercept', v: $('#fieldIntercept').value === 'off' ? 'direct' : $('#fieldIntercept').value },
    { k: 'Sandbox', v: (() => { const v = $('#fieldSandbox').value; return v === 'auto' ? 'auto (Kali if available)' : v === 'default' ? 'Kali container' : 'this host'; })() },
    { k: 'PoC re-validation', v: $('#fieldRevalidatePoc').checked ? 'on' : 'off' },
    { k: 'OPSEC evasion', v: $('#fieldEvasion')?.checked ? 'on' : 'off' },
    { k: 'C2 / post-exploitation', v: $('#fieldC2')?.checked ? `on${$('#fieldC2Persistence')?.checked ? ' · persistence' : ''}${$('#fieldC2Lateral')?.checked ? ' · lateral' : ''}` : 'off' },
    { k: 'TypeSafe', v: $('#fieldTypesafe') ? $('#fieldTypesafe').value : 'auto' },
    { k: 'Compliance', v: (['fieldCompPci', 'fieldCompHipaa', 'fieldCompSoc2', 'fieldCompGdpr'].map((id) => $(`#${id}`).checked && $(`#${id}`).value).filter(Boolean).join(', ')) || 'none' },
    { k: 'Autonomy', v: $('#fieldAutonomy')?.value || 'standard' },
    { k: 'MCP Profile', v: $('#fieldMcpProfile')?.value || 'auto' },
    { k: 'Reactive engine', v: $('#fieldReactive')?.checked ? 'on' : 'off' },
    { k: 'Target auth', v: state.credsPath ? 'creds file' : state.auth.header ? 'Auth header' : (state.auth.roles.length ? `${state.auth.roles.length} role(s)` : 'Anonymous') },
  ];
  // The plan at a glance: what, where, who. Every other knob sits under Advanced settings.
  const key = new Set(['Engagement name', 'Mode', MODE_LABELS[state.mode].target, 'Source repo', 'Leads selected', 'Target auth', 'Hard scope']);
  items.find((it) => it.k === 'Mode').v = MODE_LABELS[state.mode]?.label || state.mode;
  items.find((it) => it.k === 'Leads selected').v = state.selected.size ? `${state.selected.size} pinned` : 'AI picks from recon';
  const label = { 'Engagement name': 'Name', 'Mode': 'Type', 'Leads selected': 'Agents', 'Target auth': 'Login', 'Hard scope': 'Scope' };
  const cell = (it) => `<div class="review-item"><div class="k">${esc(label[it.k] || it.k)}</div><div class="v${it.mono ? ' mono' : ''}">${esc(it.v)}</div></div>`;
  $('#reviewGrid').innerHTML = items.filter((it) => key.has(it.k)).map(cell).join('');
}

// ---------------------------------------------------------------------------
// launch
// ---------------------------------------------------------------------------

$('#btnLaunch').addEventListener('click', startExploitation);

async function startExploitation() {
  if (!validateStep(0)) { goToStep(0); return; }
  const mode = state.mode;
  const name = $('#fieldName').value.trim();
  const target = $('#fieldTarget').value.trim();
  const repo = $('#fieldRepo').value.trim();
  const provider = $('#fieldProvider').value;
  const model = selectedModel();
  const focusParts = [$('#fieldFocus').value.trim(), ...state.customLeads].filter(Boolean);

  await loadProjectOptions();
  const body = {
    mode,
    name,
    projectId: $('#fieldProject')?.value || undefined,
    target: mode === 'whitebox' ? undefined : target,
    repo: mode === 'whitebox' ? target : (repo || undefined),
    models: collectModels(),
    votes: Number($('#fieldVotes').value) || 3,
    chainDepth: Number($('#fieldChain').value),
    recon: Number($('#fieldRecon').value),
    maxAgents: Number($('#fieldMaxAgents').value) || undefined,
    quick: $('#fieldQuick') ? $('#fieldQuick').checked : false,
    research: $('#fieldResearch') ? $('#fieldResearch').checked : false,
    subscription: state.authMode === 'subscription',
    mcp: $('#fieldMcp').checked,
    agents: state.selected.size && state.selected.size < allAgents().length ? [...state.selected] : [],
    focus: focusParts.join('; ') || undefined,
    objective: $('#fieldObjective').value.trim() || undefined,
    classes: $('#fieldClasses') ? ($('#fieldClasses').value.trim() || undefined) : undefined,
    outOfScope: $('#fieldOutOfScope').value.trim() || undefined,
    // Budget is opt-in: 'unlimited' sends nothing, so a run nobody budgeted is
    // the same full run it was before this control existed.
    budget: $('#fieldBudget').value,
    intercept: $('#fieldIntercept').value,
    sandbox: $('#fieldSandbox').value,
    revalidatePoc: $('#fieldRevalidatePoc').checked,
    evasion: $('#fieldEvasion')?.checked ?? true,
    typesafe: $('#fieldTypesafe') ? $('#fieldTypesafe').value : undefined,
    compliance: ['fieldCompPci', 'fieldCompHipaa', 'fieldCompSoc2', 'fieldCompGdpr'].map((id) => $(`#${id}`).checked && $(`#${id}`).value).filter(Boolean),
    tokenLimit: Number($('#fieldTokenLimit').value) || undefined,
    order: $('#fieldOrder').value,
    samplePerRoute: Number($('#fieldSampleRoute').value) || undefined,
    auth: state.auth.header || undefined,
    roles: state.auth.roles.length ? state.auth.roles : undefined,
    creds: state.credsPath || undefined,
    collectionPath: state.collectionPath || undefined,
    collectionData: state.collectionData || undefined,
    cloudProvider: mode === 'cloud' ? ($('#fieldCloudProvider')?.value || target) : undefined,
    artifactPath: mode === 'mobile' ? state.artifactPath : undefined,
    platform: mode === 'mobile' ? ($('#fieldPlatform')?.value || undefined) : undefined,
    capability: state.authz.capability || undefined,
    inScope: state.authz.inScope.split(/[,;\s]+/).filter(Boolean),
    environment: state.authz.environment,
    policyProfile: state.authz.policyProfile,
    transport: state.authz.transport || undefined,
    oobDomain: state.authz.oobDomain || undefined,
    oobHttp: state.authz.oobHttp || undefined,
    oobDns: state.authz.oobDns || undefined,
    sms: state.authz.sms || undefined,
    scope: collectScope(),
    reactive: $('#fieldReactive')?.checked || false,
    mcpProfile: $('#fieldMcpProfile')?.value || undefined,
    autonomy: $('#fieldAutonomy')?.value || 'standard',
    c2: !!$('#fieldC2')?.checked,
    c2Authorization: $('#fieldC2Auth')?.value.trim() || undefined,
    c2Persistence: !!$('#fieldC2Persistence')?.checked,
    c2Lateral: !!$('#fieldC2Lateral')?.checked,
  };

  $('#btnLaunch').disabled = true;
  $('#btnLaunch').textContent = 'Starting…';
  try {
    const res = await apiFetch('/api/exploit', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'Idempotency-Key': crypto.randomUUID() },
      body: JSON.stringify({ ...body, extraArgs: typeof collectExtraArgs === 'function' ? collectExtraArgs() : {} }),
    });
    const out = await res.json().catch(() => ({}));
    // 409: this engagement is already running — attach to the existing job.
    if (!res.ok && !(res.status === 409 && out.id)) throw new Error(out.error || `/api/exploit → ${res.status}`);
    attachLiveJob(out.id, body.target || body.repo, name, body.agents);
  } catch (e) {
    toast(`Failed to start: ${e.message}`, 'error', 9000);
  } finally {
    $('#btnLaunch').disabled = false;
    $('#btnLaunch').textContent = 'Start Exploitation →';
  }
}

// ---------------------------------------------------------------------------
// live run view
// ---------------------------------------------------------------------------

function bindRunTabs(scopeEl) {
  $$('.run-tab', scopeEl).forEach((tab) => tab.addEventListener('click', () => {
    $$('.run-tab', scopeEl).forEach((t) => t.classList.remove('active'));
    tab.classList.add('active');
    $$('.run-tab-panel', scopeEl).forEach((p) => show(p, p.dataset.tabpanel === tab.dataset.tab));
  }));
}
bindRunTabs($('#liveView'));
bindRunTabs($('#detailView'));

$('#coverageSearch')?.addEventListener('input', () => renderCoverageTab());

const ACTIVE_JOB_KEY = 'ns-active-job';

function attachLiveJob(id, target, name, pinnedAgents) {
  if (state.currentJob?.es) state.currentJob.es.close();
  clearInterval(state.currentJob?.pocPoll);
  state.currentJob = {
    id, es: null, findings: [], target, name, phase: 'starting', agents: 0, agentsDone: 0,
    reportUrl: null, runId: null, pinnedAgents: pinnedAgents || [], pocs: [], pocPoll: null,
    agentStatus: {},
  };
  localStorage.setItem(ACTIVE_JOB_KEY, id);
  state.activeView = 'live';
  markRunUrl('live', '');
  if ($('#agentGrid')) $('#agentGrid').innerHTML = '';
  if ($('#agentPanel')) $('#agentPanel').hidden = true;

  ALL_VIEWS.forEach(v => { const el = $(`#${v}`); if (el) el.hidden = true; });
  show($('#liveView'), true);
  window.scrollTo(0, 0);
  $('#liveTarget').textContent = name || target || '—';
  $('#liveTargetSub').textContent = name ? target : '';
  $('#livePhase').textContent = 'starting';
  $('#phaseDot').style.background = '';
  $('#phaseDot').classList.remove('static');
  $('#logList').innerHTML = '';
  state.tables.live.sev = null;
  state.tables.live.query = '';
  state.coverageFilter = ''; // a pill left over from the last run must not leak into this one
  $('#liveFindingSearch').value = '';
  renderFindings('live');
  $('#progressBar').classList.add('indeterminate');
  $('#progressFill').style.width = '0%';
  $('#progressLabel').textContent = '0 / ? agents';
  updatePinnedLine();
  show($('#btnOpenReport'), false);
  show($('#sendPromptRow'), false);
  show($('#sendPromptHelp'), false);
  termSyncTargets();
  refreshRuns().catch(() => {});

  const es = new EventSource(`/api/exploit/${id}/events`);
  state.currentJob.es = es;
  // One malformed frame must not throw inside the listener (an exception there
  // is invisible except as a dead live view). Parse defensively and drop junk.
  const sseJson = (e) => { try { return JSON.parse(e.data); } catch { return null; } };
  es.addEventListener('log', (e) => { const d = sseJson(e); if (d && typeof d.line === 'string') appendLog(d.line); });
  es.addEventListener('finding', (e) => { const d = sseJson(e); if (d?.finding) addFinding(d.finding); });
  es.addEventListener('agent', (e) => { const a = sseJson(e); if (a && state.currentJob) { (state.currentJob.agentStatus ||= {})[a.name] = { status: a.status, found: a.found || 0 }; renderAgentPanel(state.currentJob.agentStatus); } });
  es.addEventListener('adaptive', (e) => { const d = sseJson(e); if (d) updateAdaptiveTab(d); });
  es.addEventListener('graph', (e) => { const d = sseJson(e); if (d) updateGraphTab(d); });
  es.addEventListener('planner', (e) => { const d = sseJson(e); if (d) updatePlannerTab(d); });
  es.addEventListener('noise', (e) => { const d = sseJson(e); if (d) updateNoiseTab(d); });
  es.addEventListener('lead', (e) => {
    const d = sseJson(e);
    if (d && state.currentJob) {
      (state.currentJob.leads ||= []).push(...(d.leads || []));
      appendLog(`🎯 ${d.count || 0} new lead(s) fed back to the planner${(d.leads || []).length ? ` — ${d.leads.slice(0, 3).join(', ')}` : ''}`);
    }
  });
  es.addEventListener('exploration', (e) => {
    const d = sseJson(e);
    if (d && state.currentJob) {
      state.currentJob.exploration = d;
      const lbl = d.complete ? `✓ Explored ${d.round} round(s), +${d.totalExtra} findings` :
        `Round ${d.round} · ${d.skillsThisRound || '?'} skills · +${d.totalExtra || 0} findings`;
      appendLog(`🧭 ${lbl}`);
    }
  });
  es.addEventListener('snapshot', (e) => { const d = sseJson(e); if (d) applySnapshot(d); });
  es.addEventListener('done', (e) => {
    const d = sseJson(e);
    if (d) applySnapshot(d);
    es.close();
    if (state.currentJob) clearInterval(state.currentJob.pocPoll);
    refreshRuns().catch(() => {});
  });
  es.onerror = () => {
    if (es.readyState === EventSource.CLOSED) return;
    api(`/api/exploit/${id}`).catch(() => {
      es.close();
      clearInterval(state.currentJob?.pocPoll);
      localStorage.removeItem(ACTIVE_JOB_KEY);
      if (state.currentJob?.runId) {
        show($('#liveView'), false); show($('#detailView'), true);
        loadDetail(state.currentJob.runId);
      } else { show($('#liveView'), false); show($('#dashView'), true); }
      state.currentJob = null;
      refreshRuns();
    });
  };

  // PoC scripts are refreshed by the live-extras poll below (it re-reads the
  // same /api/runs/:id payload), so no second poll is needed here.
}

function updatePinnedLine() {
  const el = $('#livePinned');
  const pins = state.currentJob?.pinnedAgents || [];
  const n = pins.length;
  if (!n) { el.textContent = 'auto — recon-driven agent selection (no leads pinned)'; el.title = ''; el.onclick = null; el.classList.remove('expandable'); return; }
  // A /run with every lead pinned (hundreds of agents) must not flood the
  // header and push the tabs off-screen — collapse to a count + preview the
  // operator can click to expand.
  const CAP = 6;
  const render = (expanded) => {
    const shown = expanded ? pins : pins.slice(0, CAP);
    const more = (!expanded && n > CAP) ? ` … +${n - CAP} more` : '';
    el.textContent = `${n} pinned lead(s): ${shown.join(', ')}${more}`;
    el.classList.toggle('expandable', n > CAP);
  };
  let expanded = false;
  render(false);
  el.title = n > CAP ? 'Click to show all pinned leads' : pins.join(', ');
  el.onclick = n > CAP ? () => { expanded = !expanded; render(expanded); el.title = expanded ? 'Click to collapse' : 'Click to show all pinned leads'; } : null;
}

// Resume a live view across a page reload: the server-side job outlives the
// browser tab, so re-attaching just reconnects SSE — the server replays its
// full event buffer (log + findings) on connect.
async function tryResumeActiveJob() {
  const id = localStorage.getItem(ACTIVE_JOB_KEY);
  if (!id) return false;
  try {
    const snap = await api(`/api/exploit/${id}`);
    // Only resume a job that is STILL RUNNING. A finished/stopped job must not
    // hijack every page reload onto its old live screen — clear it and fall
    // through to the normal landing view.
    // The snapshot's lifecycle fields are `phase` and the `interrupted` flag;
    // there is no `state` key, so the old comparisons were always false and a
    // persisted interrupted job re-attached the live view on every reload.
    if (snap.done || snap.interrupted || ['complete', 'stopped', 'interrupted'].includes(snap.phase)) {
      localStorage.removeItem(ACTIVE_JOB_KEY);
      return false;
    }
    attachLiveJob(id, snap.target, snap.name, snap.pinnedAgents);
    return true;
  } catch {
    localStorage.removeItem(ACTIVE_JOB_KEY); // job no longer exists (server restarted, etc.)
    return false;
  }
}

function appendLog(line) {
  const div = document.createElement('div');
  div.className = 'log-line';
  div.textContent = line;
  const list = $('#logList');
  list.appendChild(div);
  list.scrollTop = list.scrollHeight;
  if (term.mode === 'job' && term.xterm) termWrite(line + '\r\n');
  const dot = $('#activityTabDot');
  if (dot) { dot.classList.add('live'); clearTimeout(dot._t); dot._t = setTimeout(() => dot.classList.remove('live'), 3000); }
}

// Only run/whitebox/greybox jobs are REPL-backed (interactive: true) — the
// session keeps reading stdin while the engagement streams, so this is a
// real command line into the SAME process, not a fire-and-forget note.
$('#sendPromptInput').addEventListener('keydown', async (e) => {
  if (e.key !== 'Enter' || !state.currentJob) return;
  const line = e.target.value;
  if (!line.trim()) return;
  e.target.value = '';
  const div = document.createElement('div');
  div.className = 'log-line log-echo';
  div.textContent = `❭ ${line}`;
  const list = $('#logList');
  list.appendChild(div);
  list.scrollTop = list.scrollHeight;
  try {
    await api(`/api/exploit/${state.currentJob.id}/input`, {
      method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ line }),
    });
  } catch (err) {
    appendLog(`[web] couldn't send: ${err.message}`);
  }
});

// What the wire said about a finding's evidence (see the harness's wire pass):
// the harness re-sent the agent's requests itself and/or matched them against
// recorded traffic. A contradiction means the finding cannot stand as proven.
function wireState(f) {
  const ev = f.evidence_data;
  if (!ev) return { key: 'none', rank: 3, label: 'no evidence', title: 'No structured evidence was recorded — nothing to check on the wire.' };
  const w = ev.wire;
  const fromWire = (x) => x && String(x.provenance || '').startsWith('wire:');
  if (w && (w.contradicted || []).length) {
    return { key: 'contradicted', rank: 0, label: 'contradicted', title: w.contradicted.join('\n') };
  }
  const backed = w ? (w.reproduced || 0) + (w.corroborated || 0) + (w.harness_observed || 0) : 0;
  if (backed > 0 || fromWire(ev.attack)) {
    const parts = w ? [`${w.reproduced || 0} re-observed by the harness`, `${w.corroborated || 0} matched recorded traffic`, `${w.harness_observed || 0} harness-made`] : ['harness-observed'];
    return { key: 'verified', rank: 1, label: 'wire-verified', title: parts.join(' · ') };
  }
  if (w) return { key: 'unverified', rank: 2, label: 'unverifiable', title: `${w.unverified || 0} exchange(s) could not be re-observed (mutating verb, scope, missing credentials or network).${(w.absent_from_capture || []).length ? `\nAbsent from the capture: ${w.absent_from_capture.join(', ')}` : ''}` };
  return { key: 'pending', rank: 2, label: 'pending', title: 'Not checked yet — the wire pass runs before final validation.' };
}

// Review status arrives in two spellings: the finding's `review_status` uses
// "needs-review" while graph-node props carry "needs_review". Normalise to the
// hyphenated form so comparisons and badges agree across every view.
function normReview(v) {
  return String(v || '').toLowerCase().replace(/_/g, '-');
}
function reviewStatus(f) {
  return normReview(f.review_status || (f.validated ? 'confirmed' : 'candidate'));
}
// A confidence may be a number or a numeric string (graph props serialise it as
// "0.60"); never call .toFixed on a string, and never print "0.5" next to
// "0.60" in the same report.
function fmtConf(v) {
  if (v === null || v === undefined || v === '') return '—';
  const n = Number(v);
  return Number.isFinite(n) ? n.toFixed(2) : '—';
}

function findingRow(f, idx) {
  const w = wireState(f);
  const st = reviewStatus(f);
  const reg = state.detailRegression?.status?.[f.id];
  const regBadge = reg === 'recurring' ? '<span class="reg-badge reg-recurring" title="Also present in the previous run of this target">recurring</span>'
    : reg === 'new' ? '<span class="reg-badge reg-new" title="Not in the previous run of this target">new</span>' : '';
  return `<tr data-idx="${idx}">
    <td><span class="sev ${sevClass(f.severity)}">${esc(f.severity)}</span></td>
    <td>${esc(f.title)}${regBadge}</td>
    <td class="col-endpoint" title="${esc(f.endpoint)}">${esc(f.endpoint)}</td>
    <td class="col-cwe">${esc(f.cwe)}</td>
    <td><span class="status-badge st-${esc(st)}">${esc(st)}</span></td>
    <td><span class="wire-badge wire-${w.key}" title="${esc(w.title)}">${esc(w.label)}</span></td>
    <td class="col-agent">${esc(f.agent)}</td>
    <td class="col-conf">${fmtConf(f.confidence)}</td>
  </tr>`;
}

// ---------------------------------------------------------------------------
// findings table — sort / filter / severity summary
//
// The table used to render in whatever order the harness emitted findings,
// which puts a LOW above a CRITICAL and makes a 27-row result unreadable.
// Sorting defaults to severity so the worst finding is the first thing on
// screen, and the summary doubles as a one-click severity filter.
// ---------------------------------------------------------------------------

const TABLES = {
  live: { tbody: '#liveFindingsTable tbody', table: '#liveFindingsTable', empty: '#liveFindingsEmpty', count: '#liveFindingsCount', summary: '#liveSevSummary', search: '#liveFindingSearch' },
  detail: { tbody: '#detailFindingsTable tbody', table: '#detailFindingsTable', empty: '#detailFindingsEmpty', count: '#detailFindingsCount', summary: '#detailSevSummary', search: '#detailFindingSearch', kpis: '#detailKpis' },
};
const SEV_ORDER = ['critical', 'high', 'medium', 'low', 'info'];

function tableFindings(which) {
  return which === 'live' ? (state.currentJob?.findings || []) : (state.detailFindings || []);
}

function renderFindings(which) {
  const cfg = TABLES[which];
  const t = state.tables[which];
  const all = tableFindings(which);
  const q = t.query.trim().toLowerCase();

  // Carry the original index: the row click handler looks the finding up by
  // position in the unsorted array.
  let rows = all.map((f, idx) => ({ f, idx }));
  if (t.sev) rows = rows.filter(({ f }) => SEV_ORDER[sevRank(f.severity)] === t.sev);
  if (q) rows = rows.filter(({ f }) => `${f.title} ${f.endpoint} ${f.cwe} ${f.agent} ${f.severity}`.toLowerCase().includes(q));

  const key = t.sort;
  rows.sort((a, b) => {
    let cmp;
    if (key === 'severity') cmp = sevRank(a.f.severity) - sevRank(b.f.severity) || (b.f.confidence || 0) - (a.f.confidence || 0);
    else if (key === 'confidence') cmp = (b.f.confidence || 0) - (a.f.confidence || 0);
    else if (key === 'wire') cmp = wireState(a.f).rank - wireState(b.f).rank;
    else if (key === 'review_status') cmp = reviewStatus(a.f).localeCompare(reviewStatus(b.f));
    else cmp = String(a.f[key] || '').localeCompare(String(b.f[key] || ''));
    return cmp * t.dir;
  });

  t.visible = rows.map(({ f }) => f);
  $(cfg.tbody).innerHTML = rows.map(({ f, idx }) => findingRow(f, idx)).join('');
  if (cfg.kpis) renderKpis(cfg.kpis, all);
  $(cfg.count).textContent = all.length;
  show($(cfg.empty), rows.length === 0);
  $(cfg.empty).textContent = all.length && !rows.length
    ? 'No finding matches this filter.'
    : (which === 'live' ? 'No findings yet.' : 'No findings.');

  const counts = {};
  for (const f of all) { const s = SEV_ORDER[sevRank(f.severity)]; counts[s] = (counts[s] || 0) + 1; }
  $(cfg.summary).innerHTML = SEV_ORDER.filter((s) => counts[s]).map((s) => `
    <button class="sev-pill sev-${s}${t.sev === s ? ' picked' : ''}" data-sev="${s}" title="${t.sev === s ? 'Show all severities' : `Show only ${s}`}">${s} <b>${counts[s]}</b></button>
  `).join('') || '<span class="field-help">No findings yet.</span>';
  $$(`${cfg.summary} .sev-pill`).forEach((btn) => btn.addEventListener('click', () => {
    t.sev = t.sev === btn.dataset.sev ? null : btn.dataset.sev;
    renderFindings(which);
  }));

  $$(`${cfg.table} thead th`).forEach((th) => th.classList.toggle('sorted', th.dataset.sort === key));
  $$(`${cfg.table} thead th`).forEach((th) => th.dataset.dir = th.dataset.sort === key ? (t.dir > 0 ? 'asc' : 'desc') : '');
}

for (const [which, cfg] of Object.entries(TABLES)) {
  $(cfg.search).addEventListener('input', (e) => { state.tables[which].query = e.target.value; renderFindings(which); });
  $$(`${cfg.table} thead th[data-sort]`).forEach((th) => {
    th.addEventListener('click', () => {
      const t = state.tables[which];
      if (t.sort === th.dataset.sort) t.dir *= -1; else { t.sort = th.dataset.sort; t.dir = 1; }
      renderFindings(which);
    });
  });
}

// Click any finding row (live or past-run) to open the full detail modal —
// evidence/impact/remediation/chain plus any PoC script the run wrote.
function bindFindingTableClicks(tbodySel, getFindings, getRunId, getPocs) {
  $(tbodySel).addEventListener('click', (e) => {
    const tr = e.target.closest('tr');
    if (!tr) return;
    const f = getFindings()[Number(tr.dataset.idx)];
    if (f) openFindingModal(f, getPocs(), getRunId());
  });
}
bindFindingTableClicks('#liveFindingsTable tbody', () => state.currentJob?.findings || [], () => state.currentJob?.runId, () => state.currentJob?.pocs || []);
bindFindingTableClicks('#detailFindingsTable tbody', () => state.detailFindings || [], () => state.currentDetailId, () => state.detailPocs || []);

function addFinding(f) {
  state.currentJob.findings.push(f);
  renderFindings('live');
  renderCoverageTab();
  renderSevProgressBar($('#liveSevBar'), state.currentJob?.findings);
}

function renderCoverageTab() {
  const list = $('#coverageList');
  const stats = $('#coverageStats');
  const empty = $('#coverageEmpty');
  const search = $('#coverageSearch');
  if (!list) return;
  const findings = state.currentJob?.findings || [];
  const endpoints = new Map();
  for (const f of findings) {
    const ep = (f.endpoint || '').trim();
    if (!ep) continue;
    const atk = f.evidence_data?.attack;
    const method = (atk?.method || f.method || 'GET').toUpperCase();
    const status = atk?.status || 0;
    const key = `${method} ${ep}`;
    if (!endpoints.has(key)) {
      endpoints.set(key, { method, path: ep, status, findings: [], severities: new Set() });
    }
    const entry = endpoints.get(key);
    entry.findings.push(f);
    entry.severities.add(f.severity);
  }
  const agentStatus = state.currentJob?.agentStatus || {};
  const agentNames = Object.keys(agentStatus);
  const tested = endpoints.size;
  const withFindings = [...endpoints.values()].filter(e => e.findings.length > 0).length;

  if (!tested && !agentNames.length) { list.innerHTML = ''; if (empty) empty.hidden = false; return; }
  if (empty) empty.hidden = true;

  if (stats) {
    stats.innerHTML = `
      <div class="at-stat"><span class="at-stat-k">Endpoints</span><span class="at-stat-v">${tested}</span></div>
      <div class="at-stat"><span class="at-stat-k">With findings</span><span class="at-stat-v" style="color:var(--sev-high-fg)">${withFindings}</span></div>
      <div class="at-stat"><span class="at-stat-k">Clean</span><span class="at-stat-v" style="color:var(--sev-info-fg)">${tested - withFindings}</span></div>
    `;
  }

  const pillsEl = $('#coveragePills');
  if (pillsEl) {
    const all = [...endpoints.values()];
    const reported = all.filter(e => e.findings.length > 0).length;
    const clean = all.filter(e => e.findings.length === 0).length;
    pillsEl.innerHTML = `
      <button class="cv-pill${!state.coverageFilter ? ' active' : ''}" data-cv-filter="">All <span class="cv-pill-count">${tested}</span></button>
      <button class="cv-pill${state.coverageFilter === 'reported' ? ' active' : ''}" data-cv-filter="reported">Reported <span class="cv-pill-count">${reported}</span></button>
      <button class="cv-pill${state.coverageFilter === 'clean' ? ' active' : ''}" data-cv-filter="clean">No issue found <span class="cv-pill-count">${clean}</span></button>
      <span class="cv-progress-label">${reported + clean} of ${tested} checked</span>
    `;
    $$('.cv-pill', pillsEl).forEach(pill => {
      pill.addEventListener('click', () => {
        $$('.cv-pill', pillsEl).forEach(p => p.classList.remove('active'));
        pill.classList.add('active');
        state.coverageFilter = pill.dataset.cvFilter || '';
        renderCoverageTab();
      });
    });
  }

  const q = (search?.value || '').toLowerCase();
  let rows = [...endpoints.values()];
  const cvFilter = state.coverageFilter || '';
  if (cvFilter === 'reported') rows = rows.filter(e => e.findings.length > 0);
  else if (cvFilter === 'clean') rows = rows.filter(e => e.findings.length === 0);
  if (q) rows = rows.filter(e => `${e.method} ${e.path}`.toLowerCase().includes(q));
  rows.sort((a, b) => b.findings.length - a.findings.length || a.path.localeCompare(b.path));

  list.innerHTML = rows.map(e => {
    const badge = e.findings.length ? 'found' : 'tested';
    const statusCls = e.status >= 500 ? 's-5' : e.status >= 400 ? 's-4' : e.status >= 300 ? 's-3' : e.status >= 200 ? 's-2' : '';
    return `<div class="cv-row">
      <span class="cv-method m-${e.method.toLowerCase()}">${esc(e.method)}</span>
      <span class="cv-path">${esc(e.path)}</span>
      ${e.status ? `<span class="cv-status-code ${statusCls}">${e.status}</span>` : ''}
      <span class="cv-status-badge ${badge}">${e.findings.length ? `${e.findings.length} finding(s)` : 'tested'}</span>
    </div>`;
  }).join('');
  const dot = $('#coverageTabDot');
  if (dot) dot.classList.toggle('live', rows.some(e => e.findings.length > 0));
}

// ─── Dashboard stats (DB + cost + coverage) ────────────────────────────────
async function loadDashboardStats() {
  try {
    const [dbStatus, stats, cost, coverage, issues] = await Promise.all([
      api('/api/db/status').catch(() => ({ connected: false, engine: 'file' })),
      api('/api/db/stats').catch(() => null),
      api('/api/cost').catch(() => null),
      api('/api/coverage').catch(() => null),
      api('/api/issues').catch(() => []),
    ]);

    const el = $('#dashboardStats');
    if (!el) return;
    el.hidden = false;

    const dbBadge = dbStatus.connected
      ? '<span class="dash-badge dash-ok">PostgreSQL</span>'
      : '<span class="dash-badge dash-warn">File storage</span>';

    const totalRuns = stats?.total_runs || state.runs.length || 0;

    // Severity breakdown: /api/issues is the authoritative source — db/stats is
    // empty without PostgreSQL and per-run `severities` is often unpopulated.
    const sevCount = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
    for (const f of (Array.isArray(issues) ? issues : [])) {
      const s = (f.severity || '').toLowerCase();
      if (sevCount[s] !== undefined) sevCount[s]++;
    }
    const totalFindings = Array.isArray(issues) && issues.length
      ? issues.length
      : (stats?.total_findings || 0);
    const critFindings = sevCount.critical || stats?.critical_findings || 0;
    const highFindings = sevCount.high || stats?.high_findings || 0;

    const costUsd = cost?.total_usd ? `$${Number(cost.total_usd).toFixed(4)}` : '—';
    const budgetUsd = cost?.budget_usd ? `$${Number(cost.budget_usd).toFixed(2)}` : '∞';

    const covTotal = coverage?.total_classes || 0;
    const covCovered = coverage?.covered || 0;
    const covPct = covTotal > 0 ? Math.round((covCovered / covTotal) * 100) : 0;
    const gaps = coverage?.gaps || [];
    const topGaps = gaps.slice(0, 5).map(g => `<span class="dash-gap">${esc(typeof g === 'string' ? g : g.class || g.name || '')}</span>`).join('');

    const medFindings = sevCount.medium || stats?.medium_findings || 0;
    const lowFindings = sevCount.low || stats?.low_findings || 0;

    el.innerHTML = `
      <div class="dash-row dash-row-main">
        <div class="dash-card dash-card-accent"><div class="dash-val-big">${totalFindings}</div><div class="dash-label">Findings</div></div>
        <div class="dash-card dash-sev-crit"><div class="dash-val-big">${critFindings}</div><div class="dash-label">Critical</div></div>
        <div class="dash-card dash-sev-high"><div class="dash-val-big">${highFindings}</div><div class="dash-label">High</div></div>
        <div class="dash-card dash-sev-med"><div class="dash-val-big">${medFindings}</div><div class="dash-label">Medium</div></div>
        <div class="dash-card dash-sev-low"><div class="dash-val-big">${lowFindings}</div><div class="dash-label">Low</div></div>
      </div>
      <div class="dash-row dash-row-meta">
        <div class="dash-card"><div class="dash-label">Runs</div><div class="dash-val">${totalRuns}</div></div>
        <div class="dash-card"><div class="dash-label">Coverage</div><div class="dash-val">${covPct}%</div></div>
        <div class="dash-card"><div class="dash-label">Cost</div><div class="dash-val">${costUsd}</div></div>
        <div class="dash-card"><div class="dash-label">Budget</div><div class="dash-val">${budgetUsd}</div></div>
      </div>
      ${topGaps ? `<div class="dash-row"><div class="dash-card dash-wide"><div class="dash-label">Coverage Gaps</div><div class="dash-val">${topGaps}</div></div></div>` : ''}
    `;
  } catch { /* dashboard stats are non-critical */ }
}

// Live "what's being tested" grid: one chip per agent, coloured by status.
function renderAgentPanel(statusMap) {
  const grid = $('#agentGrid');
  const panel = $('#agentPanel');
  if (!grid || !panel) return;
  const entries = Object.entries(statusMap || {});
  if (!entries.length) { panel.hidden = true; return; }
  panel.hidden = false;
  const rank = (s, found) => s === 'running' ? 0 : (s === 'done' && found > 0) ? 1 : s === 'pending' ? 2 : s === 'done' ? 3 : 4;
  entries.sort((a, b) => rank(a[1].status, a[1].found) - rank(b[1].status, b[1].found) || a[0].localeCompare(b[0]));
  const cls = (s, found) => s === 'running' ? 'running' : s === 'failed' ? 'failed' : (s === 'done' && found > 0) ? 'found' : s === 'done' ? 'done' : 'pending';
  grid.innerHTML = entries.map(([name, st]) =>
    `<span class="agent-chip ap-${cls(st.status, st.found)}" title="${esc(name)} — ${esc(st.status)}${st.found ? ` · ${st.found} finding(s)` : ''}">${st.status === 'running' ? '<i class="spin"></i>' : ''}${esc(name)}${st.found ? `<b>${st.found}</b>` : ''}</span>`).join('');
  const done = entries.filter(([, s]) => s.status === 'done' || s.status === 'failed').length;
  const run = entries.filter(([, s]) => s.status === 'running').length;
  $('#agentPanel .agent-panel-head > span').textContent = `What's being tested — ${run} running · ${done}/${entries.length} done`;
  renderAgentsTab(statusMap);
  const countEl = $('#liveAgentsCount');
  if (countEl) countEl.textContent = entries.length;
  const dot = $('#agentsTabDot');
  if (dot) dot.classList.toggle('live', run > 0);
}

function renderAgentsTab(statusMap) {
  const grid = $('#agentsTabGrid');
  const stats = $('#agentsTabStats');
  const empty = $('#agentsTabEmpty');
  if (!grid) return;
  const entries = Object.entries(statusMap || {});
  if (!entries.length) { grid.innerHTML = ''; if (empty) empty.hidden = false; return; }
  if (empty) empty.hidden = true;
  const rank = (s, found) => s === 'running' ? 0 : (s === 'done' && found > 0) ? 1 : s === 'pending' ? 2 : s === 'done' ? 3 : 4;
  entries.sort((a, b) => rank(a[1].status, a[1].found) - rank(b[1].status, b[1].found) || a[0].localeCompare(b[0]));
  const cls = (s, found) => s === 'running' ? 'running' : s === 'failed' ? 'failed' : (s === 'done' && found > 0) ? 'found' : s === 'done' ? 'done' : 'pending';
  const running = entries.filter(([, s]) => s.status === 'running').length;
  const done = entries.filter(([, s]) => s.status === 'done' || s.status === 'failed').length;
  const found = entries.reduce((a, [, s]) => a + (s.found || 0), 0);
  const failed = entries.filter(([, s]) => s.status === 'failed').length;
  if (stats) {
    stats.innerHTML = `
      <div class="at-stat"><span class="at-stat-k">Total</span><span class="at-stat-v">${entries.length}</span></div>
      <div class="at-stat"><span class="at-stat-k">Running</span><span class="at-stat-v" style="color:var(--accent)">${running}</span></div>
      <div class="at-stat"><span class="at-stat-k">Done</span><span class="at-stat-v">${done}</span></div>
      <div class="at-stat"><span class="at-stat-k">Findings</span><span class="at-stat-v" style="color:var(--sev-high-fg)">${found}</span></div>
      ${failed ? `<div class="at-stat"><span class="at-stat-k">Errors</span><span class="at-stat-v" style="color:var(--sev-critical-fg)">${failed}</span></div>` : ''}
    `;
  }
  grid.innerHTML = entries.map(([name, st]) => {
    const c = cls(st.status, st.found);
    return `<div class="at-card">
      <span class="at-card-status ${c}"></span>
      <span class="at-card-name ${c}">${esc(name)}</span>
      <span class="at-card-state ${c}">${esc(st.status)}</span>
      ${st.found ? `<span class="at-card-findings">${st.found}</span>` : ''}
    </div>`;
  }).join('');
}

function applySnapshot(snap) {
  if (!snap) return;
  if (snap.agentStatus) {
    if (state.currentJob) state.currentJob.agentStatus = snap.agentStatus;
    renderAgentPanel(snap.agentStatus);
  }
  // The live view may have been torn down (errored stream, navigated away)
  // between the event being queued and this handler running.
  const job = state.currentJob;
  if (!job) return;
  if (snap.id) job.id = snap.id;
  if (snap.phase) job.phase = snap.phase;
  const prevRunId = job.runId;
  if (snap.runId) job.runId = snap.runId;
  if (snap.agents != null) job.agents = snap.agents;
  if (snap.agentsDone != null) job.agentsDone = snap.agentsDone;
  if (snap.reportUrl) job.reportUrl = snap.reportUrl;
  if (snap.done !== undefined) job.done = !!snap.done;
  if (snap.interactive !== undefined) job.interactive = !!snap.interactive;
  if (Array.isArray(snap.findings)) {
    // A reconnect replays a bounded feedTail; the snapshot is authoritative and
    // must replace the local list or older findings silently vanish on F5.
    job.findings = snap.findings;
    renderFindings('live');
    renderCoverageTab();
    renderSevProgressBar($('#liveSevBar'), job.findings);
  }
  if (snap.pinnedAgents?.length && !job.pinnedAgents.length) {
    job.pinnedAgents = snap.pinnedAgents;
    updatePinnedLine();
  }
  const phaseEl = $('#livePhase');
  if (phaseEl && job.phase) phaseEl.textContent = job.phase;
  show($('#sendPromptRow'), job.interactive && !job.done);
  show($('#sendPromptHelp'), job.interactive && !job.done);
  const done = job.agentsDone ?? 0;
  const total = job.agents;
  $('#progressLabel').textContent = total != null && total > 0 ? `${done} / ${total} agents` : `${done} agents done`;
  $('#progressBar').classList.toggle('indeterminate', !total);
  if (total > 0) $('#progressFill').style.width = `${Math.min(100, (done / total) * 100)}%`;
  if (job.reportUrl && job.runId) {
    $('#btnOpenReport').href = `/api/runs/${job.runId}/asset/report.html`;
    show($('#btnOpenReport'), true);
  }
  const paused = (job.phase || '').startsWith('paused');
  $('#btnPauseRun').textContent = paused ? '▶ Continue' : '⏸ Pause';
  $('#btnPauseRun').classList.toggle('btn-warn', paused);
  $('#btnPauseRun').disabled = !!job.done || !job.interactive;
  $('#btnReportNow').disabled = !job.interactive;
  $('#btnDownloadLog').href = `/api/exploit/${job.id}/log`;
  if (job.done) $('#phaseDot').classList.add('static');
  if (job.runId && job.runId !== prevRunId) {
    markRunUrl('live', job.runId);
    refreshRuns().catch(() => {});
  }
  if (job.runId) renderSidebar();
}

$('#btnStopRun').addEventListener('click', async (e) => {
  if (!state.currentJob) return;
  const btn = e.currentTarget;
  btn.disabled = true;
  try {
    await api(`/api/exploit/${state.currentJob.id}/stop`, { method: 'POST' });
  } catch (err) {
    toast(`Couldn't stop the run: ${err.message}`, 'error', 8000);
  } finally {
    btn.disabled = false;
  }
});

// Pause is a toggle against the run's own phase, so the button always says
// what pressing it will do rather than what the run currently is.
$('#btnPauseRun').addEventListener('click', async () => {
  if (!state.currentJob) return;
  const paused = (state.currentJob.phase || '').startsWith('paused');
  const verb = paused ? 'continue' : 'pause';
  try {
    await api(`/api/exploit/${state.currentJob.id}/${verb}`, { method: 'POST' });
    toast(paused ? 'Resuming the run.' : 'Pausing — in-flight agents finish first, findings are kept.', 'ok');
  } catch (e) {
    toast(e.message, 'error', 8000);
  }
});

// Report from where it stopped: the REPL's /report writes from the evidence on
// disk, so a run that is paused, stalled or simply long can be read now.
$('#btnReportNow').addEventListener('click', async () => {
  if (!state.currentJob) return;
  try {
    await api(`/api/exploit/${state.currentJob.id}/report`, { method: 'POST' });
    toast('Building a report from what has been found so far — it appears above when written.', 'ok', 7000);
  } catch (e) {
    toast(e.message, 'error', 8000);
  }
});
function leaveLiveJob() {
  localStorage.removeItem(ACTIVE_JOB_KEY);
  clearInterval(state.currentJob?.pocPoll);
  state.currentJob?.es?.close();
  state.currentJob = null;
  termSyncTargets();
}
$('#btnBackToBoard').addEventListener('click', () => { leaveLiveJob(); switchView('wizard'); });
// Regenerating from the evidence already on disk, rather than re-running the
// engagement: a run whose PDF was never produced (no `typst` at the time, or a
// since-improved template) would otherwise be unreportable.
$('#btnBuildReport').addEventListener('click', async () => {
  const id = state.currentDetailId;
  if (!id) return;
  const btn = $('#btnBuildReport');
  const label = btn.innerHTML;
  btn.disabled = true;
  btn.textContent = 'Generating…';
  try {
    const r = await api(`/api/runs/${encodeURIComponent(id)}/report`, { method: 'POST' });
    toast(r.pdf ? 'Report rebuilt — PDF ready.' : (r.note || 'Report rebuilt.'), r.pdf ? 'ok' : 'warn', 7000);
    await loadDetail(id);
  } catch (e) {
    toast(`Couldn't generate the report: ${e.message}`, 'error', 9000);
  } finally {
    btn.disabled = false;
    btn.innerHTML = label;
  }
});

$('#btnDeleteRun').addEventListener('click', async () => {
  const id = state.currentDetailId;
  if (!id) return;
  const label = $('#detailTarget').textContent || id;
  if (!confirm(`Delete this session permanently?\n\n${label}\n${id}\n\nThis removes the findings, evidence, PoCs and every report artifact for this run. It cannot be undone.`)) return;
  const btn = $('#btnDeleteRun');
  btn.disabled = true;
  try {
    await api(`/api/runs/${encodeURIComponent(id)}`, { method: 'DELETE' });
    toast('Session deleted.', 'ok', 5000);
    clearInterval(state.detailPoll);
    state.currentDetailId = null;
    state.detailLoadedId = null;
    show($('#detailView'), false); show($('#dashView'), false); show($('#wizardView'), true);
    await refreshRuns();
  } catch (e) {
    toast(`Couldn't delete the session: ${e.message}`, 'error', 9000);
  } finally {
    btn.disabled = false;
  }
});

$('#btnRerun')?.addEventListener('click', () => {
  clearInterval(state.detailPoll);
  const target = $('#detailTarget').textContent || '';
  const sub = $('#detailTargetSub').textContent || '';
  const launch = state.detailLaunch;
  switchView('wizard');
  goToStep(0);
  if (launch) {
    if (launch.target) $('#fieldTarget').value = launch.target;
    if (launch.name) $('#fieldName').value = launch.name + ' (re-run)';
    if (launch.repo) $('#fieldRepo').value = launch.repo;
    if (launch.mode) selectMode(launch.mode);
    if (launch.votes) $('#fieldVotes').value = launch.votes;
    if (launch.chainDepth !== undefined) $('#fieldChain').value = launch.chainDepth;
    if (launch.recon) $('#fieldRecon').value = launch.recon;
    if (launch.maxAgents) $('#fieldMaxAgents').value = launch.maxAgents;
    if (launch.quick && $('#fieldQuick')) $('#fieldQuick').checked = true;
    if (launch.research && $('#fieldResearch')) $('#fieldResearch').checked = true;
    if (launch.subscription) state.authMode = 'subscription';
    if (launch.mcp && $('#fieldMcp')) $('#fieldMcp').checked = launch.mcp;
    if (launch.models?.length) {
      const parts = launch.models[0].split(':');
      if (parts.length >= 2) {
        $('#fieldProvider').value = parts[0];
        $('#fieldProvider').dispatchEvent(new Event('change'));
        setTimeout(() => { $('#fieldModelSelect').value = parts.slice(1).join(':'); }, 100);
      }
    }
  } else {
    $('#fieldTarget').value = sub || target;
    $('#fieldName').value = (target || '') + ' (re-run)';
  }
  toast('Settings loaded from previous run. Adjust and launch.', 'ok', 4000);
});

$('#btnDetailBack').addEventListener('click', () => { clearInterval(state.detailPoll); switchView('pentests'); });
$('#btnNewEngagement')?.addEventListener('click', () => { leaveLiveJob(); clearInterval(state.detailPoll); switchView('wizard'); });
if ($('#btnNewPentest2')) $('#btnNewPentest2').addEventListener('click', () => { leaveLiveJob(); clearInterval(state.detailPoll); switchView('wizard'); });

// ---------------------------------------------------------------------------
// Finding detail modal — full evidence/impact/remediation + any PoC script
// ---------------------------------------------------------------------------

function openFindingModal(f, pocs, runId) {
  $('#fmSev').className = `sev ${sevClass(f.severity)}`;
  $('#fmSev').textContent = f.severity || 'info';
  $('#fmTitle').textContent = f.title || '(untitled finding)';

  const cvssRaw = String(f.cvss || '');
  const cvssScore = cvssRaw.match(/[\d.]+/)?.[0] || '';
  const cvssVector = cvssRaw.match(/\(CVSS[^)]*\)/)?.[0] || '';
  const cvssVal = parseFloat(cvssScore) || 0;
  const cvssClass = cvssVal >= 7 ? 'fm-cvss-high' : cvssVal >= 4 ? 'fm-cvss-med' : 'fm-cvss-low';
  const method = (f.evidence_data?.attack?.method || f.method || '').toUpperCase();
  const endpoint = f.endpoint || '';
  const endpointHtml = endpoint
    ? `<div class="fm-endpoint-badge">${method ? `<span class="fm-endpoint-method m-${method.toLowerCase()}">${esc(method)}</span>` : ''}<span class="fm-endpoint-path">${esc(endpoint)}</span></div>`
    : '<span class="fm-meta-value">—</span>';
  const cvssHtml = cvssScore
    ? `<span class="fm-meta-value fm-cvss ${cvssClass}">${esc(cvssScore)}</span>${cvssVector ? `<span class="fm-cvss-vector">${esc(cvssVector)}</span>` : ''}`
    : '<span class="fm-meta-value">—</span>';
  const band = cvssVal >= 9 ? 'Critical' : cvssVal >= 7 ? 'High' : cvssVal >= 4 ? 'Medium' : cvssVal > 0 ? 'Low' : '';
  const rs = normReview(f.review_status || '') || (f.validated ? 'confirmed' : '');
  const STATUS = { confirmed: ['Confirmed', 'ok'], 'needs-review': ['Needs review', 'warn'], needs_review: ['Needs review', 'warn'], rejected: ['Rejected', 'bad'] };
  const [stLabel, stCls] = STATUS[rs] || [rs || 'Unreviewed', 'off'];
  const confNum = Number(f.confidence);
  const confPct = Number.isFinite(confNum) && f.confidence !== '' && f.confidence !== null ? Math.round((confNum <= 1 ? confNum * 100 : confNum)) : null;
  const votes = String(f.votes || '').replace('receipt_missing', 'no wire receipt');
  const sub = [
    `<span class="fm-status ${stCls}">${esc(stLabel)}</span>`,
    f.stage ? `<span class="fm-chip">${esc(String(f.stage).replace(/-/g, ' '))}</span>` : '',
    f.agent ? `<span class="fm-chip mono">${esc(f.agent)}</span>` : '',
  ].join('');
  let subEl = $('#fmSub');
  if (!subEl) { $('#fmTitle').insertAdjacentHTML('afterend', '<div class="fm-sub" id="fmSub"></div>'); subEl = $('#fmSub'); }
  subEl.innerHTML = sub;

  const owasp = f.owasp ? `<span class="fm-cls">${esc(f.owasp)}</span>` : '';
  $('#fmMeta').innerHTML = `
    <div class="fm-stat">
      <div class="fm-stat-k">CVSS</div>
      ${cvssScore ? `<div class="fm-stat-v ${cvssClass}">${esc(cvssScore)}<span class="fm-band">${esc(band)}</span></div>` : '<div class="fm-stat-v muted">—</div>'}
      ${cvssVector ? `<div class="fm-vec" title="${esc(cvssVector)}">${esc(cvssVector.replace(/[()]/g, ''))}</div>` : ''}
    </div>
    <div class="fm-stat">
      <div class="fm-stat-k">Classification</div>
      <div class="fm-cls-row">${f.cwe ? `<span class="fm-cls">${esc(f.cwe)}</span>` : ''}${owasp}${!f.cwe && !owasp ? '<span class="muted">—</span>' : ''}</div>
    </div>
    <div class="fm-stat">
      <div class="fm-stat-k">Confidence</div>
      ${confPct !== null ? `<div class="fm-stat-v">${confPct}<small>%</small></div><div class="fm-bar"><span style="width:${Math.min(100, confPct)}%"></span></div>` : '<div class="fm-stat-v muted">—</div>'}
      ${votes ? `<div class="fm-vec">Votes ${esc(votes)}</div>` : ''}
    </div>
    <div class="fm-stat fm-stat-wide">
      <div class="fm-stat-k">Location</div>
      ${endpoint ? `<div class="fm-loc">${method ? `<span class="fm-endpoint-method m-${method.toLowerCase()}">${esc(method)}</span>` : ''}<code>${esc(endpoint)}</code></div>` : '<span class="muted">—</span>'}
    </div>`;
  void endpointHtml; void cvssHtml;

  const actionsEl = $('#fmActions');
  if (actionsEl) {
    const ico = (d) => `<svg class="ico" viewBox="0 0 24 24" aria-hidden="true">${d}</svg>`;
    actionsEl.innerHTML = `
      <button class="btn btn-primary btn-sm" data-action="graph">${ico('<circle cx="5" cy="12" r="2.2"/><circle cx="19" cy="6" r="2.2"/><circle cx="19" cy="18" r="2.2"/><path d="M7 11 17 7M7 13l10 4"/>')} View in graph</button>
      <button class="btn btn-sm" data-action="retest">${ico('<path d="M20 11a8 8 0 1 0-2.3 5.7"/><path d="M20 4v7h-7"/>')} Re-test</button>
      <button class="btn btn-ghost btn-sm" data-action="copy-md">${ico('<rect x="8" y="8" width="12" height="12" rx="2"/><path d="M16 8V6a2 2 0 0 0-2-2H6a2 2 0 0 0-2 2v8a2 2 0 0 0 2 2h2"/>')} Copy as Markdown</button>
    `;
    actionsEl.querySelector('[data-action="copy-md"]')?.addEventListener('click', () => {
      const md = `## ${f.severity} — ${f.title}\n\n**CVSS:** ${cvssScore || '—'} ${cvssVector} | **CWE:** ${f.cwe || '—'}\n**Location:** ${method} ${endpoint}\n\n${f.impact || f.evidence || ''}\n\n### Remediation\n${f.remediation || '—'}`;
      navigator.clipboard.writeText(md).then(() => toast('Copied as Markdown', 'ok')).catch(() => toast('Clipboard unavailable — copy manually', 'error'));
    });
    actionsEl.querySelector('[data-action="retest"]')?.addEventListener('click', () => {
      $('#btnFindingRetest')?.click();
    });
    actionsEl.querySelector('[data-action="graph"]')?.addEventListener('click', () => openFindingInGraph(f));
  }

  // The report footer ("Identified and validated by NeuroSploit...") gets
  // baked into impact/business_impact by the reporter — strip it from every
  // field so it doesn't repeat per-section, and surface it once at the
  // bottom of the modal instead.
  const ATTRIBUTION_RE = /Identified and validated by NeuroSploit[\s\S]*?Red Team Leaders\.?/gi;
  let attributed = false;
  const clean = (text) => {
    if (!text) return '';
    const stripped = text.replace(ATTRIBUTION_RE, () => { attributed = true; return ''; });
    return stripped.split(/\n\n+/).map((p) => p.trim()).filter(Boolean).join('\n\n');
  };
  // Technical evidence (endpoint/payload/curl) reads as code; prose
  // (description/impact/remediation) reads as a paragraph, not a code block.
  const codeBlock = (label, text) => text
    ? `<div class="field-group"><label class="field-label">${esc(label)}</label><div class="code-wrap"><pre class="poc-pre">${esc(text)}</pre><button class="btn btn-sm copy-btn" onclick="navigator.clipboard.writeText(this.previousElementSibling.textContent).then(()=>{this.textContent='Copied!';setTimeout(()=>this.textContent='Copy',1500)}).catch(()=>{this.textContent='Copy failed';setTimeout(()=>this.textContent='Copy',1500)})">Copy</button></div></div>` : '';
  const proseBlock = (label, text) => text
    ? `<div class="field-group"><label class="field-label">${esc(label)}</label><div class="fm-prose">${esc(text)}</div></div>` : '';

  const impactText = clean(f.impact);
  const bizText = clean(f.business_impact);
  const impactCombined = bizText && bizText !== impactText
    ? [impactText, bizText].filter(Boolean).join('\n\n') : impactText;

  // A reader works through a finding in a fixed order — where is it, what does
  // it mean, how do I fix it, how do I see it myself. The old layout led with
  // an evidence dump, which answers the last question first and the first three
  // not at all.
  $('#fmSection-evidence').innerHTML = findingNarrative(f, clean);
  void impactCombined; void proseBlock;
  $('#fmSection-impact').innerHTML = pocBlock(f, pocs, runId);
  $('#fmSection-remediation').innerHTML = codeBlock('Technical evidence', technicalEvidence(f));
  $('#fmSection-chains').innerHTML =
    ((f.chains_from || []).length ? `<div class="field-help">Chains from: ${esc(f.chains_from.join(', '))}</div>` : '') +
    '';

  // Proof of concept — doctrine tells agents to cite the PoC's file name in
  // `evidence` (see pocs_line() in pipeline.rs), so match on that text first;
  // fall back to whatever the run wrote to pocs/ if nothing was cited.
  // Scripts this finding cites are rendered inside the PoC block above; this
  // list is the run's remaining scripts, so nothing written is hidden.
  const citedIn = `${f.evidence || ''} ${f.payload || ''} ${(f.repro_steps || []).join(' ')}`;
  const allUncited = (pocs || []).filter((p) => !citedIn.includes(p));
  const fWords = [
    ...(f.title || '').toLowerCase().replace(/[^a-z0-9_.-]+/g, ' ').split(/\s+/).filter(w => w.length > 3),
    ...(f.endpoint || '').toLowerCase().replace(/[^a-z0-9_./:-]+/g, ' ').split(/\s+/).filter(Boolean),
    ...(f.location || '').toLowerCase().replace(/[^a-z0-9_./:-]+/g, ' ').split(/\s+/).filter(Boolean),
    (f.agent || '').toLowerCase(),
    (f.cwe || '').toLowerCase(),
  ].filter(Boolean);
  const list = allUncited.filter((p) => {
    const low = p.toLowerCase();
    return fWords.some(w => low.includes(w));
  });
  const pocRoot = $('#fmPocList');
  const pocSection = $('#fmPocSection');
  if (!list.length) {
    pocSection.hidden = true;
    pocRoot.textContent = '';
  } else {
    pocSection.hidden = false;
    pocRoot.innerHTML = list.map((name) => `
      <div class="script-card" data-script="${esc(name)}">
        <div class="script-card-head" aria-expanded="false" onclick="this.setAttribute('aria-expanded',this.getAttribute('aria-expanded')==='true'?'false':'true');this.nextElementSibling.classList.toggle('open');loadScriptContent(this.parentElement,${jsq(runId)},${jsq(name)})">
          <span class="script-icon">&#9654;</span>
          <span class="script-name">pocs/${esc(name)}</span>
          <span class="script-lang">${scriptLang(name)}</span>
          <div class="script-card-actions">
            <a class="btn btn-sm" href="/api/runs/${esc(runId)}/asset/pocs/${esc(name)}" target="_blank" onclick="event.stopPropagation()">Open raw</a>
            <button class="btn btn-sm" onclick="event.stopPropagation();copyScript(this,${jsq(runId)},${jsq(name)})">Copy</button>
          </div>
        </div>
        <div class="script-card-body"><pre class="poc-pre" data-poc="${esc(name)}"></pre></div>
      </div>
    `).join('');
  }
  // Wire evidence — the real request/response pairs behind the finding, plus
  // its re-test history. Loaded on demand; the section hides itself when the
  // finding carries no replayable exchange and has never been re-tested.
  state.fmFinding = { f, runId };
  loadWireEvidence(f, runId);

  show($('#findingModal'), true);
}
$('#btnCloseFinding').addEventListener('click', () => show($('#findingModal'), false));
$('#findingModal').addEventListener('click', (e) => { if (e.target.id === 'findingModal') show($('#findingModal'), false); });

function loadScriptContent(card, runId, name) {
  const pre = card.querySelector(`pre[data-poc="${CSS.escape(name)}"]`) || card.querySelector(`pre[data-cited-poc="${CSS.escape(name)}"]`);
  if (!pre || pre.dataset.loaded) return;
  pre.textContent = 'loading…';
  pre.dataset.loaded = '1';
  apiFetch(`/api/runs/${runId}/asset/pocs/${name}`).then((r) => r.text()).then((txt) => {
    pre.textContent = txt.slice(0, 8000);
  }).catch(() => { pre.textContent = 'failed to load'; });
}

function copyScript(btn, runId, name) {
  apiFetch(`/api/runs/${runId}/asset/pocs/${name}`).then((r) => r.text()).then((txt) => {
    navigator.clipboard.writeText(txt).then(() => {
      btn.textContent = 'Copied!';
      setTimeout(() => { btn.textContent = 'Copy'; }, 1500);
    }).catch(() => toast('Clipboard unavailable — open the raw script instead', 'error'));
  }).catch(() => toast('Could not load the script', 'error'));
}

$('#findingModal').addEventListener('click', (e) => {
  const copyStep = e.target.closest('[data-copy-step]');
  if (copyStep) {
    const pre = copyStep.closest('.step-wrap')?.querySelector('.step');
    if (pre) navigator.clipboard.writeText(pre.textContent).then(() => {
      copyStep.textContent = 'Copied!';
      setTimeout(() => { copyStep.textContent = 'Copy'; }, 1500);
    }).catch(() => toast('Clipboard unavailable — select and copy manually', 'error'));
    return;
  }
  const copyPayload = e.target.closest('[data-copy-payload]');
  if (copyPayload) {
    const pre = copyPayload.closest('.code-wrap')?.querySelector('.poc-pre');
    if (pre) navigator.clipboard.writeText(pre.textContent).then(() => {
      copyPayload.textContent = 'Copied!';
      setTimeout(() => { copyPayload.textContent = 'Copy'; }, 1500);
    }).catch(() => toast('Clipboard unavailable — select and copy manually', 'error'));
  }
});

// ---- wire evidence + per-finding re-test -----------------------------------

const PROV_LABEL = {
  'wire:replay': 'wire · harness replay', 'wire:recorded': 'wire · interceptor',
  'wire:harness': 'wire · harness', '': 'agent-reported',
};
const REPRO_CLASS = { reproduced: 'ok', changed: 'warn', gone: 'bad', unverifiable: 'muted' };

async function loadWireEvidence(f, runId) {
  const summary = $('#fmWireSummary');
  const exRoot = $('#fmWireExchanges');
  summary.innerHTML = '';
  exRoot.innerHTML = '<div class="field-help">loading…</div>';
  let data = {};
  try { data = await api(`/api/runs/${encodeURIComponent(runId)}/findings/${encodeURIComponent(f.id)}/traffic`); } catch { data = {}; }
  // A later modal may have opened while this was in flight.
  if (state.fmFinding?.f?.id !== f.id) return;

  const w = data.wire;
  if (w) {
    const chips = [];
    if (w.reproduced) chips.push(`<span class="wire-chip ok">${w.reproduced} reproduced by replay</span>`);
    if (w.corroborated) chips.push(`<span class="wire-chip ok">${w.corroborated} corroborated on wire</span>`);
    if (w.harness_observed) chips.push(`<span class="wire-chip ok">${w.harness_observed} harness-observed</span>`);
    if (w.unverified) chips.push(`<span class="wire-chip muted">${w.unverified} unverifiable</span>`);
    (w.contradicted || []).forEach((c) => chips.push(`<span class="wire-chip bad" title="${esc(c)}">contradicted</span>`));
    (w.absent_from_capture || []).length && chips.push(`<span class="wire-chip warn">${w.absent_from_capture.length} not seen by interceptor</span>`);
    summary.innerHTML = `<div class="wire-chips">${chips.join('')}</div>` +
      ((w.contradicted || []).length ? `<ul class="wire-contra">${w.contradicted.map((c) => `<li>${esc(c)}</li>`).join('')}</ul>` : '');
  }

  const ex = data.exchanges || [];
  const flows = data.flows || [];
  exRoot.innerHTML =
    (ex.length ? ex.map(exchangeCard).join('') : '') +
    (flows.length ? `<div class="wire-sub">Recorded flows on this endpoint (${flows.length})</div>` + flows.map(flowRow).join('') : '') +
    (!ex.length && !flows.length ? '<div class="field-help">No replayable exchange recorded for this finding. Re-test sends its proof again if one exists.</div>' : '');

  loadRetestHistory(f.id, runId);
}

function exchangeCard(ex) {
  const prov = PROV_LABEL[ex.provenance] ?? ex.provenance ?? 'agent-reported';
  const wireCls = String(ex.provenance || '').startsWith('wire:') ? 'ok' : 'muted';
  const st = ex.status >= 500 ? 'tf-5' : ex.status >= 400 ? 'tf-4' : ex.status >= 300 ? 'tf-3' : ex.status >= 200 ? 'tf-2' : 'tf-0';
  const reqH = Object.entries(ex.request_headers || {}).map(([k, v]) => `${k}: ${v}`).join('\n');
  const resH = Object.entries(ex.headers || {}).map(([k, v]) => `${k}: ${v}`).join('\n');
  const body = (ex.body || '').slice(0, 4000);
  return `<details class="wire-ex">
    <summary>
      <span class="wire-role">${esc(ex.role || '')}</span>
      <span class="method">${esc(ex.method || 'GET')}</span>
      <span class="wire-url" title="${esc(ex.url)}">${esc(ex.url || '')}</span>
      <span class="tf ${st}">${ex.status || '—'}</span>
      ${ex.identity ? `<span class="wire-id">as ${esc(ex.identity)}</span>` : ''}
      <span class="wire-prov ${wireCls}">${esc(prov)}</span>
    </summary>
    <div class="wire-ex-body">
      ${reqH ? `<div class="wire-h"><b>Request headers</b><pre class="poc-pre">${esc(reqH)}</pre></div>` : ''}
      ${resH ? `<div class="wire-h"><b>Response headers</b><pre class="poc-pre">${esc(resH)}</pre></div>` : ''}
      ${body ? `<div class="wire-h"><b>Response body${ex.body.length > 4000 ? ' (first 4 KB)' : ''}</b><pre class="poc-pre">${esc(body)}</pre></div>` : ''}
    </div>
  </details>`;
}

function flowRow(r) {
  const st = r.status >= 500 ? 'tf-5' : r.status >= 400 ? 'tf-4' : r.status >= 300 ? 'tf-3' : r.status >= 200 ? 'tf-2' : 'tf-0';
  return `<div class="wire-flow"><span class="method">${esc(r.method || '')}</span>
    <span class="wire-url" title="${esc(r.url)}">${esc(r.url || '')}</span>
    <span class="tf ${st}">${r.tunnelled ? 'TLS' : r.status || '—'}</span></div>`;
}

async function loadRetestHistory(fid, runId) {
  const root = $('#fmRetestHistory');
  let h = [];
  try { h = (await api(`/api/runs/${encodeURIComponent(runId)}/retests/${encodeURIComponent(fid)}`)).history || []; } catch { h = []; }
  if (state.fmFinding?.f?.id !== fid) return;
  renderRetestHistory(h);
}

function renderRetestHistory(h) {
  const root = $('#fmRetestHistory');
  if (!h.length) { root.innerHTML = ''; return; }
  root.innerHTML = `<div class="retest-hist"><div class="wire-sub">Re-test history</div>${h.slice().reverse().map((e) => {
    const cls = REPRO_CLASS[e.reproduction] || 'muted';
    return `<div class="retest-row"><span class="wire-chip ${cls}">${esc(e.reproduction || 'error')}</span>
      <span class="retest-when">${e.at ? new Date(e.at * 1000).toLocaleString() : ''}</span>
      <span class="retest-detail" title="${esc(e.detail || e.raw || '')}">${esc(e.detail || e.raw || '')}</span></div>`;
  }).join('')}</div>`;
}

$('#btnFindingRetest').addEventListener('click', async (e) => {
  const cur = state.fmFinding;
  if (!cur?.f || !cur.runId) return;
  const btn = e.currentTarget;
  btn.disabled = true; const label = btn.textContent; btn.textContent = '⟳ re-testing…';
  try {
    const r = await api(`/api/runs/${encodeURIComponent(cur.runId)}/retest`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ finding: cur.f.id }) });
    if (state.fmFinding?.f?.id === cur.f.id) renderRetestHistory(r.history || []);
    toast(`Re-test: ${r.result?.reproduction || 'done'}`, (REPRO_CLASS[r.result?.reproduction] === 'bad' ? 'error' : 'ok'));
  } catch (err) {
    toast(`Re-test failed: ${err.message}`, 'error');
  } finally {
    btn.disabled = false; btn.textContent = label;
  }
});

/// Exactly where the problem is: parameter/field/flow, not just the URL.
function locationLine(f) {
  const loc = (f.location || '').trim();
  const ep = (f.endpoint || '').trim();
  if (!loc && !ep) return '(location not recorded)';
  if (!loc) return ep;
  if (!ep || loc.includes(ep)) return loc;
  return `${ep} — ${loc}`;
}

function isSecretHeader(k) {
  const n = k.toLowerCase();
  return n === 'authorization' || n === 'cookie' || n === 'x-api-key' || n.includes('token') || n.includes('secret');
}

/// A pasteable curl for the recorded request. Credentials are redacted: a
/// finding gets shared, and a live session cookie in a document is a new bug.
// AD / SMB / LDAP / Kerberos / SSH findings are reproduced with the tools the
// agent ran, never with curl. Mirrors report::is_http_finding in the harness.
const CLI_TOOLS = ['nxc ', 'netexec ', 'crackmapexec ', 'impacket-', 'secretsdump', 'getuserspns', 'getnpusers', 'psexec', 'wmiexec', 'smbexec',
  'smbclient', 'rpcclient', 'ldapsearch', 'ldapdomaindump', 'bloodhound', 'certipy', 'rubeus', 'mimikatz', 'kerbrute', 'evil-winrm',
  'proxychains', 'chisel', 'ligolo', 'ssh ', 'nmap ', 'hashcat', 'john ', 'responder', 'ntlmrelayx', 'petitpotam', 'coercer',
  'dacledit', 'bloodyad', 'pywhisker', 'gettgt', 'getst', 'ticketer', 'lookupsid', 'enum4linux'];
function isHttpFinding(f) {
  const web = (u) => /^(https?:\/\/|\/)/i.test(String(u || '').trim());
  if (web(f.evidence_data?.attack?.url) || web(f.endpoint) || web(f.affected_endpoint)) return true;
  const blob = `${f.endpoint || ''} ${f.payload || ''}`.toLowerCase();
  const proto = /:(445|389|636|88|22|3389|5985|1433)\b|smb|ldap|kerberos|nxc |netexec|impacket|secretsdump|certipy|evil-winrm|tunnel|proxychains/.test(blob);
  const ep = String(f.endpoint || '');
  return !proto && !!ep.trim() && ep.includes('.') && !ep.includes(' ');
}
function commandLines(text) {
  const out = [];
  for (const raw of String(text || '').split('\n')) {
    const l = raw.trim().replace(/^- /, '').trim();
    const cmd = l.replace(/^[$#] /, '');
    const low = cmd.toLowerCase();
    if (CLI_TOOLS.some((t) => low.startsWith(t) || low.includes(` ${t}`)) && !out.includes(cmd)) out.push(cmd);
  }
  return out;
}
function commandSteps(f) {
  const steps = [];
  const ep = String(f.endpoint || '').trim();
  if (/->|tunnel|via /i.test(ep)) steps.push(`Reach the target through the pivot used during the test:\n${ep}`);
  else if (ep) steps.push(`Target service:\n${ep}`);
  const cmds = String(f.payload || '').split('\n').map((l) => l.trim()).filter(Boolean);
  for (const c of commandLines(f.evidence)) if (!cmds.includes(c)) cmds.push(c);
  if (cmds.length === 1) steps.push(`Run:\n${cmds[0]}`);
  else cmds.forEach((c, i) => steps.push(`Command ${i + 1}:\n${c}`));
  const receipts = String(f.evidence || '').split('\n').map((l) => l.trim()).filter((l) => l && !l.startsWith('PoC:')).slice(0, 4);
  if (receipts.length) steps.push(`Expected result — the run observed:\n${receipts.join('\n')}`);
  const poc = String(f.evidence || '').match(/pocs\/[^\s),]+/);
  if (poc) steps.push(`Full procedure recorded by the agent: ${poc[0].replace(/[.,)]+$/, '')}`);
  return steps;
}

function curlCommand(f) {
  if (!isHttpFinding(f)) return '';
  // POSIX single-quote escaping: close, emit an escaped quote, reopen. Without
  // it a header or URL containing an apostrophe produced a broken command.
  const shq = (s) => `'${String(s ?? '').replace(/'/g, "'\\''")}'`;
  const a = f.evidence_data?.attack;
  if (a) {
    let cmd = 'curl -i -s';
    const m = (a.method || 'GET').toUpperCase();
    if (m !== 'GET') cmd += ` -X ${m}`;
    for (const [k, v] of Object.entries(a.request_headers || {})) {
      cmd += ` \\\n  -H ${shq(`${k}: ${isSecretHeader(k) ? '<redacted — use your own>' : v}`)}`;
    }
    if (f.payload && m !== 'GET') cmd += ` \\\n  --data-raw ${shq(f.payload)}`;
    cmd += ` \\\n  ${shq(a.url)}`;
    return cmd;
  }
  return f.endpoint ? `curl -i -s ${shq(f.endpoint)}` : '';
}

/// Ordered steps: what the agent recorded, or a minimal derived sequence.
function reproSteps(f) {
  if (Array.isArray(f.repro_steps) && f.repro_steps.length) return f.repro_steps;
  if (!isHttpFinding(f)) {
    const cs = commandSteps(f);
    return cs.length ? cs : ['No reproduction commands were recorded for this finding.'];
  }
  const steps = [];
  const ev = f.evidence_data;
  if (ev?.identity_a && ev?.identity_b) {
    steps.push(`As ${ev.identity_a.identity || 'the owner'}:\ncurl -i -s '${ev.identity_a.url}'`);
    steps.push(`As ${ev.identity_b.identity || 'the other identity'}, request the SAME resource:\ncurl -i -s '${ev.identity_b.url}'`);
    steps.push('Compare the two bodies — the second returning the first\u2019s data is the finding.');
    return steps;
  }
  if (ev?.baseline) steps.push(`Baseline — the same resource without the payload:\ncurl -i -s '${ev.baseline.url}'`);
  const curl = curlCommand(f);
  if (curl) steps.push(`Send the request carrying the payload:\n${curl}`);
  if (f.payload) steps.push(`Payload used:\n${String(f.payload).trim()}`);
  return steps.length ? steps : ['No reproduction steps were recorded for this finding.'];
}

/// The measured difference plus the raw exchanges — what turns "it returned a
/// 500" into something a reviewer can check.
function technicalEvidence(f) {
  const ev = f.evidence_data;
  let out = '';
  const ex = (label, x) => {
    if (!x) return '';
    let s = `${label}\n  ${(x.method || 'GET')} ${x.url} → ${x.status}\n`;
    if (x.identity) s += `  identity: ${x.identity}\n`;
    for (const k of ['location', 'set-cookie', 'content-type', 'access-control-allow-origin', 'access-control-allow-credentials', 'x-frame-options', 'content-security-policy', 'retry-after']) {
      const v = (x.headers || {})[k];
      if (v) s += `  ${k}: ${String(v).slice(0, 200)}\n`;
    }
    if (x.body?.trim()) s += `  body (${x.body.length} bytes, excerpt):\n${x.body.trim().slice(0, 1200).split('\n').map((l) => '    ' + l).join('\n')}\n`;
    return s + '\n';
  };
  if (ev?.baseline && ev?.attack) {
    const b = ev.baseline, a = ev.attack;
    const ratio = b.body?.length ? (a.body.length / b.body.length) : 0;
    out += `MEASURED DIFFERENCE\n  baseline : ${b.status} · ${b.body?.length ?? 0} bytes · ${b.elapsed_ms ?? 0} ms\n`
        +  `  attack   : ${a.status} · ${a.body?.length ?? 0} bytes · ${a.elapsed_ms ?? 0} ms\n`
        +  `  delta    : status ${b.status} → ${a.status}, body ${((ratio - 1) * 100).toFixed(0)}%\n`;
    if (ev.repeats?.length) out += `  repeats  : ${ev.repeats.length} recorded\n`;
    out += '\n';
  }
  if (ev?.marker) {
    out += `CONTROLLED MARKER\n  ${ev.marker} — observed: ${ev.marker_observed ? 'yes' : 'no'}`
        +  `${ev.browser_executed ? ' · executed in a real browser' : ''}${ev.callback_received ? ' · out-of-band callback' : ''}\n\n`;
  }
  out += ex('BASELINE', ev?.baseline) + ex('ATTACK', ev?.attack) + ex('AS OWNER', ev?.identity_a) + ex('AS OTHER IDENTITY', ev?.identity_b);
  if (f.evidence?.trim()) out += `AGENT-RECORDED EVIDENCE\n${f.evidence.trim()}\n`;
  return out.trim();
}

/// The proof: numbered steps, then the payload, with any script offered as an
/// extra artifact rather than as the proof itself.
function scriptLang(name) {
  if (name.endsWith('.py')) return 'Python';
  if (name.endsWith('.sh') || name.endsWith('.bash')) return 'Shell';
  if (name.endsWith('.rb')) return 'Ruby';
  if (name.endsWith('.js')) return 'JavaScript';
  if (name.endsWith('.md')) return 'Markdown';
  if (name.endsWith('.yml') || name.endsWith('.yaml')) return 'YAML';
  return 'Script';
}

function pocBlock(f, pocs, runId) {
  const steps = reproSteps(f).map((s, i) => `<li><div class="step-wrap"><pre class="step">${esc(s)}</pre><button class="btn btn-sm copy-btn" data-copy-step="${i}">Copy</button></div></li>`).join('');
  const payload = f.payload?.trim()
    ? `<div class="field-group"><label class="field-label">Payload</label><div class="code-wrap"><pre class="poc-pre">${esc(f.payload.trim())}</pre><button class="btn btn-sm copy-btn" data-copy-payload>Copy</button></div></div>` : '';
  const cited = `${f.evidence || ''} ${f.payload || ''} ${(f.repro_steps || []).join(' ')}`;
  const scripts = (pocs || []).filter((p) => cited.includes(p));
  const scriptBlock = scripts.length
    ? `<div class="field-group"><label class="field-label">Runnable scripts</label>
       <div class="field-help" style="margin-bottom:var(--sp-2)">These scripts automate the proof above.</div>
       ${scripts.map((n) => `<div class="script-card" data-script="${esc(n)}">
         <div class="script-card-head" aria-expanded="false" onclick="this.setAttribute('aria-expanded',this.getAttribute('aria-expanded')==='true'?'false':'true');this.nextElementSibling.classList.toggle('open');loadScriptContent(this.parentElement,${jsq(runId)},${jsq(n)})">
           <span class="script-icon">&#9654;</span>
           <span class="script-name">pocs/${esc(n)}</span>
           <span class="script-lang">${scriptLang(n)}</span>
           <div class="script-card-actions">
             <a class="btn btn-sm" href="/api/runs/${esc(runId)}/asset/pocs/${esc(n)}" target="_blank" onclick="event.stopPropagation()">Open raw</a>
             <button class="btn btn-sm" onclick="event.stopPropagation();copyScript(this,${jsq(runId)},${jsq(n)})">Copy</button>
           </div>
         </div>
         <div class="script-card-body"><pre class="poc-pre" data-cited-poc="${esc(n)}">click to expand…</pre></div>
       </div>`).join('')}</div>`
    : '';
  return `<div class="field-group"><label class="field-label">Proof of concept — step by step</label>
            <ol class="poc-steps">${steps}</ol></div>${payload}${scriptBlock}`;
}

function trimMid(s, n) {
  s = String(s || '');
  return s.length > n ? s.slice(0, n - 1) + '…' : s;
}

// ---------------------------------------------------------------------------
// sidebar — runs history
// ---------------------------------------------------------------------------

async function refreshRuns() {
  let runs;
  try { runs = await api('/api/runs'); } catch { renderSidebar(); return; }
  const sig = (runs || []).map((r) => `${r.id}:${r.state}:${r.findings || 0}`).join('|');
  const prevSig = state.runsSig;
  state.runs = runs || [];
  state.runsSig = sig;
  renderSidebar();
  loadDashboardStats();
  // A run finishing/changing while the operator watches a non-live view must
  // refresh that view too, otherwise the dashboard/pentests list stays stale
  // until a manual reload.
  if (prevSig !== undefined && prevSig !== sig) {
    if (state.activeView === 'dash') renderDashboard();
    else if (state.activeView === 'pentests') loadPentests();
    else if (state.activeView === 'issues') loadIssues();
    else if (state.activeView === 'home') renderHome();
  }
}

const PHASE_ORDER = { starting: 0, recon: 0, planning: 1, exploiting: 2, validating: 2, chaining: 2, complete: 3 };
function stepClassFor(phase, step) {
  const order = ['recon', 'planning', 'exploiting', 'remediation'];
  if (step === 'remediation') return 'pending'; // not automated yet
  const idx = PHASE_ORDER[phase] ?? 0;
  const stepIdx = order.indexOf(step);
  if (stepIdx < idx) return 'done';
  if (stepIdx === idx) return 'active';
  return 'pending';
}

/// Group runs into target folders. Twelve runs of three hosts was a flat list
/// of twelve near-identical rows; the host is what an operator actually scans
/// for, so it becomes the folder and the runs live inside it.
function runFolders(runs) {
  const folders = new Map();
  for (const r of runs) {
    const key = engagementKey(r.target || r.id);
    if (!folders.has(key)) folders.set(key, { key, items: [], ts: 0, findings: 0, severities: {} });
    const f = folders.get(key);
    f.items.push(r);
    f.ts = Math.max(f.ts, r.ts || 0);
    f.findings += r.findings || 0;
    for (const [k, n] of Object.entries(r.severities || {})) f.severities[k] = (f.severities[k] || 0) + n;
  }
  for (const f of folders.values()) f.items.sort((a, b) => (b.ts || 0) - (a.ts || 0));
  return [...folders.values()].sort((a, b) => b.ts - a.ts);
}

/// Same normalization the harness uses for its engagement key, so a folder here
/// and an engagement in the harness's memory mean the same thing.
function engagementKey(target) {
  const t = String(target || '').trim().toLowerCase();
  const noScheme = t.includes('://') ? t.split('://')[1] : t;
  const host = noScheme.split(/[/?#]/)[0].replace(/:\d+$/, '').replace(/^www\./, '');
  return host || t || 'unknown';
}

function worstSeverity(severities) {
  return SEV_ORDER.find((s) => Object.entries(severities || {}).some(([k, n]) => n && SEV_ORDER[sevRank(k)] === s));
}

const SB_OPEN_KEY = 'ns-sb-open';
function openFolders() {
  try { return new Set(JSON.parse(localStorage.getItem(SB_OPEN_KEY) || '[]')); } catch { return new Set(); }
}
function setFolderOpen(key, on) {
  const s = openFolders();
  if (on) s.add(key); else s.delete(key);
  localStorage.setItem(SB_OPEN_KEY, JSON.stringify([...s]));
}

function runButton(r) {
  const btn = document.createElement('button');
  btn.className = 'sb-run' + (state.currentDetailId === r.id ? ' active' : '');
  // Every line here truncates: a long target URL used to run past the
  // sidebar's edge and collide with the main pane.
  const worst = worstSeverity(r.severities);
  btn.innerHTML = `
    <span class="name">${worst ? `<span class="run-dot sev-dot-${worst}" title="worst severity: ${worst}"></span>` : ''}<span class="label">${esc(r.name || r.target)}</span></span>
    <span class="sub">${r.name ? esc(r.target) : esc(r.id)}</span>
    <span class="sub sub-facts"><span>${r.findings} finding${r.findings === 1 ? '' : 's'}</span><span>${esc(timeAgo(r.ts))}</span></span>`;
  btn.title = `${r.name ? r.name + '\n' : ''}${r.target}\n${r.id}${r.ts ? '\n' + new Date(r.ts * 1000).toLocaleString() : ''}`;
  btn.addEventListener('click', () => openRun(r));
  // A hover ✕ so the operator can clear test runs without opening each one.
  const row = document.createElement('div');
  row.className = 'sb-run-row';
  const del = document.createElement('button');
  del.className = 'sb-run-del';
  del.textContent = '✕';
  del.title = 'Delete this session';
  del.setAttribute('aria-label', 'Delete this session');
  del.addEventListener('click', async (e) => {
    e.stopPropagation();
    if (!confirm(`Delete this session permanently?\n\n${r.name || r.target}\n${r.id}\n\nRemoves findings, evidence, PoCs and reports. Cannot be undone.`)) return;
    try {
      await api(`/api/runs/${encodeURIComponent(r.id)}`, { method: 'DELETE' });
      if (state.currentDetailId === r.id) {
        clearInterval(state.detailPoll);
        state.currentDetailId = null; state.detailLoadedId = null;
        show($('#detailView'), false); show($('#wizardView'), true);
      }
      toast('Session deleted.', 'ok', 4000);
      await refreshRuns();
    } catch (err) {
      toast(`Couldn't delete: ${err.message}`, 'error', 8000);
    }
  });
  row.appendChild(btn);
  row.appendChild(del);
  return row;
}

function renderSidebar() {
  const root = $('#sbGroups');
  root.innerHTML = '';
  const q = (state.runFilter || '').trim().toLowerCase();
  const match = (r) => !q || `${r.name} ${r.target} ${r.id}`.toLowerCase().includes(q);
  const runs = state.runs.filter(match);
  const running = runs.filter((r) => r.state === 'running');
  const interrupted = runs.filter((r) => r.state === 'interrupted');
  const past = runs.filter((r) => r.state !== 'running' && r.state !== 'interrupted');

  if (running.length) {
    const wrap = document.createElement('div');
    wrap.className = 'sb-group';
    wrap.innerHTML = `<div class="sb-group-head"><span class="caret">▾</span><span>Running</span><span class="count">${running.length}</span></div><div class="sb-items"></div>`;
    wrap.querySelector('.sb-group-head').addEventListener('click', () => wrap.classList.toggle('collapsed'));
    const items = wrap.querySelector('.sb-items');
    for (const r of running) {
      items.appendChild(runButton(r));
      if (state.currentJob && r.id === state.currentJob.runId) {
        const steps = document.createElement('div');
        steps.className = 'sb-steps';
        steps.innerHTML = ['recon', 'planning', 'exploiting', 'remediation'].map((s) =>
          `<div class="sb-step ${stepClassFor($('#livePhase').textContent, s)}">${s[0].toUpperCase() + s.slice(1)}</div>`).join('');
        items.appendChild(steps);
      }
    }
    root.appendChild(wrap);
  }

  if (interrupted.length) {
    const wrap = document.createElement('div');
    wrap.className = 'sb-group';
    wrap.innerHTML = `<div class="sb-group-head"><span class="caret">▾</span><span>Interrupted</span><span class="count">${interrupted.length}</span></div><div class="sb-items"></div>`;
    wrap.querySelector('.sb-group-head').addEventListener('click', () => wrap.classList.toggle('collapsed'));
    const items = wrap.querySelector('.sb-items');
    for (const r of interrupted) items.appendChild(runButton(r));
    root.appendChild(wrap);
  }

  const folders = runFolders(past);
  if (!folders.length) {
    const empty = document.createElement('div');
    empty.className = 'sb-empty';
    empty.textContent = q ? `No run matches “${q}”.` : 'No runs yet.';
    root.appendChild(empty);
    return;
  }

  const open = openFolders();
  for (const f of folders) {
    const holdsActive = f.items.some((r) => r.id === state.currentDetailId);
    // A search is a request to see what matched — collapsing the results would
    // hide the very thing that was searched for.
    const isOpen = !!q || holdsActive || open.has(f.key);
    const wrap = document.createElement('div');
    wrap.className = 'sb-folder' + (isOpen ? '' : ' collapsed');
    const worst = worstSeverity(f.severities);
    wrap.innerHTML = `
      <div class="sb-folder-head" title="${esc(f.key)} — ${f.items.length} run(s), ${f.findings} finding(s)">
        <span class="caret">▾</span>
        ${worst ? `<span class="run-dot sev-dot-${worst}"></span>` : '<span class="run-dot"></span>'}
        <span class="fname">${esc(f.key)}</span>
        <span class="fmeta">${f.items.length}</span>
      </div>
      <div class="sb-items"></div>`;
    wrap.querySelector('.sb-folder-head').addEventListener('click', () => {
      const nowCollapsed = wrap.classList.toggle('collapsed');
      setFolderOpen(f.key, !nowCollapsed);
    });
    const items = wrap.querySelector('.sb-items');
    for (const r of f.items) items.appendChild(runButton(r));
    root.appendChild(wrap);
  }
}

// Resume an interrupted run from the sidebar: if a persisted job exists for it,
// relaunch it live; otherwise just open its detail (partial findings on disk).
async function resumeFromSidebar(run) {
  let jobs = [];
  try { jobs = await api('/api/exploit'); } catch { /* fall through to detail */ }
  const job = jobs.find((j) => (j.interrupted && j.resumable) && (j.runId === run.id || j.id === run.id || j.id === run.jobId));
  if (job) {
    try {
      await api(`/api/exploit/${job.id}/resume`, { method: 'POST' });
      localStorage.setItem(ACTIVE_JOB_KEY, job.id);
      attachLiveJob(job.id, run.target, run.name, job.pinnedAgents || []);
      await refreshRuns();
      return;
    } catch (e) {
      toast(`Couldn't resume: ${e.message}`, 'error', 8000);
    }
  }
  // No resumable job — show what's on disk.
  show($('#wizardView'), false); show($('#liveView'), false); show($('#dashView'), false); show($('#detailView'), true);
  loadDetail(run.id);
  renderSidebar();
}

// Map a sidebar run (keyed by run-id) to the live harness job that owns it.
// The server keys jobs by UUID and records each job's runId once the CLI prints
// it, so match on that. Returns the job UUID, or null when no live job exists.
async function resolveJobId(run) {
  if (run.jobId) return run.jobId;
  try {
    const jobs = await api('/api/exploit');
    const live = jobs.find((j) => !j.done && !j.interrupted && (j.runId === run.id || j.id === run.id));
    return live ? live.id : null;
  } catch { return null; }
}

/// A run's address. `openRun` bypasses `switchView` because it drives the live
/// and detail views directly, so it has to keep `state.activeView` and the URL
/// in step itself — otherwise back/forward lands on the wrong view.
function markRunUrl(view, runId) {
  state.activeView = view;
  try {
    const u = new URL(location.href);
    u.pathname = ROUTES[view] || '/run';
    if (runId) u.searchParams.set('run', runId); else u.searchParams.delete('run');
    history.replaceState({ view }, '', u);
  } catch { /* non-browser context */ }
}

function openRun(run) {
  if (!run || !run.id) return;
  // Some callers (continuous testing) only know the run id. Resolve the
  // backend's effective state first so a live run still attaches to its SSE
  // job instead of landing on a static detail page.
  if (!run.state) {
    api(`/api/runs/${encodeURIComponent(run.id)}`).then((d) => {
      openRun({
        ...run,
        state: d.status?.state || 'unknown',
        target: run.target || d.status?.target || d.meta?.target || run.id,
        name: run.name || d.name || '',
      });
    }).catch(() => openRun({ ...run, state: 'unknown' }));
    return;
  }
  state.currentDetailId = run.id;
  // Deep link: a run can be opened directly (and in a new tab) via ?run=<id>.
  markRunUrl('detail', run.id);
  const cur = state.currentJob;
  const attached = !!cur && (run.id === cur.runId || run.jobId === cur.id || run.id === cur.id);
  if (run.state === 'running' && attached) {
    markRunUrl('live', run.id);
    show($('#wizardView'), false); show($('#detailView'), false); show($('#dashView'), false); show($('#liveView'), true);
    renderSidebar();
    return;
  }
  // A running job we're not already attached to (e.g. opened in another tab, or
  // just started): reconnect its live stream instead of showing a static detail.
  // The sidebar run is keyed by its run-id (ns-…), but the live job is keyed by
  // its own UUID — so resolve the run-id to the owning job before attaching,
  // otherwise /api/exploit/<run-id> 404s and the activity log stays empty.
  if (run.state === 'running') {
    resolveJobId(run).then((jid) => {
      if (!jid) { // no live job (server restarted): fall back to static detail
        ALL_VIEWS.forEach(id => { const el = $(`#${id}`); if (el) el.hidden = true; });
        show($('#detailView'), true);
        window.scrollTo(0, 0);
        loadDetail(run.id); renderSidebar(); return;
      }
      localStorage.setItem(ACTIVE_JOB_KEY, jid);
      attachLiveJob(jid, run.target, run.name, []);
      markRunUrl('live', run.id);
      renderSidebar();
    });
    return;
  }
  if (run.state === 'interrupted') {
    // Offer to resume where it left off; falls back to the static detail view.
    resumeFromSidebar(run);
    return;
  }
  ALL_VIEWS.forEach(id => { const el = $(`#${id}`); if (el) el.hidden = true; });
  show($('#detailView'), true);
  window.scrollTo(0, 0);
  loadDetail(run.id);
  renderSidebar();
}

// Open a run from ?run=<id> (new tab / shared link).
(async function openDeepLinkedRun() {
  const id = new URLSearchParams(location.search).get('run');
  if (!id) return;
  let run = { id, state: 'unknown' };
  try {
    const runs = await api('/api/runs');
    const hit = (runs || []).find((r) => r.id === id);
    if (hit) run = hit;
  } catch { /* static detail fallback */ }
  openRun(run);
})();

async function loadRegression(id, token) {
  const box = $('#detailRegression');
  let r = null;
  try { r = await api(`/api/runs/${encodeURIComponent(id)}/regression`); } catch { r = null; }
  if (token !== state.detailToken) return;
  if (!r || !r.prev) { state.detailRegression = null; show(box, false); return; }
  state.detailRegression = r;
  renderFindings('detail'); // repaint so the new/recurring badges show
  // Count over the findings actually shown, so the banner matches the table
  // even when a run's findings.json reuses an id.
  const cur = state.detailFindings || [];
  const recurring = cur.filter((f) => r.status?.[f.id] === 'recurring').length;
  const fresh = cur.filter((f) => r.status?.[f.id] === 'new').length;
  const fixed = r.fixed || [];
  const when = r.prev.when ? timeAgo(Math.floor(new Date(r.prev.when).getTime() / 1000)) : '';
  box.innerHTML = `<div class="reg-banner">
    <span class="reg-h">vs previous run</span>
    <span class="muted">${esc(when)}</span>
    <span class="reg-chip reg-new">${fresh} new</span>
    <span class="reg-chip reg-recurring">${recurring} recurring</span>
    <span class="reg-chip reg-fixed">${fixed.length} fixed</span>
    ${fixed.length ? `<details class="reg-fixed-list"><summary>fixed since</summary><ul>${fixed.map((x) => `<li><span class="sev ${sevClass(x.severity)}">${esc(x.severity)}</span> ${esc(x.title)}</li>`).join('')}</ul></details>` : ''}
  </div>`;
  show(box, true);
}

async function loadDetail(id) {
  clearInterval(state.detailPoll);
  // Never leave the operator on a blank/stuck detail view with no feedback:
  // any failure past this point is surfaced as a toast.
  try {
    return await loadDetailInner(id);
  } catch (e) {
    toast(`Couldn't open ${id}: ${e.message}`, 'error', 8000);
  }
}

async function loadDetailInner(id) {
  // A poll for the previously opened run may still be in flight; when it
  // lands it must not repaint that run over the one the operator opened.
  const token = (state.detailToken = (state.detailToken || 0) + 1);
  if (state.detailLoadedId !== id) {
    // A filter left over from the previous run would silently hide findings
    // in the one just opened.
    state.tables.detail.sev = null;
    state.tables.detail.query = '';
    $('#detailFindingSearch').value = '';
    state.detailLoadedId = id;
  }
  const detail = await api(`/api/runs/${encodeURIComponent(id)}`);
  if (token !== state.detailToken) return;
  const target = detail.status?.target || detail.meta?.target || id;
  $('#detailTarget').textContent = detail.name || target;
  $('#detailTargetSub').textContent = detail.name ? target : '';
  $('#detailState').textContent = detail.status?.state || 'unknown';
  state.detailFindings = detail.findings;
  state.detailPocs = detail.pocs || [];
  state.detailLaunch = detail.launch || null;
  state.detailAssets = detail.assets || [];
  state.detailFindingCount = (detail.findings || []).length;
  // Regression vs the previous run of this target — new / recurring badges and a
  // "fixed since" banner. Best-effort: it never blocks the findings table.
  state.detailRegression = null;
  renderFindings('detail');
  loadRegression(id, token);
  // A past run's identity: when it ran, how many agents, what asset the recon
  // decided it was. Previously the page showed only target + state, so two
  // runs of the same target were indistinguishable.
  const facts = [
    detail.status?.ts ? `${new Date(detail.status.ts * 1000).toLocaleString()} · ${timeAgo(detail.status.ts)}` : '',
    detail.status?.agents_ran ? `${detail.status.agents_ran} agents ran` : '',
    detail.meta?.asset || '',
    detail.pocs?.length ? `${detail.pocs.length} PoC script(s)` : '',
    id,
  ].filter(Boolean);
  $('#detailFacts').innerHTML = facts.map((f) => `<span>${esc(f)}</span>`).join('');
  const reportLink = $('#detailOpenReport');
  if (detail.assets.includes('report.html')) {
    reportLink.href = `/api/runs/${encodeURIComponent(id)}/asset/report.html`;
    show(reportLink, true);
  } else show(reportLink, false);
  const reportNav = $('#detailReportNav');
  if (reportNav) {
    if (detail.assets.includes('report.html')) {
      const asset = (name) => `/api/runs/${encodeURIComponent(id)}/asset/${name}`;
      const nFindings = (detail.findings || []).length;
      // The generated report.html has no section anchors (its headings are
      // plain <h2>), so the old "#executive-summary"-style links landed at the
      // top of the page — every "section" lost. Offer the artifacts that exist
      // and route the in-app views, which is where the content actually lives.
      reportNav.innerHTML = `<div class="run-report-nav-title">Report</div>
        <a href="${asset('report.html')}" target="_blank" rel="noopener">Full report (HTML)</a>
        ${detail.assets.includes('report.pdf') ? `<a href="${asset('report.pdf')}" target="_blank" rel="noopener">Download PDF</a>` : ''}
        ${detail.assets.includes('report.md') ? `<a href="${asset('report.md')}" target="_blank" rel="noopener">Markdown source</a>` : ''}
        <a href="#" data-report-tab="findings">Findings (${nFindings})</a>
        <a href="#" data-report-tab="graph">Attack graph</a>`;
      reportNav.hidden = true;
    } else { reportNav.hidden = true; }
  }
  // The PDF is produced by the harness (Typst) when that binary is present, so
  // it is offered only when it actually exists — a dead download button is
  // worse than none.
  // The audit trail travels with the run's evidence; offering it here is what
  // makes "show me what the tool did" a link rather than a support request.
  const auditLink = $('#detailOpenAudit');
  if (detail.assets.includes('audit.jsonl')) {
    auditLink.href = `/api/runs/${encodeURIComponent(id)}/asset/audit.jsonl`;
    show(auditLink, true);
  } else show(auditLink, false);
  const pdfLink = $('#detailOpenPdf');
  if (detail.assets.includes('report.pdf')) {
    pdfLink.href = `/api/runs/${encodeURIComponent(id)}/asset/report.pdf`;
    pdfLink.setAttribute('download', `${id}.pdf`);
    show(pdfLink, true);
  } else show(pdfLink, false);
  const mdLink = $('#detailOpenMd');
  if (mdLink) {
    if (detail.assets.includes('report.md')) { mdLink.href = `/api/runs/${encodeURIComponent(id)}/asset/report.md`; show(mdLink, true); } else show(mdLink, false);
  }
  if (typeof updateReportModal === 'function') updateReportModal();
  afterDetailLoaded(id, detail);
  renderDetailAgents(detail);
  renderDetailCoverage(detail);
  renderSevProgressBar($('#detailSevBar'), detail.findings);
  if (token !== state.detailToken) return;
  if (detail.status?.state === 'running') state.detailPoll = setInterval(() => loadDetail(id), 4000);
}

function renderDetailAgents(detail) {
  const grid = $('#detailAgentsGrid');
  const stats = $('#detailAgentsStats');
  const empty = $('#detailAgentsEmpty');
  const countEl = $('#detailAgentsCount');
  if (!grid) return;
  const agentMap = {};
  for (const f of (detail.findings || [])) {
    const name = f.agent || 'unknown';
    if (!agentMap[name]) agentMap[name] = { status: 'done', found: 0 };
    agentMap[name].found++;
  }
  const totalRan = detail.status?.agents_ran || Object.keys(agentMap).length;
  if (countEl) countEl.textContent = totalRan;
  const entries = Object.entries(agentMap);
  if (!entries.length) { grid.innerHTML = ''; if (empty) empty.hidden = false; return; }
  if (empty) empty.hidden = true;
  entries.sort((a, b) => b[1].found - a[1].found || a[0].localeCompare(b[0]));
  if (stats) {
    stats.innerHTML = `
      <div class="at-stat"><span class="at-stat-k">Total ran</span><span class="at-stat-v">${totalRan}</span></div>
      <div class="at-stat"><span class="at-stat-k">With findings</span><span class="at-stat-v" style="color:var(--sev-high-fg)">${entries.filter(([,s]) => s.found > 0).length}</span></div>
      <div class="at-stat"><span class="at-stat-k">Total findings</span><span class="at-stat-v">${entries.reduce((a,[,s]) => a + s.found, 0)}</span></div>
    `;
  }
  grid.innerHTML = entries.map(([name, st]) =>
    `<div class="at-card agent-row" data-agent="${esc(name)}">
      <span class="at-card-status ${st.found > 0 ? 'found' : 'done'}"></span>
      <span class="at-card-name">${esc(name)}</span>
      <span class="at-card-state done">done</span>
      ${st.found ? `<span class="at-card-findings">${st.found}</span>` : ''}
      <span class="at-card-expand">${st.found ? '▸' : ''}</span>
    </div>`
  ).join('');
  $$('.agent-row[data-agent]', grid).forEach(row => row.addEventListener('click', () => {
    const agentName = row.dataset.agent;
    const agentFindings = (detail.findings || []).filter(f => f.agent === agentName);
    const existing = row.nextElementSibling;
    if (existing?.classList.contains('agent-findings-panel')) {
      existing.remove();
      row.classList.remove('agent-expanded');
      row.querySelector('.at-card-expand').textContent = agentFindings.length ? '▸' : '';
      return;
    }
    if (!agentFindings.length) return;
    row.classList.add('agent-expanded');
    row.querySelector('.at-card-expand').textContent = '▾';
    const panel = document.createElement('div');
    panel.className = 'agent-findings-panel';
    panel.innerHTML = `<div class="afp-header">${agentFindings.length} finding(s) by ${esc(agentName)}</div>
      ${agentFindings.map(f => `<div class="afp-finding" data-fid="${esc(f.id)}">
        <span class="sev ${sevClass(f.severity)}">${esc(f.severity)}</span>
        <span class="afp-title">${esc(f.title)}</span>
        <span class="afp-status">${esc(f.review_status || (f.validated ? 'confirmed' : 'unvalidated'))}</span>
        ${f.endpoint ? `<span class="afp-endpoint mono">${esc(f.endpoint)}</span>` : ''}
      </div>`).join('')}`;
    row.after(panel);
    $$('.afp-finding', panel).forEach(el => el.addEventListener('click', (e) => {
      e.stopPropagation();
      const fid = el.dataset.fid;
      const f = agentFindings.find(x => x.id === fid);
      if (f) openFindingModal(f, detail.pocs || [], state.currentDetailId);
    }));
  }));
}

function renderDetailCoverage(detail) {
  const list = $('#detailCoverageList');
  const stats = $('#detailCoverageStats');
  const empty = $('#detailCoverageEmpty');
  const search = $('#detailCoverageSearch');
  if (!list) return;
  const findings = detail.findings || [];
  const endpoints = new Map();
  for (const f of findings) {
    const ep = (f.endpoint || '').trim();
    if (!ep) continue;
    const atk = f.evidence_data?.attack;
    const method = (atk?.method || f.method || 'GET').toUpperCase();
    const status = atk?.status || 0;
    const key = `${method} ${ep}`;
    if (!endpoints.has(key)) endpoints.set(key, { method, path: ep, status, findings: [] });
    endpoints.get(key).findings.push(f);
  }
  const tested = endpoints.size;
  const withFindings = [...endpoints.values()].filter(e => e.findings.length > 0).length;
  if (!tested) { list.innerHTML = ''; if (empty) empty.hidden = false; return; }
  if (empty) empty.hidden = true;
  if (stats) {
    stats.innerHTML = `
      <div class="at-stat"><span class="at-stat-k">Endpoints</span><span class="at-stat-v">${tested}</span></div>
      <div class="at-stat"><span class="at-stat-k">With findings</span><span class="at-stat-v" style="color:var(--sev-high-fg)">${withFindings}</span></div>
      <div class="at-stat"><span class="at-stat-k">Clean</span><span class="at-stat-v" style="color:var(--sev-info-fg)">${tested - withFindings}</span></div>
    `;
  }
  const render = () => {
    const q = (search?.value || '').toLowerCase();
    let rows = [...endpoints.values()];
    if (q) rows = rows.filter(e => `${e.method} ${e.path}`.toLowerCase().includes(q));
    rows.sort((a, b) => b.findings.length - a.findings.length || a.path.localeCompare(b.path));
    list.innerHTML = rows.map(e => {
      const badge = e.findings.length ? 'found' : 'tested';
      const statusCls = e.status >= 500 ? 's-5' : e.status >= 400 ? 's-4' : e.status >= 300 ? 's-3' : e.status >= 200 ? 's-2' : '';
      return `<div class="cv-row">
        <span class="cv-method m-${e.method.toLowerCase()}">${esc(e.method)}</span>
        <span class="cv-path">${esc(e.path)}</span>
        ${e.status ? `<span class="cv-status-code ${statusCls}">${e.status}</span>` : ''}
        <span class="cv-status-badge ${badge}">${e.findings.length ? `${e.findings.length} finding(s)` : 'tested'}</span>
      </div>`;
    }).join('');
  };
  render();
  if (search) search.oninput = render;
}

// ---------------------------------------------------------------------------
// Auth & Keys modal
// ---------------------------------------------------------------------------

function selectAuthTab(name) {
  $$('.modal-tab').forEach((t) => t.classList.toggle('active', t.dataset.mtab === name));
  $$('.modal-panel').forEach((p) => show(p, p.dataset.mpanel === name));
}

// The tab state survives between opens, so reset it explicitly: opening from
// "Authentication" must show Target login, not whatever tab was used last.
function openAuthModal(tab = 'target') {
  show($('#authModal'), true);
  selectAuthTab(tab);
  renderRoleList();
  $('#credsPath').value = state.credsPath;
  $('#collectionPath').value = state.collectionPath;
  refreshKeyStatus();
}

['#btnOpenAuth2', '#btnOpenAuth3'].forEach((sel) => $(sel)?.addEventListener('click', () => openAuthModal('target')));
$('#btnCloseAuth').addEventListener('click', () => show($('#authModal'), false));
$('#authModal').addEventListener('click', (e) => { if (e.target.id === 'authModal') show($('#authModal'), false); });

$$('.modal-tab').forEach((tab) => tab.addEventListener('click', () => {
  $$('.modal-tab').forEach((t) => t.classList.remove('active'));
  tab.classList.add('active');
  $$('.modal-panel').forEach((p) => show(p, p.dataset.mpanel === tab.dataset.mtab));
}));

$('#authHeader').addEventListener('input', (e) => { state.auth.header = e.target.value.trim(); });
$('#authHeader').value = state.auth.header;
$('#credsPath').addEventListener('input', (e) => { state.credsPath = e.target.value.trim(); });
$('#collectionPath').addEventListener('input', (e) => { state.collectionPath = e.target.value.trim(); });
$('#collectionFile').addEventListener('change', async (e) => {
  const help = $('#collectionHelp');
  const file = e.target.files && e.target.files[0];
  if (!file) { state.collectionData = ''; return; }
  try {
    const text = await file.text();
    let n = 0;
    try {
      const j = JSON.parse(text);
      if (j.log && Array.isArray(j.log.entries)) n = j.log.entries.length;
      else if (j.paths) n = Object.values(j.paths).reduce((a, o) => a + Object.keys(o || {}).length, 0);
      else if (Array.isArray(j.item)) n = JSON.stringify(j.item).match(/"request"/g)?.length || 0;
    } catch { throw new Error('not valid JSON (convert a YAML spec to JSON first)'); }
    state.collectionData = text;
    state.collectionPath = ''; // uploaded content wins over a path
    help.textContent = `Loaded ${file.name}${n ? ` — ~${n} endpoint(s)` : ''}. Tested as known surface.`;
  } catch (err) {
    state.collectionData = '';
    help.textContent = `Could not read collection: ${err.message}`;
  }
});

$('#capToken').addEventListener('input', (e) => {
  state.authz.capability = e.target.value.trim();
  // Decode the claims for display only. This is NOT verification — the
  // signature is checked by the harness, which holds the key; showing a
  // "valid" badge here would be the browser vouching for something it cannot
  // check.
  const el = $('#capStatus');
  const t = state.authz.capability;
  if (!t) { el.textContent = ''; el.className = 'field-status'; return; }
  try {
    const body = t.replace(/^ns-cap\.v1\./, '').split('.')[0];
    const claims = JSON.parse(atob(body.replace(/-/g, '+').replace(/_/g, '/')));
    const left = claims.expires_at ? Math.round((claims.expires_at - Date.now() / 1000) / 3600) : null;
    el.className = 'field-status ' + (left !== null && left <= 0 ? 'bad' : 'ok');
    el.textContent = `claims (unverified here — the harness checks the signature): ${claims.issuer} → ${claims.subject} · ${(claims.scope || []).join(', ')} · ${claims.environment} · max ${claims.max_action}` +
      (left === null ? '' : left <= 0 ? ' · EXPIRED' : ` · ${left}h left`);
  } catch {
    el.className = 'field-status bad';
    el.textContent = 'not a readable ns-cap.v1 token';
  }
});
$('#inScope').addEventListener('input', (e) => { state.authz.inScope = e.target.value; });
$('#envSelect').addEventListener('change', (e) => { state.authz.environment = e.target.value; });
$('#policySelect').addEventListener('change', (e) => { state.authz.policyProfile = e.target.value; });
// Egress and OOB live with authorization, not with run settings: they decide
// WHICH network is being tested, which is an authorization question.
for (const [id, key] of [['transportSpec', 'transport'], ['oobDomain', 'oobDomain'], ['oobHttp', 'oobHttp'], ['oobDns', 'oobDns'], ['smsSpec', 'sms']]) {
  $(`#${id}`).addEventListener('input', (e) => { state.authz[key] = e.target.value.trim(); });
}

function renderRoleList() {
  const root = $('#roleList');
  root.innerHTML = state.auth.roles.map((r, i) => `
    <div class="role-row">
      <input class="role-name" data-i="${i}" data-f="name" placeholder="role name" value="${esc(r.name)}" />
      <input data-i="${i}" data-f="header" placeholder="Authorization: Bearer ..." value="${esc(r.header)}" />
      <button class="icon-btn" data-i="${i}" data-remove>✕</button>
    </div>
  `).join('');
  $$('input[data-f]', root).forEach((inp) => inp.addEventListener('input', (e) => {
    state.auth.roles[Number(e.target.dataset.i)][e.target.dataset.f] = e.target.value;
  }));
  $$('[data-remove]', root).forEach((btn) => btn.addEventListener('click', () => {
    state.auth.roles.splice(Number(btn.dataset.i), 1);
    renderRoleList();
  }));
}
$('#btnAddRole').addEventListener('click', () => { state.auth.roles.push({ name: '', header: '' }); renderRoleList(); });

async function refreshKeyStatus() {
  try { state.keys = await api('/api/keys'); } catch { state.keys = []; }
  const root = $('#providerKeyList');
  root.innerHTML = state.providers.map((p) => {
    const set = state.keys.find((k) => k.provider === p.key)?.set;
    return `
      <div class="provider-row">
        <span class="dot ${set ? 'set' : ''}"></span>
        <span class="p-name">${esc(p.label)}</span>
        <span class="p-kind">${p.kind === 'cli' ? 'cli+api' : 'api only'}</span>
        <input type="password" data-provider="${esc(p.key)}" placeholder="${set ? '•••••••• (set — enter to replace)' : 'paste API key'}" />
        <button class="btn btn-sm" data-save="${esc(p.key)}">Save</button>
        <span class="key-verify" data-verify="${esc(p.key)}"></span>
      </div>
    `;
  }).join('');
  const doSave = async (btn) => {
    const provider = btn.dataset.save;
    const input = root.querySelector(`input[data-provider="${provider}"]`);
    const vtag = root.querySelector(`[data-verify="${provider}"]`);
    const key = input.value.trim();
    if (!key) return;
    btn.disabled = true; const label = btn.textContent; btn.textContent = 'Saving…';
    if (vtag) { vtag.className = 'key-verify checking'; vtag.textContent = '· verifying…'; }
    try {
      // Save verifies the key server-side with a cheap authenticated call.
      const r = await api('/api/keys', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ provider, key }) });
      input.value = '';
      const v = r.verify || { ok: null, message: 'saved' };
      if (vtag) {
        vtag.className = `key-verify ${v.ok === true ? 'ok' : v.ok === false ? 'bad' : 'unknown'}`;
        vtag.textContent = v.ok === true ? '✓ valid' : v.ok === false ? '✗ ' + v.message : '• ' + v.message;
      }
      toast(v.ok === true ? `${provider}: key valid` : v.ok === false ? `${provider}: ${v.message}` : `${provider}: ${v.message}`, v.ok === false ? 'error' : 'ok');
      // Refresh the set-dots but keep the verify tag we just set.
      state.keys = await api('/api/keys').catch(() => state.keys);
      const dot = root.querySelector(`[data-save="${provider}"]`)?.closest('.provider-row')?.querySelector('.dot');
      if (dot) dot.classList.add('set');
    } catch (e) {
      if (vtag) { vtag.className = 'key-verify bad'; vtag.textContent = '✗ ' + e.message; }
    } finally {
      btn.disabled = false; btn.textContent = label;
    }
  };
  $$('[data-save]', root).forEach((btn) => btn.addEventListener('click', () => doSave(btn)));
  $$('input[data-provider]', root).forEach((inp) => inp.addEventListener('keydown', (e) => {
    if (e.key === 'Enter') root.querySelector(`[data-save="${inp.dataset.provider}"]`)?.click();
  }));
}

// ---------------------------------------------------------------------------
// Terminal dock — the real CLI harness, rendered by xterm.js
//
// The old drawer was a <div> holding text: the harness's ANSI (colour, the
// box-drawn /status panel, its spinners) arrived stripped, long lines rewrapped
// mid-glyph, and it floated over the wizard's primary button. This is the same
// arrangement the Unistrike console uses — a terminal emulator fed the child
// process's raw stdout — docked so it takes vertical space instead of covering
// the page.
//
// One difference matters and shapes the code below: there is no PTY here (the
// server has no native deps), so the child sees a pipe and never echoes what
// is typed. The line editor — echo, cursor, history, Tab completion — is
// therefore local, and only completed lines cross the wire.
// ---------------------------------------------------------------------------

const SLASH_COMMANDS = [
  '/agents', '/attach', '/auth', '/burp', '/chain', '/clear', '/config', '/context', '/continue',
  '/creds', '/exclude', '/exit', '/expand', '/feed', '/finding', '/findings', '/focus', '/full',
  '/go', '/goal', '/help', '/history', '/idle', '/instructions', '/integrations', '/key', '/log',
  '/mcp', '/model', '/models', '/objective', '/offline', '/onboard', '/only', '/proxy', '/providers',
  '/quit', '/recon', '/repo', '/report', '/results', '/resume', '/retest', '/revalidate', '/run',
  '/runs', '/scope-out', '/show', '/status', '/stop', '/subscription', '/target', '/temp-email',
  '/theme', '/timeout', '/useragent', '/validate', '/votes',
];

const term = {
  xterm: null, fit: null, ro: null,
  mode: 'session',        // 'session' = standalone REPL · 'job' = the live engagement
  replId: null, es: null,
  line: '', cursor: 0,
  history: [], hIdx: null, stash: '',
  booted: false,
};

function termColors() {
  // Read the theme tokens rather than hardcoding: the console has a light mode,
  // and a terminal with its own fixed palette looks pasted in.
  const css = getComputedStyle(document.documentElement);
  const v = (n, fb) => (css.getPropertyValue(n) || '').trim() || fb;
  return {
    background: v('--term-bg', '#0f0e10'),
    foreground: v('--term-fg', '#d8d5cf'),
    cursor: v('--accent', '#e08a3e'),
    selectionBackground: v('--accent-soft', '#3a2a16'),
  };
}

function termStatus(stateName, text) {
  $('#termDot').dataset.state = stateName;
  $('#termStatus').textContent = text;
}
function termAlert(msg, kind = 'warn') {
  const el = $('#termAlert');
  el.textContent = msg || '';
  el.dataset.kind = kind;
  show(el, !!msg);
}

function termFit() {
  if (!term.fit || !term.xterm || $('#termDock').hidden) return;
  try { term.fit.fit(); } catch { /* container measured 0 — nothing to fit to */ }
}

function termEnsure() {
  if (term.xterm) return true;
  if (typeof Terminal === 'undefined') {
    termAlert("xterm.js didn't load — the terminal can't run. Check /vendor/xterm.js is being served.", 'error');
    termStatus('error', 'unavailable');
    return false;
  }
  term.xterm = new Terminal({
    fontFamily: getComputedStyle(document.documentElement).getPropertyValue('--mono').trim() || 'monospace',
    fontSize: 13,
    lineHeight: 1.3,
    cursorBlink: true,
    convertEol: true,   // the harness writes bare \n; without this every line stair-steps
    scrollback: 8000,
    theme: termColors(),
  });
  if (window.FitAddon?.FitAddon) {
    term.fit = new window.FitAddon.FitAddon();
    term.xterm.loadAddon(term.fit);
  }
  term.xterm.open($('#termHost'));
  term.xterm.onData(termOnData);
  if (window.ResizeObserver) {
    // The dock is user-resizable and the sidebar collapses — both change the
    // terminal's box without firing a window resize.
    term.ro = new ResizeObserver(() => termFit());
    term.ro.observe($('#termHost'));
  }
  window.addEventListener('resize', termFit);
  // Cell width is measured from the font; re-fit once it has actually loaded so
  // the last column is not clipped by a stale measurement.
  if (document.fonts?.ready) document.fonts.ready.then(() => termFit());
  setTimeout(termFit, 150);
  return true;
}

function termWrite(s) { term.xterm?.write(s); }
function termNote(s) { termWrite(`\x1b[2m${s}\x1b[0m\r\n`); }

/* ---- local line editing ---- */

function termSetLine(s) {
  if (!term.xterm) return;
  if (term.cursor > 0) termWrite(`\x1b[${term.cursor}D`);
  termWrite('\x1b[K' + s);
  term.line = s;
  term.cursor = s.length;
}

function termInsert(s) {
  const rest = term.line.slice(term.cursor);
  term.line = term.line.slice(0, term.cursor) + s + rest;
  term.cursor += s.length;
  termWrite(s + rest);
  if (rest.length) termWrite(`\x1b[${rest.length}D`);
}

function termBackspace() {
  if (term.cursor === 0) return;
  term.line = term.line.slice(0, term.cursor - 1) + term.line.slice(term.cursor);
  term.cursor--;
  const rest = term.line.slice(term.cursor);
  termWrite('\b' + rest + ' ' + `\x1b[${rest.length + 1}D`);
}

function termComplete() {
  const word = term.line.slice(0, term.cursor);
  if (!word.startsWith('/') || word.includes(' ')) return;
  const hits = SLASH_COMMANDS.filter((c) => c.startsWith(word));
  if (!hits.length) return;
  if (hits.length === 1) { termInsert(hits[0].slice(word.length) + ' '); return; }
  // Complete as far as the candidates agree, then show what's left to choose.
  let common = hits[0];
  for (const h of hits) { while (!h.startsWith(common)) common = common.slice(0, -1); }
  const line = term.line;
  termWrite('\r\n' + hits.join('  ') + '\r\n');
  // Rebuild from the raw line: `common` already carries the typed prefix, and
  // the tail after the cursor must be preserved (the old code could duplicate
  // or drop it when completing mid-line).
  term.line = ''; term.cursor = 0;
  termSetLine(common.length > word.length ? common + line.slice(word.length) : line);
}

async function termSubmit() {
  const line = term.line;
  termWrite('\r\n');
  term.line = ''; term.cursor = 0; term.hIdx = null;
  if (line.trim()) {
    term.history.push(line);
    if (term.history.length > 200) term.history.shift();
  }
  try {
    if (term.mode === 'job') {
      const job = state.currentJob;
      if (!job) { termNote('no live engagement attached — switch the target back to the standalone session.'); return; }
      await api(`/api/exploit/${job.id}/input`, {
        method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ line }),
      });
    } else {
      if (!term.replId) await termConnect();
      await api(`/api/repl/${term.replId}/input`, {
        method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ data: line + '\n' }),
      });
    }
  } catch (e) {
    termWrite(`\x1b[31m[web] couldn't send: ${e.message}\x1b[0m\r\n`);
  }
}

async function termInterrupt() {
  termWrite('^C\r\n');
  term.line = ''; term.cursor = 0;
  try {
    if (term.mode === 'job' && state.currentJob) {
      // The engagement's own graceful stop — a raw SIGINT would kill the run
      // before it validates and reports what it already found.
      await api(`/api/exploit/${state.currentJob.id}/stop`, { method: 'POST' });
      termNote('sent /stop to the engagement (validate what is found so far, then report).');
    } else if (term.replId) {
      await api(`/api/repl/${term.replId}/input`, {
        method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ data: '\x03' }),
      });
    }
  } catch (e) { termNote(`interrupt failed: ${e.message}`); }
}

function termOnData(data) {
  // A paste arrives as one chunk and may carry newlines: split it so each line
  // is submitted, instead of shipping embedded \n the REPL would mis-read.
  if (data.length > 1 && !data.startsWith('\x1b') && /[\r\n]/.test(data)) {
    const parts = data.split(/\r?\n/);
    parts.forEach((part, i) => {
      if (part) termInsert(part);
      if (i < parts.length - 1) termSubmit();
    });
    return;
  }
  switch (data) {
    case '\r': case '\n': return void termSubmit();
    case '\x7f': case '\b': return termBackspace();
    case '\x03': return void termInterrupt();
    case '\x0c': return termClear();                       // Ctrl-L
    case '\x15': return termSetLine('');                   // Ctrl-U
    case '\x0b': {                                         // Ctrl-K — kill to end
      const keep = term.line.slice(0, term.cursor);
      const killed = term.line.length - keep.length;
      term.line = keep;
      if (killed) termWrite('\x1b[K');
      return;
    }
    case '\x01': case '\x1b[H':                            // Ctrl-A / Home
      if (term.cursor) { termWrite(`\x1b[${term.cursor}D`); term.cursor = 0; }
      return;
    case '\x05': case '\x1b[F': {                          // Ctrl-E / End
      const move = term.line.length - term.cursor;
      if (move) { termWrite(`\x1b[${move}C`); term.cursor = term.line.length; }
      return;
    }
    case '\t': return termComplete();
    case '\x1b[D': if (term.cursor > 0) { term.cursor--; termWrite('\x1b[D'); } return;
    case '\x1b[C': if (term.cursor < term.line.length) { term.cursor++; termWrite('\x1b[C'); } return;
    case '\x1b[A': {                                       // history back
      if (!term.history.length) return;
      if (term.hIdx === null) { term.stash = term.line; term.hIdx = term.history.length; }
      if (term.hIdx > 0) term.hIdx--;
      termSetLine(term.history[term.hIdx]);
      return;
    }
    case '\x1b[B': {                                       // history forward
      if (term.hIdx === null) return;
      term.hIdx++;
      if (term.hIdx >= term.history.length) { term.hIdx = null; termSetLine(term.stash); }
      else termSetLine(term.history[term.hIdx]);
      return;
    }
    case '\x1b[3~': {                                      // Delete
      if (term.cursor >= term.line.length) return;
      term.line = term.line.slice(0, term.cursor) + term.line.slice(term.cursor + 1);
      const rest = term.line.slice(term.cursor);
      termWrite(rest + ' ' + `\x1b[${rest.length + 1}D`);
      return;
    }
    default:
      // Unknown escape/CSI sequences (PgUp/PgDn, F-keys, Alt-…) must be
      // swallowed, not stripped into literal "[5~" text in the input line.
      if (data.includes('\x1b')) return;
      if (data >= ' ' || data.length > 1) termInsert(data.replace(/[\x00-\x1f]/g, ''));
  }
}

function termClear() {
  term.xterm?.clear();
  // `clear` keeps the current row: redraw what was being typed and move the
  // visual cursor back to where it was, so buffer and display agree.
  if (term.line) {
    const l = term.line, c = term.cursor;
    term.line = ''; term.cursor = 0;
    termInsert(l);
    if (c < l.length) { termWrite(`\x1b[${l.length - c}D`); term.cursor = c; }
  }
}

/* ---- session wiring ---- */

async function termConnect() {
  termStatus('pending', 'starting…');
  termAlert('');
  try {
    const { id } = await api('/api/repl', { method: 'POST' });
    term.replId = id;
  } catch (e) {
    termStatus('error', 'failed');
    termAlert(`couldn't start the harness: ${e.message}`, 'error');
    return;
  }
  const es = new EventSource(`/api/repl/${term.replId}/events`);
  term.es = es;
  es.addEventListener('data', (e) => termWrite(JSON.parse(e.data).chunk));
  es.addEventListener('close', () => { es.close(); termStatus('off', 'session ended'); });
  es.onopen = () => termStatus('on', 'connected');
  es.onerror = () => { if (es.readyState === EventSource.CLOSED) termStatus('off', 'disconnected'); };
}

async function termRestart() {
  if (term.replId) await api(`/api/repl/${term.replId}/stop`, { method: 'POST' }).catch(() => {});
  term.es?.close();
  term.es = null; term.replId = null;
  term.xterm?.reset();
  term.line = ''; term.cursor = 0;
  await termConnect();
}

function termSetMode(mode) {
  term.mode = mode;
  if (mode === 'job') {
    const job = state.currentJob;
    termStatus(job && !job.done ? 'on' : 'off', job ? `engagement ${job.name || job.target}` : 'no live engagement');
    termNote(job
      ? `attached to the running engagement — what you type goes to the same harness process that is testing ${job.name || job.target}.`
      : 'no engagement is running; start one first.');
  } else {
    termStatus(term.replId ? 'on' : 'off', term.replId ? 'connected' : 'disconnected');
    if (!term.replId) termConnect();
  }
}

function termSyncTargets() {
  const sel = $('#termTarget');
  const job = state.currentJob;
  const want = ['session'].concat(job ? ['job'] : []);
  const have = $$('option', sel).map((o) => o.value);
  if (want.join() === have.join()) {
    if (job) sel.querySelector('option[value="job"]').textContent = `live: ${job.name || job.target}`;
    return;
  }
  sel.innerHTML = `<option value="session">standalone REPL session</option>` +
    (job ? `<option value="job">live: ${esc(job.name || job.target)}</option>` : '');
  sel.value = term.mode === 'job' && job ? 'job' : 'session';
  if (term.mode === 'job' && !job) termSetMode('session');
}

function termOpen(mode) {
  show($('#termDock'), true);
  if (!termEnsure()) return;
  termSyncTargets();
  // Only switch to a target the select actually offers — asking for 'job' with
  // no engagement running would leave the picker blank and the terminal
  // pointing at nothing.
  const wanted = mode && $(`#termTarget option[value="${mode}"]`) ? mode : null;
  if (wanted && wanted !== term.mode) { $('#termTarget').value = wanted; termSetMode(wanted); }
  else if (mode && !wanted) termNote('no engagement is running — this is the standalone REPL session.');
  if (!term.booted) {
    term.booted = true;
    termNote('NeuroSploit harness — type /help for commands, or describe what you want tested in plain language.');
    if (term.mode === 'session') termConnect();
  }
  termFit();
  term.xterm.focus();
}
function termClose() { show($('#termDock'), false); }
function termToggle() { $('#termDock').hidden ? termOpen() : termClose(); }

$('#btnOpenTerm2').addEventListener('click', () => termOpen());
$('#btnOpenTerm3').addEventListener('click', () => termOpen());
$('#btnSendPromptTerm').addEventListener('click', () => termOpen('job'));
$('#btnTermClose').addEventListener('click', termClose);
$('#btnTermClear').addEventListener('click', termClear);
$('#btnTermRestart').addEventListener('click', () => { if (term.mode === 'job') termNote('the engagement owns this session — restart applies to the standalone REPL.'); else termRestart(); });
$('#btnTermExpand').addEventListener('click', () => {
  const expanded = $('#termDock').classList.toggle('expanded');
  $('#btnTermExpand').textContent = expanded ? 'collapse' : 'expand';
  termFit();
});
$('#termTarget').addEventListener('change', (e) => termSetMode(e.target.value));

// Drag the dock's top edge. Height is remembered because the useful size
// depends on the screen, and re-dragging it every visit is the kind of small
// tax that makes a tool feel unfinished.
(function termResizer() {
  const dock = $('#termDock');
  const saved = Number(localStorage.getItem('ns-term-h'));
  if (saved) dock.style.height = `${saved}px`;
  let startY = 0, startH = 0, dragging = false;
  $('#termResize').addEventListener('pointerdown', (e) => {
    dragging = true; startY = e.clientY; startH = dock.getBoundingClientRect().height;
    $('#termResize').setPointerCapture(e.pointerId);
    document.body.classList.add('resizing-ns');
  });
  $('#termResize').addEventListener('pointermove', (e) => {
    if (!dragging) return;
    const h = Math.max(140, Math.min(window.innerHeight - 120, startH + (startY - e.clientY)));
    dock.classList.remove('expanded');
    dock.style.height = `${h}px`;
    termFit();
  });
  const end = () => {
    if (!dragging) return;
    dragging = false;
    document.body.classList.remove('resizing-ns');
    localStorage.setItem('ns-term-h', String(Math.round(dock.getBoundingClientRect().height)));
  };
  $('#termResize').addEventListener('pointerup', end);
  $('#termResize').addEventListener('pointercancel', end);
})();

document.addEventListener('keydown', (e) => {
  if (e.key === '`' && (e.ctrlKey || e.metaKey)) { e.preventDefault(); termToggle(); return; }
  if (e.key !== 'Escape') return;
  if (!$('#findingModal').hidden) return show($('#findingModal'), false);
  if (!$('#leadModal').hidden) return closeLeadModal();
  if (!$('#authModal').hidden) return show($('#authModal'), false);
  if ($('#sidebar').classList.contains('open')) return setSidebar(false);
  if (!$('#termDock').hidden) termClose();
});


// ---------------------------------------------------------------------------
// Dashboard — coverage, findings, and FAIR loss exposure
//
// The console could show one run at a time and nothing about the programme as a
// whole: how much has been tested, what keeps coming back, and what any of it
// is worth in money. The last question is the one a security owner is actually
// asked, and "14 highs" is not an answer to it.
//
// ## FAIR, and why the assumptions are on screen
//
// Risk here follows FAIR (Factor Analysis of Information Risk): annualized loss
// exposure = Loss Event Frequency × Loss Magnitude, where
//
//   LEF = Threat Event Frequency × Vulnerability
//
// Both factors are estimates, not measurements. TEF (how often someone tries)
// is derived from the harness's own `exploitability` rating — a trivially
// exploitable bug on an internet-facing app gets attempted constantly, a hard
// one rarely. Vulnerability (how often an attempt succeeds) uses the finding's
// validation confidence, which is exactly what the multi-model vote measured.
// Loss magnitude cannot be derived from a scan at all: it depends on the
// business. So the defaults below are stated openly, shown in the UI, and
// editable — and the result is a RANGE, never a single number, because a point
// estimate of a distribution is the classic way risk quantification lies.
// ---------------------------------------------------------------------------

const FAIR_DEFAULTS = {
  // Threat event frequency: attempts per year, by how easy the harness judged
  // the finding to exploit.
  tef: { trivial: 12, moderate: 4, hard: 1, unknown: 3 },
  // Loss magnitude in USD per event: [minimum, most likely, maximum].
  // Order-of-magnitude industry defaults — replace with your own loss data.
  lm: {
    critical: [250000, 1200000, 5000000],
    high: [75000, 400000, 1500000],
    medium: [15000, 80000, 300000],
    low: [2000, 15000, 60000],
    info: [0, 1000, 5000],
  },
};
const FAIR_KEY = 'ns-fair-params';

function fairParams() {
  try {
    const saved = JSON.parse(localStorage.getItem(FAIR_KEY) || 'null');
    if (saved?.tef && saved?.lm) return saved;
  } catch { /* fall through to defaults */ }
  return structuredClone(FAIR_DEFAULTS);
}
function saveFairParams(p) { localStorage.setItem(FAIR_KEY, JSON.stringify(p)); }

const money = (n) => {
  if (!isFinite(n)) return '—';
  if (n >= 1e9) return `$${(n / 1e9).toFixed(1)}B`;
  if (n >= 1e6) return `$${(n / 1e6).toFixed(1)}M`;
  if (n >= 1e3) return `$${Math.round(n / 1e3)}K`;
  return `$${Math.round(n)}`;
};

/// Annualized loss exposure for one finding, as [min, likely, max].
function fairForFinding(f, params) {
  const sev = SEV_ORDER[sevRank(f.severity)];
  const lm = params.lm[sev] || params.lm.info;
  const tef = params.tef[(f.exploitability || 'unknown').toLowerCase()] ?? params.tef.unknown;
  // A finding flagged for human review is a maybe, not a fact — halving its
  // frequency keeps it visible without letting unreviewed leads drive the total.
  const reviewFactor = reviewStatus(f) === 'needs-review' ? 0.5 : 1;
  const vuln = Math.min(0.95, Math.max(0.2, f.confidence || 0.5));
  const lef = tef * vuln * reviewFactor;
  return lm.map((m) => lef * m);
}

/// Per-finding ALE, deduplicated and damped so the portfolio total stays
/// defensible.
///
/// Summing every finding independently is wrong twice over. The same issue
/// reported by three agents is one issue, and thirty criticals on one host do
/// not mean thirty separate breaches — an attacker compromises that host once.
/// So: collapse duplicates on (title, target), then within each target rank the
/// survivors by exposure and apply harmonic decay (1, 1/2, 1/3 …), which keeps
/// the worst finding at full weight while additional findings on the same
/// target add progressively less.
function fairWeighted(findings, params) {
  const norm = (s) => (s || '').toLowerCase().replace(/\s+/g, ' ').trim();
  const seen = new Map();
  for (const f of findings) {
    const key = `${norm(f.title)}@@${norm(f.target)}`;
    const prev = seen.get(key);
    if (!prev || (f.confidence || 0) > (prev.confidence || 0)) seen.set(key, f);
  }

  const byTarget = new Map();
  for (const f of seen.values()) {
    const t = norm(f.target) || '(unknown)';
    if (!byTarget.has(t)) byTarget.set(t, []);
    byTarget.get(t).push({ f, ale: fairForFinding(f, params) });
  }

  const out = [];
  for (const group of byTarget.values()) {
    group.sort((a, b) => b.ale[1] - a.ale[1]);
    group.forEach((item, i) => {
      const damp = 1 / (i + 1);
      out.push({ f: item.f, ale: item.ale.map((v) => v * damp) });
    });
  }
  return out;
}

/// Heuristic posture score, 0-100. Deliberately simple and fully stated in the
/// UI: an opaque score invites arguing with the number instead of the findings.
///
/// Subtracting a fixed penalty per finding hit zero after one critical and a
/// handful of highs, which makes the score useless exactly when there is
/// something to track — a programme that fixes half its criticals must be able
/// to see the number move. The saturating form has diminishing returns instead,
/// so it keeps discriminating at any volume and never quite reaches 0.
const SCORE_WEIGHT = { critical: 10, high: 5, medium: 2, low: 0.5, info: 0.1 };
const SCORE_SCALE = 25;
function riskLoad(findings) {
  return findings.reduce((acc, f) => {
    const sev = SEV_ORDER[sevRank(f.severity)];
    return acc + (SCORE_WEIGHT[sev] || 0) * Math.min(1, Math.max(0.3, f.confidence || 0.5));
  }, 0);
}
function exposureScore(findings) {
  return Math.round(100 / (1 + riskLoad(findings) / SCORE_SCALE));
}
function scoreBand(score) {
  if (score >= 85) return { label: 'low exposure', cls: 'low' };
  if (score >= 65) return { label: 'moderate exposure', cls: 'medium' };
  if (score >= 40) return { label: 'high exposure', cls: 'high' };
  return { label: 'critical exposure', cls: 'critical' };
}

/// One horizontal bar row: a label, a proportional fill, a direct value.
/// Values are labeled on every row, so the bar is a second encoding of a number
/// that is already readable — not the only way to read it.
function barRow(label, value, max, cls, title) {
  const pct = max > 0 ? Math.max(2, (value / max) * 100) : 0;
  return `<div class="bar-row" title="${esc(title || `${label}: ${value}`)}">
    <span class="bar-label">${esc(label)}</span>
    <span class="bar-track"><span class="bar-fill${cls ? ` bar-${cls}` : ''}" style="width:${pct}%"></span></span>
    <span class="bar-value">${esc(String(value))}</span>
  </div>`;
}

function dashRangeCutoff() {
  const days = Number($('#dashRange')?.value || 0);
  return days > 0 ? Date.now() / 1000 - days * 86400 : 0;
}

async function renderDashboard() {
  const body = $('#dashBody');
  let data;
  try {
    data = await api('/api/stats');
  } catch (e) {
    body.innerHTML = `<div class="empty-state">Couldn't load stats: ${esc(e.message)}</div>`;
    return;
  }
  const cutoff = dashRangeCutoff();
  // Guard the shape too: an unexpected /api/stats payload must render an empty
  // state, not throw out of the (already-resolved) promise.
  const runs = (Array.isArray(data.runs) ? data.runs : []).filter((r) => !cutoff || (r.ts || 0) >= cutoff);
  const findings = (Array.isArray(data.findings) ? data.findings : []).filter((f) => !cutoff || (f.ts || 0) >= cutoff);
  const params = fairParams();

  if (!runs.length) {
    body.innerHTML = '<div class="empty-state">No runs in this range yet — start an engagement and the dashboard fills in.</div>';
    return;
  }

  const targets = new Set(runs.map((r) => engagementKey(r.target)));
  const sevCounts = {};
  for (const f of findings) {
    const s = SEV_ORDER[sevRank(f.severity)];
    sevCounts[s] = (sevCounts[s] || 0) + 1;
  }
  const needsReview = findings.filter((f) => reviewStatus(f) === 'needs-review').length;
  const score = exposureScore(findings);
  const band = scoreBand(score);

  const weighted = fairWeighted(findings, params);
  const ale = weighted.reduce((acc, w) => [acc[0] + w.ale[0], acc[1] + w.ale[1], acc[2] + w.ale[2]], [0, 0, 0]);

  // Which findings actually drive the exposure — the reason to quantify at all
  // is to rank remediation, and the ranking is what gets acted on.
  const contributors = weighted
    .map((w) => ({ f: w.f, ml: w.ale[1] }))
    .sort((a, b) => b.ml - a.ml)
    .slice(0, 6);

  const byCwe = {};
  for (const f of findings) {
    if (!f.cwe) continue;
    byCwe[f.cwe] = (byCwe[f.cwe] || 0) + 1;
  }
  const topCwe = Object.entries(byCwe).sort((a, b) => b[1] - a[1]).slice(0, 6);

  const byTarget = {};
  for (const r of runs) {
    const k = engagementKey(r.target);
    byTarget[k] = byTarget[k] || { runs: 0, findings: 0, last: 0 };
    byTarget[k].runs++;
    byTarget[k].findings += r.findings;
    byTarget[k].last = Math.max(byTarget[k].last, r.ts);
  }
  const targetRows = Object.entries(byTarget).sort((a, b) => b[1].findings - a[1].findings);

  const maxSev = Math.max(1, ...Object.values(sevCounts));
  const maxCwe = Math.max(1, ...topCwe.map(([, n]) => n));

  const hour = new Date().getHours();
  const greeting = hour < 12 ? 'Good morning' : hour < 18 ? 'Good afternoon' : 'Good evening';

  body.innerHTML = `
    <div class="dash-greeting">${greeting}
      <div class="dash-greeting-sub">Here's your security posture overview</div>
    </div>
    <div class="stat-row">
      <div class="stat-tile stat-score sev-${band.cls}">
        <div class="stat-k">Security score</div>
        <div class="score-ring-wrap">
          <svg class="score-ring" viewBox="0 0 80 80">
            <circle cx="40" cy="40" r="34" fill="none" stroke="var(--border)" stroke-width="6"/>
            <circle cx="40" cy="40" r="34" fill="none" stroke="currentColor" stroke-width="6"
              stroke-dasharray="${Math.round(213.6 * score / 100)} 214"
              stroke-linecap="round" transform="rotate(-90 40 40)"/>
          </svg>
          <div class="score-ring-value">${score}</div>
        </div>
        <div class="stat-sub">${esc(band.label)}</div>
      </div>
      <div class="stat-tile">
        <div class="stat-k">Open issues</div>
        <div class="stat-v">${findings.length}</div>
        <div class="stat-sub">${needsReview} awaiting review</div>
      </div>
      <div class="stat-tile">
        <div class="stat-k">Engagements</div>
        <div class="stat-v">${runs.length}</div>
        <div class="stat-sub">${targets.size} distinct target(s)</div>
      </div>
      <div class="stat-tile">
        <div class="stat-k">Agents run</div>
        <div class="stat-v">${runs.reduce((a, r) => a + (r.agentsRan || 0), 0).toLocaleString('en-US')}</div>
        <div class="stat-sub">across ${runs.length} run(s)</div>
      </div>
    </div>

    <div class="dash-grid">
      <section class="dash-card dash-fair">
        <div class="dash-card-head">
          <h3>Annualized loss exposure (FAIR)</h3>
          <button class="btn btn-sm" id="btnFairParams">Assumptions</button>
        </div>
        <div class="fair-hero">
          <div class="fair-range">
            <div class="fair-point"><span class="k">minimum</span><span class="v">${money(ale[0])}</span></div>
            <div class="fair-point fair-likely"><span class="k">most likely</span><span class="v">${money(ale[1])}</span></div>
            <div class="fair-point"><span class="k">maximum</span><span class="v">${money(ale[2])}</span></div>
          </div>
          <div class="fair-note">
            Loss Event Frequency × Loss Magnitude over ${weighted.length} distinct finding(s),
            from ${findings.length} reported. Frequency comes from each finding's exploitability
            and validation confidence; magnitude comes from the assumptions you set.
            Duplicates on the same target are collapsed, and additional findings on an
            already-exposed target are damped (1, ½, ⅓ …) because compromising a target
            once is the dominant loss event. A range, not a forecast.
          </div>
        </div>
        <div class="fair-contrib">
          <div class="dash-sub">Top contributors (most likely annual loss)</div>
          ${contributors.map(({ f, ml }) => `
            <button class="contrib-row contrib-click" data-run="${esc(f.runId || '')}" data-title="${esc(f.title || '')}" data-cwe="${esc(f.cwe || '')}" title="Open this finding — ${esc(f.title)} (${esc(f.target)})">
              <span class="sev ${sevClass(f.severity)}">${esc(f.severity)}</span>
              <span class="contrib-title">${esc(f.title || f.cwe || 'untitled')}</span>
              <span class="contrib-v">${money(ml)}</span>
            </button>`).join('') || '<div class="field-help">No findings in range.</div>'}
        </div>
      </section>

      <section class="dash-card">
        <h3>Findings by severity</h3>
        ${SEV_ORDER.filter((s) => sevCounts[s]).map((s) =>
          barRow(s, sevCounts[s], maxSev, s, `${sevCounts[s]} ${s} finding(s)`)).join('')
          || '<div class="field-help">No findings in range.</div>'}
      </section>

      <section class="dash-card">
        <h3>Most frequent weaknesses</h3>
        ${topCwe.map(([cwe, n]) => barRow(cwe, n, maxCwe, 'neutral', `${cwe}: ${n} finding(s)`)).join('')
          || '<div class="field-help">No CWE data in range.</div>'}
      </section>

      <section class="dash-card dash-wide">
        <h3>Targets</h3>
        <div class="table-wrap">
          <table class="data-table dash-table">
            <thead><tr><th>Target</th><th>Runs</th><th>Findings</th><th>Last tested</th></tr></thead>
            <tbody>
              ${targetRows.map(([k, v]) => `<tr data-target="${esc(k)}">
                <td class="mono">${esc(k)}</td>
                <td>${v.runs}</td>
                <td>${v.findings}</td>
                <td>${esc(timeAgo(v.last))}</td>
              </tr>`).join('')}
            </tbody>
          </table>
        </div>
      </section>
    </div>

    <div class="dash-foot">Score = 100 / (1 + risk / ${SCORE_SCALE}) where risk = Σ(severity weight × confidence) = ${riskLoad(findings).toFixed(1)}. Weights: critical ${SCORE_WEIGHT.critical}, high ${SCORE_WEIGHT.high}, medium ${SCORE_WEIGHT.medium}, low ${SCORE_WEIGHT.low}, info ${SCORE_WEIGHT.info}. A heuristic for tracking direction over time, not a certification.</div>
  `;

  $('#btnFairParams').addEventListener('click', () => openFairParams(params));
  $$('#dashBody tbody tr[data-target]').forEach((tr) => tr.addEventListener('click', () => {
    state.runFilter = tr.dataset.target;
    $('#runFilter').value = tr.dataset.target;
    switchView('pentests');
    renderSidebar();
  }));
  // A top contributor is a specific finding in a specific run — clicking it
  // opens that run and pops the finding's full detail (evidence/impact/PoC),
  // so "what is this loss" is one click, not a hunt through run history.
  $$('#dashBody .contrib-click').forEach((row) => row.addEventListener('click', () =>
    openContributorFinding(row.dataset.run, row.dataset.title, row.dataset.cwe)));
}

/// Open the run a dashboard contributor belongs to and surface that exact
/// finding. The dashboard row carries only (runId, title, cwe) — the full
/// finding lives in the run detail — so we load the run, then match by title
/// (falling back to CWE) and open its modal.
async function openContributorFinding(runId, title, cwe) {
  if (!runId) return;
  const run = (state.runs || []).find((r) => r.id === runId) || { id: runId, state: 'complete' };
  // Switch to the run's detail view (this also refreshes the tables), and in
  // parallel fetch the detail directly so we match the finding without racing
  // loadDetail's own async fill of state.detailFindings.
  openRun(run);
  let detail;
  try { detail = await api(`/api/runs/${encodeURIComponent(runId)}`); }
  catch { return; }
  const fs = detail.findings || [];
  const norm = (s) => String(s || '').trim().toLowerCase();
  let f = fs.find((x) => norm(x.title) === norm(title));
  if (!f && cwe) f = fs.find((x) => norm(x.cwe) === norm(cwe));
  if (f) {
    openFindingModal(f, detail.pocs || [], runId);
  } else {
    toast('Opened the run — this finding was recalibrated or merged, so its row may differ.', 'warn', 6000);
  }
}

/// The assumptions panel. FAIR without visible inputs is a magic number; with
/// them it is a model the reader can disagree with concretely.
function openFairParams(params) {
  const p = structuredClone(params);
  const body = $('#dashBody');
  const host = document.createElement('div');
  host.className = 'modal-overlay';
  host.innerHTML = `
    <div class="modal modal-sm">
      <div class="modal-head"><div class="title">FAIR assumptions</div><button class="icon-btn" data-close>✕</button></div>
      <div class="modal-body">
        <div class="field-help">Threat event frequency — attempted events per year, by exploitability.</div>
        <div class="fair-params">
          ${Object.keys(p.tef).map((k) => `
            <label class="fair-param"><span>${esc(k)}</span>
              <input type="number" min="0" max="365" step="0.5" data-tef="${esc(k)}" value="${p.tef[k]}" /></label>`).join('')}
        </div>
        <div class="field-help" style="margin-top:var(--sp-4);">Loss magnitude per event (USD): minimum / most likely / maximum.</div>
        <div class="fair-params fair-lm">
          ${Object.keys(p.lm).map((k) => `
            <label class="fair-param"><span class="sev ${sevClass(k)}">${esc(k)}</span>
              <input type="number" min="0" step="1000" data-lm="${esc(k)}" data-i="0" value="${p.lm[k][0]}" />
              <input type="number" min="0" step="1000" data-lm="${esc(k)}" data-i="1" value="${p.lm[k][1]}" />
              <input type="number" min="0" step="1000" data-lm="${esc(k)}" data-i="2" value="${p.lm[k][2]}" />
            </label>`).join('')}
        </div>
      </div>
      <div class="modal-foot">
        <button class="btn" data-reset>Reset to defaults</button>
        <button class="btn btn-primary" data-save>Apply</button>
      </div>
    </div>`;
  document.body.appendChild(host);
  const close = () => host.remove();
  host.addEventListener('click', (e) => { if (e.target === host) close(); });
  host.querySelector('[data-close]').addEventListener('click', close);
  host.querySelector('[data-reset]').addEventListener('click', () => {
    saveFairParams(structuredClone(FAIR_DEFAULTS));
    close();
    renderDashboard();
  });
  host.querySelector('[data-save]').addEventListener('click', () => {
    host.querySelectorAll('[data-tef]').forEach((i) => { p.tef[i.dataset.tef] = Number(i.value) || 0; });
    host.querySelectorAll('[data-lm]').forEach((i) => { p.lm[i.dataset.lm][Number(i.dataset.i)] = Number(i.value) || 0; });
    // A max below the minimum would silently invert the range.
    for (const k of Object.keys(p.lm)) p.lm[k].sort((a, b) => a - b);
    saveFairParams(p);
    close();
    renderDashboard();
  });

}

// ---------------------------------------------------------------------------
// Home landing — quick-start cards + recent runs
// ---------------------------------------------------------------------------

async function renderHome() {
  const recent = $('#homeRecent');
  if (!recent) return;
  try {
    const runs = await api('/api/runs');
    const last5 = (runs || []).slice(0, 5);
    if (!last5.length) { recent.innerHTML = ''; return; }
    recent.innerHTML = `
      <div class="home-recent-title">Recent engagements</div>
      <div class="home-recent-list">
        ${last5.map(r => `<button class="home-recent-item" data-id="${esc(r.id)}">
          <span class="run-dot" style="background:${r.state === 'running' ? 'var(--accent)' : 'var(--sev-low-fg)'}"></span>
          <span class="home-recent-name">${esc(r.name || r.target || r.id)}</span>
          <span class="home-recent-target">${esc(r.target || '')}</span>
          <span class="home-recent-time">${esc(r.ts ? timeAgo(r.ts) : '')}</span>
        </button>`).join('')}
      </div>`;
    $$('.home-recent-item', recent).forEach(btn => {
      btn.addEventListener('click', () => {
        const run = (runs || []).find(r => r.id === btn.dataset.id);
        if (run) openRun(run);
      });
    });
  } catch { recent.innerHTML = ''; }
}

// Home card click handlers — select mode and go to wizard
$$('.home-card').forEach(card => {
  card.addEventListener('click', () => {
    const mode = card.dataset.mode;
    leaveLiveJob();
    clearInterval(state.detailPoll);
    switchView('wizard');
    if (mode) selectMode(mode);
    goToStep(0);
  });
});

function showDashboard() {
  leaveLiveJob();
  clearInterval(state.detailPoll);
  switchView('dash');
}
// Sidebar nav items
$$('.sb-nav-item').forEach(btn => {
  if (!btn.dataset.view) return;
  btn.addEventListener('click', () => {
    if (btn.dataset.view === 'wizard') { leaveLiveJob(); clearInterval(state.detailPoll); }
    switchView(btn.dataset.view);
    if (window.matchMedia(NARROW).matches) setSidebar(false);
  });
});
$('#sbTerminal')?.addEventListener('click', () => termOpen());
$('#btnDashRefresh')?.addEventListener('click', renderDashboard);
$('#dashRange')?.addEventListener('change', renderDashboard);
$('#runFilter')?.addEventListener('input', (e) => { state.runFilter = e.target.value; renderSidebar(); });

// ⌘K / Ctrl+K — focus the sidebar search
document.addEventListener('keydown', (e) => {
  if ((e.metaKey || e.ctrlKey) && e.key === 'k') {
    e.preventDefault();
    if (typeof openCmdk === 'function') openCmdk();
  }
});


// ---------------------------------------------------------------------------
// C2 & Shells — opt-in Command & Control and WebShell management
// ---------------------------------------------------------------------------

const c2State = { data: null, tab: 'sessions', session: '', webshell: '', output: '', payload: null, timer: null };

function c2Time(ts) {
  if (!ts) return '—';
  try { return new Date(ts).toLocaleTimeString(); } catch { return String(ts); }
}
function c2Badge(on, onText, offText) {
  return `<span class="badge ${on ? 'badge-ok' : 'badge-muted'}">${esc(on ? onText : offText)}</span>`;
}
function c2SetOutput(value) {
  c2State.output = String(value || '');
}

async function loadC2() {
  if (state.activeView !== 'c2') return;
  const body = $('#c2Body');
  try {
    const data = await api('/api/c2/status');
    c2State.data = data;
    const sessions = data.sessions || [];
    if (!c2State.session || !sessions.some((x) => x.id === c2State.session)) {
      const active = sessions.find((x) => x.status === 'active') || sessions[0];
      c2State.session = active ? active.id : '';
    }
    const shells = data.webshells || [];
    if (!c2State.webshell || !shells.some((x) => x.id === c2State.webshell)) {
      c2State.webshell = shells[0] ? shells[0].id : '';
    }
    renderC2();
    if (!c2State.timer) {
      c2State.timer = setInterval(() => {
        if (state.activeView === 'c2') loadC2();
      }, 5000);
    }
  } catch (e) {
    if (body) body.innerHTML = `<div class="empty-state">C2 unavailable — ${esc(e.message)}</div>`;
  }
}

function renderC2() {
  const body = $('#c2Body');
  if (!body) return;
  const d = c2State.data || {};
  const p = d.policy || {};
  if (!p.enabled) {
    body.innerHTML = `
      <div class="config-card" style="max-width:780px;margin:24px auto;">
        <div class="config-card-title">C2 &amp; WebShells are disabled</div>
        <div class="config-card-desc">
          This layer is opt-in and auditable. It exists for <b>authorized internal-network engagements</b>:
          listeners bind loopback by default, WebShell targets must resolve to private/loopback space unless
          explicitly allow-listed, and persistence/lateral movement each need their own opt-in.
          State and the audit trail live under <code>.neurosploit/c2/</code>.
        </div>
        <div class="form-group">
          <label for="c2Auth">Authorization reference (required)</label>
          <input id="c2Auth" type="text" placeholder="SOW / ticket / bug-bounty URL" />
          <div class="field-help">Recorded in every audit entry. A run launched with C2 also passes this to the agents.</div>
        </div>
        <div class="form-group">
          <label>Additional authorized hosts / domains (optional, comma-separated)</label>
          <input id="c2Hosts" type="text" placeholder="10.20.0.0/24 · *.corp.local" />
          <div class="field-help">Targets outside private address space require an entry here (or explicit allow-public, below).</div>
        </div>
        <div class="check-row"><input type="checkbox" id="c2Persist" /> <label for="c2Persist">Allow <b>persistence</b> tasks (cron/bashrc/systemd/schtasks/registry)</label></div>
        <div class="check-row"><input type="checkbox" id="c2Lateral" /> <label for="c2Lateral">Allow <b>lateral movement</b> and file uploads</label></div>
        <div class="check-row"><input type="checkbox" id="c2Public" /> <label for="c2Public">Allow public targets (explicit opt-in — only for authorized external assets)</label></div>
        <div class="config-card-actions">
          <button class="btn btn-accent" data-c2-action="enable">Enable C2</button>
        </div>
        <div class="field-error" id="c2EnableError"></div>
      </div>`;
    return;
  }

  const counts = d.counts || {};
  const tabs = [['sessions','Sessions'],['listeners','Listeners'],['tasks','Tasks'],['webshells','WebShells'],['payloads','Payloads'],['events','Events']];
  body.innerHTML = `
    <div class="config-card" style="margin-bottom:16px;">
      <div class="config-card-title">
        C2 enabled ${c2Badge(true, 'ON', 'OFF')}
        ${c2Badge(!!p.allow_persistence, 'persistence', 'no persistence')}
        ${c2Badge(!!p.allow_lateral, 'lateral', 'no lateral')}
        ${c2Badge(!!p.allow_public_targets, 'public targets', 'private-only')}
        <span class="config-card-meta" style="margin-left:auto;">auth: ${esc(p.authorized_by || '—')}</span>
      </div>
      <div class="config-card-desc" style="margin-bottom:8px;">
        ${counts.sessions_active || 0} active / ${counts.sessions_total || 0} sessions ·
        ${counts.listeners || 0} listeners · ${counts.tasks_queued || 0} queued tasks ·
        ${counts.webshells || 0} WebShells.
        <span class="mono">allow-list: ${esc((p.allowed_hosts || []).join(', ') || '(private space only)')}</span>
      </div>
      <div class="config-card-actions" style="border-top:none;padding-top:0;margin-top:0;">
        <button class="btn btn-sm" data-c2-action="disable">Disable C2</button>
        <button class="btn btn-sm" data-c2-action="refresh">Refresh</button>
      </div>
    </div>
    <nav class="run-tabs" style="margin-bottom:12px;">
      ${tabs.map(([id, label]) => `<button class="run-tab ${c2State.tab === id ? 'active' : ''}" data-c2-tab="${id}">${label}</button>`).join('')}
    </nav>
    <div id="c2Panel">${renderC2Panel(d, p)}</div>
    ${c2State.output ? `<div class="config-card" style="margin-top:16px;"><div class="config-card-title">Output</div><pre class="c2-output">${esc(c2State.output)}</pre></div>` : ''}`;
}

function renderC2Panel(d, p) {
  const tab = c2State.tab;
  if (tab === 'listeners') return renderC2Listeners(d);
  if (tab === 'tasks') return renderC2Tasks(d);
  if (tab === 'webshells') return renderC2Webshells(d);
  if (tab === 'payloads') return renderC2Payloads(d);
  if (tab === 'events') return renderC2Events(d);
  return renderC2Sessions(d);
}

function renderC2Sessions(d) {
  const sessions = d.sessions || [];
  const sel = sessions.find((x) => x.id === c2State.session) || null;
  const rows = sessions.map((s) => `
    <tr class="${s.id === c2State.session ? 'c2-selected' : ''}" data-c2-session="${esc(s.id)}">
      <td class="mono">${esc(s.id)}</td>
      <td>${esc(s.hostname || '?')}</td>
      <td class="mono">${esc(s.username || '?')}${s.is_admin ? ' (admin)' : ''}</td>
      <td>${esc(s.os || '?')}/${esc(s.arch || '?')}</td>
      <td class="mono">${esc(s.internal_ip || '?')}</td>
      <td><span class="badge ${s.status === 'active' ? 'badge-ok' : 'badge-muted'}">${esc(s.status)}</span></td>
      <td class="mono">${esc(c2Time(s.last_seen))}</td>
      <td class="mono">${esc(s.sleep_seconds)}s</td>
      <td>
        <button class="btn btn-sm" data-c2-action="session-sleep" data-id="${esc(s.id)}">sleep 10s</button>
        <button class="btn btn-sm" data-c2-action="session-note" data-id="${esc(s.id)}">note</button>
        <button class="btn btn-sm" data-c2-action="session-kill" data-id="${esc(s.id)}">kill</button>
      </td>
    </tr>`).join('');
  return `
    <div class="table-wrap"><table class="data-table">
      <thead><tr><th>Session</th><th>Host</th><th>User</th><th>OS/arch</th><th>Internal IP</th><th>Status</th><th>Last seen</th><th>Sleep</th><th></th></tr></thead>
      <tbody>${rows || '<tr><td colspan="9" class="empty-state">No sessions yet — start a listener and deploy an authorized beacon.</td></tr>'}</tbody>
    </table></div>
    ${sel ? `
      <div class="config-card" style="margin-top:16px;">
        <div class="config-card-title">Task console — ${esc(sel.hostname)} <span class="mono">${esc(sel.id)}</span></div>
        <div class="config-card-desc">${esc(sel.username)}@${esc(sel.hostname)} · ${esc(sel.os)}/${esc(sel.arch)} · ${esc(sel.internal_ip)} ${sel.note ? `· note: ${esc(sel.note)}` : ''}</div>
        <div class="field-row">
          <div class="field-group" style="flex:3;">
            <label class="field-label" for="c2Cmd">Command (exec / lateral movement)</label>
            <input id="c2Cmd" type="text" placeholder="id; hostname; net view /domain" />
          </div>
          <div class="field-group" style="flex:1;">
            <label class="field-label" for="c2PersistMethod">Persistence method</label>
            <select id="c2PersistMethod">
              <option value="auto">auto</option><option value="cron">cron</option><option value="bashrc">bashrc</option>
              <option value="systemd">systemd (user)</option><option value="schtasks">schtasks</option><option value="registry">registry Run key</option>
            </select>
          </div>
        </div>
        <div class="config-card-actions">
          <button class="btn btn-accent" data-c2-action="task-exec">Run command</button>
          <button class="btn" data-c2-action="task-persist">Install persistence</button>
          <button class="btn" data-c2-action="task-lateral">Lateral movement</button>
        </div>
        <div class="field-help">Persistence and lateral tasks fail unless enabled in the policy. Every action is audited.</div>
      </div>` : ''}`;
}

function renderC2Listeners(d) {
  const rows = (d.listeners || []).map((l) => `
    <tr>
      <td class="mono">${esc(l.id)}</td>
      <td>${esc(l.name)}</td>
      <td class="mono">${esc(l.bind_host)}:${esc(l.bind_port)}</td>
      <td class="mono">${esc(l.callback_host || '—')}</td>
      <td><span class="badge ${l.status === 'running' ? 'badge-ok' : 'badge-muted'}">${esc(l.status)}</span></td>
      <td class="mono">${esc(l.sleep_seconds)}s</td>
      <td>
        <button class="btn btn-sm" data-c2-action="listener-start" data-id="${esc(l.id)}">start</button>
        <button class="btn btn-sm" data-c2-action="listener-stop" data-id="${esc(l.id)}">stop</button>
        <button class="btn btn-sm" data-c2-action="listener-delete" data-id="${esc(l.id)}">delete</button>
      </td>
    </tr>`).join('');
  return `
    <div class="config-card" style="margin-bottom:16px;">
      <div class="config-card-title">New HTTP beacon listener</div>
      <div class="field-row">
        <div class="field-group"><label class="field-label" for="c2ListenerName">Name</label><input id="c2ListenerName" placeholder="lab-beacon" /></div>
        <div class="field-group"><label class="field-label" for="c2ListenerHost">Bind host</label><input id="c2ListenerHost" value="127.0.0.1" /></div>
        <div class="field-group"><label class="field-label" for="c2ListenerPort">Port</label><input id="c2ListenerPort" type="number" value="8443" /></div>
        <div class="field-group"><label class="field-label" for="c2ListenerCb">Callback host</label><input id="c2ListenerCb" placeholder="defaults to bind host" /></div>
        <div class="field-group"><label class="field-label" for="c2ListenerSleep">Sleep (s)</label><input id="c2ListenerSleep" type="number" value="5" /></div>
      </div>
      <div class="config-card-actions"><button class="btn btn-accent" data-c2-action="listener-create">Create listener</button></div>
      <div class="field-help">Binds loopback by default. Use a private address for a lab; public bind addresses require explicit allow-public.</div>
    </div>
    <div class="table-wrap"><table class="data-table">
      <thead><tr><th>Listener</th><th>Name</th><th>Bind</th><th>Callback</th><th>Status</th><th>Sleep</th><th></th></tr></thead>
      <tbody>${rows || '<tr><td colspan="7" class="empty-state">No listeners yet.</td></tr>'}</tbody>
    </table></div>`;
}

function renderC2Tasks(d) {
  const rows = (d.tasks || []).slice().reverse().slice(0, 100).map((t) => `
    <tr>
      <td class="mono">${esc(t.id)}</td>
      <td class="mono">${esc(t.session_id)}</td>
      <td>${esc(t.task_type)}</td>
      <td><span class="badge ${t.status === 'success' ? 'badge-ok' : (t.status === 'failed' || t.status === 'cancelled' ? 'badge-muted' : 'badge-warn')}">${esc(t.status)}</span></td>
      <td class="mono">${esc(c2Time(t.created_at))}</td>
      <td>
        <button class="btn btn-sm" data-c2-action="task-get" data-id="${esc(t.id)}">output</button>
        <button class="btn btn-sm" data-c2-action="task-cancel" data-id="${esc(t.id)}">cancel</button>
      </td>
    </tr>`).join('');
  return `<div class="table-wrap"><table class="data-table">
    <thead><tr><th>Task</th><th>Session</th><th>Type</th><th>Status</th><th>Created</th><th></th></tr></thead>
    <tbody>${rows || '<tr><td colspan="6" class="empty-state">No tasks yet.</td></tr>'}</tbody>
  </table></div>`;
}

function renderC2Webshells(d) {
  const shells = d.webshells || [];
  const sel = shells.find((w) => w.id === c2State.webshell) || null;
  const rows = shells.map((w) => `
    <tr class="${w.id === c2State.webshell ? 'c2-selected' : ''}" data-c2-ws="${esc(w.id)}">
      <td class="mono">${esc(w.id)}</td>
      <td>${esc(w.name || '—')}</td>
      <td class="mono">${esc(w.url)}</td>
      <td>${esc(w.shell_type)}/${esc(w.method)}</td>
      <td>${esc(w.os || 'auto')}</td>
      <td class="mono">${esc(c2Time(w.last_seen))}</td>
      <td>
        <button class="btn btn-sm" data-c2-action="ws-test" data-id="${esc(w.id)}">test</button>
        <button class="btn btn-sm" data-c2-action="ws-delete" data-id="${esc(w.id)}">delete</button>
      </td>
    </tr>`).join('');
  return `
    <div class="config-card" style="margin-bottom:16px;">
      <div class="config-card-title">Add WebShell connection</div>
      <div class="field-row">
        <div class="field-group" style="flex:2;"><label class="field-label" for="c2WsUrl">URL</label><input id="c2WsUrl" placeholder="http://10.0.0.5/uploads/shell.php" /></div>
        <div class="field-group"><label class="field-label" for="c2WsName">Name</label><input id="c2WsName" placeholder="web01" /></div>
        <div class="field-group"><label class="field-label" for="c2WsPass">Password</label><input id="c2WsPass" type="password" placeholder="shell password" /></div>
        <div class="field-group"><label class="field-label" for="c2WsType">Type</label>
          <select id="c2WsType"><option>php</option><option>aspx</option><option>asp</option><option>jsp</option><option>custom</option></select>
        </div>
        <div class="field-group"><label class="field-label" for="c2WsMethod">Method</label>
          <select id="c2WsMethod"><option>POST</option><option>GET</option></select>
        </div>
        <div class="field-group"><label class="field-label" for="c2WsOs">OS</label>
          <select id="c2WsOs"><option>auto</option><option>linux</option><option>windows</option></select>
        </div>
      </div>
      <div class="config-card-actions"><button class="btn btn-accent" data-c2-action="ws-add">Save connection</button></div>
      <div class="field-help">Only private/loopback or explicitly allow-listed hosts are accepted.</div>
    </div>
    <div class="table-wrap"><table class="data-table">
      <thead><tr><th>Connection</th><th>Name</th><th>URL</th><th>Type</th><th>OS</th><th>Last seen</th><th></th></tr></thead>
      <tbody>${rows || '<tr><td colspan="7" class="empty-state">No WebShell connections yet.</td></tr>'}</tbody>
    </table></div>
    ${sel ? `
      <div class="config-card" style="margin-top:16px;">
        <div class="config-card-title">WebShell console — ${esc(sel.name)} <span class="mono">${esc(sel.id)}</span></div>
        <div class="field-group"><label class="field-label" for="c2WsCmd">Command</label><input id="c2WsCmd" placeholder="id; uname -a; dir C:\\" /></div>
        <div class="config-card-actions"><button class="btn btn-accent" data-c2-action="ws-exec">Execute</button></div>
        <div class="field-row" style="margin-top:10px;">
          <div class="field-group"><label class="field-label" for="c2WsFileAction">File action</label>
            <select id="c2WsFileAction"><option>list</option><option>read</option><option>write</option><option>delete</option><option>mkdir</option><option>rename</option></select>
          </div>
          <div class="field-group" style="flex:2;"><label class="field-label" for="c2WsPath">Path</label><input id="c2WsPath" placeholder="/tmp" /></div>
          <div class="field-group" style="flex:2;"><label class="field-label" for="c2WsTarget">Target path (rename)</label><input id="c2WsTarget" placeholder="/tmp/new-name" /></div>
        </div>
        <div class="field-group"><label class="field-label" for="c2WsContent">Content (write)</label><textarea id="c2WsContent" rows="3" placeholder="file content"></textarea></div>
        <div class="config-card-actions"><button class="btn" data-c2-action="ws-file">Run file action</button></div>
      </div>` : ''}`;
}

function renderC2Payloads(d) {
  const listeners = d.listeners || [];
  const opts = listeners.map((l) => `<option value="${esc(l.id)}">${esc(l.name)} (${esc(l.bind_host)}:${esc(l.bind_port)})</option>`).join('');
  const plist = (d.payloads || []).slice().reverse().slice(0, 40).map((pl) => `
    <tr><td class="mono">${esc(pl.name)}</td><td>${esc(pl.kind)}</td><td class="mono">${esc(pl.size)}</td><td class="mono">${esc(c2Time(pl.created_at))}</td>
    <td><a class="btn btn-sm" href="/api/c2/payloads/${encodeURIComponent(pl.name)}">download</a></td></tr>`).join('');
  return `
    <div class="config-card" style="margin-bottom:16px;">
      <div class="config-card-title">Generate payload</div>
      <div class="field-row">
        <div class="field-group" style="flex:2;">
          <label class="field-label" for="c2PayloadListener">Listener</label>
          <select id="c2PayloadListener">${opts || '<option value="">create a listener first</option>'}</select>
        </div>
        <div class="field-group"><label class="field-label" for="c2PayloadKind">Beacon language</label>
          <select id="c2PayloadKind"><option>bash</option><option>python</option><option>powershell</option><option>php</option></select>
        </div>
        <div class="field-group"><label class="field-label" for="c2PayloadType">WebShell type</label>
          <select id="c2PayloadType"><option>php</option><option>aspx</option><option>asp</option><option>jsp</option></select>
        </div>
        <div class="field-group"><label class="field-label" for="c2PayloadPass">WebShell password</label>
          <input id="c2PayloadPass" placeholder="ns_pass" />
        </div>
      </div>
      <div class="config-card-actions">
        <button class="btn btn-accent" data-c2-action="payload-beacon">Generate beacon</button>
        <button class="btn" data-c2-action="payload-webshell">Generate WebShell</button>
        <button class="btn" data-c2-action="payload-oneliner">One-liner</button>
      </div>
      <div class="field-help">Payloads are written to <code>.neurosploit/c2/payloads/</code> with 0600 permissions and recorded in the audit log.</div>
    </div>
    ${c2State.payload ? `<div class="config-card" style="margin-bottom:16px;"><div class="config-card-title">${esc(c2State.payload.name || c2State.payload.kind)}</div>
      <div class="config-card-desc mono">${esc(c2State.payload.path || c2State.payload.callback || '')}</div>
      <textarea rows="12" class="c2-payload">${esc(c2State.payload.content || c2State.payload.oneliner || '')}</textarea>
      ${c2State.payload.name ? `<div class="config-card-actions"><a class="btn btn-sm" href="/api/c2/payloads/${encodeURIComponent(c2State.payload.name)}">Download</a></div>` : ''}
    </div>` : ''}
    <div class="table-wrap"><table class="data-table">
      <thead><tr><th>Name</th><th>Kind</th><th>Size</th><th>Created</th><th></th></tr></thead>
      <tbody>${plist || '<tr><td colspan="5" class="empty-state">No payloads generated yet.</td></tr>'}</tbody>
    </table></div>`;
}

function renderC2Events(d) {
  const rows = (d.events || []).map((e) => `
    <tr><td class="mono">${esc(new Date(e.ts).toLocaleString())}</td><td>${esc(e.level)}</td><td>${esc(e.kind)}</td><td>${esc(e.message)}</td></tr>`).join('');
  return `<div class="table-wrap"><table class="data-table">
    <thead><tr><th>Time</th><th>Level</th><th>Kind</th><th>Message</th></tr></thead>
    <tbody>${rows || '<tr><td colspan="4" class="empty-state">No events yet.</td></tr>'}</tbody>
  </table></div>`;
}

async function c2Post(path, body) {
  const r = await api(path, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body || {}) });
  return r;
}

document.addEventListener('click', async (ev) => {
  const tab = ev.target.closest('[data-c2-tab]');
  if (tab) { c2State.tab = tab.dataset.c2Tab; renderC2(); return; }
  const sess = ev.target.closest('[data-c2-session]');
  if (sess) { c2State.session = sess.dataset.c2Session; renderC2(); return; }
  const ws = ev.target.closest('[data-c2-ws]');
  if (ws) { c2State.webshell = ws.dataset.c2Ws; renderC2(); return; }
  const el = ev.target.closest('[data-c2-action]');
  if (!el || !el.closest('#c2Body')) return;
  const action = el.dataset.c2Action;
  const id = el.dataset.id || '';
  try {
    if (action === 'enable') {
      const auth = $('#c2Auth')?.value.trim();
      if (!auth) { fieldError('#c2EnableError', 'an authorization reference is required'); return; }
      await c2Post('/api/c2/enable', {
        authorization: auth,
        hosts: $('#c2Hosts')?.value || '',
        persistence: !!$('#c2Persist')?.checked,
        lateral: !!$('#c2Lateral')?.checked,
        allowPublic: !!$('#c2Public')?.checked,
      });
      toast('C2 enabled — listeners still need to be started explicitly', 'info');
      await loadC2(); return;
    }
    if (action === 'disable') { await c2Post('/api/c2/disable'); c2SetOutput(''); await loadC2(); return; }
    if (action === 'refresh') { await loadC2(); return; }
    if (action === 'listener-create') {
      await c2Post('/api/c2/listeners', {
        name: $('#c2ListenerName')?.value || 'listener',
        bind_host: $('#c2ListenerHost')?.value || '127.0.0.1',
        bind_port: Number($('#c2ListenerPort')?.value) || 8443,
        callback_host: $('#c2ListenerCb')?.value || '',
        sleep_seconds: Number($('#c2ListenerSleep')?.value) || 5,
      });
      await loadC2(); return;
    }
    if (action === 'listener-start' || action === 'listener-stop' || action === 'listener-delete') {
      const path = action === 'listener-delete'
        ? `/api/c2/listeners/${encodeURIComponent(id)}`
        : `/api/c2/listeners/${encodeURIComponent(id)}/${action === 'listener-start' ? 'start' : 'stop'}`;
      await api(path, { method: action === 'listener-delete' ? 'DELETE' : 'POST', headers: { 'Content-Type': 'application/json' }, body: '{}' });
      await loadC2(); return;
    }
    if (action === 'session-sleep') {
      await c2Post(`/api/c2/sessions/${encodeURIComponent(id)}/sleep`, { seconds: 10, jitter: 10 });
      await loadC2(); return;
    }
    if (action === 'session-note') {
      const note = window.prompt('Session note:');
      if (note === null) return;
      await c2Post(`/api/c2/sessions/${encodeURIComponent(id)}/note`, { note });
      await loadC2(); return;
    }
    if (action === 'session-kill') {
      if (!window.confirm('Mark this session killed and cancel queued tasks?')) return;
      await api(`/api/c2/sessions/${encodeURIComponent(id)}`, { method: 'DELETE' });
      await loadC2(); return;
    }
    if (action === 'task-exec' || action === 'task-lateral') {
      if (!c2State.session) { toast('select a session first', 'error'); return; }
      const command = $('#c2Cmd')?.value.trim();
      if (!command) { toast('enter a command', 'error'); return; }
      const r = await c2Post('/api/c2/tasks', {
        session_id: c2State.session,
        task_type: action === 'task-lateral' ? 'lateral' : 'exec',
        payload: { command }, wait: true, timeout: 40,
      });
      c2SetOutput(r.task ? `${r.task.id} · ${r.task.status}\n${r.task.output || ''}\n${r.task.error || ''}` : JSON.stringify(r, null, 2));
      await loadC2(); return;
    }
    if (action === 'task-persist') {
      if (!c2State.session) { toast('select a session first', 'error'); return; }
      const method = $('#c2PersistMethod')?.value || 'auto';
      const r = await c2Post('/api/c2/tasks', {
        session_id: c2State.session, task_type: 'persist', payload: { method }, wait: true, timeout: 60,
      });
      c2SetOutput(r.task ? `${r.task.id} · ${r.task.status}\n${r.task.output || ''}\n${r.task.error || ''}` : JSON.stringify(r, null, 2));
      await loadC2(); return;
    }
    if (action === 'task-get') {
      const r = await api(`/api/c2/tasks/${encodeURIComponent(id)}`);
      c2SetOutput(r.task ? `${r.task.id} · ${r.task.status}\n${r.task.output || ''}\n${r.task.error || ''}` : JSON.stringify(r, null, 2));
      await loadC2(); return;
    }
    if (action === 'task-cancel') {
      await c2Post(`/api/c2/tasks/${encodeURIComponent(id)}/cancel`, {});
      await loadC2(); return;
    }
    if (action === 'ws-add') {
      await c2Post('/api/webshell/connections', {
        url: $('#c2WsUrl')?.value.trim(), name: $('#c2WsName')?.value.trim(),
        password: $('#c2WsPass')?.value || '', shell_type: $('#c2WsType')?.value || 'php',
        method: $('#c2WsMethod')?.value || 'POST', os: $('#c2WsOs')?.value || 'auto',
      });
      await loadC2(); return;
    }
    if (action === 'ws-test') {
      const r = await c2Post(`/api/webshell/connections/${encodeURIComponent(id)}/test`, {});
      c2SetOutput(`ok=${r.ok} http=${r.http_status} os=${r.detected_os}\n${r.output || ''}`);
      await loadC2(); return;
    }
    if (action === 'ws-exec') {
      if (!c2State.webshell) { toast('select a WebShell first', 'error'); return; }
      const command = $('#c2WsCmd')?.value.trim();
      if (!command) { toast('enter a command', 'error'); return; }
      const r = await c2Post(`/api/webshell/connections/${encodeURIComponent(c2State.webshell)}/exec`, { command });
      c2SetOutput(`http=${r.http_status} ok=${r.ok}\n${r.output || ''}`);
      await loadC2(); return;
    }
    if (action === 'ws-file') {
      if (!c2State.webshell) { toast('select a WebShell first', 'error'); return; }
      const r = await c2Post(`/api/webshell/connections/${encodeURIComponent(c2State.webshell)}/file`, {
        action: $('#c2WsFileAction')?.value || 'list',
        path: $('#c2WsPath')?.value || '.',
        target_path: $('#c2WsTarget')?.value || '',
        content: $('#c2WsContent')?.value || '',
      });
      c2SetOutput(`http=${r.http_status} ok=${r.ok}\n${r.output || ''}`);
      await loadC2(); return;
    }
    if (action === 'ws-delete') {
      if (!window.confirm('Delete this saved WebShell connection?')) return;
      await api(`/api/webshell/connections/${encodeURIComponent(id)}`, { method: 'DELETE' });
      await loadC2(); return;
    }
    if (action === 'payload-beacon' || action === 'payload-oneliner') {
      const listener = $('#c2PayloadListener')?.value;
      if (!listener) { toast('create and select a listener first', 'error'); return; }
      const body = action === 'payload-oneliner'
        ? { listener_id: listener }
        : { listener_id: listener, kind: $('#c2PayloadKind')?.value || 'bash' };
      const r = await c2Post(action === 'payload-oneliner' ? '/api/c2/payloads/oneliner' : '/api/c2/payloads/beacon', body);
      c2State.payload = r;
      c2SetOutput('');
      await loadC2(); return;
    }
    if (action === 'payload-webshell') {
      const r = await c2Post('/api/c2/payloads/webshell', {
        shell_type: $('#c2PayloadType')?.value || 'php',
        password: $('#c2PayloadPass')?.value || '',
      });
      c2State.payload = r;
      c2SetOutput('');
      await loadC2(); return;
    }
  } catch (e) {
    toast(e.message, 'error', 9000);
  }
});

$('#btnC2Refresh')?.addEventListener('click', () => loadC2());


// ---------------------------------------------------------------------------
// Phishing (Evilginx) — opt-in AiTM phishing orchestration for authorized work
// ---------------------------------------------------------------------------

const phishState = { data: null, tab: 'phishlets', output: '', yaml: null, timer: null };

async function loadPhish() {
  if (state.activeView !== 'phish') return;
  const body = $('#phishBody');
  try {
    const data = await api('/api/phish/status');
    phishState.data = data;
    renderPhish();
    if (!phishState.timer) {
      phishState.timer = setInterval(() => {
        if (state.activeView === 'phish') loadPhish();
      }, 6000);
    }
  } catch (e) {
    if (body) body.innerHTML = `<div class="empty-state">Phishing unavailable — ${esc(e.message)}</div>`;
  }
}

function renderPhish() {
  const body = $('#phishBody');
  if (!body) return;
  const d = phishState.data || {};
  const p = d.policy || {};
  const evil = d.evilginx || {};
  if (!p.enabled) {
    body.innerHTML = `
      <div class="config-card" style="max-width:820px;margin:24px auto;">
        <div class="config-card-title">Phishing (Evilginx) is disabled</div>
        <div class="config-card-desc">
          This layer is opt-in and auditable and exists for <b>authorized red-team engagements only</b>.
          You must name the target brand domains you are authorized to impersonate and the lure domains you
          own. Credential capture requires a separate opt-in. State and the audit trail live under
          <code>.neurosploit/phish/</code>.
        </div>
        <div class="form-group">
          <label for="phAuth">Authorization reference (required)</label>
          <input id="phAuth" type="text" placeholder="SOW / ticket / bug-bounty URL" />
          <div class="field-help">Recorded in every audit entry.</div>
        </div>
        <div class="form-group">
          <label>Authorized target brand domains (comma-separated)</label>
          <input id="phDomains" type="text" placeholder="login.microsoftonline.com · *.corp.example" />
          <div class="field-help">Phishlets may only impersonate these domains (unless allow-public is set).</div>
        </div>
        <div class="form-group">
          <label>Operator-owned lure domains (comma-separated)</label>
          <input id="phPhishingDomains" type="text" placeholder="*.phish-lab.example" />
          <div class="field-help">Campaigns may only serve lures from these domains.</div>
        </div>
        <div class="form-group">
          <label>Evilginx public server IP / host (optional)</label>
          <input id="phServerIp" type="text" placeholder="203.0.113.10" />
        </div>
        <div class="check-row"><input type="checkbox" id="phAllowCapture" /> <label for="phAllowCapture">Allow <b>credential capture</b> to be persisted</label></div>
        <div class="check-row"><input type="checkbox" id="phAllowPublic" /> <label for="phAllowPublic">Allow domains outside the allow-lists (explicit opt-in)</label></div>
        <div class="config-card-actions">
          <button class="btn btn-accent" data-phish-action="enable">Enable phishing</button>
        </div>
        <div class="field-error" id="phEnableError"></div>
      </div>`;
    return;
  }

  const counts = d.counts || {};
  const tabs = [['phishlets','Phishlets'],['campaigns','Campaigns'],['captures','Captures'],['events','Events']];
  body.innerHTML = `
    <div class="config-card" style="margin-bottom:16px;">
      <div class="config-card-title">
        Phishing enabled ${c2Badge(true, 'ON', 'OFF')}
        ${c2Badge(!!p.allow_capture, 'capture', 'no capture')}
        ${c2Badge(!!p.allow_public, 'public', 'allow-list only')}
        <span class="config-card-meta" style="margin-left:auto;">auth: ${esc(p.authorized_by || '—')}</span>
      </div>
      <div class="config-card-desc" style="margin-bottom:8px;">
        ${counts.phishlets || 0} phishlets · ${counts.campaigns_active || 0} active / ${counts.campaigns || 0} campaigns · ${counts.captures || 0} captures.
        <span class="mono">server_ip: ${esc(p.server_ip || '—')}</span>
      </div>
      <div class="config-card-desc" style="margin-bottom:8px;">
        Evilginx ${c2Badge(!!evil.installed, 'installed', 'not installed')} ${c2Badge(!!evil.running, 'running', 'stopped')}
        <span class="mono" style="margin-left:8px;">${esc(evil.binary || '')}</span>
        <span class="mono" style="margin-left:8px;">log: ${esc(evil.log_path || '')}</span>
      </div>
      <div class="config-card-actions" style="border-top:none;padding-top:0;margin-top:0;">
        <button class="btn btn-sm" data-phish-action="install">Install / build</button>
        <button class="btn btn-sm" data-phish-action="start">Start Evilginx</button>
        <button class="btn btn-sm" data-phish-action="stop">Stop Evilginx</button>
        <button class="btn btn-sm" data-phish-action="disable">Disable phishing</button>
        <button class="btn btn-sm" data-phish-action="refresh">Refresh</button>
      </div>
      <div class="field-row" style="margin-top:12px;">
        <div class="field-group"><label class="field-label" for="phSetupIp">Server IP</label><input id="phSetupIp" value="${esc(p.server_ip || '')}" placeholder="203.0.113.10" /></div>
        <div class="field-group"><label class="field-label" for="phSetupDomain">Lure domain</label><input id="phSetupDomain" placeholder="phish-lab.example" /></div>
        <div class="field-group" style="flex:0 0 auto;display:flex;align-items:flex-end;"><button class="btn" data-phish-action="setup">Write Evilginx config</button></div>
      </div>
    </div>
    <nav class="run-tabs" style="margin-bottom:12px;">
      ${tabs.map(([id, label]) => `<button class="run-tab ${phishState.tab === id ? 'active' : ''}" data-phish-tab="${id}">${label}</button>`).join('')}
    </nav>
    <div id="phishPanel">${renderPhishPanel(d, p)}</div>
    ${phishState.yaml ? `<div class="config-card" style="margin-top:16px;"><div class="config-card-title">Phishlet YAML — review before use</div><pre class="c2-output">${esc(phishState.yaml)}</pre></div>` : ''}
    ${phishState.output ? `<div class="config-card" style="margin-top:16px;"><div class="config-card-title">Output</div><pre class="c2-output">${esc(phishState.output)}</pre></div>` : ''}`;
}

function renderPhishPanel(d, p) {
  const tab = phishState.tab;
  if (tab === 'campaigns') return renderPhishCampaigns(d);
  if (tab === 'captures') return renderPhishCaptures(d, p);
  if (tab === 'events') return renderPhishEvents(d);
  return renderPhishPhishlets(d);
}

function renderPhishPhishlets(d) {
  const tplOpts = (d.templates || ['generic']).map((t) => `<option value="${esc(t)}">${esc(t)}</option>`).join('');
  const rows = (d.phishlets || []).map((pl) => `
    <tr>
      <td class="mono">${esc(pl.name)}</td>
      <td class="mono">${esc(pl.target_domain)}</td>
      <td>${esc(pl.template)}</td>
      <td><span class="badge ${pl.deployed ? 'badge-ok' : 'badge-muted'}">${pl.deployed ? 'deployed' : 'stored'}</span></td>
      <td class="mono">${esc(c2Time(pl.created_at))}</td>
      <td>
        <button class="btn btn-sm" data-phish-action="phishlet-get" data-id="${esc(pl.name)}">show YAML</button>
        <button class="btn btn-sm" data-phish-action="phishlet-deploy" data-id="${esc(pl.name)}">deploy</button>
        <button class="btn btn-sm" data-phish-action="phishlet-delete" data-id="${esc(pl.name)}">delete</button>
      </td>
    </tr>`).join('');
  return `
    <div class="config-card" style="margin-bottom:16px;">
      <div class="config-card-title">Create phishlet from template</div>
      <div class="field-row">
        <div class="field-group"><label class="field-label" for="phName">Name</label><input id="phName" placeholder="m365-lab" /></div>
        <div class="field-group" style="flex:2;"><label class="field-label" for="phTarget">Target brand domain</label><input id="phTarget" placeholder="login.microsoftonline.com" /></div>
        <div class="field-group"><label class="field-label" for="phTemplate">Template</label><select id="phTemplate">${tplOpts}</select></div>
      </div>
      <div class="field-row">
        <div class="field-group" style="flex:1;"><label class="field-label" for="phNote">Note</label><input id="phNote" placeholder="optional" /></div>
        <div class="field-group" style="flex:0 0 auto;display:flex;align-items:flex-end;"><button class="btn btn-accent" data-phish-action="phishlet-create">Generate phishlet</button></div>
      </div>
      <div class="field-help">Generated phishlets are written to <code>.neurosploit/phish/phishlets/</code> (0600). Review the YAML before every campaign.</div>
    </div>
    <div class="table-wrap"><table class="data-table">
      <thead><tr><th>Name</th><th>Target</th><th>Template</th><th>Status</th><th>Created</th><th></th></tr></thead>
      <tbody>${rows || '<tr><td colspan="6" class="empty-state">No phishlets yet — generate one from an authorized target domain.</td></tr>'}</tbody>
    </table></div>`;
}

function renderPhishCampaigns(d) {
  const plOpts = (d.phishlets || []).map((pl) => `<option value="${esc(pl.name)}">${esc(pl.name)}</option>`).join('');
  const rows = (d.campaigns || []).map((c) => `
    <tr>
      <td class="mono">${esc(c.id)}</td>
      <td>${esc(c.name)}</td>
      <td class="mono">${esc(c.phishlet)}</td>
      <td class="mono">${esc(c.hostname)}</td>
      <td class="mono">${esc(c.lure_url)}</td>
      <td><span class="badge ${c.status === 'active' ? 'badge-ok' : 'badge-muted'}">${esc(c.status)}</span></td>
      <td>
        <button class="btn btn-sm" data-phish-action="campaign-start" data-id="${esc(c.id)}">start</button>
        <button class="btn btn-sm" data-phish-action="campaign-stop" data-id="${esc(c.id)}">stop</button>
        <button class="btn btn-sm" data-phish-action="campaign-delete" data-id="${esc(c.id)}">delete</button>
      </td>
    </tr>`).join('');
  return `
    <div class="config-card" style="margin-bottom:16px;">
      <div class="config-card-title">Create lure / campaign</div>
      <div class="field-row">
        <div class="field-group"><label class="field-label" for="phCampName">Name</label><input id="phCampName" placeholder="q4-awareness" /></div>
        <div class="field-group"><label class="field-label" for="phCampPhishlet">Phishlet</label><select id="phCampPhishlet">${plOpts || '<option value="">generate a phishlet first</option>'}</select></div>
        <div class="field-group"><label class="field-label" for="phCampHost">Lure hostname</label><input id="phCampHost" placeholder="login.phish-lab.example" /></div>
        <div class="field-group" style="flex:2;"><label class="field-label" for="phCampRedirect">Redirect URL (after capture)</label><input id="phCampRedirect" placeholder="https://phish-lab.example/done" /></div>
      </div>
      <div class="config-card-actions"><button class="btn btn-accent" data-phish-action="campaign-create">Create campaign</button></div>
      <div class="field-help">Lure hostnames must be in the authorized phishing-domains list. Lures are generated by Evilginx; this records the campaign metadata and audit entry.</div>
    </div>
    <div class="table-wrap"><table class="data-table">
      <thead><tr><th>Campaign</th><th>Name</th><th>Phishlet</th><th>Hostname</th><th>Lure URL</th><th>Status</th><th></th></tr></thead>
      <tbody>${rows || '<tr><td colspan="7" class="empty-state">No campaigns yet.</td></tr>'}</tbody>
    </table></div>`;
}

function renderPhishCaptures(d, p) {
  const rows = (d.captures || []).slice().reverse().map((c) => `
    <tr>
      <td class="mono">${esc(c2Time(c.ts))}</td>
      <td class="mono">${esc(c.username || '—')}</td>
      <td class="mono">${esc(c.hostname || '—')}</td>
      <td>${c.password_set ? '<span class="badge badge-warn">password</span>' : '<span class="badge badge-muted">—</span>'}</td>
      <td class="mono">${esc(c.cookie_count || 0)}</td>
      <td class="mono">${esc(c.source || '—')}</td>
    </tr>`).join('');
  return `
    <div class="config-card" style="margin-bottom:16px;">
      <div class="config-card-title">Captures ${c2Badge(!!p.allow_capture, 'capture enabled', 'capture disabled')}</div>
      <div class="config-card-desc">Secrets are redacted in the console and stored 0600 under <code>.neurosploit/phish/</code>. Sync scrapes the Evilginx log for <code>username=… password=…</code> capture lines.</div>
      <div class="config-card-actions">
        <button class="btn btn-accent" data-phish-action="capture-sync" ${p.allow_capture ? '' : 'disabled'}>Sync captures from log</button>
      </div>
    </div>
    <div class="table-wrap"><table class="data-table">
      <thead><tr><th>Time</th><th>Username</th><th>Hostname</th><th>Password</th><th>Cookies</th><th>Source</th></tr></thead>
      <tbody>${rows || '<tr><td colspan="6" class="empty-state">No captures yet.</td></tr>'}</tbody>
    </table></div>`;
}

function renderPhishEvents(d) {
  const rows = (d.events || []).map((e) => `
    <tr><td class="mono">${esc(new Date(e.ts).toLocaleString())}</td><td>${esc(e.level)}</td><td>${esc(e.kind)}</td><td>${esc(e.message)}</td></tr>`).join('');
  return `<div class="table-wrap"><table class="data-table">
    <thead><tr><th>Time</th><th>Level</th><th>Kind</th><th>Message</th></tr></thead>
    <tbody>${rows || '<tr><td colspan="4" class="empty-state">No events yet.</td></tr>'}</tbody>
  </table></div>`;
}

document.addEventListener('click', async (ev) => {
  const tab = ev.target.closest('[data-phish-tab]');
  if (tab) { phishState.tab = tab.dataset.phishTab; renderPhish(); return; }
  const el = ev.target.closest('[data-phish-action]');
  if (!el || !el.closest('#phishBody')) return;
  const action = el.dataset.phishAction;
  const id = el.dataset.id || '';
  try {
    if (action === 'enable') {
      const auth = $('#phAuth')?.value.trim();
      if (!auth) { fieldError('#phEnableError', 'an authorization reference is required'); return; }
      await c2Post('/api/phish/enable', {
        authorization: auth,
        domains: $('#phDomains')?.value || '',
        phishingDomains: $('#phPhishingDomains')?.value || '',
        serverIp: $('#phServerIp')?.value || '',
        allowCapture: !!$('#phAllowCapture')?.checked,
        allowPublic: !!$('#phAllowPublic')?.checked,
      });
      toast('Phishing enabled — review phishlets before any campaign', 'info');
      await loadPhish(); return;
    }
    if (action === 'disable') { await c2Post('/api/phish/disable', {}); phishState.output = ''; phishState.yaml = null; await loadPhish(); return; }
    if (action === 'refresh') { await loadPhish(); return; }
    if (action === 'install') {
      toast('Installing Evilginx — this can take several minutes', 'info');
      const r = await c2Post('/api/phish/install', {});
      phishState.output = r.output || `installed: ${r.installed}`;
      await loadPhish(); return;
    }
    if (action === 'setup') {
      const r = await c2Post('/api/phish/setup', {
        server_ip: $('#phSetupIp')?.value || '',
        domain: $('#phSetupDomain')?.value || '',
      });
      phishState.output = `config: ${r.config_path}\nserver_ip: ${r.server_ip}\ndomain: ${r.domain}`;
      await loadPhish(); return;
    }
    if (action === 'start') {
      const r = await c2Post('/api/phish/start', {});
      phishState.output = `running: ${r.running} pid: ${r.pid || '—'}\nlog: ${r.log || ''}`;
      await loadPhish(); return;
    }
    if (action === 'stop') {
      await c2Post('/api/phish/stop', {});
      phishState.output = 'Evilginx stopped';
      await loadPhish(); return;
    }
    if (action === 'phishlet-create') {
      const r = await c2Post('/api/phish/phishlets', {
        name: $('#phName')?.value.trim() || 'phishlet',
        target_domain: $('#phTarget')?.value.trim() || '',
        template: $('#phTemplate')?.value || 'generic',
        note: $('#phNote')?.value || '',
      });
      phishState.yaml = r.yaml || null;
      phishState.output = '';
      toast('Phishlet generated — review the YAML', 'info');
      await loadPhish(); return;
    }
    if (action === 'phishlet-get') {
      const r = await api(`/api/phish/phishlets/${encodeURIComponent(id)}`);
      phishState.yaml = r.yaml || '';
      phishState.output = '';
      await loadPhish(); return;
    }
    if (action === 'phishlet-deploy') {
      await c2Post(`/api/phish/phishlets/${encodeURIComponent(id)}/deploy`, {});
      await loadPhish(); return;
    }
    if (action === 'phishlet-delete') {
      if (!window.confirm('Delete this phishlet file and record?')) return;
      await api(`/api/phish/phishlets/${encodeURIComponent(id)}`, { method: 'DELETE' });
      phishState.yaml = null;
      await loadPhish(); return;
    }
    if (action === 'campaign-create') {
      await c2Post('/api/phish/campaigns', {
        name: $('#phCampName')?.value.trim() || 'campaign',
        phishlet: $('#phCampPhishlet')?.value || '',
        hostname: $('#phCampHost')?.value.trim() || '',
        redirect_url: $('#phCampRedirect')?.value || '',
      });
      await loadPhish(); return;
    }
    if (action === 'campaign-start' || action === 'campaign-stop') {
      await c2Post(`/api/phish/campaigns/${encodeURIComponent(id)}/${action === 'campaign-start' ? 'start' : 'stop'}`, {});
      await loadPhish(); return;
    }
    if (action === 'campaign-delete') {
      if (!window.confirm('Delete this campaign?')) return;
      await api(`/api/phish/campaigns/${encodeURIComponent(id)}`, { method: 'DELETE' });
      await loadPhish(); return;
    }
    if (action === 'capture-sync') {
      const r = await c2Post('/api/phish/captures/sync', {});
      phishState.output = `imported ${r.imported || 0} capture(s) from ${r.source || ''}`;
      await loadPhish(); return;
    }
  } catch (e) {
    toast(e.message, 'error', 9000);
  }
});

$('#btnPhishRefresh')?.addEventListener('click', () => loadPhish());


// ---------------------------------------------------------------------------
// Toolbox — 200+ real tools + MCP tool servers
// ---------------------------------------------------------------------------

const toolboxState = { catalog: [], mcp: null, check: {}, selected: '', output: '', profiles: null, filter: '', category: '' };

async function loadToolbox() {
  if (state.activeView !== 'toolbox') return;
  const body = $('#toolboxBody');
  try {
    const [catalog, mcp] = await Promise.all([
      api('/api/tools'),
      api('/api/mcp/servers').catch(() => ({ servers: [], config: '' })),
    ]);
    toolboxState.catalog = catalog || [];
    toolboxState.mcp = mcp || {};
    renderToolbox();
  } catch (e) {
    if (body) body.innerHTML = `<div class="empty-state">Toolbox unavailable — ${esc(e.message)}</div>`;
  }
}

function toolboxCategories() {
  const counts = {};
  for (const t of toolboxState.catalog) counts[t.category] = (counts[t.category] || 0) + 1;
  return Object.entries(counts).sort((a, b) => a[0].localeCompare(b[0]));
}

function toolboxFiltered() {
  let items = toolboxState.catalog;
  if (toolboxState.category) items = items.filter((t) => t.category === toolboxState.category);
  const q = toolboxState.filter.trim().toLowerCase();
  if (q) {
    items = items.filter((t) => [t.id, t.name, t.binary, t.category, t.description, ...(t.tags || [])]
      .join(' ').toLowerCase().includes(q));
  }
  return items;
}

function renderToolbox() {
  const body = $('#toolboxBody');
  if (!body) return;
  const cats = toolboxCategories();
  const items = toolboxFiltered();
  const mcp = toolboxState.mcp || {};
  const servers = mcp.servers || [];
  const selected = toolboxState.catalog.find((t) => t.id === toolboxState.selected) || null;
  const rows = items.slice(0, 400).map((t) => {
    const chk = toolboxState.check[t.id];
    const status = chk
      ? (chk.installed ? `<span class="badge badge-ok">installed</span>` : `<span class="badge badge-muted">missing</span>`)
      : '';
    return `<tr class="${t.id === toolboxState.selected ? 'c2-selected' : ''}">
      <td class="mono">${esc(t.id)}</td>
      <td>${esc(t.category)}</td>
      <td class="mono">${esc(t.binary)}</td>
      <td>${esc(t.description)} ${status}</td>
      <td class="mono">${chk && chk.version ? esc(chk.version.slice(0, 60)) : ''}</td>
      <td>
        <button class="btn btn-sm" data-tool-action="select" data-id="${esc(t.id)}">run</button>
        <button class="btn btn-sm" data-tool-action="check" data-id="${esc(t.id)}">check</button>
        ${chk && !chk.installed ? `<button class="btn btn-sm" data-tool-action="install" data-id="${esc(t.id)}">install</button>` : ''}
      </td>
    </tr>`;
  }).join('');

  body.innerHTML = `
    <div class="config-card" style="margin-bottom:16px;">
      <div class="config-card-title">${toolboxState.catalog.length} real tools across ${cats.length} categories</div>
      <div class="config-card-desc">Run them directly here, or let agents use the same catalog with <code>--tools</code> / <code>--agent-tools</code>. Scope, operator constraints and timeouts are enforced by the CLI runner.</div>
      <div class="field-row">
        <div class="field-group" style="flex:2;">
          <label class="field-label" for="toolboxSearch">Search</label>
          <input id="toolboxSearch" placeholder="nmap, kerberos, sqli, cloud…" value="${esc(toolboxState.filter)}" />
        </div>
        <div class="field-group">
          <label class="field-label" for="toolboxCategory">Category</label>
          <select id="toolboxCategory">
            <option value="">all (${toolboxState.catalog.length})</option>
            ${cats.map(([c, n]) => `<option value="${esc(c)}" ${toolboxState.category === c ? 'selected' : ''}>${esc(c)} (${n})</option>`).join('')}
          </select>
        </div>
        <div class="field-group" style="flex:0;min-width:auto;">
          <label class="field-label">&nbsp;</label>
          <button class="btn" data-tool-action="profiles">Recommended by mode</button>
        </div>
      </div>
    </div>

    ${selected ? `
      <div class="config-card" style="margin-bottom:16px;">
        <div class="config-card-title">Run ${esc(selected.name)} <span class="mono">${esc(selected.id)}</span></div>
        <div class="config-card-desc mono">${esc(selected.usage)}</div>
        <div class="field-row">
          <div class="field-group" style="flex:2;"><label class="field-label" for="toolboxTarget">Target</label><input id="toolboxTarget" placeholder="10.0.0.5 or https://app" /></div>
          <div class="field-group" style="flex:3;"><label class="field-label" for="toolboxArgs">Args (optional)</label><input id="toolboxArgs" placeholder="-sV -p 22,80,443" /></div>
          <div class="field-group" style="flex:0;min-width:auto;"><label class="field-label" for="toolboxTimeout">Timeout (s)</label><input id="toolboxTimeout" type="number" value="300" style="width:90px;" /></div>
        </div>
        <div class="check-row"><input type="checkbox" id="toolboxSandbox" /> <label for="toolboxSandbox">Run in Kali sandbox</label></div>
        <div class="check-row"><input type="checkbox" id="toolboxProvision" /> <label for="toolboxProvision">Allow install if missing (explicit)</label></div>
        <div class="config-card-actions">
          <button class="btn btn-accent" data-tool-action="run">Run tool</button>
          <button class="btn" data-tool-action="check" data-id="${esc(selected.id)}">Check install</button>
        </div>
        <div class="field-help">${selected.intrusive ? '<b>Intrusive:</b> actively probes the target. ' : ''}${selected.requires_root ? 'May require root/CAP_NET_RAW. ' : ''}Stay within the authorized scope.</div>
      </div>` : ''}

    ${toolboxState.output ? `<div class="config-card" style="margin-bottom:16px;"><div class="config-card-title">Last tool output</div><pre class="c2-output">${esc(toolboxState.output)}</pre></div>` : ''}
    ${toolboxState.profiles ? `<div class="config-card" style="margin-bottom:16px;"><div class="config-card-title">Recommended toolchains</div><pre class="c2-output">${esc(toolboxState.profiles)}</pre></div>` : ''}

    <div class="table-wrap" style="margin-bottom:20px;"><table class="data-table">
      <thead><tr><th>ID</th><th>Category</th><th>Binary</th><th>Description</th><th>Version</th><th></th></tr></thead>
      <tbody>${rows || '<tr><td colspan="6" class="empty-state">No tools match.</td></tr>'}</tbody>
    </table></div>

    <div class="config-card">
      <div class="config-card-title">MCP tool servers <span class="config-card-meta">${esc(mcp.config || '')}</span></div>
      <div class="config-card-desc">Add a curated server to <code>mcp.servers.json</code>; the next <code>--mcp</code> run merges it into the agent's tool list.</div>
      <div class="table-wrap"><table class="data-table">
        <thead><tr><th>Server</th><th>Transport</th><th>Description</th><th>Status</th><th></th></tr></thead>
        <tbody>${servers.map((s) => `
          <tr>
            <td class="mono">${esc(s.name)}</td>
            <td>${esc(s.transport)}</td>
            <td>${esc(s.description)}</td>
            <td>${s.configured ? '<span class="badge badge-ok">configured</span>' : '<span class="badge badge-muted">not configured</span>'}</td>
            <td>
              <button class="btn btn-sm" data-tool-action="mcp-add" data-id="${esc(s.name)}">add</button>
              <button class="btn btn-sm" data-tool-action="mcp-test" data-id="${esc(s.name)}">test</button>
              <button class="btn btn-sm" data-tool-action="mcp-remove" data-id="${esc(s.name)}">remove</button>
            </td>
          </tr>`).join('') || '<tr><td colspan="5" class="empty-state">No MCP servers available.</td></tr>'}
        </tbody>
      </table></div>
      <div class="field-help">nmap MCP uses <code>npx gc-nmap-mcp</code>; Kali uses the <code>kali-mcp</code> entrypoint (pipx/Docker). Configure credentials/URLs in <code>mcp.servers.json</code>.</div>
    </div>`;
}

async function toolboxCheck(id) {
  const r = await api(`/api/tools/${encodeURIComponent(id)}/check`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ sandbox: !!$('#toolboxSandbox')?.checked }) });
  const check = Array.isArray(r) ? r[0] : r;
  if (check) toolboxState.check[id] = check;
  renderToolbox();
}

document.addEventListener('click', async (ev) => {
  const el = ev.target.closest('[data-tool-action]');
  if (!el || !el.closest('#toolboxBody')) return;
  const action = el.dataset.toolAction;
  const id = el.dataset.id || '';
  try {
    if (action === 'select') { toolboxState.selected = id; renderToolbox(); return; }
    if (action === 'check') { await toolboxCheck(id); return; }
    if (action === 'install') {
      if (!window.confirm(`Install ${id}? This runs the catalog installer (apt/pipx/go/...) with your permission.`)) return;
      const r = await api('/api/tools/install', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ tool: id, sandbox: !!$('#toolboxSandbox')?.checked }) });
      toolboxState.output = JSON.stringify(r, null, 2);
      await toolboxCheck(id);
      return;
    }
    if (action === 'run') {
      if (!toolboxState.selected) return;
      const target = $('#toolboxTarget')?.value.trim() || '';
      const args = $('#toolboxArgs')?.value.trim() || '';
      const r = await api('/api/tools/run', {
        method: 'POST', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          tool: toolboxState.selected, target, args,
          sandbox: !!$('#toolboxSandbox')?.checked,
          provision: !!$('#toolboxProvision')?.checked,
          timeout: Number($('#toolboxTimeout')?.value) || 300,
        }),
      });
      toolboxState.output = `$ ${r.command}\n${r.timed_out ? '[TIMED OUT]\n' : ''}${r.stdout || ''}${r.stderr ? `\n--- stderr ---\n${r.stderr}` : ''}`;
      renderToolbox();
      return;
    }
    if (action === 'profiles') {
      const r = await api('/api/tools/profiles');
      toolboxState.profiles = (r || []).map((p) => `${p.mode.padEnd(10)} ${(p.tools || []).join(', ')}`).join('\n');
      renderToolbox();
      return;
    }
    if (action === 'mcp-add' || action === 'mcp-remove') {
      const r = await api('/api/mcp/servers', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ action: action === 'mcp-add' ? 'add' : 'remove', server: id }) });
      toolboxState.mcp = r;
      renderToolbox();
      return;
    }
    if (action === 'mcp-test') {
      const r = await api('/api/mcp/servers/test', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ server: id }) });
      toast(`${id}: ${r.ok ? 'OK' : 'not ready'} — ${r.detail || ''}`, r.ok ? 'info' : 'error', 8000);
      return;
    }
  } catch (e) {
    toast(e.message, 'error', 9000);
  }
});

$('#btnToolboxRefresh')?.addEventListener('click', () => loadToolbox());

// ---------------------------------------------------------------------------
// boot
// ---------------------------------------------------------------------------

// Below 900px the sidebar slides off-canvas. It previously had no way back:
// the CSS hid it and nothing could set .open.
const NARROW = '(max-width: 900px)';
function setSidebar(open) {
  $('#sidebar').classList.toggle('open', open);
  show($('#sidebarScrim'), open && window.matchMedia(NARROW).matches);
  $('#btnSidebarToggle').setAttribute('aria-expanded', String(open));
}
$('#btnSidebarToggle').addEventListener('click', () => setSidebar(!$('#sidebar').classList.contains('open')));
$('#sidebarScrim').addEventListener('click', () => setSidebar(false));
// Picking a run is the drawer's whole purpose — it should get out of the way
// once you have.
$('#sbGroups').addEventListener('click', (e) => {
  if (e.target.closest('.sb-run') && window.matchMedia(NARROW).matches) setSidebar(false);
});
$('#btnNewEngagement')?.addEventListener('click', () => { if (window.matchMedia(NARROW).matches) setSidebar(false); });
// Growing the window past the breakpoint leaves a scrim over a sidebar that is
// no longer a drawer.
window.matchMedia(NARROW).addEventListener('change', (m) => { if (!m.matches) setSidebar(false); });

var chat = { id: null, list: [], refs: [], streaming: false, picker: null, activePlan: null, planningMsg: '', planningWorkers: [], selectedWorkerId: null, wfTab: 'workflow', queue: [], queueBusy: false, queueSeq: 0, stopPromise: null, abortCtrl: null, openSeq: 0 };

// Playbooks panel state. It lives here, not with the panel's code at the end of
// this file, because boot() restores the view the address names — landing on
// /playbooks reaches loadPlaybooks() before a `const` declared further down has
// been evaluated, and a temporal-dead-zone throw there kills the whole boot.
var pb = {
  list: [], id: null, doc: null, notes: [], versions: 0,
  reply: '', status: '', streaming: false,
  preview: null, previewError: '', previewing: false,
  ack: false, authRef: '', busy: false,
};
var PB_CATEGORIES = ['recon', 'initial-access', 'credential-access', 'privesc', 'lateral', 'data-access', 'persistence', 'impact', 'custom'];
var PB_SURFACES = ['web', 'cloud', 'container', 'network', 'ad', 'host'];

async function boot() {
  applyTheme();
  // Land on whatever the address says, so a reload and a shared link both
  // arrive where the operator expected rather than at home.
  switchView(viewFromPath(location.pathname) || 'home', 'replace');
  selectMode('run');
  goToStep(0);
  renderCustomLeads();
  renderFindings('live');
  renderFindings('detail');
  const meta = await api('/api/meta').catch(() => ({}));
  if (meta.version) {
    // Version is authoritative from the CLI binary — keep badge + title in sync.
    $('#sbVersion').textContent = `v${meta.version}`;
    document.title = `NeuroSploit v${meta.version} — Console`;
  }
  // Each boot step is independent: a single failing endpoint must never stop
  // the poll loop or the interrupted-job recovery from starting.
  await Promise.all([loadAgents().catch(() => {}), loadProviders().catch(() => {})]);
  await refreshRuns().catch(() => {});
  await tryResumeActiveJob().catch(() => false); // survive an F5 while watching a live run
  await offerInterruptedJobs().catch(() => {}); // a run the server lost on restart/crash
  setInterval(() => { refreshRuns().catch(() => {}); }, 6000);
}
boot().catch((e) => console.error('boot failed:', e));

// A job that was live when the server stopped is reloaded from disk as
// `interrupted`. When it is resumable (a REPL-backed run/whitebox/greybox, the
// ones the harness checkpoints), offer a one-click resume: the server relaunches
// the REPL, which auto-recovers the on-disk checkpoint and /continue's it.
async function offerInterruptedJobs() {
  let jobs;
  try { jobs = await api('/api/exploit'); } catch { return; }
  const resumable = (jobs || []).filter((j) => j.interrupted && j.resumable);
  if (!resumable.length) return;
  const bar = document.createElement('div');
  bar.className = 'resume-bar';
  bar.innerHTML = `
    <span class="resume-ico">↻</span>
    <span class="resume-text">${resumable.length} interrupted run(s) — the server restarted mid-engagement. Findings are saved; resume to continue where it left off.</span>
    <span class="resume-actions"></span>
    <button class="resume-x" title="Dismiss">✕</button>`;
  const actions = bar.querySelector('.resume-actions');
  for (const j of resumable) {
    const b = document.createElement('button');
    b.className = 'btn btn-sm btn-primary';
    b.textContent = `Resume ${j.name || j.target || j.id.slice(0, 8)}`;
    b.addEventListener('click', async () => {
      b.disabled = true; b.textContent = 'Resuming…';
      try {
        await api(`/api/exploit/${j.id}/resume`, { method: 'POST' });
        localStorage.setItem(ACTIVE_JOB_KEY, j.id);
        attachLiveJob(j.id, j.target, j.name, j.pinnedAgents || []);
        bar.remove();
      } catch (e) {
        b.disabled = false; b.textContent = 'Retry';
        toast(`Couldn't resume: ${e.message}`, 'error', 9000);
      }
    });
    actions.appendChild(b);
  }
  bar.querySelector('.resume-x').addEventListener('click', () => bar.remove());
  document.body.insertBefore(bar, document.body.firstChild);
}

// ---------------------------------------------------------------------------
// Run detail — attack graph, dependencies, traffic, traces, deliverables.
//
// Every tab reads files the CLI wrote into the run directory, and every action
// (recompute the graph, push to Neo4j, re-test the PoCs) shells out to the CLI
// through the server — the console never re-implements harness logic.
// ---------------------------------------------------------------------------

function renderKpis(sel, all) {
  const el = $(sel);
  if (!el) return;
  const by = (fn) => all.filter(fn).length;
  const sev = (s) => by((f) => SEV_ORDER[sevRank(f.severity)] === s);
  const cards = [
    { k: 'Findings', v: all.length, sub: `${sev('critical')} critical · ${sev('high')} high · ${sev('medium')} medium · ${sev('low')} low` },
    { k: 'Validated', v: by((f) => reviewStatus(f) === 'confirmed' || reviewStatus(f) === 'needs-review'), sub: `${by((f) => reviewStatus(f) === 'confirmed')} confirmed · ${by((f) => reviewStatus(f) === 'needs-review')} in review`, cls: 'kpi-ok' },
    { k: 'Wire-verified', v: by((f) => wireState(f).key === 'verified'), sub: 'evidence re-observed on the wire', cls: 'kpi-ok' },
    { k: 'Contradicted', v: by((f) => wireState(f).key === 'contradicted'), sub: 'the wire disagreed with the agent', cls: 'kpi-bad' },
  ];
  el.innerHTML = cards.map((c) => `<div class="kpi ${c.cls || ''}"><div class="kpi-k">${esc(c.k)}</div><div class="kpi-v">${c.v}</div><div class="kpi-sub">${esc(c.sub)}</div></div>`).join('');
}

function exportCsv() {
  const rows = state.tables.detail.visible || state.detailFindings || [];
  const cols = ['severity', 'title', 'endpoint', 'cwe', 'status', 'wire', 'agent', 'confidence', 'cvss'];
  const cell = (v) => `"${String(v ?? '').replace(/"/g, '""').replace(/\r?\n/g, ' ')}"`;
  const lines = [cols.join(',')].concat(rows.map((f) => [f.severity, f.title, f.endpoint, f.cwe, reviewStatus(f), wireState(f).label, f.agent, f.confidence, f.cvss].map(cell).join(',')));
  const blob = new Blob([lines.join('\n')], { type: 'text/csv' });
  const a = document.createElement('a');
  a.href = URL.createObjectURL(blob);
  a.download = `${state.detailLoadedId || 'findings'}.csv`;
  a.click();
  setTimeout(() => URL.revokeObjectURL(a.href), 1000);
}
$('#btnExportCsv')?.addEventListener('click', exportCsv);

function showOutput(title, text) {
  const host = document.createElement('div');
  host.className = 'modal-overlay';
  host.innerHTML = `<div class="modal modal-lg out-modal" role="dialog" aria-label="${esc(title)}">
    <header class="modal-head"><span class="title">${esc(title)}</span><button class="btn btn-sm" data-close>Close</button></header>
    <pre class="out-pre">${esc(text || '(no output)')}</pre></div>`;
  document.body.appendChild(host);
  const close = () => host.remove();
  host.addEventListener('click', (e) => { if (e.target === host || e.target.hasAttribute('data-close')) close(); });
}

// ---- the extras component ---------------------------------------------------
//
// Attack graph · Chains · Dependencies · Traffic · Traces · Deliverables, mounted into
// both the past-run detail view and the live view. Each mount owns its state
// and queries only inside its own root, so the two never collide.

const EXTRAS_TABS = [
  ['graph', 'Attack graph'], ['chains', 'Chains'], ['todo', 'Dependencies'],
  ['traffic', 'Traffic'], ['traces', 'Traces'], ['activity', 'Workers'], ['deliverables', 'Deliverables'],
];
const STATUS_LABEL = { confirmed: 'confirmed', needs_validation: 'needs validation', hypothesis: 'hypothesis', needs_review: 'needs review' };

function extrasPanelsHtml(uid) {
  return `
  <div class="run-tab-panel" data-tabpanel="chains" hidden>
    <div class="cx-bar"><div class="seg-tabs" data-x="chain-filters"></div><span class="cx-note">A chain rises above its findings' severity only when every step is proven.</span></div>
    <div data-x="moves"></div>
    <div class="cx-list" data-x="chains"></div>
    <div class="empty-state" data-x="chains-empty" hidden><b>No attack chains yet</b>Findings keep their own severity until two of them link into a path.</div>
  </div>
  <div class="run-tab-panel" data-tabpanel="todo" hidden>
    <div class="cx-bar"><div class="cx-legend"><span class="dx-st done"></span>Done<span class="dx-st ready"></span>Ready to run<span class="dx-st blocked"></span>Waiting</div><span class="cx-note">Steps run in dependency order. A step is ready once the step before it produced what it needs.</span></div>
    <div class="dx-list" data-x="todo"></div>
    <div class="empty-state" data-x="todo-empty" hidden><b>Nothing pending</b>Every chain is proven, or no multi-step path exists yet.</div>
  </div>
  <div class="run-tab-panel" data-tabpanel="graph" hidden>
    <div class="graph-split">
      <div class="graph-finding-list" data-x="gflist">
        <div class="gfl-header">Attack paths</div>
        <button class="gfl-item active" data-gf="overview">Overview</button>
      </div>
      <div class="graph-main">
        <div class="gx-toolbar">
          <label class="gx-switch" title="Show every node the run recorded, not only the attack path"><input type="checkbox" data-x="full" /><span class="gx-track"></span>Full graph</label>
          <label class="gx-switch" title="Highlight the longest proven path"><input type="checkbox" data-x="killchain" /><span class="gx-track"></span>Kill chain only</label>
          <div class="gx-filters" data-x="filters"></div>
        </div>
        <div class="gx-kc" data-x="kcstrip"></div>
        <div class="gm-finding-desc" data-x="fdesc" hidden></div>
        <div class="gm-wrap" data-x="wrap"><div class="gm-stage" data-x="stage"></div>
          <div class="gx-legend" data-x="legend"></div>
          <div class="gx-stats" data-x="gstats"></div>
          <div class="gm-zoom"><button class="btn btn-sm" data-z="in" aria-label="Zoom in">+</button><button class="btn btn-sm" data-z="out" aria-label="Zoom out">−</button><button class="btn btn-sm" data-z="fit" aria-label="Fit to screen">⤢</button></div>
          <aside class="gm-detail gx-inspector" data-x="node" hidden></aside>
        </div>
        <div class="empty-state" data-x="graph-empty" hidden><b>No attack graph yet</b>It is written during the run. On a finished run, use ⋯ → Rebuild attack graph.</div>
      </div>
    </div>
  </div>
  <div class="run-tab-panel" data-tabpanel="traffic" hidden>
    <div class="panel-toolbar">
      <input type="text" placeholder="host…" class="input-sm" data-x="t-host" list="${uid}-hosts" /><datalist id="${uid}-hosts" data-x="t-hosts"></datalist>
      <div class="search-wrap"><span class="search-icon" aria-hidden="true"><svg class="ico" viewBox="0 0 24 24" aria-hidden="true" focusable="false"><circle cx="11" cy="11" r="6.5"/><path d="m20 20-4.2-4.2"/></svg></span><input type="text" placeholder="Search URL / method / status / type" data-x="t-q" /></div>
      <select class="input-sm" data-x="t-method"><option value="">all methods</option><option>GET</option><option>POST</option><option>PUT</option><option>PATCH</option><option>DELETE</option><option>CONNECT</option></select>
      <div class="topbar-spacer"></div><span class="muted" data-x="t-count"></span></div>
    <div class="table-wrap"><table class="data-table"><thead><tr><th>Time</th><th>Host</th><th>Method</th><th>URL</th><th>Status</th><th>Type</th><th class="col-conf">Size</th></tr></thead><tbody data-x="t-body"></tbody></table></div>
    <div class="empty-state" data-x="t-empty" hidden>No recorded traffic. The recording interceptor runs with <code>--intercept own</code>; findings are still wire-checked by the harness's own replay.</div>
  </div>
  <div class="run-tab-panel" data-tabpanel="traces" hidden>
    <div class="panel-toolbar"><div class="search-wrap"><span class="search-icon" aria-hidden="true"><svg class="ico" viewBox="0 0 24 24" aria-hidden="true" focusable="false"><circle cx="11" cy="11" r="6.5"/><path d="m20 20-4.2-4.2"/></svg></span><input type="text" placeholder="Search every agent's trace (error, parameter, version…)" data-x="tr-q" /></div>
      <div class="topbar-spacer"></div><span class="muted" data-x="tr-note"></span></div>
    <div class="trace-layout"><ul class="trace-files" data-x="tr-files"></ul><div class="trace-hits" data-x="tr-hits"></div></div>
    <div class="empty-state" data-x="tr-empty" hidden>No agent traces yet.</div>
  </div>
  <div class="run-tab-panel" data-tabpanel="activity" hidden>
    <p class="panel-help">Step-level worker activity: every tool a worker ran, bound to its intent. Search across workers to reuse another worker's observations. The planner todolist (with dependencies) is shown above the tape.</p>
    <div class="panel-toolbar"><div class="search-wrap"><span class="search-icon" aria-hidden="true"><svg class="ico" viewBox="0 0 24 24" aria-hidden="true" focusable="false"><circle cx="11" cy="11" r="6.5"/><path d="m20 20-4.2-4.2"/></svg></span><input type="text" placeholder="Search workers' steps (command, output, path…)" data-x="ac-q" /></div>
      <div class="topbar-spacer"></div><span class="muted" data-x="ac-note"></span></div>
    <div data-x="ac-todo"></div>
    <div class="table-wrap"><table class="data-table"><thead><tr><th>Time</th><th>Worker</th><th>Intent</th><th>Tool</th><th>Command</th><th>Output</th><th>Exit</th></tr></thead><tbody data-x="ac-body"></tbody></table></div>
    <div class="empty-state" data-x="ac-empty" hidden>No worker activity recorded yet — the reactive engine's workers write it as they run tools.</div>
  </div>
  <div class="run-tab-panel" data-tabpanel="deliverables" hidden>
    <div class="deliv-grid" data-x="deliv"></div><div class="empty-state" data-x="deliv-empty" hidden>No deliverables yet — they are written with the report.</div>
  </div>`;
}

function makeExtras(viewSel, uid, getRunId) {
  const root = $(viewSel);
  const nav = $('.run-tabs', root);
  const body = $('.run-body', root);
  if (!root || !nav || !body) return null;
  for (const [tab, label] of EXTRAS_TABS) {
    const b = document.createElement('button');
    b.className = 'run-tab';
    b.dataset.tab = tab;
    // Only tabs with a meaningful number carry a counter.
    b.innerHTML = ['chains', 'todo', 'traces', 'activity', 'deliverables'].includes(tab) ? `${esc(label)} <span data-count="${tab}">0</span>` : esc(label);
    nav.appendChild(b);
  }
  body.insertAdjacentHTML('beforeend', extrasPanelsHtml(uid));
  const x = {
    root, getRunId, graphData: null, extras: {}, chainFilter: 'all',
    view: { k: 1, tx: 20, ty: 20, sel: null, kindFilters: new Set() }, timers: {},
    q: (k) => $(`[data-x="${k}"]`, root),
    count: (tab, n) => { const el = $(`[data-count="${tab}"]`, root); if (el) el.textContent = n; },
    active: () => $('.run-tab.active', root)?.dataset.tab || 'findings',
  };
  // Our tabs switch panels like the built-in ones (whose handlers already
  // hide every .run-tab-panel in this view, ours included).
  $$('.run-tab', nav).forEach((t) => {
    if (!EXTRAS_TABS.some(([k]) => k === t.dataset.tab)) return;
    t.addEventListener('click', () => {
      $$('.run-tab', root).forEach((o) => o.classList.remove('active'));
      t.classList.add('active');
      $$('.run-tab-panel', root).forEach((p) => show(p, p.dataset.tabpanel === t.dataset.tab));
      extrasLoad(x, t.dataset.tab);
    });
  });
  // Inputs.
  const debounce = (k, fn) => () => { clearTimeout(x.timers[k]); x.timers[k] = setTimeout(fn, 250); };
  x.q('t-host').addEventListener('input', debounce('t', () => extrasTraffic(x)));
  x.q('t-q').addEventListener('input', debounce('t', () => extrasTraffic(x)));
  x.q('t-method').addEventListener('change', () => extrasTraffic(x));
  x.q('tr-q').addEventListener('input', debounce('tr', () => extrasTraces(x)));
  x.q('ac-q')?.addEventListener('input', debounce('ac', () => extrasActivity(x)));
  x.q('full').addEventListener('change', () => renderGraphMemory(x));
  x.q('killchain').addEventListener('change', () => { x.drawnSig = null; renderGraphMemory(x); });
  bindGraphInteractions(x);
  return x;
}

// The graph file the CLI wrote can be stale by the last few findings (it is
// rewritten during the run, not necessarily after the final one), so the
// attack graph would silently show fewer findings than the run actually has.
// Merge any missing finding from the run's own findings list as an isolated
// node: it appears in the Attack Paths list right away, and the operator sees
// a hint to recompute so it gains its edges.
function mergeRunFindingsIntoGraph(x, data) {
  const graph = data?.graph;
  if (!graph) return;
  const live = x.root?.id === 'liveView';
  const list = live ? (state.currentJob?.findings || []) : (state.detailFindings || []);
  if (!list.length) return;
  graph.nodes = Array.isArray(graph.nodes) ? graph.nodes : [];
  graph.edges = Array.isArray(graph.edges) ? graph.edges : [];
  const present = new Set(graph.nodes.filter((n) => n.label === 'Finding').map((n) => n.props?.finding_id).filter(Boolean));
  let added = 0;
  for (const f of list) {
    if (!f?.id || present.has(f.id)) continue;
    present.add(f.id);
    added++;
    graph.nodes.push({
      key: `missing:${f.id}`,
      label: 'Finding',
      props: {
        title: f.title || f.id, finding_id: f.id, local_severity: f.severity,
        status: String(f.review_status || '').replace(/-/g, '_'), stage: f.stage,
        cwe: f.cwe, confidence: f.confidence, agent: f.agent,
      },
    });
  }
  graph._merged = added;
}

async function extrasGraph(x, force) {
  const id = x.getRunId();
  if (!id) return {};
  if (!force && x.graphData && x.graphData.id === id) return x.graphData;
  const g = await api(`/api/runs/${encodeURIComponent(id)}/graph`);
  if (id !== x.getRunId()) return x.graphData || {};
  x.graphData = { id, ...g };
  mergeRunFindingsIntoGraph(x, x.graphData);
  return x.graphData;
}

function extrasCounts(x) {
  const g = x.graphData || {};
  x.count('chains', (g.chains?.chains || []).length);
  x.count('todo', (g.todo || []).filter((t) => t.state === 'ready').length);
  x.count('traces', x.extras.traces || 0);
  x.count('activity', x.extras.activity || 0);
  x.count('deliverables', (x.extras.deliverables || []).length);
}

// Refresh after the run's metadata changed (detail load, or a live tick).
async function extrasRefresh(x, extras, force) {
  if (!x) return;
  const id = x.getRunId();
  if (x.lastId !== id) { x.lastId = id; x.graphData = null; x.view = { k: 1, tx: 20, ty: 20, sel: null, filterFinding: null, kindFilters: new Set() }; }
  x.extras = extras || {};
  try { await extrasGraph(x, force); } catch { /* no graph yet */ }
  extrasCounts(x);
  const tab = x.active();
  if (EXTRAS_TABS.some(([k]) => k === tab)) extrasLoad(x, tab, true);
}

async function extrasLoad(x, tab, quiet) {
  try {
    if (tab === 'chains') renderChains(x, await extrasGraph(x));
    else if (tab === 'todo') renderTodo(x, await extrasGraph(x));
    else if (tab === 'graph') {
      const g = (await extrasGraph(x))?.graph;
      const sig = g ? `${(g.nodes || []).length}:${(g.edges || []).length}` : '';
      // Redraw only when the graph changed, so a live refresh keeps the
      // operator's zoom, pan and selection.
      if (!quiet || sig !== x.drawnSig) { x.drawnSig = sig; renderGraphMemory(x); }
    }
    else if (tab === 'traffic') await extrasTraffic(x);
    else if (tab === 'traces') await extrasTraces(x);
    else if (tab === 'activity') await extrasActivity(x);
    else if (tab === 'deliverables') renderDeliverables(x);
  } catch (e) {
    if (!quiet) toast(`Could not load ${tab}: ${e.message}`, 'error');
  }
}

// ---- chains ----------------------------------------------------------------

function renderChains(x, g) {
  const all = g?.chains?.chains || [];
  const moves = g?.chains?.next_moves || [];
  const counts = { all: all.length };
  for (const c of all) counts[c.status] = (counts[c.status] || 0) + 1;
  const LBL = { all: 'All', confirmed: 'Proven', needs_validation: 'Needs validation', hypothesis: 'Hypothesis' };
  x.q('chain-filters').innerHTML = ['all', 'confirmed', 'needs_validation', 'hypothesis']
    .filter((k) => k === 'all' || counts[k])
    .map((k) => `<button class="seg-tab${x.chainFilter === k ? ' active' : ''}" data-cf="${k}">${LBL[k]} <span class="cx-n">${counts[k] || 0}</span></button>`).join('');
  $$('[data-cf]', x.q('chain-filters')).forEach((b) => b.addEventListener('click', () => { x.chainFilter = b.dataset.cf; renderChains(x, g); }));

  const move = (m) => {
    const str = String(m || '');
    const t = str.match(/^(VALIDATE|EXPLOIT|ESCALATE|PIVOT|ENUMERATE|LATERAL|RECON|CONFIRM|TEST)\b/i);
    const kind = t ? t[1].toLowerCase() : 'action';
    const desc = t ? str.slice(t[0].length).replace(/^[\s:—-]+/, '') : str;
    return `<li class="cx-move"><span class="cx-mt mt-${kind}">${esc(kind)}</span><span class="cx-mdesc">${chainText(desc)}</span></li>`;
  };
  x.q('moves').innerHTML = moves.length ? `<section class="cx-moves">
      <div class="cx-sec-h">Next actions <span>${moves.length}</span></div>
      <ol>${moves.slice(0, 4).map(move).join('')}</ol>
      ${moves.length > 4 ? `<details><summary>Show ${moves.length - 4} more</summary><ol>${moves.slice(4).map(move).join('')}</ol></details>` : ''}
    </section>` : '';

  const list = all.filter((c) => x.chainFilter === 'all' || c.status === x.chainFilter);
  show(x.q('chains-empty'), all.length === 0);
  const pct = (v) => `${Math.round(Number(v || 0) * 100)}%`;
  const sec = (title, items) => items && items.length ? `<div class="cx-sec"><div class="cx-sec-h">${esc(title)}</div><ul>${items.map((v) => `<li>${v}</li>`).join('')}</ul></div>` : '';
  x.q('chains').innerHTML = list.map((c, i) => {
    const steps = (c.step_text || []).map((t, j) => {
      const st = c.steps?.[j] || {};
      const conf = Number(st.confidence || 0);
      return `<li class="cx-step s-${esc(st.status || 'hypothesis')}">
        <span class="cx-dot"></span>
        <div class="cx-step-b"><div class="cx-step-t">${chainText(t)}</div>
          ${conf ? `<div class="cx-conf"><span style="width:${Math.round(conf * 100)}%"></span></div>` : ''}</div>
      </li>`;
    }).join('');
    const findings = (c.findings || []).map((f) => `<span class="cx-f"><span class="sev ${sevClass(f.severity)}">${esc(f.severity)}</span>${chainText(f.title)}</span>`).join('');
    return `<details class="cx-card st-${esc(c.status)}"${i === 0 ? ' open' : ''}>
      <summary>
        <span class="sev ${sevClass(c.chain_severity)}">${esc(c.chain_severity)}</span>
        <span class="cx-title">${esc(c.title)}</span>
        <span class="cx-pill st-${esc(c.status)}">${esc(LBL[c.status] || c.status)}</span>
        <span class="cx-meta">${(c.step_text || []).length} steps · ${pct(c.confidence)} confidence${c.blast_radius ? ` · ${esc(c.blast_radius)} blast radius` : ''}</span>
        <svg class="ico caret-ico" viewBox="0 0 24 24" aria-hidden="true"><path d="m9 6 6 6-6 6"/></svg>
      </summary>
      <div class="cx-body">
        <div class="cx-path"><div class="cx-sec-h">Path</div><ol class="cx-steps">${steps}</ol></div>
        <div class="cx-side">
          ${c.impact ? `<div class="cx-sec"><div class="cx-sec-h">Impact</div><p>${chainText(c.impact)}</p>${c.potential_severity && c.potential_severity !== c.chain_severity ? `<p class="cx-pot">Becomes <span class="sev ${sevClass(c.potential_severity)}">${esc(c.potential_severity)}</span> once every step is proven.</p>` : ''}</div>` : ''}
          ${findings ? `<div class="cx-sec"><div class="cx-sec-h">Findings</div><div class="cx-fs">${findings}</div></div>` : ''}
          ${sec('To prove next', (c.validation || []).map(chainText))}
          ${sec('Assumes', (c.assumptions || []).map(chainText))}
          ${sec('Fix', (c.remediation || []).map(chainText))}
          ${sec('Evidence', (c.evidence || []).map(chainText))}
        </div>
      </div>
    </details>`;
  }).join('');
}

// Turn the graph's prose into readable markup: node names (backtick-quoted) become
// trimmed code references, relation tokens (—[ESCALATES_TO]→) become labelled
// chips, and the "(needs_validation, conf 0.80)" tail becomes a muted note.
function chainText(s) {
  let e = esc(String(s || ''));
  // Node references: `…` → <code>, with mid-word ellipsis trimmed to a word edge.
  e = e.replace(/`([^`]*)`/g, (_m, inner) => {
    let t = inner;
    if (t.endsWith('…')) t = t.replace(/\s*\S*…$/, '…');
    return `<code class="chain-ref" title="${inner}">${t}</code>`;
  });
  // Generic node-type words before a reference are noise once it is a code chip.
  e = e.replace(/\b(?:Finding|BusinessImpact|Host|Service|Endpoint|Credential|Identity|AttackStep|Vulnerability)\s+(?=<code)/g, '');
  // Relation tokens, em-dash or ASCII arrow form — color-coded by edge type.
  e = e.replace(/\s*(?:—|-)\[([A-Z_]+)\](?:→|-&gt;|->)\s*/g, (_m, rel) => ` <span class="chain-rel chain-edge-${rel}">${rel}</span> `);
  // Trailing status/confidence note.
  e = e.replace(/\(([a-z_]+,\s*conf\s*[0-9.]+)\)/g, '<span class="chain-note">$1</span>');
  return e;
}

function block(title, items, emptyText, html) {
  const arr = items || [];
  if (!arr.length && !emptyText) return '';
  const cell = (v) => html ? v : esc(v);
  return `<div class="chain-block"><div class="chain-block-h">${esc(title)}</div><ul>${arr.length ? arr.map((v) => `<li>${cell(v)}</li>`).join('') : `<li class="muted">${esc(emptyText)}</li>`}</ul></div>`;
}

// ---- dependency todolist ---------------------------------------------------

function renderTodo(x, g) {
  const todo = g?.todo || [];
  show(x.q('todo-empty'), todo.length === 0);
  const groups = new Map();
  for (const t of todo) { if (!groups.has(t.chain)) groups.set(t.chain, []); groups.get(t.chain).push(t); }
  const ordered = [...groups.entries()].sort((a, b) => {
    const ready = (l) => l.some((s) => s.state === 'ready') ? 0 : 1;
    return ready(a[1]) - ready(b[1]) || sevRank(a[1][0].chain_severity) - sevRank(b[1][0].chain_severity);
  });
  x.q('todo').innerHTML = ordered.map(([chain, steps]) => {
    const head = steps[0];
    const done = steps.filter((st) => st.state === 'done').length;
    const ready = steps.filter((st) => st.state === 'ready').length;
    return `<section class="dx-card">
      <header class="dx-head">
        <span class="sev ${sevClass(head.chain_severity)}">${esc(head.chain_severity)}</span>
        <span class="dx-title">${esc(chain)}</span>
        ${ready ? `<span class="cx-pill st-ready">${ready} ready</span>` : ''}
        <span class="dx-prog"><span style="width:${Math.round((done / steps.length) * 100)}%"></span></span>
        <span class="dx-count">${done}/${steps.length}</span>
      </header>
      <ol class="dx-steps">${steps.map((st, i) => `
        <li class="dx-step ${esc(st.state)}">
          <span class="dx-n">${st.state === 'done' ? '<svg class="ico" viewBox="0 0 24 24" aria-hidden="true"><path d="m5 12.5 4.5 4.5L19 7.5"/></svg>' : i + 1}</span>
          <div class="dx-b">
            <div class="dx-t">${chainText(st.step)}</div>
            ${st.state === 'ready' && st.action ? `<div class="dx-a"><span>Next</span>${chainText(st.action)}</div>` : ''}
            ${st.state === 'blocked' ? `<div class="dx-w">Waits for step ${esc(st.blocked_by)}</div>` : ''}
          </div>
        </li>`).join('')}</ol>
    </section>`;
  }).join('');
}

// ---- graph (web + internal network) ----------------------------------------

const GM_COL = {
  Target: 0, Domain: 0, IPAddress: 0, Host: 0,
  Service: 1, Technology: 1, Endpoint: 1,
  Vulnerability: 2, Finding: 2, Evidence: 2, ValidationResult: 2,
  AttackStep: 3, ExploitAttempt: 3, Credential: 3, Secret: 3, Identity: 3,
  Role: 4, Permission: 4, Asset: 4, Control: 4,
  BusinessImpact: 5, Mitigation: 5, AttackPath: 5,
};
const GM_KIND = {
  Target: 'asset', Domain: 'asset', IPAddress: 'asset', Host: 'asset', Asset: 'asset',
  Service: 'surface', Technology: 'surface', Endpoint: 'surface',
  Vulnerability: 'weak', Finding: 'weak',
  AttackStep: 'step', ExploitAttempt: 'step',
  Credential: 'cred', Secret: 'cred', Identity: 'cred', Role: 'cred', Permission: 'cred',
  BusinessImpact: 'impact',
  Evidence: 'meta', ValidationResult: 'meta', Mitigation: 'meta', AttackPath: 'meta', Control: 'meta',
};
// Attack progression (mirrors knowledge_graph::STAGES): within a column,
// findings and attack steps read in the order an attacker meets them.
const KILL_CHAIN_STAGES = [
  'recon', 'discovery', 'initial-access', 'execution', 'persistence',
  'privesc', 'credential-access', 'lateral', 'collection', 'exfil', 'impact',
];
const stageRank = (s) => {
  const i = KILL_CHAIN_STAGES.indexOf(s);
  return i === -1 ? KILL_CHAIN_STAGES.length : i;
};
const GM_HIDDEN = new Set(['Evidence', 'ValidationResult', 'Mitigation', 'AttackPath', 'Domain', 'IPAddress']);
const GM_TRAVERSAL = new Set(['ENABLES', 'YIELDS', 'CAN_ACCESS', 'HAS_PERMISSION', 'ESCALATES_TO', 'PIVOTS_TO', 'IMPACTS']);

function gmName(n) {
  const p = n.props || {};
  const tech = String(n.key || '').match(/^kg:att:(T\d{4}(?:\.\d{3})?)$/);
  if (tech) return `${tech[1]} · ${ATTACK_NAMES[tech[1]] || ATTACK_NAMES[tech[1].split('.')[0]] || 'ATT&CK technique'}`;
  return p.title || p.name || p.category || p.path || p.type || p.address || n.key;
}
function gmSub(n) {
  const p = n.props || {};
  switch (n.label) {
    case 'Host': case 'Target': case 'IPAddress': return p.address || p.ip || p.hostname || p.target || '';
    case 'Domain': return p.domain || p.name || '';
    case 'Service': case 'Technology': return p.port ? `:${p.port}` : p.url || p.protocol || '';
    case 'Endpoint': return p.path || p.url || p.method || '';
    case 'Finding': case 'Vulnerability': return p.cwe || p.owasp || '';
    case 'Credential': case 'Secret': case 'Identity': return p.username || p.account || p.type || '';
    case 'AttackStep': case 'ExploitAttempt': return p.technique || p.mitre || '';
    case 'BusinessImpact': return p.category || p.type || '';
    default: return '';
  }
}

const GM_ICON = {
  Target: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><circle cx="12" cy="12" r="9"/><circle cx="12" cy="12" r="5"/><circle cx="12" cy="12" r="1.5" fill="currentColor"/></svg>`,
  Host: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><rect x="3" y="4" width="18" height="14" rx="2"/><line x1="3" y1="14" x2="21" y2="14"/><circle cx="7" cy="9" r="1" fill="currentColor"/><circle cx="7" cy="17" r="1" fill="currentColor"/></svg>`,
  Service: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><path d="M12 2L3 7v10l9 5 9-5V7z"/><line x1="12" y1="12" x2="12" y2="22"/><line x1="3" y1="7" x2="12" y2="12"/><line x1="21" y1="7" x2="12" y2="12"/></svg>`,
  Technology: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><path d="M12 2L3 7v10l9 5 9-5V7z"/><line x1="12" y1="12" x2="12" y2="22"/><line x1="3" y1="7" x2="12" y2="12"/><line x1="21" y1="7" x2="12" y2="12"/></svg>`,
  Endpoint: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><circle cx="12" cy="12" r="3"/><path d="M12 2a10 10 0 0110 10"/><path d="M12 2a10 10 0 00-10 10"/><path d="M12 22a10 10 0 0010-10"/><path d="M12 22a10 10 0 01-10-10"/></svg>`,
  Vulnerability: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><path d="M10.29 3.86L1.82 18a2 2 0 001.71 3h16.94a2 2 0 001.71-3L13.71 3.86a2 2 0 00-3.42 0z"/><line x1="12" y1="9" x2="12" y2="13"/><circle cx="12" cy="16" r=".5" fill="currentColor"/></svg>`,
  Finding: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><path d="M10.29 3.86L1.82 18a2 2 0 001.71 3h16.94a2 2 0 001.71-3L13.71 3.86a2 2 0 00-3.42 0z"/><line x1="12" y1="9" x2="12" y2="13"/><circle cx="12" cy="16" r=".5" fill="currentColor"/></svg>`,
  AttackStep: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><polyline points="13 2 13 9 20 9"/><path d="M13 2H6a2 2 0 00-2 2v16a2 2 0 002 2h12a2 2 0 002-2V9l-7-7z"/><line x1="9" y1="13" x2="15" y2="13"/><line x1="9" y1="17" x2="13" y2="17"/></svg>`,
  ExploitAttempt: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><path d="M13 2L3 14h9l-1 8 10-12h-9l1-8z"/></svg>`,
  Credential: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><rect x="3" y="11" width="18" height="11" rx="2"/><path d="M7 11V7a5 5 0 0110 0v4"/><circle cx="12" cy="16" r="1" fill="currentColor"/></svg>`,
  Secret: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><path d="M21 2l-2 2m-7.61 7.61a5.5 5.5 0 11-7.778 7.778 5.5 5.5 0 017.777-7.777zm0 0L15.5 7.5m0 0l3 3L22 7l-3-3m-3.5 3.5L19 4"/></svg>`,
  Identity: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><path d="M20 21v-2a4 4 0 00-4-4H8a4 4 0 00-4 4v2"/><circle cx="12" cy="7" r="4"/></svg>`,
  Role: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><path d="M17 21v-2a4 4 0 00-4-4H5a4 4 0 00-4 4v2"/><circle cx="9" cy="7" r="4"/><path d="M23 21v-2a4 4 0 00-3-3.87"/><path d="M16 3.13a4 4 0 010 7.75"/></svg>`,
  Permission: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/><polyline points="9 12 11 14 15 10"/></svg>`,
  Asset: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><path d="M21 16V8a2 2 0 00-1-1.73l-7-4a2 2 0 00-2 0l-7 4A2 2 0 003 8v8a2 2 0 001 1.73l7 4a2 2 0 002 0l7-4A2 2 0 0021 16z"/></svg>`,
  Control: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/></svg>`,
  BusinessImpact: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><circle cx="12" cy="12" r="10"/><line x1="12" y1="8" x2="12" y2="12"/><line x1="12" y1="16" x2="12.01" y2="16"/></svg>`,
  Internet: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><circle cx="12" cy="12" r="10"/><line x1="2" y1="12" x2="22" y2="12"/><path d="M12 2a15.3 15.3 0 014 10 15.3 15.3 0 01-4 10 15.3 15.3 0 01-4-10 15.3 15.3 0 014-10z"/></svg>`,
};
function gmIcon(label) { return GM_ICON[label] || GM_ICON.Asset; }

function renderGraphFindingList(x) {
  const data = x.graphData?.graph;
  const list = x.q('gflist');
  if (!list || !data) return;
  const hasFilters = x.view.filterSev || x.view.filterStatus || x.view.filterSubnet;
  const findings = (data.nodes || []).filter(n => n.label === 'Finding' && (!hasFilters || !x._filteredNodeIds || x._filteredNodeIds.has(`${n.label}|${n.key}`)));
  findings.sort((a, b) => sevRank(a.props?.local_severity) - sevRank(b.props?.local_severity));
  const sel = x.view.filterFinding || 'overview';
  const runIds = new Set();
  for (const f of findings) for (const part of (f.key || '').split(':')) { if (part.startsWith('ns-')) runIds.add(part); }
  const cumulative = runIds.size > 1;
  const merged = data._merged || 0;
  list.innerHTML = `<div class="gfl-header">Attack Paths</div>
    ${cumulative ? '<div class="gfl-note">Cumulative — includes findings from previous runs of this target.</div>' : ''}
    ${merged ? `<div class="gfl-note">+${merged} finding${merged === 1 ? '' : 's'} from this run not yet in the graph file — press ↻ Graph to attach their edges.</div>` : ''}
    <button class="gfl-item ${sel === 'overview' ? 'active' : ''}" data-gf="overview">Overview (${findings.length})</button>
    ${findings.map(f => {
      const sev = f.props?.local_severity || 'info';
      return `<button class="gfl-item ${sel === f.key ? 'active' : ''}" data-gf="${esc(f.key)}" title="${esc(gmName(f))}">
        <span class="gfl-sev sev ${sevClass(sev)}">${esc(sev.charAt(0).toUpperCase())}</span>
        <span class="gfl-title">${esc(gmName(f))}</span>
      </button>`;
    }).join('')}`;
  $$('[data-gf]', list).forEach(btn => btn.addEventListener('click', () => {
    x.view.filterFinding = btn.dataset.gf === 'overview' ? null : btn.dataset.gf;
    x.view.sel = null;
    x.drawnSig = null;
    renderGraphMemory(x);
  }));
}

function renderGraphMemory(x) {
  const data = x.graphData?.graph;
  const stage = x.q('stage');
  const has = !!(data && (data.nodes || []).length);
  show(x.q('graph-empty'), !has);
  show(x.q('wrap'), has);
  renderGraphFindingList(x);
  const kf = x.view.kindFilters || new Set();
  const legendItems = [['asset', 'Asset'], ['surface', 'Surface'], ['weak', 'Finding'], ['step', 'Exploit'], ['cred', 'Access'], ['impact', 'Impact']];
  const allSevs = new Set(); const allStatuses = new Set(); const allSubnets = new Set();
  for (const n of (data?.nodes || [])) {
    if (n.props?.local_severity) allSevs.add(n.props.local_severity);
    if (n.props?.status) allStatuses.add(n.props.status);
    if (n.props?.address) { const pts = n.props.address.split('.'); if (pts.length === 4) allSubnets.add(pts.slice(0,3).join('.') + '.0/24'); }
  }
  const stageCoverage = {};
  for (const n of (data?.nodes || [])) {
    if (n.label === 'Finding' && n.props?.stage) { stageCoverage[n.props.stage] = (stageCoverage[n.props.stage] || 0) + 1; }
  }
  // Floating legend: entity kinds are toggles, edge styles are a key.
  x.q('legend').innerHTML = legendItems
    .map(([k, l]) => `<button class="gx-leg gk-${k}${kf.has(k) ? ' off' : ''}" data-kind="${k}" title="Show / hide ${esc(l)}"><span class="gx-leg-dot"></span>${esc(l)}</button>`).join('') +
    '<span class="gx-leg-sep"></span><span class="gx-edge es-confirmed">Proven</span><span class="gx-edge es-needs_validation">Unverified</span><span class="gx-edge es-hypothesis">Hypothesis</span>';
  const sel = (key, label, vals, cur) => vals.size > 1 || cur
    ? `<label class="gm-filter-wrap"><select class="gm-filter" data-filter="${key}" aria-label="${esc(label)}"><option value="">${esc(label)}: all</option>${[...vals].sort((a, b) => key === 'severity' ? sevRank(a) - sevRank(b) : String(a).localeCompare(String(b))).map((s) => `<option value="${esc(s)}"${cur === s ? ' selected' : ''}>${esc(s)}</option>`).join('')}</select></label>` : '';
  x.q('filters').innerHTML = sel('severity', 'Severity', allSevs, x.view.filterSev) + sel('status', 'Status', allStatuses, x.view.filterStatus) + sel('subnet', 'Subnet', allSubnets, x.view.filterSubnet);
  // Kill-chain strip: which stages the findings reached.
  const reached = KILL_CHAIN_STAGES.filter((s) => stageCoverage[s]).length;
  x.q('kcstrip').innerHTML = has && reached ? `<span class="gx-kc-label">Kill chain <b>${reached}/${KILL_CHAIN_STAGES.length}</b></span><div class="gx-kc-steps">${KILL_CHAIN_STAGES.map((s) => `<span class="gx-kc-step${stageCoverage[s] ? ' on' : ''}" title="${esc(s)}: ${stageCoverage[s] || 0} finding(s)"><i></i><em>${esc(s.replace(/-/g, ' '))}</em></span>`).join('')}</div>` : '';
  $$('[data-kind]', x.q('legend')).forEach(btn => btn.addEventListener('click', () => {
    const k = btn.dataset.kind;
    if (kf.has(k)) kf.delete(k); else kf.add(k);
    x.view.kindFilters = kf;
    x.drawnSig = null;
    renderGraphMemory(x);
  }));
  $$('.gm-filter', x.q('filters')).forEach(selEl => selEl.addEventListener('change', () => {
    const f = selEl.dataset.filter;
    if (f === 'severity') x.view.filterSev = selEl.value || null;
    if (f === 'status') x.view.filterStatus = selEl.value || null;
    if (f === 'subnet') x.view.filterSubnet = selEl.value || null;
    x.drawnSig = null;
    renderGraphMemory(x);
  }));
  if (!has) { stage.innerHTML = ''; return; }
  const filterFid = x.view.filterFinding || null;

  const full = x.q('full').checked;
  const id = (n) => `${n.label}|${n.key}`;
  const eid = (e) => `${e.label}|${e.key}`;
  const trivial = (n) => ['Endpoint', 'Service', 'Technology'].includes(n.label) && /^[\s/*.#-]*$/.test(String(gmName(n) || ''));
  let nodes = data.nodes.filter((n) => (full || !GM_HIDDEN.has(n.label)) && !trivial(n));
  if (kf.size) nodes = nodes.filter((n) => !kf.has(GM_KIND[n.label] || 'meta'));
  if (x.view.filterSev) nodes = nodes.filter(n => !n.props?.local_severity || n.props.local_severity === x.view.filterSev);
  if (x.view.filterStatus) nodes = nodes.filter(n => !n.props?.status || n.props.status === x.view.filterStatus);
  if (x.view.filterSubnet) { const pfx = x.view.filterSubnet.replace('.0/24', '.'); nodes = nodes.filter(n => !n.props?.address || n.props.address.startsWith(pfx)); }
  x._filteredNodeIds = new Set(nodes.filter(n => n.label === 'Finding').map(n => id(n)));
  if (x.view.filterSev || x.view.filterStatus || x.view.filterSubnet) renderGraphFindingList(x);
  let keep = new Set(nodes.map(id));
  let edges = (data.edges || []).filter((e) => keep.has(eid(e.from)) && keep.has(eid(e.to)));
  if (!full) {
    // Attack view: what an attacker moves through, plus the host each finding
    // was proven on (the vulnerability / service / endpoint hops stay in the
    // full graph).
    const trav = (data.edges || []).filter((e) => GM_TRAVERSAL.has(e.type));
    const onPath = new Set();
    for (const e of trav) for (const end of [e.from, e.to]) onPath.add(eid(end));
    const parentOf = new Map();
    const observedIn = new Map();
    for (const e of data.edges || []) {
      const STRUCT = ['HAS_FINDING', 'HAS_VULNERABILITY', 'HAS_ENDPOINT', 'EXPOSES', 'HAS_ASSET', 'HAS_SERVICE', 'RESOLVES_TO'];
      if (STRUCT.includes(e.type)) parentOf.set(eid(e.to), eid(e.from));
      if (e.type === 'OBSERVED_IN') observedIn.set(eid(e.from), eid(e.to));
    }
    const climb = (start) => {
      const chain = [start];
      let cur = start;
      for (let i = 0; i < 6; i++) { cur = parentOf.get(cur); if (!cur) break; chain.push(cur); }
      return chain;
    };
    const virtual = [];
    for (const nid of [...onPath]) {
      if (!nid.startsWith('Finding|')) continue;
      const ep = observedIn.get(nid);
      if (ep) { onPath.add(ep); virtual.push({ type: 'OBSERVED_IN', from: { label: 'Finding', key: nid.slice(8) }, to: { label: ep.split('|')[0], key: ep.split('|').slice(1).join('|') }, status: 'confirmed', confidence: 1 }); }
      const chain = climb(ep || nid);
      for (const ancestor of chain) onPath.add(ancestor);
    }
    if (onPath.size) {
      nodes = data.nodes.filter((n) => onPath.has(id(n)) && !trivial(n));
      keep = new Set(nodes.map(id));
      edges = trav.filter((e) => keep.has(eid(e.from)) && keep.has(eid(e.to))).concat(virtual);
    }
  }

  // Per-finding filter: show only the selected finding's attack path
  const descBox = x.q('fdesc');
  if (filterFid) {
    const fNode = data.nodes.find(n => n.label === 'Finding' && n.key === filterFid);
    // A finding with no attack edges is absent from the attack view. Bring in
    // just it and its direct neighbours — never the whole structural graph.
    if (fNode && !keep.has(id(fNode))) {
      const fidStr = id(fNode);
      const byIdAll = new Map(data.nodes.map((n) => [id(n), n]));
      const add = [fNode];
      for (const e of data.edges || []) {
        const f = eid(e.from), t = eid(e.to);
        if (f !== fidStr && t !== fidStr) continue;
        const other = byIdAll.get(f === fidStr ? t : f);
        if (other && !GM_HIDDEN.has(other.label) && !trivial(other)) { add.push(other); edges.push(e); }
      }
      for (const n of add) if (!keep.has(id(n))) { nodes.push(n); keep.add(id(n)); }
    }
    const fid = fNode ? id(fNode) : `Finding|${filterFid}`;
    const findingEdges = edges.filter(e => eid(e.from) === fid || eid(e.to) === fid);
    const reachable = new Set([fid]);
    for (const e of findingEdges) { reachable.add(eid(e.from)); reachable.add(eid(e.to)); }
    let changed = true;
    while (changed) {
      changed = false;
      for (const e of edges) {
        const from = eid(e.from), to = eid(e.to);
        if (from === fid || to === fid) continue;
        const fromIn = reachable.has(from), toIn = reachable.has(to);
        if (!fromIn && !toIn) continue;
        if (fromIn && !toIn && e.to.label === 'Finding') continue;
        if (toIn && !fromIn && e.from.label === 'Finding') continue;
        // Impacts are where a path ends — shared by many findings. Walking back
        // out of one pulls in every other finding that reaches the same impact.
        if (toIn && !fromIn && e.to.label === 'BusinessImpact') continue;
        if (fromIn && !toIn) { reachable.add(to); changed = true; }
        if (toIn && !fromIn) { reachable.add(from); changed = true; }
      }
    }
    nodes = nodes.filter(n => reachable.has(id(n)));
    keep = new Set(nodes.map(id));
    edges = edges.filter(e => keep.has(eid(e.from)) && keep.has(eid(e.to)));
    // Every finding in the path is anchored to the machine it was proven on:
    // climb host → service → endpoint → finding and keep that spine.
    {
      const STRUCT = new Set(['HAS_FINDING', 'HAS_VULNERABILITY', 'HAS_ENDPOINT', 'EXPOSES', 'HAS_ASSET', 'HAS_SERVICE', 'RESOLVES_TO', 'OBSERVED_IN']);
      const byIdAll = new Map(data.nodes.map((n) => [id(n), n]));
      const parents = new Map();
      for (const e of data.edges || []) {
        if (!STRUCT.has(e.type)) continue;
        // OBSERVED_IN points finding → endpoint; the rest point parent → child.
        const [child, parent] = e.type === 'OBSERVED_IN' ? [eid(e.from), eid(e.to)] : [eid(e.to), eid(e.from)];
        (parents.get(child) || parents.set(child, []).get(child)).push({ parent, e });
      }
      const ASSET = new Set(['Host', 'Target', 'IPAddress', 'Domain', 'Asset']);
      const extraN = []; const extraE = [];
      const anchored = new Set();
      for (const fnode of nodes.filter((n) => n.label === 'Finding')) {
        let frontier = [id(fnode)];
        for (let depth = 0; depth < 5 && frontier.length; depth++) {
          const next = [];
          for (const cur of frontier) {
            for (const { parent, e } of parents.get(cur) || []) {
              const pn = byIdAll.get(parent);
              if (!pn || trivial(pn)) continue;
              if (!keep.has(parent)) { keep.add(parent); extraN.push(pn); }
              extraE.push(e.type === 'OBSERVED_IN' ? { ...e, from: e.to, to: e.from } : e);
              if (!ASSET.has(pn.label)) next.push(parent); else anchored.add(id(fnode));
            }
          }
          frontier = next;
        }
      }
      // No structural edge (older runs, findings not yet in the graph file):
      // take the machine from the finding itself — its endpoint, else the
      // IP / host its title names.
      const hostOf = (fnode) => {
        const f = gmFinding(x, fnode.props?.finding_id)?.f;
        const ep = String(f?.endpoint || fnode.props?.endpoint || '');
        const fromEp = ep.match(/^(?:[a-z]+:\/\/)?([^\s/:()]+)/i)?.[1];
        if (fromEp && /[.\d]/.test(fromEp)) return fromEp;
        const t = String(fnode.props?.title || '');
        return t.match(/\b(\d{1,3}(?:\.\d{1,3}){3})\b/)?.[1]
          || t.match(/\bon ([A-Z][A-Z0-9-]{2,}(?:\.[a-z0-9.-]+)?)\b/)?.[1]
          || t.match(/\(([A-Z][A-Z0-9]+-[A-Z0-9-]+)\)/)?.[1]
          || t.match(/\b([A-Z]{2,}[0-9]*-[A-Z0-9]+[0-9])\b/)?.[1] || '';
      };
      for (const fnode of nodes.filter((n) => n.label === 'Finding' && !anchored.has(id(n)))) {
        const f = gmFinding(x, fnode.props?.finding_id)?.f;
        const codeFile = f && findingKind(f) === 'code' ? codeLocation(f).file
          : String(fnode.props?.title || '').match(/ at ([\w./-]+\.[a-z]{1,6})(?::\d+)?/i)?.[1];
        if (codeFile) {
          const fk = `virtual:file:${codeFile}`;
          if (!keep.has(`Asset|${fk}`)) { keep.add(`Asset|${fk}`); extraN.push({ label: 'Asset', key: fk, props: { name: codeFile, kind: 'file', inferred: 'from the finding' } }); }
          extraE.push({ type: 'HAS_FINDING', from: { label: 'Asset', key: fk }, to: { label: 'Finding', key: fnode.key }, status: 'confirmed', confidence: 1 });
          continue;
        }
        const h = hostOf(fnode);
        if (!h) continue;
        const isIp = /^\d{1,3}(\.\d{1,3}){3}$/.test(h);
        const hk = `Host|virtual:${h.toLowerCase()}`;
        if (!keep.has(hk)) { keep.add(hk); extraN.push({ label: 'Host', key: `virtual:${h.toLowerCase()}`, props: { name: h, ...(isIp ? { address: h } : { hostname: h }), inferred: 'from the finding' } }); }
        extraE.push({ type: 'HAS_FINDING', from: { label: 'Host', key: `virtual:${h.toLowerCase()}` }, to: { label: 'Finding', key: fnode.key }, status: 'confirmed', confidence: 1 });
      }
      nodes = nodes.concat(extraN);
      const seenE = new Set(edges.map((e) => `${eid(e.from)}>${eid(e.to)}`));
      for (const e of extraE) { const k = `${eid(e.from)}>${eid(e.to)}`; if (!seenE.has(k)) { seenE.add(k); edges.push(e); } }
    }
    if (fNode && descBox) {
      const f = gmFinding(x, fNode.props?.finding_id);
      const props = fNode.props || {};
      const finding = f?.f || {};
      const cweStr = finding.cwe || props.cwe || '';
      const cvssStr = finding.cvss || props.cvss || '';
      const owasp = finding.owasp || '';
      const mitre = finding.mitre || props.mitre || '';
      const stageVal = finding.stage || props.stage || '';
      const exploitability = finding.exploitability || '';
      const confidenceRaw = finding.confidence ?? props.confidence ?? '';
      const confidence = confidenceRaw === '' ? '' : fmtConf(confidenceRaw);
      const votes = finding.votes || '';
      const reviewStatus = normReview(finding.review_status || props.status || '');
      const agent = finding.agent || '';
      const whereText = finding.where_text || finding.proof || finding.endpoint || props.description || '';
      const payloadText = finding.payload || '';
      const evidenceText = finding.evidence || '';
      const impactText = finding.impact || '';
      const whatText = finding.what_text || impactText || '';
      const fixText = finding.fix_text || finding.remediation || '';
      // --- asset context: host, domain, pivoting ---
      const _fid = id(fNode);
      const connHosts = []; const connDoms = []; const pivots = [];
      for (const e of data.edges || []) {
        const ef = eid(e.from), et = eid(e.to);
        if (ef === _fid || et === _fid) {
          const o = ef === _fid ? e.to : e.from;
          const on = data.nodes.find(n => n.label === o.label && n.key === o.key);
          if (on) {
            if (['Host','Target','IPAddress'].includes(on.label) && !connHosts.find(h => id(h)===id(on))) connHosts.push(on);
            if (on.label === 'Domain' && !connDoms.find(d => id(d)===id(on))) connDoms.push(on);
          }
        }
      }
      for (const e of data.edges || []) {
        if (eid(e.to) === _fid && ['HAS_FINDING','HAS_VULNERABILITY','EXPOSES'].includes(e.type)) {
          const pid = eid(e.from);
          const pn = data.nodes.find(n => id(n) === pid);
          if (pn && ['Service','Endpoint','Technology'].includes(pn.label)) {
            for (const e2 of data.edges || []) {
              if (eid(e2.to) === pid && ['HAS_SERVICE','HAS_ENDPOINT','HAS_ASSET'].includes(e2.type)) {
                const hn = data.nodes.find(n => id(n) === eid(e2.from));
                if (hn && ['Host','Target','IPAddress'].includes(hn.label) && !connHosts.find(h => id(h)===id(hn))) connHosts.push(hn);
              }
            }
          }
          if (pn && ['Host','Target','IPAddress'].includes(pn.label) && !connHosts.find(h => id(h)===id(pn))) connHosts.push(pn);
        }
      }
      for (const h of connHosts) {
        for (const e of data.edges || []) {
          if ((eid(e.from)===id(h)||eid(e.to)===id(h)) && ['RESOLVES_TO','HAS_DOMAIN','BELONGS_TO'].includes(e.type)) {
            const did = eid(e.from)===id(h) ? eid(e.to) : eid(e.from);
            const dn = data.nodes.find(n => id(n)===did && n.label==='Domain');
            if (dn && !connDoms.find(d => id(d)===id(dn))) connDoms.push(dn);
          }
        }
      }
      for (const e of data.edges || []) {
        if (e.type === 'PIVOTS_TO') {
          for (const h of connHosts) {
            if (eid(e.to) === id(h)) { const fn = data.nodes.find(n => id(n)===eid(e.from)); pivots.push({from:fn,to:h,edge:e}); }
          }
        }
      }
      const hostStr = connHosts.map(h => { const a = h.props?.address||h.props?.ip||h.props?.hostname||h.props?.name||gmName(h); const hn = h.props?.hostname; return hn && h.props?.address ? `${a} (${hn})` : a; }).join(', ');
      const domStr = connDoms.map(d => d.props?.domain||d.props?.name||gmName(d)).join(', ');
      const pivotStr = pivots.length ? pivots.map(p => gmName(p.from) + ' → ' + gmName(p.to)).join(' → ') : '';
      const chainsFrom = finding.chains_from || [];
      const assetCtx = `<div class="fd-asset-ctx">
        ${hostStr ? `<div class="fd-asset-row"><span class="fd-asset-label">Target Host</span><span class="fd-asset-value">${esc(hostStr)}</span></div>` : ''}
        ${domStr ? `<div class="fd-asset-row"><span class="fd-asset-label">Domain</span><span class="fd-asset-value">${esc(domStr)}</span></div>` : ''}
        <div class="fd-asset-row"><span class="fd-asset-label">Access</span><span class="fd-asset-value">${pivotStr ? '🔗 Via Pivoting: ' + esc(pivotStr) : 'Direct'}</span></div>
        ${chainsFrom.length ? `<div class="fd-asset-row"><span class="fd-asset-label">Chains From</span><span class="fd-asset-value">${chainsFrom.map(c => esc(c)).join(' → ')}</span></div>` : ''}
      </div>`;
      const runId = f?.runId || x.getRunId?.() || '';
      descBox.innerHTML = `<div class="fd-header">
        <span class="sev ${sevClass(props.local_severity || 'info')}">${esc(props.local_severity || 'info')}</span>
        <span class="fd-title">${esc(finding.title || gmName(fNode))}</span>
      </div>
      ${assetCtx}
      <div class="fd-cards">
        ${cweStr ? `<div class="fd-card"><div class="fd-card-label">CWE</div><div class="fd-card-value">${esc(Array.isArray(cweStr) ? cweStr.join(', ') : cweStr)}</div></div>` : ''}
        ${cvssStr ? (() => { const cs = String(cvssStr); const vm = cs.match(/([\d.]+)\s*(\(.*\))?/); const score = vm ? vm[1] : cs; const vec = vm && vm[2] ? vm[2] : (cs.includes('/') && !vm ? cs : ''); return `<div class="fd-card"><div class="fd-card-label">CVSS</div><div class="fd-card-value">${esc(score)}${vec ? `<span class="cvss-vector">${esc(vec)}</span>` : ''}</div></div>`; })() : ''}
        ${owasp ? `<div class="fd-card"><div class="fd-card-label">OWASP</div><div class="fd-card-value">${esc(owasp)}</div></div>` : ''}
        ${mitre ? `<div class="fd-card"><div class="fd-card-label">MITRE</div><div class="fd-card-value">${esc(mitre)}</div></div>` : ''}
        ${stageVal ? `<div class="fd-card"><div class="fd-card-label">Stage</div><div class="fd-card-value">${esc(stageVal)}</div></div>` : ''}
        ${exploitability ? `<div class="fd-card"><div class="fd-card-label">Exploitability</div><div class="fd-card-value">${esc(exploitability)}</div></div>` : ''}
        ${confidence !== '' ? `<div class="fd-card"><div class="fd-card-label">Confidence</div><div class="fd-card-value">${esc(String(confidence))}</div></div>` : ''}
        ${reviewStatus ? `<div class="fd-card"><div class="fd-card-label">Review Status</div><div class="fd-card-value">${esc(reviewStatus)}</div></div>` : ''}
        ${agent ? `<div class="fd-card"><div class="fd-card-label">Agent</div><div class="fd-card-value mono">${esc(agent)}</div></div>` : ''}
      </div>
      ${whereText ? `<div class="fd-section"><div class="fd-section-title">WHERE</div><p>${esc(whereText)}</p></div>` : ''}
      ${payloadText ? `<div class="fd-section"><div class="fd-section-title">PAYLOAD / COMMAND</div><pre class="fd-pre">${esc(payloadText)}</pre></div>` : ''}
      ${evidenceText ? `<div class="fd-section"><div class="fd-section-title">EVIDENCE — WHAT WAS DONE</div><pre class="fd-pre">${esc(evidenceText)}</pre></div>` : ''}
      ${whatText ? `<div class="fd-section"><div class="fd-section-title">IMPACT</div><p>${esc(whatText)}</p></div>` : ''}
      ${fixText ? `<div class="fd-section"><div class="fd-section-title">HOW TO FIX IT</div><p>${esc(fixText)}</p></div>` : ''}
      <div class="fd-actions"><button class="btn btn-accent fd-revalidate" data-fid="${esc(finding.id || '')}" data-run="${esc(runId)}">Re-validate PoC</button></div>`;
      show(descBox, true);
      descBox.classList.remove('open');
      const fh = descBox.querySelector('.fd-header');
      if (fh) {
        fh.insertAdjacentHTML('beforeend', '<button class="btn btn-ghost btn-sm fd-toggle" type="button">Details</button>');
        fh.addEventListener('click', () => { const o = descBox.classList.toggle('open'); fh.querySelector('.fd-toggle').textContent = o ? 'Hide' : 'Details'; });
      }
      const revalBtn = descBox.querySelector('.fd-revalidate');
      if (revalBtn) revalBtn.addEventListener('click', async () => {
        revalBtn.disabled = true; revalBtn.textContent = 'Validating...';
        try {
          // Per-finding re-validation is the retest route with a finding body;
          // there is no /poc/:fid endpoint (it 404'd and the button always
          // landed on "Error").
          const res = await api(`/api/runs/${encodeURIComponent(revalBtn.dataset.run)}/retest`, {
            method: 'POST', body: JSON.stringify({ finding: revalBtn.dataset.fid }),
          });
          revalBtn.textContent = res.ok ? 'Validated ✓' : 'Failed ✗';
        } catch { revalBtn.textContent = 'Error'; }
      });
    }
  } else if (descBox) {
    show(descBox, false);
  }

  // Kill chain: find longest attack path through traversal edges
  const CHAIN_EDGES = new Set(['ESCALATES_TO', 'CAN_ACCESS', 'PIVOTS_TO', 'ENABLES', 'IMPACTS']);
  const chainEdges = edges.filter(e => CHAIN_EDGES.has(e.type));
  const fwd = new Map();
  const rev = new Map();
  for (const e of chainEdges) {
    const f = eid(e.from), t = eid(e.to);
    (fwd.get(f) || fwd.set(f, []).get(f)).push({ to: t, edge: e });
    (rev.get(t) || rev.set(t, []).get(t)).push({ from: f, edge: e });
  }
  const allChainNodes = new Set([...fwd.keys(), ...rev.keys()]);
  const roots = [...allChainNodes].filter(n => !rev.has(n) || rev.get(n).length === 0);
  if (!roots.length) for (const n of allChainNodes) { roots.push(n); break; }
  let longestPath = [];
  const dfs = (cur, path, visited) => {
    if (path.length > longestPath.length) longestPath = [...path];
    for (const { to } of (fwd.get(cur) || [])) {
      if (!visited.has(to)) { visited.add(to); path.push(to); dfs(to, path, visited); path.pop(); visited.delete(to); }
    }
  };
  for (const r of roots) { const v = new Set([r]); dfs(r, [r], v); }
  const killChainSet = new Set(longestPath);
  const killChainEdgeSet = new Set();
  for (let i = 0; i < longestPath.length - 1; i++) {
    const from = longestPath[i];
    for (const { to, edge } of (fwd.get(from) || [])) {
      if (to === longestPath[i + 1]) killChainEdgeSet.add(edge);
    }
  }

  const showKillChain = x.q('killchain')?.checked;
  if (showKillChain && longestPath.length > 1) {
    const neighbors = new Set(killChainSet);
    for (const e of edges) {
      const f = eid(e.from), t = eid(e.to);
      if (killChainSet.has(f)) neighbors.add(t);
      if (killChainSet.has(t)) neighbors.add(f);
    }
    nodes = nodes.filter(n => neighbors.has(id(n)));
    keep = new Set(nodes.map(id));
    edges = edges.filter(e => keep.has(eid(e.from)) && keep.has(eid(e.to)));
  }

  // Large overviews: low/info findings are noise next to the paths that
  // matter. Hide them (one click brings them back) and drop what they orphan.
  x._hiddenLow = 0;
  if (!filterFid && !full && !x.view.filterSev && !x.view.showAll && nodes.length > 80) {
    const quiet = new Set(nodes.filter((n) => n.label === 'Finding' && ['low', 'info', ''].includes(String(n.props?.local_severity || '').toLowerCase())).map(id));
    if (quiet.size) {
      x._hiddenLow = quiet.size;
      let rest = nodes.filter((n) => !quiet.has(id(n)));
      let restIds = new Set(rest.map(id));
      edges = edges.filter((e) => restIds.has(eid(e.from)) && restIds.has(eid(e.to)));
      const linked = new Set();
      for (const e of edges) { linked.add(eid(e.from)); linked.add(eid(e.to)); }
      rest = rest.filter((n) => linked.has(id(n)) || n.label === 'Finding');
      nodes = rest;
      keep = new Set(nodes.map(id));
    }
  }
  // Overview: an "exploit X" step owned by a single finding repeats that
  // finding. Fold it in — the finding links straight to what the step reached.
  x._folded = 0;
  const selFid = filterFid ? `Finding|${filterFid}` : null;
  if (!full) {
    const inc = new Map();
    for (const e of edges) { const t = eid(e.to); (inc.get(t) || inc.set(t, []).get(t)).push(e); }
    const fold = new Map();
    for (const n of nodes) {
      if (n.label !== 'AttackStep') continue;
      const ins = inc.get(id(n)) || [];
      // In a single finding's path, keep that finding's own step visible.
      if (ins.length === 1 && ins[0].from.label === 'Finding' && eid(ins[0].from) !== selFid) fold.set(id(n), ins[0].from);
    }
    if (fold.size) {
      x._folded = fold.size;
      const seen = new Set();
      edges = edges.flatMap((e) => {
        const f = eid(e.from), t = eid(e.to);
        if (fold.has(t)) return [];
        const out = fold.has(f) ? { ...e, from: fold.get(f) } : e;
        if (out !== e && killChainEdgeSet.has(e)) killChainEdgeSet.add(out);
        if (fold.has(f) && killChainSet.has(f)) killChainSet.add(eid(fold.get(f)));
        const k = `${eid(out.from)}>${eid(out.to)}`;
        if (seen.has(k)) return [];
        seen.add(k);
        return [out];
      });
      nodes = nodes.filter((n) => !fold.has(id(n)));
      keep = new Set(nodes.map(id));
    }
  }
  // Lane layout — attacker progression left → right, one lane per phase.
  const LANES = gxLanes(x);
  const NW = filterFid ? 272 : 216, NH = 50, GX = 96, GY = 14, TOP = 44;
  // Taller lanes for big graphs keep the picture close to the viewport's shape.
  const PER = Math.max(10, Math.ceil(Math.sqrt(nodes.length) * 1.5));
  const cols = new Map();
  for (const n of nodes) {
    const c = GM_COL[n.label] ?? 3;
    if (!cols.has(c)) cols.set(c, []);
    cols.get(c).push(n);
  }
  // Barycenter ordering keeps connected nodes level across lanes so edges
  // read as straight left-to-right chains instead of a crossing grid.
  const adj = new Map();
  const addAdj = (a, b) => { (adj.get(a) || adj.set(a, []).get(a)).push(b); };
  for (const e of edges) { const f = eid(e.from), t = eid(e.to); addAdj(f, t); addAdj(t, f); }
  const sortedCols = [...cols.keys()].sort((a, b) => a - b);
  const order = new Map();
  for (const c of sortedCols) {
    order.set(c, cols.get(c).slice().sort((a, b) =>
      stageRank(a.props?.stage) - stageRank(b.props?.stage)
      || sevRank(a.props?.local_severity) - sevRank(b.props?.local_severity)
      || (a.label + gmName(a)).localeCompare(b.label + gmName(b))));
  }
  const rowIndex = new Map();
  const reindex = () => { for (const c of sortedCols) order.get(c).forEach((n, i) => rowIndex.set(id(n), i)); };
  reindex();
  for (let sweep = 0; sweep < 6; sweep++) {
    const cseq = sweep % 2 ? [...sortedCols].reverse() : sortedCols;
    for (const c of cseq) {
      const bary = (n) => {
        const nb = (adj.get(id(n)) || []).map((m) => rowIndex.get(m)).filter((v) => v !== undefined);
        return nb.length ? nb.reduce((s, v) => s + v, 0) / nb.length : rowIndex.get(id(n));
      };
      order.get(c).sort((a, b) => (bary(a) - bary(b)) || (rowIndex.get(id(a)) - rowIndex.get(id(b))));
    }
    reindex();
  }
  const pos = new Map();
  const lanes = [];
  let maxRows = 0;
  let col = 0;
  for (const c of sortedCols) {
    const list = order.get(c);
    const sub = Math.max(1, Math.ceil(list.length / PER));
    const rows = Math.min(list.length, PER);
    // Centre short lanes against the tallest one so the picture is balanced.
    list.forEach((n, i) => pos.set(id(n), { x: (col + Math.floor(i / PER)) * (NW + GX), y: i % PER, rows }));
    lanes.push({ title: LANES[c] || 'Other', x: col * (NW + GX), w: sub * (NW + GX) - GX, n: list.length, kind: ['asset', 'surface', 'weak', 'step', 'cred', 'impact'][c] || 'meta' });
    maxRows = Math.max(maxRows, rows);
    col += sub;
  }
  for (const p of pos.values()) p.y = TOP + ((maxRows - p.rows) / 2 + p.y) * (NH + GY);
  const width = Math.max(1, col * (NW + GX) - GX);
  const height = TOP + maxRows * (NH + GY);
  const path = (a, b) => {
    const back = b.x < a.x + NW;
    const x1 = back ? a.x + NW / 2 : a.x + NW, y1 = a.y + (back ? NH : NH / 2);
    const x2 = back ? b.x + NW / 2 : b.x - 6, y2 = b.y + (back ? 0 : NH / 2);
    if (back) return `M${x1},${y1} C${x1},${y1 + 40} ${x2},${y2 - 40} ${x2},${y2}`;
    const mx = (x1 + x2) / 2;
    return `M${x1},${y1} C${mx},${y1} ${mx},${y2} ${x2},${y2}`;
  };
  const defs = `<defs>
    <marker id="gx-ar" viewBox="0 0 8 8" refX="7" refY="4" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M0,0 L8,4 L0,8 z" style="fill:var(--gx-edge)"/></marker>
    <marker id="gx-ar-hl" viewBox="0 0 8 8" refX="7" refY="4" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M0,0 L8,4 L0,8 z" style="fill:var(--accent)"/></marker>
  </defs>`;
  const laneBg = lanes.map((l) => `<div class="gx-lane gk-${l.kind}" style="left:${l.x - 18}px;width:${l.w + 36}px;height:${height + 14}px"><div class="gx-lane-h"><span class="gx-lane-dot"></span>${esc(l.title)}<b>${l.n}</b></div></div>`).join('');
  const svg = edges.map((e) => {
    const a = pos.get(eid(e.from)), b = pos.get(eid(e.to));
    if (!a || !b) return '';
    const st = e.status || 'needs_validation';
    const onKC = killChainEdgeSet.has(e);
    return `<path class="gm-e es-${esc(st)}${onKC ? ' gm-e-onpath' : ''}" data-from="${esc(eid(e.from))}" data-to="${esc(eid(e.to))}" marker-end="url(#${onKC ? 'gx-ar-hl' : 'gx-ar'})" d="${path(a, b)}"><title>${esc(e.type.replace(/_/g, ' ').toLowerCase())} · ${esc(st.replace(/_/g, ' '))}</title></path>`;
  }).join('');
  const cards = nodes.map((n) => {
    const p = pos.get(id(n));
    const props = n.props || {};
    const kind = GM_KIND[n.label] || 'meta';
    const sev = props.local_severity;
    const sub = gmSub(n) || n.label;
    const onKC = killChainSet.has(id(n));
    const count = props.endpoint_count ? `<span class="gx-count" title="${props.endpoint_count} endpoints">${props.endpoint_count}</span>` : '';
    return `<div class="gm-node gx-node gk-${kind}${onKC ? ' gm-onpath' : ''}${id(n) === selFid ? ' gx-root' : ''}${sev ? ` gx-sev-${esc(String(sev).toLowerCase())}` : ''}" style="left:${p.x}px;top:${p.y}px;width:${NW}px;height:${NH}px" data-id="${esc(id(n))}" tabindex="0">
      <span class="gx-ico">${gmIcon(n.label)}</span>
      <span class="gx-txt"><span class="gx-title" title="${esc(gmName(n))}">${esc(gmName(n))}</span><span class="gx-sub" title="${esc(sub)}">${esc(sub)}</span></span>
      ${sev ? `<span class="gx-sev sev ${sevClass(sev)}" title="${esc(sev)}">${esc(String(sev).charAt(0).toUpperCase())}</span>` : ''}${count}
    </div>`;
  }).join('');
  stage.innerHTML = `${laneBg}<svg class="gm-svg" width="${width + 40}" height="${height + 40}">${defs}${svg}</svg>${cards}`;
  stage.style.width = `${width + 40}px`;
  stage.style.height = `${height + 40}px`;
  const stats = x.q('gstats');
  if (stats) {
    const nf = nodes.filter((n) => n.label === 'Finding').length;
    stats.innerHTML = `<span><b>${nodes.length}</b> nodes</span><span><b>${nf}</b> findings</span>${longestPath.length > 1 ? `<span class="gx-stat-kc"><b>${longestPath.length}</b>-step path</span>` : ''}${x._hiddenLow ? `<button class="gx-showall" data-showall>+ ${x._hiddenLow} low / info</button>` : (x.view.showAll ? '<button class="gx-showall" data-showall>Hide low / info</button>' : '')}`;
    $('[data-showall]', stats)?.addEventListener('click', () => { x.view.showAll = !x.view.showAll; x.drawnSig = null; renderGraphMemory(x); });
  }
  // Fit the first time a given picture is drawn; afterwards keep the user's pan/zoom.
  const sig = `${nodes.length}|${edges.length}|${filterFid || ''}|${full}|${showKillChain}|${x.view.showAll ? 1 : 0}`;
  if (x.fitSig !== sig) { x.fitSig = sig; requestAnimationFrame(() => gmFit(x)); } else gmApply(x);

  const byId = new Map(nodes.map((n) => [id(n), n]));
  const neighbours = (nid) => {
    const set = new Set([nid]);
    for (const e of edges) { const f = eid(e.from), t = eid(e.to); if (f === nid) set.add(t); if (t === nid) set.add(f); }
    return set;
  };
  const focus = (nid) => {
    const nb = nid ? neighbours(nid) : null;
    stage.classList.toggle('focusing', !!nid);
    $$('.gm-node', stage).forEach((o) => o.classList.toggle('nb', !!nb && nb.has(o.dataset.id)));
    $$('.gm-e', stage).forEach((pth) => pth.classList.toggle('hl', !!nid && (pth.dataset.from === nid || pth.dataset.to === nid)));
  };
  $$('.gm-node', stage).forEach((el) => {
    el.addEventListener('mouseenter', () => { if (!x.view.sel) focus(el.dataset.id); });
    el.addEventListener('mouseleave', () => { if (!x.view.sel) focus(null); });
  });
  const inspect = (nid) => {
    x.view.sel = x.view.sel === nid ? null : nid;
    $$('.gm-node', stage).forEach((o) => o.classList.toggle('sel', o.dataset.id === x.view.sel));
    focus(x.view.sel);
    const n = byId.get(nid);
    const box = x.q('node');
    if (!x.view.sel || !n) { show(box, false); return; }
    const kind = GM_KIND[n.label] || 'meta';
    const rel = edges.filter((e) => eid(e.from) === nid || eid(e.to) === nid).map((e) => {
      const out = eid(e.from) === nid;
      const o = out ? e.to : e.from;
      const on = byId.get(eid(o));
      return `<button class="gx-rel" data-goto-node="${esc(eid(o))}"><span class="gx-rel-dir">${out ? '→' : '←'}</span><span class="gx-rel-type">${esc(e.type.replace(/_/g, ' ').toLowerCase())}</span><span class="gx-rel-name">${esc(on ? gmName(on) : o.key)}</span><span class="gx-rel-st es-${esc(e.status || '')}"></span></button>`;
    });
    const finding = n.label === 'Finding' ? gmFinding(x, n.props?.finding_id) : null;
    const HIDE = new Set(['title', 'name', 'finding_id', 'run_id']);
    const props = Object.entries(n.props || {}).filter(([k, v]) => !HIDE.has(k) && v !== '' && v !== null && !(Array.isArray(v) && !v.length)).slice(0, 14);
    box.innerHTML = `<header class="gx-insp-head">
        <span class="gx-ico gk-${kind}">${gmIcon(n.label)}</span>
        <div class="gx-insp-t"><span class="gx-insp-kind">${esc(n.label)}</span><b>${esc(gmName(n))}</b></div>
        <button class="icon-btn" data-close aria-label="Close"><svg class="ico" viewBox="0 0 24 24" aria-hidden="true"><path d="M6 6l12 12M18 6 6 18"/></svg></button>
      </header>
      ${finding ? '<button class="btn btn-primary btn-sm gx-open" data-open>Open finding</button>' : ''}
      <div class="gx-fd" data-x-summary></div>
      ${props.length ? `<details class="gx-raw"><summary>Raw data</summary><dl class="gx-props">${props.map(([k, v]) => `<dt>${esc(k.replace(/_/g, ' '))}</dt><dd>${esc(Array.isArray(v) ? v.join(', ') : typeof v === 'object' ? JSON.stringify(v) : v)}</dd>`).join('')}</dl></details>` : ''}
      ${rel.length ? `<div class="gx-insp-sec">Connections <span>${rel.length}</span></div><div class="gx-rels">${rel.join('')}</div>` : ''}`;
    show(box, true);
    gxEnrich(x, n, box, edges, byId);
    $('[data-close]', box).addEventListener('click', () => inspect(nid));
    $('[data-open]', box)?.addEventListener('click', () => openFindingModal(finding.f, finding.pocs, finding.runId));
    $$('[data-goto-node]', box).forEach((b) => b.addEventListener('click', () => { x.view.sel = null; inspect(b.dataset.gotoNode); gmCenterOn(x, b.dataset.gotoNode); }));
  };
  $$('.gm-node', stage).forEach((el) => {
    el.addEventListener('click', (ev) => { ev.stopPropagation(); inspect(el.dataset.id); });
    el.addEventListener('keydown', (ev) => { if (ev.key === 'Enter' || ev.key === ' ') { ev.preventDefault(); inspect(el.dataset.id); } });
  });
  if (x.view.sel && byId.has(x.view.sel)) { const s0 = x.view.sel; x.view.sel = null; inspect(s0); } else { x.view.sel = null; show(x.q('node'), false); }
}

function gmFit(x) {
  const wrap = x.q('wrap'); const st = x.q('stage');
  if (!wrap || !st || !wrap.clientWidth) return;
  const sw = parseFloat(st.style.width) || 1, sh = parseFloat(st.style.height) || 1;
  x.view.k = Math.min(1.1, Math.max(0.15, Math.min((wrap.clientWidth - 40) / sw, (wrap.clientHeight - 90) / sh)));
  x.view.tx = Math.max(20, (wrap.clientWidth - sw * x.view.k) / 2);
  x.view.ty = 48 + Math.max(0, (wrap.clientHeight - 90 - sh * x.view.k) / 2);
  gmApply(x);
}
function gmCenterOn(x, nid) {
  const wrap = x.q('wrap');
  const el = $$('.gm-node', x.q('stage')).find((o) => o.dataset.id === nid);
  if (!wrap || !el) return;
  const cx = (parseFloat(el.style.left) + el.offsetWidth / 2) * x.view.k;
  const cy = (parseFloat(el.style.top) + el.offsetHeight / 2) * x.view.k;
  x.view.tx = wrap.clientWidth / 2 - cx - 140;
  x.view.ty = wrap.clientHeight / 2 - cy;
  x.q('stage').classList.add('gx-anim');
  gmApply(x);
  setTimeout(() => x.q('stage').classList.remove('gx-anim'), 320);
}

/// The finding behind a graph node, with what the finding modal needs.
function gmFinding(x, fid) {
  if (fid === undefined || fid === null || fid === '') return null;
  const live = x.root.id === 'liveView';
  const list = live ? (state.currentJob?.findings || []) : (state.detailFindings || []);
  const f = list.find((o) => o.id === fid);
  if (!f) return null;
  return { f, pocs: live ? (state.currentJob?.pocs || []) : (state.detailPocs || []), runId: live ? state.currentJob?.runId : state.currentDetailId };
}

function gmApply(x) {
  const st = x.q('stage');
  if (!st) return;
  st.style.transform = `translate(${x.view.tx}px,${x.view.ty}px) scale(${x.view.k})`;
  // Semantic zoom: unreadable labels are noise, so far out only icons remain.
  st.classList.toggle('gx-far', x.view.k < 0.42);
}

function bindGraphInteractions(x) {
  const wrap = x.q('wrap');
  let drag = null;
  wrap.addEventListener('wheel', (e) => {
    if (e.target.closest('.gx-inspector')) return;
    e.preventDefault();
    const r = wrap.getBoundingClientRect();
    const mx = e.clientX - r.left, my = e.clientY - r.top;
    const k2 = Math.min(2.5, Math.max(0.2, x.view.k * (e.deltaY < 0 ? 1.12 : 1 / 1.12)));
    x.view.tx = mx - ((mx - x.view.tx) * k2) / x.view.k;
    x.view.ty = my - ((my - x.view.ty) * k2) / x.view.k;
    x.view.k = k2;
    gmApply(x);
  }, { passive: false });
  wrap.addEventListener('pointerdown', (e) => { if (e.target.closest('.gm-node, .gm-zoom, .gx-inspector, .gx-legend')) return; drag = { x: e.clientX - x.view.tx, y: e.clientY - x.view.ty }; wrap.classList.add('dragging'); });
  window.addEventListener('pointermove', (e) => { if (!drag) return; x.view.tx = e.clientX - drag.x; x.view.ty = e.clientY - drag.y; gmApply(x); });
  window.addEventListener('pointerup', () => { drag = null; wrap.classList.remove('dragging'); });
  wrap.addEventListener('click', (e) => {
    if (e.target.closest('.gm-node, .gm-zoom, .gx-inspector, .gx-legend') || !x.view.sel) return;
    x.view.sel = null;
    show(x.q('node'), false);
    const st = x.q('stage');
    st.classList.remove('focusing');
    $$('.gm-node', st).forEach((o) => o.classList.remove('sel', 'nb'));
    $$('.gm-e', st).forEach((pth) => pth.classList.remove('hl'));
  });
  $$('.gm-zoom [data-z]', wrap).forEach((b) => b.addEventListener('click', () => {
    const z = b.dataset.z;
    if (z === 'fit') { gmFit(x); return; }
    else x.view.k = Math.min(2.5, Math.max(0.2, x.view.k * (z === 'in' ? 1.2 : 1 / 1.2)));
    gmApply(x);
  }));
}

// ---- traffic ---------------------------------------------------------------

async function extrasTraffic(x) {
  const id = x.getRunId();
  if (!id) return;
  const q = new URLSearchParams({ host: x.q('t-host').value, method: x.q('t-method').value, q: x.q('t-q').value, limit: '200' });
  const t = await api(`/api/runs/${encodeURIComponent(id)}/traffic?${q}`);
  x.q('t-hosts').innerHTML = (t.hosts || []).map((h) => `<option value="${esc(h)}">`).join('');
  x.q('t-count').textContent = t.total ? `${Math.min(t.total, t.limit)} of ${t.total} flow(s)` : '';
  show(x.q('t-empty'), !t.total && !x.q('t-q').value && !x.q('t-host').value && !x.q('t-method').value);
  const stCls = (s) => (s >= 500 ? 'tf-5' : s >= 400 ? 'tf-4' : s >= 300 ? 'tf-3' : s >= 200 ? 'tf-2' : 'tf-0');
  const size = (n) => (n > 1048576 ? `${(n / 1048576).toFixed(1)} MB` : n > 1024 ? `${(n / 1024).toFixed(1)} KB` : `${n || 0} B`);
  x.q('t-body').innerHTML = (t.rows || []).map((r) => {
    let host = ''; try { host = new URL(r.url).host; } catch { host = String(r.url || '').split('/')[0]; }
    return `<tr><td class="col-cwe">${r.at ? new Date(r.at * 1000).toLocaleTimeString() : '—'}</td><td>${esc(host)}</td>
      <td><span class="method">${esc(r.method)}</span></td><td class="col-endpoint" title="${esc(r.url)}">${esc(r.url)}</td>
      <td><span class="tf ${stCls(r.status)}">${r.tunnelled ? 'TLS' : r.status || '—'}</span></td><td class="col-cwe">${esc(r.content_type || '')}</td><td class="col-conf">${size(r.resp_bytes)}</td></tr>`;
  }).join('');
}

// ---- traces ----------------------------------------------------------------

async function extrasTraces(x) {
  const id = x.getRunId();
  if (!id) return;
  const qv = x.q('tr-q').value.trim();
  const r = await api(`/api/runs/${encodeURIComponent(id)}/traces?q=${encodeURIComponent(qv)}`);
  x.count('traces', (r.traces || []).length);
  show(x.q('tr-empty'), !(r.traces || []).length);
  const base = `/api/runs/${encodeURIComponent(id)}/asset/`;
  x.q('tr-files').innerHTML = (r.traces || []).map((t) =>
    `<li><button class="trace-file-btn${x.trAgent === t.agent ? ' active' : ''}" data-agent="${esc(t.agent)}" data-file="${esc(t.file)}">${esc(t.agent)}</button><span class="muted">${(t.bytes / 1024).toFixed(1)} KB</span></li>`).join('');
  $$('.trace-file-btn', x.q('tr-files')).forEach((b) => b.addEventListener('click', () => showTranscript(x, b.dataset.agent, b.dataset.file)));
  x.q('tr-note').textContent = qv ? `${r.hits.length}${r.hits.length >= 200 ? '+' : ''} hit(s) for “${qv}”` : `${(r.traces || []).length} agent trace(s) — click one to read it, or search across all`;
  const re = qv ? new RegExp(qv.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'), 'ig') : null;
  if (qv) {
    x.trAgent = null;
    x.q('tr-hits').innerHTML = r.hits.length
      ? r.hits.map((h) => `<div class="trace-hit"><button class="trace-file-btn" data-agent="${esc(h.agent)}" data-file="${esc(h.file)}" data-line="${h.line}">${esc(h.agent)}</button><span class="muted">:${h.line}</span><code>${esc(h.snippet).replace(re, (m) => `<mark>${m}</mark>`)}</code></div>`).join('')
      : '<div class="muted">No agent saw that.</div>';
    $$('.trace-file-btn', x.q('tr-hits')).forEach((b) => b.addEventListener('click', () => showTranscript(x, b.dataset.agent, b.dataset.file, qv)));
  } else if (x.trAgent) {
    const cur = (r.traces || []).find((t) => t.agent === x.trAgent);
    if (cur) showTranscript(x, cur.agent, cur.file);
    else x.q('tr-hits').innerHTML = '<div class="muted">Click an agent on the left to read its transcript.</div>';
  } else {
    x.q('tr-hits').innerHTML = '<div class="muted">Click an agent on the left to read its transcript, or type a keyword to search across all of them.</div>';
  }
}

// A transcript is mostly target output and tool noise. Render it readable:
// group by the tool-call / HTTP-request boundaries the harness writes, and let
// each block collapse, so a long run is navigable rather than one wall of text.
const TR_STEP_RE = /^(?:#{1,4}\s|\$\s|>\s|(?:GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS|CONNECT)\s+\S|(?:TOOL|STEP|AGENT|ROUND|PHASE)\b|={3,}|-{3,}\s*$)/i;

async function showTranscript(x, agent, file, highlight) {
  x.trAgent = agent;
  $$('.trace-file-btn', x.q('tr-files')).forEach((b) => b.classList.toggle('active', b.dataset.agent === agent));
  const hits = x.q('tr-hits');
  hits.innerHTML = '<div class="field-help">loading…</div>';
  const id = x.getRunId();
  let text = '';
  try { text = await (await fetch(`/api/runs/${encodeURIComponent(id)}/asset/${encodeURI(file)}`)).text(); } catch { hits.innerHTML = '<div class="muted">Could not load trace.</div>'; return; }
  if (x.trAgent !== agent) return;
  text = stripAnsiJs(text);
  const lines = text.split('\n');
  // Split into blocks at each step/request boundary.
  const blocks = [];
  let cur = null;
  for (const line of lines) {
    if (TR_STEP_RE.test(line) || !cur) { cur = { head: line, body: [] }; blocks.push(cur); }
    else cur.body.push(line);
  }
  const re = highlight ? new RegExp(highlight.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'), 'ig') : null;
  const mark = (s) => { const e = esc(s); return re ? e.replace(re, (m) => `<mark>${m}</mark>`) : e; };
  hits.innerHTML = `<div class="transcript">
    <div class="transcript-head"><b>${esc(agent)}</b><span class="muted">${blocks.length} block(s) · ${lines.length} line(s)</span>
      <a class="btn btn-sm" href="/api/runs/${encodeURIComponent(id)}/asset/${encodeURI(file)}" target="_blank">Open raw</a></div>
    ${blocks.map((b) => {
      const body = b.body.join('\n').replace(/\s+$/, '');
      const open = re && (re.test(b.head) || re.test(body));
      re && (re.lastIndex = 0);
      return `<details class="transcript-block"${open ? ' open' : ''}>
        <summary>${mark(b.head.slice(0, 200)) || '<span class="muted">(blank)</span>'}</summary>
        ${body ? `<pre class="poc-pre">${mark(body)}</pre>` : ''}
      </details>`;
    }).join('')}
  </div>`;
}

/// Strip ANSI escapes client-side (traces are served raw).
function stripAnsiJs(s) { return String(s || '').replace(/\u001b\[[0-9;]*m/g, ''); }

// ---- worker activity (step-level, Artex-style) -----------------------------

async function extrasActivity(x) {
  const id = x.getRunId();
  if (!id) return;
  const qv = x.q('ac-q').value.trim();
  const [a, td] = await Promise.all([
    api(`/api/runs/${encodeURIComponent(id)}/activity?q=${encodeURIComponent(qv)}&limit=300`),
    api(`/api/runs/${encodeURIComponent(id)}/todolist`).catch(() => ({ entries: [], counts: {} })),
  ]);
  x.extras.activity = a.total_steps || 0;
  x.count('activity', a.total_steps || 0);
  show(x.q('ac-empty'), !(a.steps || []).length);

  const counts = td.counts || {};
  const summary = Object.keys(counts).map((k) => `${k} ${counts[k]}`).join(' · ');
  const entries = td.entries || [];
  x.q('ac-todo').innerHTML = entries.length ? `
    <div class="config-card" style="margin-bottom:12px;">
      <div class="config-card-title">Planner todolist — dependencies</div>
      <div class="config-card-desc">${esc(summary || 'no entries')}</div>
      <div class="table-wrap"><table class="data-table">
        <thead><tr><th>Intent</th><th>Action</th><th>Target</th><th>State</th><th>Worker</th><th>Depends on</th></tr></thead>
        <tbody>${entries.map((e) => `<tr>
          <td class="mono">${esc(e.id || '')}</td>
          <td>${esc(e.action || '')}</td>
          <td class="mono col-endpoint" title="${esc(e.target || '')}">${esc((e.target || '').slice(0, 90))}</td>
          <td><span class="badge ${e.state === 'done' ? 'badge-ok' : 'badge-muted'}">${esc(e.state || '')}</span></td>
          <td class="mono">${esc(e.claimed_by || '—')}</td>
          <td class="mono">${esc((e.depends_on || []).join(', ') || '—')}</td>
        </tr>`).join('')}</tbody>
      </table></div>
    </div>` : '';

  const rows = (a.steps || []).map((s) => `<tr>
    <td class="mono">${esc(c2Time(s.ts))}</td>
    <td class="mono">${esc(s.worker || '')}</td>
    <td class="mono">${esc(s.intent_id || '')}</td>
    <td>${esc(s.tool || '')}</td>
    <td class="mono col-endpoint" title="${esc(s.args || '')}">${esc((s.args || '').slice(0, 140))}</td>
    <td class="mono col-endpoint" title="${esc(s.output || '')}">${esc((s.output || '').replace(/\n/g, ' ⏎ ').slice(0, 220))}</td>
    <td><span class="badge ${s.ok ? 'badge-ok' : 'badge-muted'}">${esc(s.exit)}</span></td>
  </tr>`).join('');
  x.q('ac-body').innerHTML = rows;
  x.q('ac-note').textContent = qv
    ? `${(a.steps || []).length} hit(s) for “${qv}”`
    : `${a.total_steps || 0} step(s) across ${(a.intents || []).length} intent(s)`;
}

// ---- deliverables ----------------------------------------------------------

const DELIV_INFO = {
  'differential-proof.md': ['Differential proof', 'Is it real? Attack vs negative control, computed diff, repeat distribution.'],
  'evidence-custody.md': ['Chain of custody', 'Observed vs derived vs inferred, hash-chained.'],
  'evidence-custody.json': ['Chain of custody (JSON)', 'Machine-readable custody chain.'],
  'Makefile': ['Regression tests', '`make verify-<id>` — fails while open, passes once fixed.'],
  'README.md': ['Deliverables index', 'What each artifact answers.'],
  'persona-dev.md': ['For developers', 'One ticket per finding: where, how to prove it, the fix.'],
  'persona-appsec.md': ['For AppSec', 'Verdicts, CVSS, differential proof, chains.'],
  'persona-executive.md': ['Executive summary', 'Impact in business terms.'],
  'detection/modsecurity.conf': ['ModSecurity rules', 'WAF rules derived from the exploits.'],
  'detection/siem-queries.md': ['SIEM queries', 'Splunk / Elastic queries to check the SOC saw it.'],
};

function renderDeliverables(x) {
  const id = x.getRunId();
  const files = x.extras.deliverables || [];
  show(x.q('deliv-empty'), files.length === 0);
  const base = `/api/runs/${encodeURIComponent(id)}/asset/`;
  const rel = (f) => f.replace(/^deliverables\//, '');
  const groups = [['tests/', 'Exploit-as-test (pytest)'], ['nuclei/', 'Nuclei templates'], ['detection/', 'Sigma rules']];
  x.q('deliv').innerHTML = files.filter((f) => DELIV_INFO[rel(f)]).map((f) => {
    const [t, d] = DELIV_INFO[rel(f)];
    return `<a class="deliv-card" href="${base}${encodeURI(f)}" target="_blank"><b>${esc(t)}</b><span>${esc(d)}</span><code>${esc(f)}</code></a>`;
  }).join('') + groups.map(([dir, title]) => {
    const list = files.filter((f) => f.startsWith(`deliverables/${dir}`) && !DELIV_INFO[rel(f)]);
    return list.length ? `<div class="deliv-card deliv-group"><b>${esc(title)}</b><span>${list.length} file(s)</span><ul>${list.slice(0, 40).map((f) => `<li><a href="${base}${encodeURI(f)}" target="_blank">${esc(f.split('/').pop())}</a></li>`).join('')}</ul></div>` : '';
  }).join('');
}

// ---- mounts ----------------------------------------------------------------

const detailExtras = makeExtras('#detailView', 'dx', () => state.detailLoadedId);
const liveExtras = makeExtras('#liveView', 'lx', () => state.currentJob?.runId);

// Detail view: called by loadDetail after every (re)load.
function afterDetailLoaded(id, detail) {
  extrasRefresh(detailExtras, detail.extras || {});
}

// Live view: the run directory fills in as the harness works (graph
// checkpoints, traces, recorded traffic). Re-read it every few seconds while a
// job is open, from the same files the CLI writes.
setInterval(async () => {
  const id = state.currentJob?.runId;
  if (!id || !liveExtras || $('#liveView').hidden) return;
  try {
    const d = await api(`/api/runs/${encodeURIComponent(id)}`);
    // Keep the live PoC list in step with the same fetch, so the finding modal
    // can offer a generated PoC without a second polling loop.
    if (state.currentJob && Array.isArray(d.pocs)) state.currentJob.pocs = d.pocs;
    await extrasRefresh(liveExtras, d.extras || {}, true);
  } catch { /* run dir not there yet */ }
}, 5000);

// ---- actions through the CLI -----------------------------------------------

async function cliAction(btn, label, url, body, after) {
  const id = state.detailLoadedId;
  if (!id) return;
  btn.disabled = true;
  const old = btn.textContent;
  btn.textContent = `${label}…`;
  try {
    const r = await api(`/api/runs/${encodeURIComponent(id)}${url}`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body || {}) });
    if (after) await after(r);
    if (r.output) showOutput(label, r.output);
    else toast(`${label}: done`, 'ok');
  } catch (e) {
    showOutput(`${label} failed`, e.message);
  } finally {
    btn.disabled = false;
    btn.textContent = old;
  }
}

const adoptGraph = (r) => {
  detailExtras.graphData = { id: state.detailLoadedId, chains: r.chains, todo: r.todo, graph: r.graph };
  detailExtras.drawnSig = null;
  extrasCounts(detailExtras);
  const tab = detailExtras.active();
  if (EXTRAS_TABS.some(([k]) => k === tab)) extrasLoad(detailExtras, tab);
};
$('#btnGraphRecompute')?.addEventListener('click', (e) => cliAction(e.currentTarget, 'Recompute graph', '/graph', {}, adoptGraph));
$('#btnGraphPush')?.addEventListener('click', (e) => cliAction(e.currentTarget, 'Push to Neo4j', '/graph', { push: true }, adoptGraph));
$('#btnRetest')?.addEventListener('click', (e) => cliAction(e.currentTarget, 'Re-test PoCs', '/retest', {}));

// ---------------------------------------------------------------------------
// new pages — pentests / PR reviews / issues / repos / domains / networks /
//             integrations / settings
// ---------------------------------------------------------------------------

// The launch mode a run was started in. The server sends it when it knows it
// (web-launched runs); for CLI runs fall back to the id convention and, last,
// the target shape (a filesystem path is a whitebox target).
function modeLabel(r) {
  const raw = String(r.mode || '').toLowerCase();
  const alias = { run: 'blackbox', blackbox: 'blackbox', whitebox: 'whitebox', greybox: 'greybox', host: 'host', mobile: 'mobile', container: 'container', ai: 'ai' };
  if (raw && alias[raw]) return alias[raw];
  const id = String(r.id || '');
  if (id.startsWith('ns-wb-')) return 'whitebox';
  if (id.startsWith('ns-gb-')) return 'greybox';
  if (id.startsWith('ns-host-')) return 'host';
  const t = String(r.target || '');
  if (t.startsWith('/') || /^(opt|home|var|usr|srv|root|tmp|mnt|app|sites|workspace|projects|code|src|repos?)[_/]/i.test(t)) return 'whitebox';
  return 'blackbox';
}

async function loadPentests() {
  const body = $('#pentestsBody');
  if (!body) return;
  try {
    const [runs, projects] = await Promise.all([api('/api/runs'), api('/api/projects').catch(() => [])]);
    if (!runs.length) { body.innerHTML = '<div class="empty-state"><b>Run your first pentest</b>Paste a target on Home or press N.</div>'; return; }
    const matchRun = (p, r) => (r.projectId && r.projectId === p.id)
      || (p.runIds || []).includes(r.id)
      || (p.targets || []).some(t => {
        const needle = t.replace(/^https?:\/\//, '').replace(/\/.*$/, '').toLowerCase();
        const hay = (String(r.target || '') + ' ' + String(r.name || '') + ' ' + String(r.id || '')).toLowerCase();
        return needle && hay.includes(needle);
      })
      || (p.name && r.name && r.name.toLowerCase().includes(p.name.toLowerCase()));
    const projectFor = (r) => { for (const p of projects) { if (matchRun(p, r)) return p.name; } return ''; };
    const renderRows = (q) => {
      const lq = (q || '').trim().toLowerCase();
      const filtered = lq ? runs.filter(r => {
        const blob = `${r.id || ''} ${r.target || ''} ${r.name || ''} ${r.state || ''} ${projectFor(r)}`.toLowerCase();
        return blob.includes(lq);
      }) : runs;
      const rows = filtered.map(r => {
        const mode = modeLabel(r);
        const when = r.ts ? timeAgo(r.ts) : '';
        const proj = projectFor(r);
        const st = String(r.state || 'complete').toLowerCase();
        const n = r.findings ?? 0;
        return `<tr class="pentest-row" data-id="${esc(r.id)}">
          <td><div class="cell-main">${esc(r.name || r.target || r.id)} <a class="row-newtab" href="/?run=${encodeURIComponent(r.id)}" target="_blank" rel="noopener" title="Open in new tab">↗</a></div><div class="cell-sub mono">${esc(r.name && r.target && r.name !== r.target ? r.target : r.id)}</div></td>
          <td><span class="tag">${esc(mode)}</span></td>
          <td>${proj ? esc(proj) : '<span class="muted">—</span>'}</td>
          <td class="num">${n ? `<b>${n}</b>` : '<span class="muted">0</span>'}</td>
          <td><span class="state-badge st-${esc(st)}"><span class="state-dot state-${esc(st)}"></span>${esc(st)}</span></td>
          <td class="muted nowrap">${when}</td>
        </tr>`;
      }).join('');
      body.innerHTML = rows
        ? `<div class="table-wrap"><table class="data-table"><thead><tr><th>Engagement</th><th>Type</th><th>Project</th><th class="num">Findings</th><th>Status</th><th>When</th></tr></thead><tbody>${rows}</tbody></table></div>`
        : `<div class="empty-state">No pentests matching "${esc(q)}".</div>`;
      const openRow = (row, newTab) => {
        const run = runs.find(r => r.id === row.dataset.id);
        if (!run) return;
        if (newTab) window.open(`/?run=${encodeURIComponent(run.id)}`, '_blank', 'noopener');
        else openRun(run);
      };
      $$('.pentest-row', body).forEach(row => {
        row.style.cursor = 'pointer';
        row.addEventListener('click', (e) => {
          if (e.target.closest('a')) return; // the ↗ link opens its own tab
          openRow(row, e.metaKey || e.ctrlKey || e.shiftKey);
        });
        row.addEventListener('auxclick', (e) => {
          if (e.button !== 1) return;
          e.preventDefault();
          openRow(row, true);
        });
      });
    };
    renderRows($('#pentestSearch')?.value || '');
    const searchInput = $('#pentestSearch');
    if (searchInput) {
      searchInput.oninput = () => renderRows(searchInput.value);
    }
  } catch (e) { body.innerHTML = `<div class="empty-state">Failed to load: ${esc(e.message)}</div>`; }
}

async function loadPrReviews() {
  const body = $('#prreviewsBody');
  if (!body) return;
  try {
    const runs = await api('/api/runs');
    const prs = runs.filter(r => r.id && r.id.includes('-pr-'));
    if (!prs.length) { body.innerHTML = '<div class="empty-state">No PR reviews yet. Run <code>neurosploit pr owner/repo 123</code> or use the MCP server.</div>'; return; }
    const rows = prs.map(r => {
      const when = r.ts ? timeAgo(r.ts) : '';
      return `<tr class="pentest-row" data-id="${esc(r.id)}"><td class="mono">${esc(r.id)}</td><td>${esc(r.target || r.name || '')}</td><td>${r.findings ?? 0}</td><td>${esc(r.state || 'done')}</td><td>${when}</td></tr>`;
    }).join('');
    body.innerHTML = `<table class="data-table"><thead><tr><th>ID</th><th>Repository</th><th>Findings</th><th>Status</th><th>When</th></tr></thead><tbody>${rows}</tbody></table>`;
  } catch (e) { body.innerHTML = `<div class="empty-state">Failed to load: ${esc(e.message)}</div>`; }
}

$('#btnNewPrReview')?.addEventListener('click', () => {
  const existing = $('#prReviewModal');
  if (existing) { existing.hidden = false; return; }
  document.body.insertAdjacentHTML('beforeend', `
    <div class="modal-overlay" id="prReviewModal">
      <div class="modal modal-sm">
        <div class="modal-head">
          <div class="title">New PR review<span class="modal-sub">Security review of a pull request</span></div>
          <button class="icon-btn" id="btnClosePrReview" aria-label="Close"><svg class="ico" viewBox="0 0 24 24" aria-hidden="true" focusable="false"><path d="M6 6l12 12M18 6 6 18"/></svg></button>
        </div>
        <div class="modal-body">
          <div class="field-group">
            <label class="field-label" for="prReviewRepo">Repository</label>
            <input id="prReviewRepo" type="text" spellcheck="false" placeholder="owner/repo" />
            <div class="field-help">The GitHub repository, as <code>owner/repo</code>.</div>
          </div>
          <div class="field-group">
            <label class="field-label" for="prReviewNumber">Pull request number</label>
            <input id="prReviewNumber" type="number" min="1" placeholder="123" />
          </div>
          <div class="field-error" id="prReviewError" hidden></div>
        </div>
        <div class="modal-foot">
          <button class="btn btn-ghost" id="btnPrReviewCancel">Cancel</button>
          <button class="btn btn-primary" id="btnPrReviewRun">Start review</button>
        </div>
      </div>
    </div>`);
  $('#btnClosePrReview').addEventListener('click', () => $('#prReviewModal').hidden = true);
  $('#btnPrReviewCancel').addEventListener('click', () => $('#prReviewModal').hidden = true);
  $('#prReviewModal').addEventListener('click', (e) => { if (e.target.id === 'prReviewModal') e.target.hidden = true; });
  $('#btnPrReviewRun').addEventListener('click', async () => {
    const repo = $('#prReviewRepo').value.trim();
    const num = $('#prReviewNumber').value.trim();
    const errEl = $('#prReviewError');
    if (!repo || !num) { if (errEl) errEl.textContent = 'Repository and PR number are required.'; return; }
    if (errEl) errEl.textContent = '';
    try {
      const res = await apiFetch('/api/exploit', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'Idempotency-Key': crypto.randomUUID() },
        body: JSON.stringify({
          target: `${repo}#${num}`,
          name: `PR ${repo}#${num}`,
          mode: 'pr',
          rawArgs: ['pr', repo, num],
        }),
      });
      const out = await res.json().catch(() => ({}));
      if (!res.ok && !(res.status === 409 && out.id)) throw new Error(out.error || `/api/exploit → ${res.status}`);
      if (!out.id) throw new Error('no job id returned');
      $('#prReviewModal').hidden = true;
      localStorage.setItem(ACTIVE_JOB_KEY, out.id);
      attachLiveJob(out.id, `${repo}#${num}`, `PR ${repo}#${num}`, []);
    } catch (e) {
      if (errEl) errEl.textContent = e.message || 'Failed to start review';
    }
  });
});

async function loadIssues() {
  const tableBody = $('#issuesTableBody');
  if (!tableBody) return;
  try {
    const data = await api('/api/issues');
    if (!data.length) {
      const counters = $('#issuesSevCounters'); if (counters) counters.hidden = true;
      const tabs = $('#issuesStatusTabs'); if (tabs) tabs.hidden = true;
      const bar = tableBody.closest('.page-body')?.querySelector('.issues-filter-bar'); if (bar) bar.hidden = true;
      tableBody.innerHTML = '<div class="empty-state">No findings across any engagement yet.</div>';
      return;
    }

    // Severity counters
    const sevTotals = { critical: 0, high: 0, medium: 0, low: 0 };
    for (const f of data) {
      const s = (f.severity || '').toLowerCase();
      if (s.includes('crit')) sevTotals.critical++;
      else if (s.includes('high')) sevTotals.high++;
      else if (s.includes('med')) sevTotals.medium++;
      else if (s.includes('low')) sevTotals.low++;
    }
    const countersEl = $('#issuesSevCounters');
    if (countersEl) {
      countersEl.innerHTML = ['critical','high','medium','low'].map(s =>
        `<div class="issues-sev-item"><div class="issues-sev-label"><span class="issues-sev-dot dot-${s}"></span>${s}</div><div class="issues-sev-value">${sevTotals[s]}</div></div>`
      ).join('');
    }

    // Status counts
    const statusCounts = { '': data.length, open: 0, 'in-progress': 0, fixed: 0, ignored: 0 };
    for (const f of data) {
      const st = (f.status || 'open').toLowerCase();
      if (st === 'in-progress' || st === 'in_progress') statusCounts['in-progress']++;
      else if (statusCounts[st] !== undefined) statusCounts[st]++;
      else statusCounts.open++;
    }
    const countAll = $('#issuesCountAll'); if (countAll) countAll.textContent = statusCounts[''];
    const countOpen = $('#issuesCountOpen'); if (countOpen) countOpen.textContent = statusCounts.open;
    const countProgress = $('#issuesCountProgress'); if (countProgress) countProgress.textContent = statusCounts['in-progress'];
    const countFixed = $('#issuesCountFixed'); if (countFixed) countFixed.textContent = statusCounts.fixed;
    const countIgnored = $('#issuesCountIgnored'); if (countIgnored) countIgnored.textContent = statusCounts.ignored;

    let activeStatus = '';

    const renderRows = () => {
      const q = ($('#issuesSearch')?.value || '').trim().toLowerCase();
      const sevFilter = ($('#issuesSevFilter')?.value || '').toLowerCase();
      const filtered = data.filter(f => {
        if (sevFilter && (f.severity || '').toLowerCase() !== sevFilter) return false;
        if (activeStatus) {
          const st = (f.status || 'open').toLowerCase().replace('_', '-');
          if (st !== activeStatus) return false;
        }
        if (q) {
          const blob = `${f.title || ''} ${f.target || ''} ${f.cwe || ''} ${f.run || ''} ${f.severity || ''} ${f.agent || ''}`.toLowerCase();
          if (!blob.includes(q)) return false;
        }
        return true;
      });
      const rows = filtered.map(f => {
        const sc = sevClass(f.severity);
        const epSub = f.endpoint ? `<div class="issue-endpoint-sub">${esc(f.endpoint)}</div>` : '';
        return `<tr class="issue-row" data-run="${esc(f.run || '')}" data-title="${esc(f.title || '')}" data-cwe="${esc(f.cwe || '')}" style="cursor:pointer"><td><span class="sev ${sc}">${esc(f.severity)}</span></td><td><div class="issue-title-cell"><span class="issue-title-main">${esc(f.title)}</span>${epSub}</div></td><td class="mono col-endpoint">${esc(f.target || '')}</td><td class="mono">${esc(f.cwe || '')}</td><td>${esc(f.status || 'open')}</td></tr>`;
      }).join('');
      tableBody.innerHTML = rows
        ? `<div class="table-wrap"><table class="data-table"><thead><tr><th>Severity</th><th>Issue</th><th>Target</th><th>CWE</th><th>Status</th></tr></thead><tbody>${rows}</tbody></table></div>`
        : '<div class="empty-state">No issues matching current filters.</div>';
      $$('.issue-row', tableBody).forEach(row => {
        row.addEventListener('click', () => {
          const runId = row.dataset.run;
          if (!runId) return;
          openContributorFinding(runId, row.dataset.title, row.dataset.cwe);
        });
      });
    };
    renderRows();

    // Status tab clicks
    $$('.issues-status-tab').forEach(tab => {
      tab.addEventListener('click', () => {
        $$('.issues-status-tab').forEach(t => t.classList.remove('active'));
        tab.classList.add('active');
        activeStatus = tab.dataset.status || '';
        renderRows();
      });
    });

    const searchInput = $('#issuesSearch');
    if (searchInput) searchInput.oninput = renderRows;
    const sevSelect = $('#issuesSevFilter');
    if (sevSelect) sevSelect.onchange = renderRows;
  } catch (e) { tableBody.innerHTML = `<div class="empty-state">Failed to load: ${esc(e.message)}</div>`; }
}

async function loadRepos() {
  const body = $('#reposBody');
  if (!body) return;
  try {
    const repos = await api('/api/config/repos');
    if (!repos.length) { body.innerHTML = '<div class="empty-state">No repositories connected yet. Click <strong>+ Add Repository</strong> to connect one.</div>'; return; }
    body.innerHTML = '<div class="config-grid">' + repos.map(r => `<div class="config-card">
      <div class="config-card-title">${esc(r.name || r.url)}</div>
      <div class="config-card-desc">${esc(r.description || r.url)}</div>
      <div class="config-card-meta">${esc(r.provider || 'git')} · ${esc(r.branch || 'main')}</div>
      <div class="config-card-actions"><button class="btn btn-danger" onclick="deleteRepo(${jsq(r.id)})">Remove</button></div>
    </div>`).join('') + '</div>';
  } catch { body.innerHTML = '<div class="empty-state">No repositories connected yet. Click <strong>+ Add Repository</strong> to connect one.</div>'; }
}

async function loadDomains() {
  const body = $('#domainsBody');
  if (!body) return;
  try {
    const domains = await api('/api/config/domains');
    if (!domains.length) { body.innerHTML = '<div class="empty-state">No domains configured yet. Click <strong>+ Add Domain</strong> to add one.</div>'; return; }
    const typeLabel = { web: 'Web', api: 'API', llm: 'LLM', mobile: 'Mobile', other: 'Other' };
    body.innerHTML = '<div class="config-grid">' + domains.map(d => `<div class="config-card">
      <div class="config-card-title">${esc(d.domain)}</div>
      <div class="config-card-desc">${esc(d.description || 'Target domain')}</div>
      <div class="config-card-meta">${esc(typeLabel[d.type] || d.type || 'Web')} · ${d.subdomains ? d.subdomains.length + ' subdomains' : 'No subdomains'} · ${esc(d.scope || 'in-scope')}</div>
      <div class="config-card-actions"><button class="btn btn-danger" onclick="deleteDomain(${jsq(d.id)})">Remove</button></div>
    </div>`).join('') + '</div>';
  } catch { body.innerHTML = '<div class="empty-state">No domains configured yet. Click <strong>+ Add Domain</strong> to add one.</div>'; }
}

// ---------------------------------------------------------------------------
// Projects / organisations — group every run of one target together.
// ---------------------------------------------------------------------------
async function loadProjectOptions() {
  const sel = $('#fieldProject');
  if (!sel) return;
  try {
    const projects = await api('/api/projects');
    const cur = sel.value;
    sel.innerHTML = '<option value="">No project</option>' +
      projects.map(p => `<option value="${esc(p.id)}">${esc(p.org ? p.org + ' / ' : '')}${esc(p.name)}</option>`).join('');
    if ([...sel.options].some(o => o.value === cur)) sel.value = cur;
  } catch { /* keep the previous options */ }
}

// Collapse runs that are indistinguishable in a card (same name/target/state/
// findings) into one row with a count. Interrupted jobs in particular pile up
// dozens of identical "target · 0f · interrupted" entries that drown the card.
function collapseRuns(runs) {
  const groups = new Map();
  for (const r of runs) {
    const key = [r.name || '', r.target || '', r.state || '', r.findings || 0].join('\u0001');
    const g = groups.get(key);
    if (g) {
      g.count++;
      if ((r.ts || 0) > (g.latest.ts || 0)) g.latest = r;
    } else {
      groups.set(key, { latest: r, count: 1 });
    }
  }
  return [...groups.values()].sort((a, b) => (b.latest.ts || 0) - (a.latest.ts || 0));
}

async function loadProjects() {
  const body = $('#projectsBody');
  if (!body) return;
  try {
    const [projects, runs] = await Promise.all([api('/api/projects'), api('/api/runs')]);
    const orgs = [...new Set(projects.map(p => p.org || 'Default'))].sort((a, b) => a.localeCompare(b));
    const dl = $('#projectOrgList');
    if (dl) dl.innerHTML = orgs.map(o => `<option value="${esc(o)}"></option>`).join('');
    if (!projects.length) {
      body.innerHTML = '<div class="empty-state">No projects yet. Click <strong>+ New Project</strong> to group a target\'s tests into one place.</div>';
      return;
    }
    const matches = (p, r) => (r.projectId && r.projectId === p.id)
      || (p.runIds || []).includes(r.id)
      || (p.targets || []).some(t => {
        const needle = t.replace(/^https?:\/\//, '').replace(/\/.*$/, '').toLowerCase();
        const hay = (String(r.target || '') + ' ' + String(r.name || '') + ' ' + String(r.id || '')).toLowerCase();
        return needle && hay.includes(needle);
      });
    const group = new Map();
    for (const p of projects) {
      const org = p.org || 'Default';
      if (!group.has(org)) group.set(org, []);
      group.get(org).push(p);
    }
    body.innerHTML = [...group.entries()].sort((a, b) => a[0].localeCompare(b[0])).map(([org, list]) => `
      <div class="project-org">
        <div class="project-org-head"><h2>${esc(org)}</h2><span class="pill">${list.length} project${list.length === 1 ? '' : 's'}</span></div>
        <div class="config-grid">${list.map(p => {
          const rs = runs.filter(r => matches(p, r)).sort((a, b) => b.ts - a.ts);
          const findings = rs.reduce((n, r) => n + (r.findings || 0), 0);
          const collapsed = collapseRuns(rs);
          return `<div class="config-card project-card">
            <div class="config-card-title">${esc(p.name)}</div>
            <div class="config-card-desc">${esc(p.description || 'No description')}</div>
            <div class="config-card-meta">${rs.length} test${rs.length === 1 ? '' : 's'} · ${findings} finding${findings === 1 ? '' : 's'}</div>
            ${p.targets?.length ? `<div class="config-card-meta" style="margin-top:2px;opacity:.7">${esc(p.targets.join(' · '))}</div>` : ''}
            ${collapsed.length ? `<div class="project-runs">${collapsed.slice(0, 6).map(({ latest: r, count }) => `<button class="project-run" data-run="${esc(r.id)}" title="${esc(`${r.target || r.id}${count > 1 ? ` · ${count} runs` : ''}${r.ts ? ` · ${new Date(r.ts * 1000).toLocaleString()}` : ''}`)}">
              <span class="state-dot state-${esc(r.state || 'unknown')}"></span>
              <span class="project-run-name">${esc(r.name || r.target || r.id)}</span>
              <span class="project-run-meta">${r.findings || 0}f · ${esc(r.state || '')}${count > 1 ? ` · ×${count}` : ''}</span>
            </button>`).join('')}${collapsed.length > 6 ? `<div class="project-run-more">+${collapsed.length - 6} more</div>` : ''}</div>` : '<div class="project-empty">No tests matched yet.</div>'}
            <div class="config-card-actions">
              <button class="btn btn-sm btn-primary" data-manage-runs="${esc(p.id)}">Manage Runs</button>
              <button class="btn btn-sm" data-edit-project="${esc(p.id)}">Edit</button>
              <button class="btn btn-sm btn-danger" data-del-project="${esc(p.id)}">Delete</button>
            </div>
          </div>`;
        }).join('')}</div>
      </div>`).join('');
    $$('[data-run]', body).forEach(el => el.addEventListener('click', () => {
      const r = runs.find(x => x.id === el.dataset.run);
      if (r) openRun({ id: r.id, state: r.state });
    }));
    $$('[data-manage-runs]', body).forEach(el => el.addEventListener('click', () => openProjectRuns(el.dataset.manageRuns, projects, runs, matches)));
    $$('[data-edit-project]', body).forEach(el => el.addEventListener('click', () => openProject(el.dataset.editProject, projects)));
    $$('[data-del-project]', body).forEach(el => el.addEventListener('click', async () => {
      if (!confirm('Delete this project? The runs themselves are not touched.')) return;
      try { await api(`/api/projects/${encodeURIComponent(el.dataset.delProject)}`, { method: 'DELETE' }); toast('Project deleted', 'ok'); loadProjects(); }
      catch (e) { toast(`Failed: ${e.message}`, 'error'); }
    }));
  } catch (e) {
    body.innerHTML = `<div class="empty-state">Could not load projects: ${esc(e.message)}</div>`;
  }
}

function openProject(id, projects) {
  const p = (projects || []).find(x => x.id === id) || {};
  $('#projectId').value = id || '';
  $('#projectOrg').value = p.org || '';
  $('#projectName').value = p.name || '';
  $('#projectTargets').value = (p.targets || []).join('\n');
  $('#projectDesc').value = p.description || '';
  $('#projectModalTitle').textContent = id ? 'Edit Project' : 'New Project';
  openModal('#projectModal');
  setTimeout(() => $('#projectName')?.focus(), 30);
}

$('#btnAddProject')?.addEventListener('click', async () => {
  let projects = [];
  try { projects = await api('/api/projects'); } catch { /* still usable */ }
  openProject(null, projects);
});

$('#btnProjectSubmit')?.addEventListener('click', async () => {
  const id = $('#projectId')?.value || '';
  const name = $('#projectName')?.value?.trim();
  if (!name) { toast('Project name is required', 'error'); return; }
  const data = {
    org: $('#projectOrg')?.value?.trim() || 'Default',
    name,
    targets: ($('#projectTargets')?.value || '').split(/[\n,;]+/).map(s => s.trim()).filter(Boolean),
    description: $('#projectDesc')?.value?.trim() || '',
  };
  try {
    await api(id ? `/api/projects/${encodeURIComponent(id)}` : '/api/projects', {
      method: id ? 'PUT' : 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(data),
    });
    closeModal('#projectModal');
    toast(id ? 'Project updated' : 'Project created', 'ok');
    loadProjects();
  } catch (e) { toast(`Failed: ${e.message}`, 'error'); }
});

function openProjectRuns(projectId, projects, allRuns, matchFn) {
  const p = projects.find(x => x.id === projectId);
  if (!p) return;
  $('#projectRunsId').value = projectId;
  $('#projectRunsTitle').textContent = `${p.name} — Manage Runs`;
  const explicitIds = new Set(p.runIds || []);
  const renderList = (q) => {
    const lq = (q || '').trim().toLowerCase();
    const sorted = [...allRuns].sort((a, b) => {
      const aMatch = explicitIds.has(a.id) || matchFn(p, a);
      const bMatch = explicitIds.has(b.id) || matchFn(p, b);
      if (aMatch && !bMatch) return -1;
      if (!aMatch && bMatch) return 1;
      return (b.ts || 0) - (a.ts || 0);
    });
    const filtered = lq ? sorted.filter(r => {
      const blob = `${r.id || ''} ${r.target || ''} ${r.name || ''} ${r.state || ''}`.toLowerCase();
      return blob.includes(lq);
    }) : sorted;
    $('#projectRunsList').innerHTML = filtered.map(r => {
      const checked = explicitIds.has(r.id) || matchFn(p, r);
      const autoMatch = !explicitIds.has(r.id) && matchFn(p, r);
      return `<label class="project-run-check" style="display:flex;align-items:center;gap:8px;padding:6px 8px;border-bottom:1px solid var(--border);cursor:pointer">
        <input type="checkbox" data-rid="${esc(r.id)}" ${checked ? 'checked' : ''} ${autoMatch ? 'title="Auto-matched by target"' : ''} />
        <span class="state-dot state-${esc(r.state || 'unknown')}" style="flex-shrink:0"></span>
        <span style="flex:1;min-width:0;overflow:hidden;text-overflow:ellipsis;white-space:nowrap">${esc(r.name || r.target || r.id)}</span>
        <span class="muted" style="flex-shrink:0;font-size:12px">${r.findings || 0}f · ${esc(r.state || '')}${r.ts ? ` · ${timeAgo(r.ts)}` : ''}</span>
        ${autoMatch ? '<span style="font-size:10px;color:var(--accent);flex-shrink:0">auto</span>' : ''}
      </label>`;
    }).join('');
  };
  renderList('');
  const searchEl = $('#projectRunsSearch');
  searchEl.value = '';
  searchEl.oninput = () => renderList(searchEl.value);
  const saveBtn = $('#btnProjectRunsSave');
  const newSave = saveBtn.cloneNode(true);
  saveBtn.replaceWith(newSave);
  newSave.addEventListener('click', async () => {
    const checked = [...$$('input[data-rid]:checked', $('#projectRunsList'))].map(el => el.dataset.rid);
    try {
      await api(`/api/projects/${encodeURIComponent(projectId)}`, {
        method: 'PUT',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ ...p, runIds: checked }),
      });
      closeModal('#projectRunsModal');
      toast('Runs updated', 'ok');
      loadProjects();
    } catch (e) { toast(`Failed: ${e.message}`, 'error'); }
  });
  openModal('#projectRunsModal');
}

async function loadNetworks() {
  const body = $('#networksBody');
  if (!body) return;
  try {
    const nets = await api('/api/config/networks');
    if (!nets.length) { body.innerHTML = '<div class="empty-state">No networks configured yet. Click <strong>+ Add Network</strong> to add one.</div>'; return; }
    body.innerHTML = '<div class="config-grid">' + nets.map(n => `<div class="config-card">
      <div class="config-card-title">${esc(n.name || n.cidr)}</div>
      <div class="config-card-desc">${esc(n.description || n.cidr)}</div>
      <div class="config-card-meta">${esc(n.cidr)} · ${esc(n.transport || 'direct')}</div>
      <div class="config-card-actions"><button class="btn btn-danger" onclick="deleteNetwork(${jsq(n.id)})">Remove</button></div>
    </div>`).join('') + '</div>';
  } catch { body.innerHTML = '<div class="empty-state">No networks configured yet. Click <strong>+ Add Network</strong> to add one.</div>'; }
}

async function loadIntegrations() {
  const body = $('#integrationsBody');
  if (!body) return;
  try {
    const integs = await api('/api/config/integrations');
    const defs = [
      { id: 'github', name: 'GitHub', desc: 'Pull request reviews, commit status checks, and repository scanning' },
      { id: 'gitlab', name: 'GitLab', desc: 'Merge request reviews and repository scanning' },
      { id: 'jira', name: 'Jira', desc: 'Create Jira tickets for confirmed findings' },
      { id: 'slack', name: 'Slack', desc: 'Notifications for completed engagements and critical findings' },
      { id: 'mcp', name: 'MCP Server', desc: 'Model Context Protocol — drive NeuroSploit from Claude Code, Codex, Cursor, Windsurf' },
      { id: 'aws', name: 'AWS', desc: 'Cloud security testing — IAM, S3, Lambda, EC2, ECS, RDS misconfigurations' },
      { id: 'gcp', name: 'GCP', desc: 'Cloud security testing — IAM, GCS, Cloud Functions, GKE, Cloud SQL misconfigurations' },
      { id: 'azure', name: 'Azure', desc: 'Cloud security testing — Entra ID, Blob Storage, Functions, AKS, SQL misconfigurations' },
    ];
    body.innerHTML = '<div class="config-grid">' + defs.map(c => {
      const cfg = integs.find(i => i.id === c.id) || {};
      const on = cfg.enabled;
      return `<div class="config-card">
        <div class="config-card-title">${esc(c.name)}</div>
        <div class="config-card-desc">${esc(c.desc)}</div>
        <div class="config-card-meta"><span class="integration-dot ${on ? 'connected' : 'disconnected'}"></span> ${on ? 'Connected' : 'Not configured'}</div>
        <div class="config-card-actions"><button class="btn" onclick="configureIntegration('${c.id}')">${on ? 'Configure' : 'Connect'}</button></div>
      </div>`;
    }).join('') + '</div>';
  } catch { body.innerHTML = '<div class="empty-state">Failed to load integrations.</div>'; }
}

async function loadSettings() {
  const body = $('#settingsBody');
  if (!body) return;
  try {
    const cfg = await api('/api/config/settings');
    body.innerHTML = `<div class="config-grid">
      <div class="config-card">
        <div class="config-card-title">General</div>
        <div class="form-group"><label>Default model</label><select id="settingModel">
          <option value="">Select model...</option>
          <optgroup label="Anthropic">
            <option value="anthropic:claude-opus-5-5"${cfg.defaultModel==='anthropic:claude-opus-5-5'?' selected':''}>claude-opus-5-5</option>
            <option value="anthropic:claude-mythos-5-1"${cfg.defaultModel==='anthropic:claude-mythos-5-1'?' selected':''}>claude-mythos-5-1</option>
            <option value="anthropic:claude-opus-5"${cfg.defaultModel==='anthropic:claude-opus-5'?' selected':''}>claude-opus-5</option>
            <option value="anthropic:claude-sonnet-5"${cfg.defaultModel==='anthropic:claude-sonnet-5'?' selected':''}>claude-sonnet-5</option>
            <option value="anthropic:claude-fable-5-1"${cfg.defaultModel==='anthropic:claude-fable-5-1'?' selected':''}>claude-fable-5-1</option>
            <option value="anthropic:claude-opus-4-8"${cfg.defaultModel==='anthropic:claude-opus-4-8'?' selected':''}>claude-opus-4-8</option>
            <option value="anthropic:claude-opus-4-6"${cfg.defaultModel==='anthropic:claude-opus-4-6'?' selected':''}>claude-opus-4-6</option>
            <option value="anthropic:claude-sonnet-4-6"${cfg.defaultModel==='anthropic:claude-sonnet-4-6'?' selected':''}>claude-sonnet-4-6</option>
            <option value="anthropic:claude-haiku-4-5"${cfg.defaultModel==='anthropic:claude-haiku-4-5'?' selected':''}>claude-haiku-4-5</option>
          </optgroup>
          <optgroup label="OpenAI">
            <option value="openai:gpt-6-astra"${cfg.defaultModel==='openai:gpt-6-astra'?' selected':''}>gpt-6-astra</option>
            <option value="openai:gpt-6-sol"${cfg.defaultModel==='openai:gpt-6-sol'?' selected':''}>gpt-6-sol</option>
            <option value="openai:gpt-6-luna"${cfg.defaultModel==='openai:gpt-6-luna'?' selected':''}>gpt-6-luna</option>
            <option value="openai:gpt-5.6-sol"${cfg.defaultModel==='openai:gpt-5.6-sol'?' selected':''}>gpt-5.6-sol</option>
            <option value="openai:gpt-5.6-terra"${cfg.defaultModel==='openai:gpt-5.6-terra'?' selected':''}>gpt-5.6-terra</option>
            <option value="openai:gpt-5.6-luna"${cfg.defaultModel==='openai:gpt-5.6-luna'?' selected':''}>gpt-5.6-luna</option>
            <option value="openai:gpt-5.5"${cfg.defaultModel==='openai:gpt-5.5'?' selected':''}>gpt-5.5</option>
            <option value="openai:gpt-5.4"${cfg.defaultModel==='openai:gpt-5.4'?' selected':''}>gpt-5.4</option>
            <option value="openai:gpt-5.4-mini"${cfg.defaultModel==='openai:gpt-5.4-mini'?' selected':''}>gpt-5.4-mini</option>
            <option value="openai:gpt-5.3-codex"${cfg.defaultModel==='openai:gpt-5.3-codex'?' selected':''}>gpt-5.3-codex</option>
            <option value="openai:gpt-5.2"${cfg.defaultModel==='openai:gpt-5.2'?' selected':''}>gpt-5.2</option>
            <option value="openai:gpt-5.1"${cfg.defaultModel==='openai:gpt-5.1'?' selected':''}>gpt-5.1</option>
            <option value="openai:gpt-5.1-codex"${cfg.defaultModel==='openai:gpt-5.1-codex'?' selected':''}>gpt-5.1-codex</option>
            <option value="openai:o4"${cfg.defaultModel==='openai:o4'?' selected':''}>o4</option>
          </optgroup>
          <optgroup label="xAI">
            <option value="xai:grok-4.7"${cfg.defaultModel==='xai:grok-4.7'?' selected':''}>grok-4.7</option>
            <option value="xai:grok-4.5"${cfg.defaultModel==='xai:grok-4.5'?' selected':''}>grok-4.5</option>
            <option value="xai:grok-4"${cfg.defaultModel==='xai:grok-4'?' selected':''}>grok-4</option>
            <option value="xai:grok-4-fast"${cfg.defaultModel==='xai:grok-4-fast'?' selected':''}>grok-4-fast</option>
          </optgroup>
          <optgroup label="Google">
            <option value="google:gemini-3-pro"${cfg.defaultModel==='google:gemini-3-pro'?' selected':''}>gemini-3-pro</option>
            <option value="google:gemini-3.8-flash"${cfg.defaultModel==='google:gemini-3.8-flash'?' selected':''}>gemini-3.8-flash</option>
            <option value="google:gemini-2.5-pro"${cfg.defaultModel==='google:gemini-2.5-pro'?' selected':''}>gemini-2.5-pro</option>
            <option value="google:gemini-2.5-flash"${cfg.defaultModel==='google:gemini-2.5-flash'?' selected':''}>gemini-2.5-flash</option>
          </optgroup>
          <optgroup label="DeepSeek">
            <option value="deepseek:deepseek-v4-pro"${cfg.defaultModel==='deepseek:deepseek-v4-pro'?' selected':''}>deepseek-v4-pro</option>
            <option value="deepseek:deepseek-flash"${cfg.defaultModel==='deepseek:deepseek-flash'?' selected':''}>deepseek-flash</option>
            <option value="deepseek:deepseek-reasoner"${cfg.defaultModel==='deepseek:deepseek-reasoner'?' selected':''}>deepseek-reasoner</option>
            <option value="deepseek:deepseek-chat"${cfg.defaultModel==='deepseek:deepseek-chat'?' selected':''}>deepseek-chat</option>
          </optgroup>
          <optgroup label="Mistral">
            <option value="mistral:mistral-large-latest"${cfg.defaultModel==='mistral:mistral-large-latest'?' selected':''}>mistral-large-latest</option>
            <option value="mistral:codestral-latest"${cfg.defaultModel==='mistral:codestral-latest'?' selected':''}>codestral-latest</option>
          </optgroup>
          <optgroup label="Qwen">
            <option value="qwen:qwen3.8-max"${cfg.defaultModel==='qwen:qwen3.8-max'?' selected':''}>qwen3.8-max</option>
            <option value="qwen:qwen3.8-omni-flash"${cfg.defaultModel==='qwen:qwen3.8-omni-flash'?' selected':''}>qwen3.8-omni-flash</option>
            <option value="qwen:qwen-max"${cfg.defaultModel==='qwen:qwen-max'?' selected':''}>qwen-max</option>
            <option value="qwen:qwen2.5-coder-32b-instruct"${cfg.defaultModel==='qwen:qwen2.5-coder-32b-instruct'?' selected':''}>qwen2.5-coder-32b-instruct</option>
            <option value="qwen:qwq-plus"${cfg.defaultModel==='qwen:qwq-plus'?' selected':''}>qwq-plus</option>
          </optgroup>
          <optgroup label="Z.ai">
            <option value="zai:glm-5.3"${cfg.defaultModel==='zai:glm-5.3'?' selected':''}>glm-5.3</option>
            <option value="zai:glm-5.2"${cfg.defaultModel==='zai:glm-5.2'?' selected':''}>glm-5.2</option>
            <option value="zai:glm-5.1"${cfg.defaultModel==='zai:glm-5.1'?' selected':''}>glm-5.1</option>
            <option value="zai:glm-5.3-flashx"${cfg.defaultModel==='zai:glm-5.3-flashx'?' selected':''}>glm-5.3-flashx</option>
            <option value="zai:glm-4.6"${cfg.defaultModel==='zai:glm-4.6'?' selected':''}>glm-4.6</option>
          </optgroup>
          <optgroup label="Moonshot">
            <option value="moonshot:kimi-k3"${cfg.defaultModel==='moonshot:kimi-k3'?' selected':''}>kimi-k3</option>
            <option value="moonshot:kimi-k2"${cfg.defaultModel==='moonshot:kimi-k2'?' selected':''}>kimi-k2</option>
            <option value="moonshot:moonshot-v1-128k"${cfg.defaultModel==='moonshot:moonshot-v1-128k'?' selected':''}>moonshot-v1-128k</option>
            <option value="moonshot:moonshot-v1-32k"${cfg.defaultModel==='moonshot:moonshot-v1-32k'?' selected':''}>moonshot-v1-32k</option>
          </optgroup>
          <optgroup label="Groq">
            <option value="groq:llama-3.3-70b-versatile"${cfg.defaultModel==='groq:llama-3.3-70b-versatile'?' selected':''}>llama-3.3-70b-versatile</option>
            <option value="groq:qwen-2.5-coder-32b"${cfg.defaultModel==='groq:qwen-2.5-coder-32b'?' selected':''}>qwen-2.5-coder-32b</option>
          </optgroup>
          <optgroup label="Ollama">
            <option value="ollama:qwen2.5-coder:32b"${cfg.defaultModel==='ollama:qwen2.5-coder:32b'?' selected':''}>qwen2.5-coder:32b</option>
            <option value="ollama:qwq:32b"${cfg.defaultModel==='ollama:qwq:32b'?' selected':''}>qwq:32b</option>
            <option value="ollama:deepseek-r1:32b"${cfg.defaultModel==='ollama:deepseek-r1:32b'?' selected':''}>deepseek-r1:32b</option>
            <option value="ollama:llama3.3:70b"${cfg.defaultModel==='ollama:llama3.3:70b'?' selected':''}>llama3.3:70b</option>
          </optgroup>
        </select></div>
        <div class="form-group"><label>Default environment</label><select id="settingEnv">
          <option value="lab" ${cfg.environment === 'lab' ? 'selected' : ''}>Lab</option>
          <option value="development" ${cfg.environment === 'development' ? 'selected' : ''}>Development</option>
          <option value="staging" ${cfg.environment === 'staging' ? 'selected' : ''}>Staging</option>
          <option value="production" ${!cfg.environment || cfg.environment === 'production' ? 'selected' : ''}>Production</option>
        </select></div>
        <div class="form-group"><label>TypeSafe</label><select id="settingTypesafe">
          <option value="auto" ${!cfg.typesafe || cfg.typesafe === 'auto' ? 'selected' : ''}>Auto</option>
          <option value="on" ${cfg.typesafe === 'on' ? 'selected' : ''}>On</option>
          <option value="off" ${cfg.typesafe === 'off' ? 'selected' : ''}>Off</option>
        </select></div>
        <div class="config-card-actions"><button class="btn btn-accent" onclick="saveSettings()">Save</button></div>
      </div>
      <div class="config-card">
        <div class="config-card-title">Network</div>
        <div class="form-group"><label>Default transport</label><input type="text" id="settingTransport" value="${esc(cfg.transport || '')}" placeholder="direct / socks5://host:port" /></div>
        <div class="form-group"><label>OOB domain</label><input type="text" id="settingOob" value="${esc(cfg.oobDomain || '')}" placeholder="oob.yourdomain.com" /></div>
        <div class="form-group"><label>Intercept proxy</label><input type="text" id="settingIntercept" value="${esc(cfg.intercept || '')}" placeholder="burp / caido / http://host:port" /></div>
        <div class="config-card-actions"><button class="btn btn-accent" onclick="saveSettings()">Save</button></div>
      </div>
      <div class="config-card">
        <div class="config-card-title">Reactive Engine</div>
        <div class="form-group"><label>Default autonomy</label><select id="settingAutonomy">
          <option value="cautious" ${cfg.autonomy === 'cautious' ? 'selected' : ''}>Cautious</option>
          <option value="standard" ${!cfg.autonomy || cfg.autonomy === 'standard' ? 'selected' : ''}>Standard</option>
          <option value="aggressive" ${cfg.autonomy === 'aggressive' ? 'selected' : ''}>Aggressive</option>
          <option value="full" ${cfg.autonomy === 'full' ? 'selected' : ''}>Full</option>
        </select></div>
        <div class="form-group"><label>Default MCP profile</label><select id="settingMcpProfile">
          <option value="" ${!cfg.mcpProfile ? 'selected' : ''}>Auto</option>
          <option value="web" ${cfg.mcpProfile === 'web' ? 'selected' : ''}>Web</option>
          <option value="mobile-android" ${cfg.mcpProfile === 'mobile-android' ? 'selected' : ''}>Mobile Android</option>
          <option value="mobile-ios" ${cfg.mcpProfile === 'mobile-ios' ? 'selected' : ''}>Mobile iOS</option>
          <option value="binary" ${cfg.mcpProfile === 'binary' ? 'selected' : ''}>Binary Analysis</option>
          <option value="burp" ${cfg.mcpProfile === 'burp' ? 'selected' : ''}>Burp Suite</option>
        </select></div>
        <div class="form-group"><label>Reactive engine default</label><select id="settingReactive">
          <option value="off" ${!cfg.reactive || cfg.reactive === 'off' ? 'selected' : ''}>Off (phased pipeline)</option>
          <option value="on" ${cfg.reactive === 'on' ? 'selected' : ''}>On (event-driven)</option>
        </select></div>
        <div class="config-card-actions"><button class="btn btn-accent" onclick="saveSettings()">Save</button></div>
      </div>
      <div class="config-card">
        <div class="config-card-title">LLM Provider Keys</div>
        <div class="config-card-desc">API keys for the LLMs that run engagements. Kept in server memory only, never written to disk.</div>
        <div class="config-card-actions"><button class="btn btn-accent" id="btnOpenProviderKeys">Config</button></div>
      </div>
    </div>`;
    $('#btnOpenProviderKeys')?.addEventListener('click', () => openProviderKeysModal());
  } catch { body.innerHTML = '<div class="empty-state">Failed to load settings.</div>'; }
}

function deleteRepo(id) { api(`/api/config/repos/${id}`, { method: 'DELETE' }).then(() => loadRepos()).catch(e => toast(e.message, 'error')); }
function deleteDomain(id) { api(`/api/config/domains/${id}`, { method: 'DELETE' }).then(() => loadDomains()).catch(e => toast(e.message, 'error')); }
function deleteNetwork(id) { api(`/api/config/networks/${id}`, { method: 'DELETE' }).then(() => loadNetworks()).catch(e => toast(e.message, 'error')); }
function configureIntegration(id) {
  const fields = {
    github: [
      { id: 'integToken', label: 'Personal Access Token', type: 'password', placeholder: 'ghp_...' },
      { id: 'integOrg', label: 'Organization / Owner', placeholder: 'my-org' },
      { id: 'integWebhook', label: 'Webhook Secret (optional)', type: 'password', placeholder: 'whsec_...' },
    ],
    gitlab: [
      { id: 'integToken', label: 'Access Token', type: 'password', placeholder: 'glpat-...' },
      { id: 'integUrl', label: 'GitLab URL', placeholder: 'https://gitlab.com' },
      { id: 'integProject', label: 'Project ID or path', placeholder: 'group/project' },
    ],
    jira: [
      { id: 'integUrl', label: 'Jira URL', placeholder: 'https://myteam.atlassian.net' },
      { id: 'integEmail', label: 'Email', placeholder: 'user@example.com' },
      { id: 'integToken', label: 'API Token', type: 'password', placeholder: '' },
      { id: 'integProject', label: 'Project Key', placeholder: 'SEC' },
    ],
    slack: [
      { id: 'integWebhook', label: 'Webhook URL', placeholder: 'https://hooks.slack.com/services/...' },
      { id: 'integChannel', label: 'Channel (optional)', placeholder: '#security-alerts' },
    ],
    mcp: [
      { id: 'integPort', label: 'MCP Server Port', placeholder: '9100' },
      { id: 'integTransport', label: 'Transport', placeholder: 'stdio' },
    ],
    aws: [
      { id: 'integAccessKey', label: 'Access Key ID', placeholder: 'AKIA...' },
      { id: 'integSecretKey', label: 'Secret Access Key', type: 'password', placeholder: '' },
      { id: 'integRegion', label: 'Default Region', placeholder: 'us-east-1' },
      { id: 'integProfile', label: 'AWS Profile (optional)', placeholder: 'default' },
      { id: 'integRoleArn', label: 'Assume Role ARN (optional)', placeholder: 'arn:aws:iam::123456:role/SecurityAudit' },
    ],
    gcp: [
      { id: 'integServiceAccount', label: 'Service Account Key (JSON path)', placeholder: '/path/to/sa-key.json' },
      { id: 'integProject', label: 'Project ID', placeholder: 'my-project-123' },
      { id: 'integRegion', label: 'Default Region', placeholder: 'us-central1' },
    ],
    azure: [
      { id: 'integTenantId', label: 'Tenant ID', placeholder: '' },
      { id: 'integClientId', label: 'Client (App) ID', placeholder: '' },
      { id: 'integClientSecret', label: 'Client Secret', type: 'password', placeholder: '' },
      { id: 'integSubscriptionId', label: 'Subscription ID', placeholder: '' },
    ],
  };
  const defs = fields[id] || [];
  const title = { github: 'GitHub', gitlab: 'GitLab', jira: 'Jira', slack: 'Slack', mcp: 'MCP Server', aws: 'AWS', gcp: 'GCP', azure: 'Azure' }[id] || id;
  $('#integModalTitle').textContent = `Configure ${title}`;
  api('/api/config/integrations').then(integs => {
    const existing = (integs || []).find(i => i.id === id);
    const cfg = existing?.config || {};
    const v = existing?.validation;
    $('#integModalBody').innerHTML = defs.map(f => {
      const key = f.id.replace('integ', '').toLowerCase();
      const val = cfg[key] || '';
      return `<div class="field-group">
        <label class="field-label" for="${f.id}">${esc(f.label)}</label>
        <input id="${f.id}" type="${f.type || 'text'}" value="${esc(val)}" placeholder="${esc(f.placeholder || '')}" spellcheck="false" />
      </div>`;
    }).join('') + (v ? `<div class="integ-validation ${v.ok ? 'ok' : 'bad'}">${v.ok ? '✓' : '✗'} ${esc(v.message)}</div>` : '');
    $('#btnIntegSubmit').textContent = 'Save & Validate';
  }).catch(() => {
    $('#integModalBody').innerHTML = defs.map(f =>
      `<div class="field-group">
        <label class="field-label" for="${f.id}">${esc(f.label)}</label>
        <input id="${f.id}" type="${f.type || 'text'}" placeholder="${esc(f.placeholder || '')}" spellcheck="false" />
      </div>`
    ).join('');
  });
  $('#integrationModal').dataset.integId = id;
  $('#integrationModal').hidden = false;
}
// ---------------------------------------------------------------------------
// Vault page
// ---------------------------------------------------------------------------

function loadVault() {
  const header = $('#vaultAuthHeader');
  if (header) header.value = state.auth?.header || '';
  const credsPath = $('#vaultCredsPath');
  if (credsPath) credsPath.value = state.credsPath || '';
  const collPath = $('#vaultCollectionPath');
  if (collPath) collPath.value = state.collectionPath || '';
  renderVaultRoles();
}

function renderVaultRoles() {
  const list = $('#vaultRoleList');
  if (!list) return;
  if (!state.auth) state.auth = { header: '', roles: [] };
  list.innerHTML = state.auth.roles.map((r, i) => `
    <div class="role-row">
      <input type="text" placeholder="Role name" value="${esc(r.name)}" data-ri="${i}" data-rf="name" />
      <input type="text" placeholder="Auth header for this role" value="${esc(r.header)}" data-ri="${i}" data-rf="header" />
      <button class="icon-btn" data-rdel="${i}">✕</button>
    </div>
  `).join('');
  $$('input[data-ri]', list).forEach(inp => inp.addEventListener('change', () => {
    state.auth.roles[Number(inp.dataset.ri)][inp.dataset.rf] = inp.value;
  }));
  $$('[data-rdel]', list).forEach(btn => btn.addEventListener('click', () => {
    state.auth.roles.splice(Number(btn.dataset.rdel), 1);
    renderVaultRoles();
  }));
}

$('#btnVaultAddRole')?.addEventListener('click', () => {
  if (!state.auth) state.auth = { header: '', roles: [] };
  state.auth.roles.push({ name: '', header: '' });
  renderVaultRoles();
});

$('#btnVaultSave')?.addEventListener('click', async () => {
  state.auth.header = $('#vaultAuthHeader')?.value || '';
  state.credsPath = $('#vaultCredsPath')?.value || '';
  state.collectionPath = $('#vaultCollectionPath')?.value || '';
  try {
    await api('/api/config/vault', {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ auth: state.auth, credsPath: state.credsPath, collectionPath: state.collectionPath }),
    });
    toast('Vault saved', 'ok');
  } catch (e) { toast(`Failed: ${e.message}`, 'error'); }
});

// ---------------------------------------------------------------------------
// Guardrails page
// ---------------------------------------------------------------------------

function loadGuardrails() {
  api('/api/config/guardrails').then(cfg => {
    if (!cfg) cfg = {};
    $('#grCapToken').value = cfg.capToken || '';
    $('#grInScope').value = cfg.inScope || '';
    $('#grScopeHard').value = cfg.scopeHard || '';
    $('#grScopeExclude').value = cfg.scopeExclude || '';
    $('#grScopeObserve').value = cfg.scopeObserve || '';
    $('#grDestructive').checked = !!cfg.destructive;
    $('#grAccounts').checked = cfg.accounts !== false;
    $('#grMaxAccounts').value = cfg.maxAccounts ?? 3;
    $('#grRate').value = cfg.rate ?? 240;
    $('#grForbidden').value = cfg.forbidden || '';
    $('#grNotes').value = cfg.notes || '';
    $('#grEnv').value = cfg.environment || 'production';
    $('#grPolicy').value = cfg.policy || 'web';
    $('#grTransport').value = cfg.transport || '';
    $('#grOobDomain').value = cfg.oobDomain || '';
    $('#grOobHttp').value = cfg.oobHttp || '';
    $('#grOobDns').value = cfg.oobDns || '';
    $('#grSms').value = cfg.sms || '';
    renderGuardrailSummary(cfg);
  }).catch(() => {});
}

// The page is a compact summary; the editable form lives in a modal so the
// long list of controls does not push everything else off the screen.
function renderGuardrailSummary(cfg) {
  const set = (sel, text) => { const el = $(sel); if (el) el.textContent = text; };
  const scope = [cfg.scopeHard, cfg.inScope].filter(Boolean).join(', ').replace(/\s*\n\s*/g, ', ');
  set('#grSumScope', scope ? `Allow: ${scope}` : 'No extra scope — the target only.');
  const rate = cfg.rate ? `${cfg.rate} req/min` : 'unlimited rate';
  set('#grSumSafety',
    `${cfg.destructive ? 'State-changing methods allowed' : 'State-changing methods blocked'} · ` +
    `${cfg.accounts === false ? 'account creation off' : `max ${cfg.maxAccounts ?? 3} accounts`} · ${rate}`);
  set('#grSumEnv', `${cfg.environment || 'production'} · ${cfg.policy || 'web'} policy`);
  const egress = [cfg.transport, cfg.oobDomain && `OOB ${cfg.oobDomain}`].filter(Boolean).join(' · ');
  set('#grSumEgress', egress || 'Direct egress · no out-of-band domain');
}

function openGuardrails(section) {
  openModal('#guardrailsModal');
  if (!section) return;
  const el = $(`#guardrailsModal [data-gr-section="${section}"]`);
  if (el) setTimeout(() => el.scrollIntoView({ block: 'start', behavior: 'smooth' }), 30);
}

$('#btnGuardrailsSave')?.addEventListener('click', async () => {
  const data = {
    capToken: $('#grCapToken')?.value || '',
    inScope: $('#grInScope')?.value || '',
    scopeHard: $('#grScopeHard')?.value || '',
    scopeExclude: $('#grScopeExclude')?.value || '',
    scopeObserve: $('#grScopeObserve')?.value || '',
    destructive: $('#grDestructive')?.checked || false,
    accounts: $('#grAccounts')?.checked !== false,
    maxAccounts: Number($('#grMaxAccounts')?.value) || 3,
    rate: Number($('#grRate')?.value) || 240,
    forbidden: $('#grForbidden')?.value || '',
    notes: $('#grNotes')?.value || '',
    environment: $('#grEnv')?.value || 'production',
    policy: $('#grPolicy')?.value || 'web',
    transport: $('#grTransport')?.value || '',
    oobDomain: $('#grOobDomain')?.value || '',
    oobHttp: $('#grOobHttp')?.value || '',
    oobDns: $('#grOobDns')?.value || '',
    sms: $('#grSms')?.value || '',
    ...(state.grAuth || {}),
  };
  try {
    await api('/api/config/guardrails', { method: 'PUT', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(data) });
    closeModal('#guardrailsModal');
    renderGuardrailSummary(data);
    toast('Guardrails saved', 'ok');
  } catch (e) { toast(`Failed: ${e.message}`, 'error'); }
});

async function saveSettings() {
  const data = {
    defaultModel: (() => {
      const p = $('#settingProvider')?.value || '';
      const m = $('#settingModel')?.value || '';
      return p && m ? `${p}:${m}` : (m || '');
    })(),
    environment: $('#settingEnv')?.value || 'production',
    typesafe: $('#settingTypesafe')?.value || 'auto',
    transport: $('#settingTransport')?.value || '',
    oobDomain: $('#settingOob')?.value || '',
    intercept: $('#settingIntercept')?.value || '',
    autonomy: $('#settingAutonomy')?.value || 'standard',
    mcpProfile: $('#settingMcpProfile')?.value || '',
    reactive: $('#settingReactive')?.value || 'off',
    // The run launcher has taken these since budgets existed; only the wizard
    // could set them, one run at a time. These are the defaults it starts from.
    fallbackModels: ($('#settingFallback')?.value || '')
      .split('\n').map((s) => s.trim()).filter(Boolean),
    budget: $('#settingBudget')?.value || '',
    tokenLimit: Number($('#settingTokenLimit')?.value || 0) || 0,
    temperature: $('#settingTemp')?.value === '' ? '' : Number($('#settingTemp')?.value),
  };
  try { await api('/api/config/settings', { method: 'PUT', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(data) }); toast('Settings saved', 'ok'); }
  catch (e) { toast(`Failed: ${e.message}`, 'error'); }
}

async function openProviderKeysModal() {
  if (!state.providers?.length) {
    try { state.providers = await api('/api/providers'); } catch { state.providers = []; }
  }
  try { state.keys = await api('/api/keys'); } catch { state.keys = []; }
  let existing = $('#providerKeysModal');
  if (!existing) {
    document.body.insertAdjacentHTML('beforeend', `<div class="modal-overlay" id="providerKeysModal" hidden>
      <div class="modal" style="max-width:620px">
        <div class="modal-head">
          <div><div class="title">LLM Provider Keys</div><span class="modal-sub">API keys for engagements. Kept in server memory only.</span></div>
          <button class="icon-btn" onclick="$('#providerKeysModal').hidden=true">✕</button>
        </div>
        <div class="modal-body" id="providerKeysModalBody" style="max-height:60vh;overflow-y:auto"></div>
        <div class="modal-foot"><button class="btn btn-accent" onclick="$('#providerKeysModal').hidden=true">Done</button></div>
      </div></div>`);
    existing = $('#providerKeysModal');
    // Created lazily after the global modal-close wiring runs, so bind its
    // click-outside close here (the Escape path finds it by id at keydown).
    existing.addEventListener('click', (e) => { if (e.target === existing) closeModal('#providerKeysModal'); });
  }
  const body = $('#providerKeysModalBody');
  body.innerHTML = state.providers.map((p) => {
    const set = state.keys.find((k) => k.provider === p.key)?.set;
    return `
      <div class="provider-row" data-prow="${esc(p.key)}">
        <span class="dot ${set ? 'set' : ''}"></span>
        <span class="p-name">${esc(p.label)}</span>
        <span class="p-kind">${p.kind === 'cli' ? 'cli+api' : 'api only'}</span>
        <input type="password" data-sprovider="${esc(p.key)}" placeholder="${set ? '•••••••• (set)' : 'paste API key'}" />
        <button class="btn btn-sm" data-ssave="${esc(p.key)}">Save</button>
        <span class="key-verify" data-sverify="${esc(p.key)}"></span>
      </div>
    `;
  }).join('');
  const doSave = async (btn) => {
    const provider = btn.dataset.ssave;
    const input = body.querySelector(`input[data-sprovider="${provider}"]`);
    const vtag = body.querySelector(`[data-sverify="${provider}"]`);
    const p = state.providers.find(x => x.key === provider);
    const key = input.value.trim();
    if (!key) return;
    btn.disabled = true; btn.textContent = 'Saving…';
    if (vtag) { vtag.className = 'key-verify checking'; vtag.textContent = '· verifying…'; }
    try {
      const r = await api('/api/keys', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ provider, key }) });
      input.value = '';
      const v = r.verify || { ok: null, message: 'saved' };
      if (vtag) {
        vtag.className = `key-verify ${v.ok === true ? 'ok' : v.ok === false ? 'bad' : 'unknown'}`;
        vtag.textContent = v.ok === true ? '✓ valid' : v.ok === false ? '✗ ' + v.message : '• ' + v.message;
      }
      toast(v.ok === true ? `${p?.label || provider}: key valid` : v.ok === false ? `${p?.label || provider}: ${v.message}` : `${p?.label || provider}: ${v.message}`, v.ok === false ? 'error' : 'ok');
      state.keys = await api('/api/keys').catch(() => state.keys);
      const dot = btn.closest('.provider-row')?.querySelector('.dot');
      if (dot) dot.classList.add('set');
      input.placeholder = '•••••••• (set)';
    } catch (e) {
      if (vtag) { vtag.className = 'key-verify bad'; vtag.textContent = '✗ ' + e.message; }
    } finally { btn.disabled = false; btn.textContent = 'Save'; }
  };
  $$('[data-ssave]', body).forEach((btn) => btn.addEventListener('click', () => doSave(btn)));
  $$('input[data-sprovider]', body).forEach((inp) => inp.addEventListener('keydown', (e) => {
    if (e.key === 'Enter') body.querySelector(`[data-ssave="${inp.dataset.sprovider}"]`)?.click();
  }));
  existing.hidden = false;
}

// Add-item modals
function openModal(id) { $(id).hidden = false; }
function closeModal(id) { const el = $(id); if (el) el.hidden = true; }

$('#btnAddRepo')?.addEventListener('click', () => {
  $('#repoUrl').value = '';
  $('#repoName').value = '';
  $('#repoBranch').value = 'main';
  $('#repoDesc').value = '';
  openModal('#repoModal');
});
$('#btnAddDomain')?.addEventListener('click', async () => {
  $('#domainName').value = '';
  $('#domainDesc').value = '';
  if ($('#domainType')) $('#domainType').value = 'web';
  if ($('#domainScope')) $('#domainScope').value = 'in-scope';
  const sel = $('#domainProject');
  if (sel) {
    sel.innerHTML = '<option value="">— No project —</option>';
    try {
      const projects = await api('/api/projects').catch(() => []);
      projects.forEach(p => { const o = document.createElement('option'); o.value = p.id || p.name; o.textContent = p.name; sel.appendChild(o); });
    } catch {}
  }
  openModal('#domainModal');
});
$('#btnAddNetwork')?.addEventListener('click', () => {
  $('#networkCidr').value = '';
  $('#networkName').value = '';
  $('#networkDesc').value = '';
  $('#networkTransport').value = '';
  openModal('#networkModal');
});

$('#btnRepoSubmit')?.addEventListener('click', async () => {
  const url = $('#repoUrl')?.value?.trim();
  if (!url) { toast('Repository URL is required', 'error'); return; }
  try {
    await api('/api/config/repos', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({
      url,
      name: $('#repoName')?.value?.trim() || '',
      branch: $('#repoBranch')?.value?.trim() || 'main',
      description: $('#repoDesc')?.value?.trim() || '',
    })});
    closeModal('#repoModal');
    toast('Repository added', 'ok');
    loadRepos();
  } catch (e) { toast(e.message, 'error'); }
});

$('#btnDomainSubmit')?.addEventListener('click', async () => {
  const domain = $('#domainName')?.value?.trim();
  if (!domain) { toast('Domain is required', 'error'); return; }
  try {
    await api('/api/config/domains', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({
      domain,
      type: $('#domainType')?.value || 'web',
      description: $('#domainDesc')?.value?.trim() || '',
      scope: $('#domainScope')?.value || 'in-scope',
      project: $('#domainProject')?.value || '',
    })});
    closeModal('#domainModal');
    toast('Domain added', 'ok');
    loadDomains();
  } catch (e) { toast(e.message, 'error'); }
});

$('#btnNetworkSubmit')?.addEventListener('click', async () => {
  const cidr = $('#networkCidr')?.value?.trim();
  if (!cidr) { toast('CIDR or host is required', 'error'); return; }
  try {
    await api('/api/config/networks', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({
      cidr,
      name: $('#networkName')?.value?.trim() || '',
      description: $('#networkDesc')?.value?.trim() || '',
      transport: $('#networkTransport')?.value?.trim() || '',
    })});
    closeModal('#networkModal');
    toast('Network added', 'ok');
    loadNetworks();
  } catch (e) { toast(e.message, 'error'); }
});

$('#btnIntegSubmit')?.addEventListener('click', async () => {
  const id = $('#integrationModal').dataset.integId;
  if (!id) return;
  const btn = $('#btnIntegSubmit');
  const inputs = $('#integModalBody').querySelectorAll('input');
  const config = {};
  inputs.forEach(inp => { config[inp.id.replace('integ', '').toLowerCase()] = inp.value.trim(); });
  btn.disabled = true; btn.textContent = 'Validating…';
  let statusEl = $('#integModalBody').querySelector('.integ-validation');
  if (!statusEl) {
    $('#integModalBody').insertAdjacentHTML('beforeend', '<div class="integ-validation"></div>');
    statusEl = $('#integModalBody').querySelector('.integ-validation');
  }
  statusEl.className = 'integ-validation checking';
  statusEl.textContent = 'Verifying credentials…';
  try {
    const result = await api(`/api/config/integrations/${id}`, { method: 'PUT', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ enabled: true, config }) });
    const v = result.validation || { ok: true, message: 'saved' };
    statusEl.className = `integ-validation ${v.ok ? 'ok' : 'bad'}`;
    statusEl.textContent = v.ok ? `✓ ${v.message}` : `✗ ${v.message}`;
    if (v.ok) {
      toast(`${id}: ${v.message}`, 'ok');
      setTimeout(() => { closeModal('#integrationModal'); }, 1200);
    } else {
      toast(`${id}: ${v.message}`, 'error');
    }
    loadIntegrations();
  } catch (e) {
    statusEl.className = 'integ-validation bad';
    statusEl.textContent = `✗ ${e.message}`;
    toast(e.message, 'error');
  } finally { btn.disabled = false; btn.textContent = 'Save & Validate'; }
});

// Report panel links that jump to an in-app tab instead of a report anchor
// that does not exist. Delegated because the nav is re-rendered per run.
document.addEventListener('click', (e) => {
  const a = e.target.closest?.('[data-report-tab]');
  if (!a) return;
  e.preventDefault();
  const tab = a.dataset.reportTab;
  const btn = document.querySelector(`.run-tab[data-tab="${tab}"]`);
  btn?.click();
});

const CLOSE_ON_OUTSIDE = ['#repoModal', '#domainModal', '#networkModal', '#projectModal', '#projectRunsModal', '#guardrailsModal', '#integrationModal', '#providerKeysModal'];
CLOSE_ON_OUTSIDE.forEach(sel => {
  $(sel)?.addEventListener('click', (e) => { if (e.target === $(sel)) closeModal(sel); });
});
document.addEventListener('keydown', (e) => {
  if (e.key === 'Escape') {
    CLOSE_ON_OUTSIDE.forEach(sel => {
      if (!$(sel)?.hidden) closeModal(sel);
    });
  }
});

// ── Adaptive Intelligence tab handlers ──
function setStat(id, val) {
  const el = $('#' + id);
  if (!el) return;
  el.textContent = val;
  el.classList.toggle('zero', val === 0 || val === '0' || val === '0%');
  const section = el.closest('.adaptive-section');
  if (section) section.classList.add('has-data');
}

function updateAdaptiveTab(data) {
  const dot = $('#adaptiveTabDot');
  if (dot) dot.style.background = 'var(--accent)';
  show($('#adaptiveEmpty'), false);
  if (data.stack) {
    const el = $('#adaptiveStack');
    if (el) {
      el.innerHTML = `<code>${esc(data.stack.server || '?')}</code> / <code>${esc(data.stack.framework || '?')}</code> / <code>${esc(data.stack.language || '?')}</code> / DB: <code>${esc(data.stack.database || '?')}</code>`;
      el.closest('.adaptive-section')?.classList.add('has-data');
    }
  }
  if (data.waf) {
    const el = $('#adaptiveWaf');
    if (el) {
      el.innerHTML = `Vendor: <code>${esc(data.waf.vendor || 'unknown')}</code> | Block status: <code>${esc(data.waf.block_status || '?')}</code>${data.waf.blocked_keywords?.length ? ` | Blocked: ${data.waf.blocked_keywords.map(k => `<code>${esc(k)}</code>`).join(', ')}` : ''}${data.waf.allowed_encodings?.length ? ` | Bypass: ${data.waf.allowed_encodings.map(e => `<code>${esc(e)}</code>`).join(', ')}` : ''}`;
      el.closest('.adaptive-section')?.classList.add('has-data');
    }
  }
  if (data.payloads !== undefined) setStat('adaptPayloads', data.payloads);
  if (data.triggered !== undefined) setStat('adaptTriggered', data.triggered);
  if (data.blocked !== undefined) setStat('adaptBlocked', data.blocked);
}

function updateGraphTab(data) {
  show($('#adaptiveEmpty'), false);
  if (data.assets !== undefined) setStat('graphAssets', data.assets);
  if (data.explored !== undefined) setStat('graphExplored', data.explored);
  if (data.findings !== undefined) setStat('graphFindings', data.findings);
  if (data.coverage !== undefined) setStat('graphCoverage', `${Math.round(data.coverage * 100)}%`);
  if (data.hints !== undefined) setStat('graphHints', data.hints);
}

function updatePlannerTab(data) {
  show($('#adaptiveEmpty'), false);
  if (data.queued !== undefined) setStat('planQueued', data.queued);
  if (data.running !== undefined) setStat('planRunning', data.running);
  if (data.done !== undefined) setStat('planDone', data.done);
  if (data.failed !== undefined) setStat('planFailed', data.failed);
}

function updateNoiseTab(data) {
  show($('#adaptiveEmpty'), false);
  if (data.requests !== undefined) setStat('noiseRequests', data.requests);
  if (data.cached !== undefined) setStat('noiseCached', data.cached);
  if (data.throttled !== undefined) setStat('noiseThrottled', data.throttled);
  if (data.blocked !== undefined) setStat('noiseBlocked', data.blocked);
}


// ===========================================================================
// v5 interface layer — menus, report modal, run presets, onboarding,
// quick start and the command palette. Everything here drives the same
// handlers the console already had; nothing reimplements harness logic.
// ===========================================================================

// ---- "⋯" action menus ------------------------------------------------------
function closeMenus(except) {
  $$('.menu-pop').forEach((m) => { if (m !== except) m.hidden = true; });
  $$('[data-menu]').forEach((b) => { if (!except || b.nextElementSibling !== except) b.setAttribute('aria-expanded', 'false'); });
}
document.addEventListener('click', (e) => {
  const trigger = e.target.closest('[data-menu]');
  if (trigger) {
    const pop = trigger.nextElementSibling;
    const open = pop.hidden;
    closeMenus(pop);
    pop.hidden = !open;
    trigger.setAttribute('aria-expanded', String(open));
    e.stopPropagation();
    return;
  }
  if (e.target.closest('.menu-item')) { closeMenus(); return; }
  if (!e.target.closest('.menu-pop')) closeMenus();
});

// ---- generic "go to page" links -------------------------------------------
document.addEventListener('click', (e) => {
  const link = e.target.closest('[data-goto]');
  if (!link) return;
  e.preventDefault();
  $$('.modal-overlay').forEach((m) => { if (!m.hidden && m.contains(link)) m.hidden = true; });
  switchView(link.dataset.goto);
});

// ---- report modal ----------------------------------------------------------
function updateReportModal() {
  const assets = state.detailAssets || [];
  const has = assets.includes('report.html') || assets.includes('report.pdf') || assets.includes('report.md');
  const n = state.detailFindingCount || 0;
  const sub = $('#reportModalSub');
  if (sub) sub.textContent = `${n} finding${n === 1 ? '' : 's'} · ${$('#detailTarget')?.textContent || ''}`;
  const st = $('#reportStatus');
  if (st) {
    st.className = `report-status ${has ? 'ok' : 'empty'}`;
    st.innerHTML = has
      ? '<span class="rs-dot"></span><span><b>Report ready.</b> Open it or download a format below.</span>'
      : '<span class="rs-dot"></span><span><b>No report yet.</b> Generate one from this run’s evidence.</span>';
  }
  const gen = $('#btnBuildReport');
  if (gen && !gen.disabled) gen.lastChild.textContent = has ? ' Regenerate' : ' Generate report';
}
$('#btnOpenReportModal')?.addEventListener('click', () => { updateReportModal(); openModal('#reportModal'); });
$('#btnReportCsv')?.addEventListener('click', () => exportCsv());
$('#reportModal')?.addEventListener('click', (e) => { if (e.target.id === 'reportModal') closeModal('#reportModal'); });

// ---- run depth presets -----------------------------------------------------
const RUN_PRESETS = {
  quick: { quick: true, votes: 1, chain: 1, recon: '1', budget: 'eco' },
  standard: { quick: false, votes: 3, chain: 2, recon: '3', budget: 'unlimited' },
  deep: { quick: false, votes: 3, chain: 3, recon: '4', budget: 'aggressive' },
};
function applyPreset(name) {
  const p = RUN_PRESETS[name];
  if (!p) return;
  $('#fieldQuick').checked = p.quick;
  $('#fieldVotes').value = p.votes;
  $('#fieldChain').value = p.chain;
  $('#fieldRecon').value = p.recon;
  $('#fieldBudget').value = p.budget;
  $$('.preset-tile').forEach((t) => t.classList.toggle('selected', t.dataset.preset === name));
  renderReview();
}
$$('.preset-tile').forEach((t) => t.addEventListener('click', () => applyPreset(t.dataset.preset)));
// Touching a knob by hand means "custom" — no preset tile should claim it.
['#fieldQuick', '#fieldVotes', '#fieldChain', '#fieldRecon', '#fieldBudget'].forEach((sel) =>
  $(sel)?.addEventListener('change', () => $$('.preset-tile').forEach((t) => t.classList.remove('selected'))));
$('[data-panel="3"]')?.addEventListener('change', () => renderReview());

// C2 sub-options only matter once C2 is on.
function syncC2Opts() { show($('#c2Opts'), !!$('#fieldC2')?.checked); }
$('#fieldC2')?.addEventListener('change', syncC2Opts);
syncC2Opts();

// ---- scope step: auth summary + rules shortcut ------------------------------
function updateScopeAuthSummary() {
  const el = $('#scopeAuthSummary');
  if (!el) return;
  const roles = state.auth.roles.filter((r) => r.name || r.header).length;
  el.textContent = state.credsPath ? `Using ${state.credsPath}`
    : state.auth.header ? `Auth header set${roles ? ` · ${roles} role(s)` : ''}`
    : roles ? `${roles} role(s)` : 'Not set — agents test as an anonymous user.';
}
$('[data-open-authz]')?.addEventListener('click', () => openAuthModal('authz'));
$('#btnCloseAuth')?.addEventListener('click', updateScopeAuthSummary);

// ---- new pentest entry points ----------------------------------------------
function newPentest(mode, target) {
  leaveLiveJob();
  clearInterval(state.detailPoll);
  switchView('wizard');
  if (mode) selectMode(mode);
  if (target !== undefined) {
    $('#fieldTarget').value = target;
    $('#fieldName').value = target.replace(/^https?:[/][/]/, '').replace(/[/]$/, '');
  }
  goToStep(0);
  updateWizardSummary();
  if (window.matchMedia(NARROW).matches) setSidebar(false);
}
$('#btnMobileNew')?.addEventListener('click', () => newPentest());

// ---- quick start: guess the test type from what was pasted -----------------
function detectMode(v) {
  const t = v.trim();
  if (!t) return null;
  if (/^https?:[/][/](www[.])?(github|gitlab)[.]com[/][^/]+[/][^/]+/i.test(t)) return 'whitebox';
  if (/^https?:[/][/]/i.test(t)) return /[/](chat|llm|mcp|v1[/]chat|completions)([/?]|$)/i.test(t) ? 'aitest' : 'run';
  if (/^\d{1,3}(\.\d{1,3}){3}[/]\d{1,2}$/.test(t)) return 'network';
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(t)) return 'host';
  if (/^[/~.]/.test(t)) return 'whitebox';
  if (/^[\w.-]+[/][\w.-]+$/.test(t) && !t.includes('.')) return 'whitebox';
  if (/[.](local|corp|lan|internal|ad)$/i.test(t) || /^dc\d*[.]/i.test(t)) return 'ad';
  if (/^[\w-]+([.][\w-]+)+$/.test(t)) return 'run';
  return 'run';
}
$('#quickTarget')?.addEventListener('input', (e) => {
  const m = detectMode(e.target.value);
  const tag = $('#quickDetect');
  if (!tag) return;
  tag.textContent = m ? MODE_LABELS[m].label : '';
  show(tag, !!m);
});
$('#quickStart')?.addEventListener('submit', (e) => {
  e.preventDefault();
  let v = $('#quickTarget').value.trim();
  if (!v) { $('#quickTarget').focus(); return; }
  const m = detectMode(v);
  if (m === 'run' && !/^https?:[/][/]/i.test(v)) v = `https://${v}`;
  newPentest(m, v);
});

// ---- onboarding checklist --------------------------------------------------
const ONBOARD_KEY = 'ns-onboarding-hidden';
async function renderOnboarding(force) {
  const root = $('#onboarding');
  if (!root) return;
  let hidden = false;
  try { hidden = localStorage.getItem(ONBOARD_KEY) === '1'; } catch { /* storage off */ }
  if (hidden && !force) { root.hidden = true; return; }
  const safe = (p) => p.catch(() => null);
  const [keys, domains, nets, repos, gr, runs] = await Promise.all([
    safe(api('/api/keys')), safe(api('/api/config/domains')), safe(api('/api/config/networks')),
    safe(api('/api/config/repos')), safe(api('/api/config/guardrails')), safe(api('/api/runs')),
  ]);
  const n = (x) => (Array.isArray(x) ? x.length : 0);
  const steps = [
    { id: 'keys', done: (keys || []).some((k) => k.set), t: 'Add your AI key', d: 'Paste one API key. We detect the provider.', cta: 'Add key' },
    { id: 'asset', done: n(domains) + n(nets) + n(repos) > 0, t: 'Add an asset', d: 'A domain, network or repository you may test.', cta: 'Add asset' },
    { id: 'scope', done: !!(gr && (gr.scopeHard || gr.inScope || gr.capToken)), t: 'Set scope', d: 'Allowed hosts and safety limits.', cta: 'Set scope' },
    { id: 'run', done: n(runs) > 0, t: 'Run your first test', d: 'Paste a target above and press Start.', cta: 'Start' },
  ];
  const done = steps.filter((s) => s.done).length;
  if (done === steps.length && !force) { root.hidden = true; return; }
  const check = '<svg class="ico" viewBox="0 0 24 24" aria-hidden="true"><path d="m5 12.5 4.5 4.5L19 7.5"/></svg>';
  root.innerHTML = `
    <div class="ob-head">
      <div><div class="ob-title">Get set up</div><div class="ob-sub">${done} of ${steps.length} done</div></div>
      <div class="ob-bar"><span style="width:${(done / steps.length) * 100}%"></span></div>
      <button class="icon-btn" data-ob-hide aria-label="Hide setup"><svg class="ico" viewBox="0 0 24 24" aria-hidden="true"><path d="M6 6l12 12M18 6 6 18"/></svg></button>
    </div>
    <div class="ob-steps">${steps.map((s, i) => `
      <div class="ob-step ${s.done ? 'done' : ''}">
        <span class="ob-n">${s.done ? check : i + 1}</span>
        <div class="ob-body"><b>${esc(s.t)}</b><span>${esc(s.d)}</span></div>
        ${s.done ? '' : `<button class="btn btn-sm" data-ob="${s.id}">${esc(s.cta)}</button>`}
      </div>`).join('')}
    </div>`;
  root.hidden = false;
  root.querySelector('[data-ob-hide]').addEventListener('click', () => {
    try { localStorage.setItem(ONBOARD_KEY, '1'); } catch { /* storage off */ }
    root.hidden = true;
  });
  $$('[data-ob]', root).forEach((b) => b.addEventListener('click', () => {
    const id = b.dataset.ob;
    if (id === 'keys') openProviderKeysModal().finally(() => setTimeout(() => renderOnboarding(), 400));
    if (id === 'asset') { switchView('domains'); $('#btnAddDomain')?.click(); }
    if (id === 'scope') { switchView('guardrails'); openGuardrails('scope'); }
    if (id === 'run') $('#quickTarget')?.focus();
  }));
}
$('#btnSetupGuide')?.addEventListener('click', () => {
  switchView('settings');
});
// Home renders onboarding alongside the recent list.
const _renderHome = renderHome;
// eslint-disable-next-line no-func-assign
renderHome = async function () { renderOnboarding(); return _renderHome(); };
renderOnboarding();

// ---- command palette (⌘K) --------------------------------------------------
const CMDK_PAGES = [
  ['home', 'Home'], ['dash', 'Dashboard'], ['pentests', 'Pentests'], ['issues', 'Findings'], ['prreviews', 'PR reviews'],
  ['projects', 'Projects'], ['domains', 'Assets — domains'], ['networks', 'Assets — networks'], ['repos', 'Assets — repositories'],
  ['guardrails', 'Scope and safety'], ['vault', 'Credentials'], ['integrations', 'Integrations'], ['settings', 'Settings'],
  ['toolbox', 'Toolbox'], ['c2', 'C2 and shells'], ['phish', 'Phishing'],
];
let cmdkSel = 0;
function cmdkItems(q) {
  q = q.trim().toLowerCase();
  const m = (s) => !q || s.toLowerCase().includes(q);
  const actions = [
    { g: 'Actions', t: 'New pentest', k: 'N', run: () => newPentest() },
    { g: 'Actions', t: 'Open terminal', run: () => termOpen() },
    { g: 'Actions', t: 'AI key', run: () => openProviderKeysModal() },
    { g: 'Actions', t: 'Toggle theme', run: () => $('#btnThemeToggle').click() },
  ].filter((a) => m(a.t));
  const pages = CMDK_PAGES.filter(([, t]) => m(t)).map(([v, t]) => ({ g: 'Go to', t, run: () => switchView(v) }));
  const runs = (state.runs || []).filter((r) => q && m(`${r.name || ''} ${r.target || ''} ${r.id}`)).slice(0, 8)
    .map((r) => ({ g: 'Runs', t: r.name || r.target || r.id, sub: r.target, run: () => openRun(r) }));
  return [...actions, ...pages, ...runs];
}
function renderCmdk() {
  const items = cmdkItems($('#cmdkInput').value);
  cmdkSel = Math.min(cmdkSel, Math.max(0, items.length - 1));
  let last = '';
  $('#cmdkList').innerHTML = items.length ? items.map((it, i) => {
    const head = it.g !== last ? `<div class="cmdk-group">${esc(it.g)}</div>` : '';
    last = it.g;
    return `${head}<button class="cmdk-item${i === cmdkSel ? ' sel' : ''}" data-i="${i}" role="option"><span>${esc(it.t)}</span>${it.sub ? `<span class="cmdk-sub">${esc(it.sub)}</span>` : ''}${it.k ? `<kbd>${it.k}</kbd>` : ''}</button>`;
  }).join('') : '<div class="cmdk-empty">No matches</div>';
  $$('.cmdk-item').forEach((b) => b.addEventListener('click', () => { closeCmdk(); items[Number(b.dataset.i)].run(); }));
  $('#cmdkList').__items = items;
}
function openCmdk() {
  const ov = $('#cmdk');
  if (!ov) return;
  ov.hidden = false;
  $('#cmdkInput').value = '';
  cmdkSel = 0;
  renderCmdk();
  setTimeout(() => $('#cmdkInput').focus(), 0);
}
function closeCmdk() { const ov = $('#cmdk'); if (ov) ov.hidden = true; }
$('#cmdkInput')?.addEventListener('input', () => { cmdkSel = 0; renderCmdk(); });
$('#cmdkInput')?.addEventListener('keydown', (e) => {
  const items = $('#cmdkList').__items || [];
  if (e.key === 'ArrowDown') { e.preventDefault(); cmdkSel = Math.min(items.length - 1, cmdkSel + 1); renderCmdk(); }
  else if (e.key === 'ArrowUp') { e.preventDefault(); cmdkSel = Math.max(0, cmdkSel - 1); renderCmdk(); }
  else if (e.key === 'Enter') { e.preventDefault(); const it = items[cmdkSel]; if (it) { closeCmdk(); it.run(); } }
  else if (e.key === 'Escape') closeCmdk();
});
$('#cmdk')?.addEventListener('click', (e) => { if (e.target.id === 'cmdk') closeCmdk(); });

// ---- global keys: N = new pentest, Esc closes the top overlay ---------------
document.addEventListener('keydown', (e) => {
  const typing = /^(INPUT|TEXTAREA|SELECT)$/.test(document.activeElement?.tagName || '') || document.activeElement?.isContentEditable;
  if (e.key === 'Escape') {
    closeMenus();
    const open = $$('.modal-overlay').filter((m) => !m.hidden);
    if (open.length) open[open.length - 1].hidden = true;
    return;
  }
  if (typing || e.metaKey || e.ctrlKey || e.altKey) return;
  if (e.key === 'n' || e.key === 'N') { e.preventDefault(); newPentest(); }
});

// Keep the theme toggle's choice and the OS in sync until the user picks one.
try {
  window.matchMedia('(prefers-color-scheme: light)').addEventListener('change', (m) => {
    if (localStorage.getItem('ns-theme')) return;
    state.theme = m.matches ? 'light' : 'dark';
    applyTheme();
  });
} catch { /* older engines */ }


// ===========================================================================
// v5 backend integration — features the server exposes that had no UI:
// key auto-detection + removal, catalog-driven settings, Neo4j lifecycle,
// bulk run deletion, and per-run OWASP / MITRE / kill-chain mapping.
// ===========================================================================

// ---- model keys: paste any key, we find the provider ------------------------
// eslint-disable-next-line no-func-assign
openProviderKeysModal = async function openProviderKeysModalV5() {
  if (!state.providers?.length) {
    try { state.providers = await api('/api/providers'); } catch { state.providers = []; }
  }
  try { state.keys = await api('/api/keys'); } catch { state.keys = []; }
  let modal = $('#providerKeysModal');
  if (!modal) {
    document.body.insertAdjacentHTML('beforeend', `<div class="modal-overlay" id="providerKeysModal" hidden>
      <div class="modal">
        <div class="modal-head">
          <div class="title">Model keys<span class="modal-sub">Keys for the AI models that run your tests</span></div>
          <button class="icon-btn" data-close aria-label="Close"><svg class="ico" viewBox="0 0 24 24" aria-hidden="true"><path d="M6 6l12 12M18 6 6 18"/></svg></button>
        </div>
        <div class="modal-body">
          <div class="detect-box">
            <label class="field-label" for="detectKeyInput">Paste any API key</label>
            <div class="detect-row">
              <input id="detectKeyInput" type="password" spellcheck="false" autocomplete="off" placeholder="sk-ant-…  ·  sk-proj-…  ·  AIza…" />
              <button class="btn btn-primary" id="btnDetectKey">Detect &amp; save</button>
            </div>
            <div class="field-help" id="detectKeyStatus">We identify the provider and the models it can use.</div>
          </div>
          <div class="form-section-title" style="margin-top:22px">Providers</div>
          <div class="key-list" id="providerKeysModalBody"></div>
        </div>
        <div class="modal-foot"><button class="btn btn-primary" data-close>Done</button></div>
      </div></div>`);
    modal = $('#providerKeysModal');
    modal.addEventListener('click', (e) => { if (e.target === modal || e.target.closest('[data-close]')) modal.hidden = true; });
    $('#btnDetectKey').addEventListener('click', detectAndSaveKey);
    $('#detectKeyInput').addEventListener('keydown', (e) => { if (e.key === 'Enter') detectAndSaveKey(); });
  }
  renderKeyList();
  modal.hidden = false;
  setTimeout(() => $('#detectKeyInput')?.focus(), 30);
};

function renderKeyList() {
  const body = $('#providerKeysModalBody');
  if (!body) return;
  const isSet = (p) => !!state.keys.find((k) => k.provider === p.key)?.set;
  const sorted = [...state.providers].sort((a, b) => Number(isSet(b)) - Number(isSet(a)));
  body.innerHTML = sorted.map((p) => {
    const set = isSet(p);
    return `<div class="key-row ${set ? 'set' : ''}" data-prow="${esc(p.key)}">
      <span class="key-dot"></span>
      <div class="key-name"><b>${esc(p.label)}</b><span>${set ? 'Connected' : (p.kind === 'cli' ? 'API key or CLI login' : 'API key')}</span></div>
      <input type="password" data-sprovider="${esc(p.key)}" spellcheck="false" placeholder="${set ? 'Replace key' : 'Paste key'}" />
      <button class="btn btn-sm" data-ssave="${esc(p.key)}">Save</button>
      ${set ? `<button class="btn btn-ghost btn-sm" data-sdel="${esc(p.key)}" title="Remove key">Remove</button>` : ''}
      <span class="key-verify" data-sverify="${esc(p.key)}"></span>
    </div>`;
  }).join('');
  $$('[data-ssave]', body).forEach((btn) => btn.addEventListener('click', () => saveProviderKey(btn.dataset.ssave, body.querySelector(`input[data-sprovider="${btn.dataset.ssave}"]`).value.trim())));
  $$('input[data-sprovider]', body).forEach((inp) => inp.addEventListener('keydown', (e) => { if (e.key === 'Enter') saveProviderKey(inp.dataset.sprovider, inp.value.trim()); }));
  $$('[data-sdel]', body).forEach((btn) => btn.addEventListener('click', async () => {
    const p = btn.dataset.sdel;
    try {
      await api(`/api/keys/${encodeURIComponent(p)}`, { method: 'DELETE' });
      state.keys = await api('/api/keys').catch(() => state.keys);
      toast('Key removed', 'ok');
      renderKeyList();
    } catch (e) { toast(e.message, 'error'); }
  }));
}

async function saveProviderKey(provider, key) {
  if (!key) return null;
  const vtag = $(`#providerKeysModalBody [data-sverify="${provider}"]`);
  if (vtag) { vtag.className = 'key-verify checking'; vtag.textContent = 'Checking…'; }
  try {
    const r = await api('/api/keys', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ provider, key }) });
    const v = r.verify || { ok: null, message: 'saved' };
    const label = state.providers.find((x) => x.key === provider)?.label || provider;
    toast(v.ok === false ? `${label}: ${v.message}` : `${label} connected`, v.ok === false ? 'error' : 'ok');
    state.keys = await api('/api/keys').catch(() => state.keys);
    renderKeyList();
    if (typeof renderOnboarding === 'function') renderOnboarding();
    return v;
  } catch (e) {
    if (vtag) { vtag.className = 'key-verify bad'; vtag.textContent = e.message; }
    return null;
  }
}

async function detectAndSaveKey() {
  const input = $('#detectKeyInput');
  const status = $('#detectKeyStatus');
  const btn = $('#btnDetectKey');
  const key = input.value.trim();
  if (!key) { input.focus(); return; }
  btn.disabled = true; btn.textContent = 'Detecting…';
  status.className = 'field-help';
  status.textContent = 'Checking which provider accepts this key…';
  try {
    const r = await api('/api/keys/detect', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ key }) });
    const hit = (r.detected || [])[0];
    if (!hit) {
      status.className = 'field-help field-bad';
      status.textContent = r.note || 'No provider accepted this key. Pick the provider below and paste it there.';
      return;
    }
    await saveProviderKey(hit.provider, key);
    input.value = '';
    status.className = 'field-help field-ok';
    status.textContent = `${hit.label} · ${hit.models.length} model(s) available${hit.recommended ? ` · recommended: ${hit.recommended}` : ''}`;
    // Point the launch step at what this key can actually run.
    const provSel = $('#fieldProvider');
    if (provSel && [...provSel.options].some((o) => o.value === hit.provider)) {
      provSel.value = hit.provider;
      provSel.dispatchEvent(new Event('change'));
      const modelSel = $('#fieldModelSelect');
      if (hit.recommended && modelSel && [...modelSel.options].some((o) => o.value === hit.recommended)) modelSel.value = hit.recommended;
    }
  } catch (e) {
    status.className = 'field-help field-bad';
    status.textContent = e.message;
  } finally {
    btn.disabled = false; btn.innerHTML = 'Detect &amp; save';
  }
}

// ---- shared SVG icon maps (module scope) ------------------------------------
const pvSvg = {
  anthropic: `<svg viewBox="0 0 46 32" fill="currentColor"><path d="M26.4 0L46 32H34.9L26.4 18.5 17.9 32H0l13.2-20.8L6.8 0h11.1l6.5 10.5L30.9 0h-4.5zm-6.5 0H8.7l6.4 10.5L26.4 0h-6.5z"/></svg>`,
  openai: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="3"/><path d="M12 2v4m0 12v4M4.93 4.93l2.83 2.83m8.48 8.48l2.83 2.83M2 12h4m12 0h4M4.93 19.07l2.83-2.83m8.48-8.48l2.83-2.83"/></svg>`,
  google: `<svg viewBox="0 0 24 24" fill="none"><path d="M22.56 12.25c0-.78-.07-1.53-.2-2.25H12v4.26h5.92a5.06 5.06 0 0 1-2.2 3.32v2.77h3.57c2.08-1.92 3.28-4.74 3.28-8.1z" fill="#4285F4"/><path d="M12 23c2.97 0 5.46-.98 7.28-2.66l-3.57-2.77c-.98.66-2.23 1.06-3.71 1.06-2.86 0-5.29-1.93-6.16-4.53H2.18v2.84C3.99 20.53 7.7 23 12 23z" fill="#34A853"/><path d="M5.84 14.09c-.22-.66-.35-1.36-.35-2.09s.13-1.43.35-2.09V7.07H2.18A10.96 10.96 0 0 0 1 12c0 1.77.42 3.45 1.18 4.93l3.66-2.84z" fill="#FBBC05"/><path d="M12 5.38c1.62 0 3.06.56 4.21 1.64l3.15-3.15C17.45 2.09 14.97 1 12 1 7.7 1 3.99 3.47 2.18 7.07l3.66 2.84c.87-2.6 3.3-4.53 6.16-4.53z" fill="#EA4335"/></svg>`,
  opencode: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><polyline points="16 18 22 12 16 6"/><polyline points="8 6 2 12 8 18"/></svg>`,
  copilot: `<svg viewBox="0 0 24 24" fill="currentColor"><path d="M12 2a10 10 0 1 0 0 20 10 10 0 0 0 0-20zm0 2a8 8 0 1 1 0 16A8 8 0 0 1 12 4zm-1.5 4a1.5 1.5 0 1 0 0 3 1.5 1.5 0 0 0 0-3zm3 0a1.5 1.5 0 1 0 0 3 1.5 1.5 0 0 0 0-3zM8 13s1.5 3 4 3 4-3 4-3"/></svg>`,
  grok: `<svg viewBox="0 0 24 24" fill="currentColor"><path d="M18.244 2.25h3.308l-7.227 8.26 8.502 11.24H16.17l-5.214-6.817L4.99 21.75H1.68l7.73-8.835L1.254 2.25H8.08l4.713 6.231zm-1.161 17.52h1.833L7.084 4.126H5.117z"/></svg>`,
  deepseek: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="11" cy="11" r="8"/><path d="m21 21-4.35-4.35"/></svg>`,
  ollama: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><path d="M12 3c-2.5 0-4.5 1.6-5.2 3.8A4.5 4.5 0 0 0 3 11.3c0 2 1.3 3.7 3.2 4.3.4 2.3 2.4 4.1 4.8 4.1s4.4-1.8 4.8-4.1A4.5 4.5 0 0 0 19 11.3c0-2-1.3-3.7-3.2-4.3A5.3 5.3 0 0 0 12 3z"/><circle cx="10" cy="11" r="1" fill="currentColor"/><circle cx="14" cy="11" r="1" fill="currentColor"/></svg>`,
};
const mcpSvg = {
  Playwright: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="3" y="3" width="18" height="18" rx="2"/><path d="M9 9l3 3-3 3"/><line x1="14" y1="15" x2="18" y2="15"/></svg>`,
  GitHub: `<svg viewBox="0 0 24 24" fill="currentColor"><path d="M12 2C6.477 2 2 6.484 2 12.017c0 4.425 2.865 8.18 6.839 9.504.5.092.682-.217.682-.483 0-.237-.008-.868-.013-1.703-2.782.605-3.369-1.343-3.369-1.343-.454-1.158-1.11-1.466-1.11-1.466-.908-.62.069-.608.069-.608 1.003.07 1.531 1.032 1.531 1.032.892 1.53 2.341 1.088 2.91.832.092-.647.35-1.088.636-1.338-2.22-.253-4.555-1.113-4.555-4.951 0-1.093.39-1.988 1.029-2.688-.103-.253-.446-1.272.098-2.65 0 0 .84-.27 2.75 1.026A9.564 9.564 0 0 1 12 6.844a9.59 9.59 0 0 1 2.504.337c1.909-1.296 2.747-1.027 2.747-1.027.546 1.379.202 2.398.1 2.651.64.7 1.028 1.595 1.028 2.688 0 3.848-2.339 4.695-4.566 4.943.359.309.678.92.678 1.855 0 1.338-.012 2.419-.012 2.747 0 .268.18.58.688.482A10.02 10.02 0 0 0 22 12.017C22 6.484 17.522 2 12 2z"/></svg>`,
  'Burp Suite': `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/><path d="M12 8v4M12 16h.01"/></svg>`,
  Nuclei: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="12" cy="12" r="10"/><circle cx="12" cy="12" r="6"/><circle cx="12" cy="12" r="2"/></svg>`,
  Shodan: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="12" cy="12" r="3"/><path d="M12 2v2m0 16v2M4.93 4.93l1.41 1.41m11.32 11.32l1.41 1.41M2 12h2m16 0h2M4.93 19.07l1.41-1.41m11.32-11.32l1.41-1.41"/></svg>`,
  Nmap: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M22 12h-4l-3 9L9 3l-3 9H2"/></svg>`,
  Caido: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/><path d="M9 12l2 2 4-4"/></svg>`,
  SQLMap: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><ellipse cx="12" cy="5" rx="9" ry="3"/><path d="M3 5v14c0 1.66 4.03 3 9 3s9-1.34 9-3V5"/><path d="M3 12c0 1.66 4.03 3 9 3s9-1.34 9-3"/></svg>`,
  'OWASP ZAP': `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M13 2L3 14h9l-1 8 10-12h-9l1-8z"/></svg>`,
  Metasploit: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="4" y="4" width="16" height="16" rx="2"/><path d="M9 9h6v6H9z"/><path d="M9 1v3M15 1v3M9 20v3M15 20v3M1 9h3M1 15h3M20 9h3M20 15h3"/></svg>`,
  Slack: `<svg viewBox="0 0 24 24" fill="currentColor"><path d="M5.042 15.165a2.528 2.528 0 0 1-2.52 2.523A2.528 2.528 0 0 1 0 15.165a2.527 2.527 0 0 1 2.522-2.52h2.52v2.52zm1.271 0a2.527 2.527 0 0 1 2.521-2.52 2.527 2.527 0 0 1 2.521 2.52v6.313A2.528 2.528 0 0 1 8.834 24a2.528 2.528 0 0 1-2.521-2.522v-6.313z"/></svg>`,
  Jira: `<svg viewBox="0 0 24 24" fill="currentColor"><path d="M11.571 11.513H0a5.218 5.218 0 0 0 5.232 5.215h2.13v2.057A5.215 5.215 0 0 0 12.577 24V12.518a1.005 1.005 0 0 0-1.006-1.005z"/></svg>`,
  Notion: `<svg viewBox="0 0 24 24" fill="currentColor"><path d="M4.459 4.208c.746.606 1.026.56 2.428.466l13.215-.793c.28 0 .047-.28-.046-.326L17.86 1.968c-.42-.326-.981-.7-2.055-.607L3.01 2.295c-.466.046-.56.28-.374.466z"/></svg>`,
  Linear: `<svg viewBox="0 0 24 24" fill="currentColor"><path d="M3.357 14.642a.3.3 0 0 1-.082-.298 9.036 9.036 0 0 1 6.381-6.38.3.3 0 0 1 .298.081l6.001 6.001a.3.3 0 0 1 .081.298 9.036 9.036 0 0 1-6.38 6.381.3.3 0 0 1-.298-.082l-6.001-6.001z"/></svg>`,
  Subfinder: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="12" cy="12" r="10"/><path d="M2 12h20M12 2a15.3 15.3 0 0 1 4 10 15.3 15.3 0 0 1-4 10 15.3 15.3 0 0 1-4-10 15.3 15.3 0 0 1 4-10z"/></svg>`,
  Amass: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M21 16V8a2 2 0 0 0-1-1.73l-7-4a2 2 0 0 0-2 0l-7 4A2 2 0 0 0 3 8v8a2 2 0 0 0 1 1.73l7 4a2 2 0 0 0 2 0l7-4A2 2 0 0 0 21 16z"/></svg>`,
};

// ---- providers view (top-level) ---------------------------------------------
async function loadProvidersView() {
  const body = $('#providersBody');
  if (!body) return;
  body.innerHTML = '<div class="empty-state">Loading…</div>';
  try {
    const [providers, keys] = await Promise.all([
      state.providers?.length ? state.providers : api('/api/providers').catch(() => []),
      api('/api/keys').catch(() => []),
    ]);
    state.providers = providers;
    const keyed = new Set(keys.filter(k => k.set).map(k => k.provider));
    // pvSvg and mcpSvg are at module scope
    const subClis = [
      { name: 'Claude Code', key: 'anthropic', desc: 'Claude Pro / Max / Team / Enterprise via \'claude -p\'', color: '#d97706' },
      { name: 'Codex CLI', key: 'openai', desc: 'ChatGPT Plus / Pro / Business via \'codex exec\'', color: '#10b981' },
      { name: 'Gemini CLI', key: 'google', desc: 'Google account / Gemini Code Assist via \'gemini -p\'', color: '#3b82f6' },
      { name: 'OpenCode', key: 'opencode', desc: 'OpenCode Zen or any provider configured in OpenCode', color: '#6366f1' },
      { name: 'GitHub Copilot', key: 'copilot', desc: 'Copilot subscription via \'copilot -p\'', color: '#8b5cf6' },
      { name: 'Grok CLI', key: 'grok', desc: 'Grok via \'grok -p\' (uses the CLI\'s own login / key)', color: '#ef4444' },
      { name: 'DeepSeek', key: 'deepseek', desc: 'DeepSeek API — reasoning and coding models', color: '#06b6d4' },
      { name: 'Ollama', key: 'ollama', desc: 'Run local models — Llama, Mistral, Qwen, CodeLlama and more', color: '#f59e0b' },
    ];
    const connected = keys.filter(k => k.set);
    const foundCount = subClis.filter(s => keyed.has(s.key)).length;
    body.innerHTML = `
      <div class="pv-page">
        <div class="pv-header">
          <div>
            <h1 class="pv-title">Providers &amp; models</h1>
            <p class="pv-subtitle">Use your own subscriptions through their official CLIs, or connect any API.<br>Keys are encrypted at rest (AES-256-GCM) and never sent back to the browser.</p>
          </div>
          <div class="pv-header-actions">
            <button class="btn btn-ghost" id="btnPvRescan"><svg class="ico" viewBox="0 0 24 24"><path d="M3 12a9 9 0 0 1 15-6.7M21 12a9 9 0 0 1-15 6.7" fill="none" stroke="currentColor" stroke-width="2"/><path d="M3 3v6h6M21 21v-6h-6" fill="none" stroke="currentColor" stroke-width="2"/></svg> Re-scan</button>
            <button class="btn btn-primary" id="btnPvAddKey"><svg class="ico" viewBox="0 0 24 24"><path d="M12 5v14M5 12h14" fill="none" stroke="currentColor" stroke-width="2"/></svg> Add provider</button>
          </div>
        </div>
        <div class="pv-section">
          <div class="pv-section-label">BRING YOUR OWN SUBSCRIPTION</div>
          <p class="pv-section-hint">NeuroSploit can drive the official CLIs you already pay for — so agents run on your plan instead of an API key. <strong>${foundCount} of ${subClis.length}</strong> found on this machine.</p>
        </div>
        <div class="pv-grid">${subClis.map(s => {
          const isConnected = keyed.has(s.key);
          const p = providers.find(x => x.key === s.key);
          const models = isConnected && p ? (p.models?.length || 0) : 0;
          return `<div class="pv-card${isConnected ? ' connected' : ''}">
            <div class="pv-card-header">
              <div class="pv-card-icon" style="--pv-c:${s.color}">${pvSvg[s.key] || esc(s.name[0])}</div>
              <div class="pv-card-info">
                <div class="pv-card-name">${esc(s.name)}</div>
                <span class="pv-card-badge ${isConnected ? 'ok' : 'off'}">${isConnected ? 'Connected' : 'Not installed'}</span>
              </div>
            </div>
            <p class="pv-card-desc">${esc(s.desc)}</p>
            <div class="pv-card-footer">
              ${isConnected ? `<span class="pv-card-models">${models} model${models !== 1 ? 's' : ''}</span>` : `<a class="pv-card-link" href="#" onclick="return false">Docs <svg class="ico-xs" viewBox="0 0 24 24"><path d="M7 17L17 7M7 7h10v10" fill="none" stroke="currentColor" stroke-width="2"/></svg></a>`}
            </div>
          </div>`;
        }).join('')}</div>
        ${connected.length ? `
        <div class="pv-section" style="margin-top:32px">
          <div class="pv-section-label">CONNECTED PROVIDERS</div>
        </div>
        <div class="pv-connected-list">${connected.map(k => {
          const p = providers.find(x => x.key === k.provider);
          const isSub = subClis.some(s => s.key === k.provider);
          const sc = subClis.find(s => s.key === k.provider);
          const models = p?.models?.length || 0;
          return `<div class="pv-connected-row">
            <div class="pv-card-icon sm" style="--pv-c:${sc?.color || 'var(--accent)'}">${pvSvg[sc?.key] || esc(k.provider[0].toUpperCase())}</div>
            <div class="pv-connected-info">
              <span class="pv-connected-name">${esc(p?.label || k.provider)}</span>
              <span class="pv-connected-type ${isSub ? 'sub' : 'api'}">${isSub ? 'SUBSCRIPTION' : 'API KEY'}</span>
            </div>
            <span class="pv-connected-models">${models} model${models !== 1 ? 's' : ''}</span>
            <div class="pv-connected-actions">
              <button class="icon-btn" title="Refresh"><svg class="ico" viewBox="0 0 24 24"><path d="M3 12a9 9 0 0 1 15-6.7M21 12a9 9 0 0 1-15 6.7" fill="none" stroke="currentColor" stroke-width="2"/><path d="M3 3v6h6M21 21v-6h-6" fill="none" stroke="currentColor" stroke-width="2"/></svg></button>
              <button class="icon-btn" title="Remove"><svg class="ico" viewBox="0 0 24 24"><path d="M5 7h14M9 7V5h6v2M10 11v5M14 11v5M6 7l1 12a1 1 0 0 0 1 1h8a1 1 0 0 0 1-1l1-12" fill="none" stroke="currentColor" stroke-width="2"/></svg></button>
            </div>
          </div>`;
        }).join('')}</div>` : ''}
      </div>
    `;
    $('#btnPvAddKey')?.addEventListener('click', () => openProviderKeysModal());
    $('#btnPvRescan')?.addEventListener('click', async () => { toast('Scanning for CLIs…', 'info'); await api('/api/keys/scan', { method: 'POST' }).catch(() => {}); loadProvidersView(); });
  } catch { body.innerHTML = '<div class="empty-state">Failed to load providers.</div>'; }
}

// ---- MCP servers view (top-level) -------------------------------------------
async function loadMcpServersView() {
  const body = $('#mcpserversBody');
  if (!body) return;
  body.innerHTML = '<div class="empty-state">Loading…</div>';
  try {
    const mcpRes = await api('/api/mcp/servers').catch(() => ({ servers: [] }));
    const servers = mcpRes.servers || mcpRes || [];
    const catalog = [
      { name: 'Playwright', desc: 'Browser automation for web application testing. Headless Chrome, screenshots, form interaction.', tags: ['stdio', 'Browser'], color: '#2EAD33' },
      { name: 'GitHub', desc: 'Repositories, issues, pull requests and Actions via GitHub\'s hosted MCP server.', tags: ['Streamable HTTP', 'Token'], color: '#f0f6fc' },
      { name: 'Burp Suite', desc: 'Proxy traffic through Burp, scan with the active scanner, import/export findings.', tags: ['stdio', 'API'], color: '#ff6633' },
      { name: 'Nuclei', desc: 'Run Nuclei templates against targets. Thousands of built-in checks for CVEs and misconfigs.', tags: ['stdio'], color: '#a855f7' },
      { name: 'Shodan', desc: 'Internet-wide scanning data. Host lookup, search, DNS, exploits.', tags: ['Streamable HTTP', 'API Key'], color: '#c02942' },
      { name: 'Nmap', desc: 'Network discovery and security auditing. Port scans, service detection, OS fingerprinting.', tags: ['stdio'], color: '#3b82f6' },
      { name: 'Caido', desc: 'Modern web security proxy. Intercept, replay, automate HTTP requests.', tags: ['Streamable HTTP', 'Token'], color: '#06b6d4' },
      { name: 'SQLMap', desc: 'Automatic SQL injection detection and exploitation tool.', tags: ['stdio'], color: '#ef4444' },
      { name: 'OWASP ZAP', desc: 'Web app security scanner. Active and passive scanning, spidering, fuzzing.', tags: ['stdio', 'API'], color: '#f59e0b' },
      { name: 'Metasploit', desc: 'Exploitation framework. Modules, payloads, encoders, post-exploitation.', tags: ['stdio', 'RPC'], color: '#2563eb' },
      { name: 'Slack', desc: 'Send messages, read channels, manage threads for reporting and collaboration.', tags: ['Streamable HTTP', 'OAuth'], color: '#e01e5a' },
      { name: 'Jira', desc: 'Create and manage issues, boards, sprints for vulnerability tracking.', tags: ['Streamable HTTP', 'OAuth'], color: '#2684ff' },
      { name: 'Notion', desc: 'Search, read and write pages and databases in your Notion workspace.', tags: ['Streamable HTTP', 'OAuth'], color: '#f7f6f3' },
      { name: 'Linear', desc: 'Issues, projects and cycles in Linear.', tags: ['Streamable HTTP', 'OAuth'], color: '#5e6ad2' },
      { name: 'Subfinder', desc: 'Fast passive subdomain enumeration tool.', tags: ['stdio'], color: '#10b981' },
      { name: 'Amass', desc: 'In-depth attack surface mapping and asset discovery.', tags: ['stdio'], color: '#6366f1' },
    ];
    body.innerHTML = `
      <div class="pv-page">
        <div class="pv-header">
          <div>
            <h1 class="pv-title">MCP servers</h1>
            <p class="pv-subtitle">Give agents the tools of Model Context Protocol servers — remote or local.<br>API models call them through native tool calling; CLI models through NeuroSploit's tool protocol.</p>
          </div>
          <div class="pv-header-actions">
            <button class="btn btn-primary" id="btnMcpAddSrv"><svg class="ico" viewBox="0 0 24 24"><path d="M12 5v14M5 12h14" fill="none" stroke="currentColor" stroke-width="2"/></svg> Add server</button>
          </div>
        </div>
        ${servers.length ? `
        <div class="pv-section">
          <div class="pv-section-label">CONNECTED SERVERS</div>
        </div>
        ${servers.map(s => `<div class="mcp-server-row">
          <div class="mcp-server-status-dot"></div>
          <div class="mcp-server-info">
            <span class="mcp-server-name">${esc(s.name || s.id)}</span>
            ${s.tools ? `<span class="mcp-server-tools">${s.tools} tools</span>` : ''}
          </div>
          <span class="mcp-server-transport">${esc(s.transport || 'stdio')}</span>
          <span class="mcp-server-url">${esc(s.url || s.command || '')}</span>
          <div class="mcp-server-actions">
            <button class="icon-btn" title="Reload"><svg class="ico" viewBox="0 0 24 24"><path d="M3 12a9 9 0 0 1 15-6.7M21 12a9 9 0 0 1-15 6.7" fill="none" stroke="currentColor" stroke-width="2"/><path d="M3 3v6h6M21 21v-6h-6" fill="none" stroke="currentColor" stroke-width="2"/></svg></button>
            <button class="icon-btn" title="Edit"><svg class="ico" viewBox="0 0 24 24"><path d="M11 5H6a2 2 0 0 0-2 2v11a2 2 0 0 0 2 2h11a2 2 0 0 0 2-2v-5M18.5 2.5a2.1 2.1 0 0 1 3 3L12 15l-4 1 1-4Z" fill="none" stroke="currentColor" stroke-width="2"/></svg></button>
            <button class="icon-btn" title="Delete"><svg class="ico" viewBox="0 0 24 24"><path d="M5 7h14M9 7V5h6v2M10 11v5M14 11v5M6 7l1 12a1 1 0 0 0 1 1h8a1 1 0 0 0 1-1l1-12" fill="none" stroke="currentColor" stroke-width="2"/></svg></button>
          </div>
        </div>`).join('')}` : `<div class="mcp-empty-hint">No MCP servers connected yet. Add one or pick from the catalog below.</div>`}
        <div class="pv-section" style="margin-top:32px">
          <div class="pv-section-label">READY-MADE SERVERS</div>
          <p class="pv-section-hint">Services NeuroSploit already knows how to connect. Click one, then sign in or paste its key.</p>
        </div>
        <div class="mcp-catalog">${catalog.map(c => `<div class="mcp-catalog-card">
          <div class="mcp-catalog-header">
            <div class="mcp-catalog-icon" style="--mcp-c:${c.color}">${mcpSvg[c.name] || esc(c.name[0])}</div>
            <span class="mcp-catalog-name">${esc(c.name)}</span>
          </div>
          <p class="mcp-catalog-desc">${esc(c.desc)}</p>
          <div class="mcp-catalog-tags">${c.tags.map(t => `<span class="mcp-tag">${esc(t)}</span>`).join('')}</div>
        </div>`).join('')}</div>
      </div>
    `;
    $('#btnMcpAddSrv')?.addEventListener('click', () => toast('MCP server configuration coming soon', 'info'));
  } catch { body.innerHTML = '<div class="empty-state">Failed to load MCP servers.</div>'; }
}

// ---- Workflows view (full page) ---------------------------------------------
async function loadWorkflowsView() {
  const body = $('#workflowsBody');
  if (!body) return;
  body.innerHTML = '<div class="empty-state">Loading…</div>';
  const templates = [
    { key: 'full_pentest', name: 'Full pentest', desc: 'Recon, auth bypass, exploit chaining, and final report in one pipeline.', icon: 'radar', color: '#58a6ff' },
    { key: 'api_audit', name: 'API audit', desc: 'Map endpoints, fuzz parameters, test auth and BOLA/IDOR.', icon: 'globe', color: '#f97583' },
    { key: 'auth_deep', name: 'Auth deep-dive', desc: 'JWT, session, OAuth, CSRF — specialist workers per auth surface.', icon: 'shield', color: '#d2a8ff' },
    { key: 'web_app', name: 'Web app scan', desc: 'Spider, passive scan, active scan, XSS/SQLi/SSRF checks.', icon: 'app', color: '#5ce08e' },
    { key: 'recon_only', name: 'Recon only', desc: 'Subdomain enum, port scan, tech fingerprint, no exploitation.', icon: 'search', color: '#e0c95c' },
  ];
  const tplIcons = {
    radar: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="12" cy="12" r="10"/><path d="M12 12l5.6-5.6"/><circle cx="12" cy="12" r="6"/><circle cx="12" cy="12" r="2"/></svg>',
    globe: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="12" cy="12" r="10"/><path d="M2 12h20M12 2a15.3 15.3 0 0 1 4 10 15.3 15.3 0 0 1-4 10 15.3 15.3 0 0 1-4-10 15.3 15.3 0 0 1 4-10z"/></svg>',
    shield: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/></svg>',
    app: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="3" y="3" width="18" height="18" rx="2"/><path d="M3 9h18"/><path d="M9 21V9"/></svg>',
    search: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="11" cy="11" r="8"/><path d="m21 21-4.35-4.35"/></svg>',
  };
  try {
    const [wfRes, tplRes] = await Promise.all([
      api('/api/workflows').catch(() => ({ workflows: [] })),
      api('/api/workflow-templates').catch(() => ({ templates: [] }))
    ]);
    const workflows = wfRes.workflows || wfRes || [];
    const apiTemplates = tplRes.templates || [];
    if (apiTemplates.length) {
      templates.length = 0;
      apiTemplates.forEach(t => templates.push({ key: t.key, name: t.name, desc: t.description, icon: t.icon, color: { radar: '#58a6ff', globe: '#f97583', shield: '#d2a8ff', app: '#5ce08e', pen: '#e0c95c', search: '#e0c95c' }[t.icon] || '#58a6ff' }));
    }
    body.innerHTML = `
      <div class="pv-page">
        <div class="pv-header">
          <div>
            <h1 class="pv-title">Workflows</h1>
            <p class="pv-subtitle">Multi-agent pipelines. Each worker has its own prompt, model, tools and skills.</p>
          </div>
          <div class="pv-header-actions">
            <button class="btn btn-ghost" id="btnWkfImport"><svg class="ico" viewBox="0 0 24 24"><path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4" fill="none" stroke="currentColor" stroke-width="2"/><polyline points="17 8 12 3 7 8" fill="none" stroke="currentColor" stroke-width="2"/><line x1="12" y1="3" x2="12" y2="15" fill="none" stroke="currentColor" stroke-width="2"/></svg> Import</button>
            <button class="btn btn-primary" id="btnWkfNew"><svg class="ico" viewBox="0 0 24 24"><path d="M12 5v14M5 12h14" fill="none" stroke="currentColor" stroke-width="2"/></svg> New workflow</button>
          </div>
        </div>
        <div class="pv-section-label">Start from a template</div>
        <div class="wkf-tpl-grid">${templates.map(t => `
          <button class="wkf-tpl-card" data-tpl="${t.key}">
            <div class="wkf-tpl-icon" style="--tpl-c:${t.color}">${tplIcons[t.icon] || ''}</div>
            <div class="wkf-tpl-name">${esc(t.name)}</div>
            <div class="wkf-tpl-desc">${esc(t.desc)}</div>
          </button>
        `).join('')}</div>

        <div class="pv-section-label" style="margin-top:32px">Your workflows</div>
        ${workflows.length ? `
          <div class="wkf-card-grid">${workflows.map(w => {
            const workers = w.workers || [];
            const st = w.status || 'idle';
            const stLabel = { running: 'Running', done: 'Completed', completed: 'Completed', error: 'Failed', failed: 'Failed', idle: 'Idle', queued: 'Queued' }[st] || st;
            return `<div class="wkf-card" data-wkf-id="${esc(w.workflow_id || w.id || '')}">
              <div class="wkf-card-preview">${wkfMiniGraph(workers)}</div>
              <div class="wkf-card-body">
                <div class="wkf-card-top">
                  <div class="wkf-card-info">
                    <div class="wkf-card-name">${esc(w.name || 'Untitled workflow')}</div>
                    <div class="wkf-card-meta">${workers.length} agent${workers.length !== 1 ? 's' : ''} · ${workers.filter(x => x.status === 'done' || x.status === 'completed').length} done</div>
                  </div>
                  <button class="icon-btn wkf-card-menu" title="More"><svg class="ico" viewBox="0 0 24 24"><circle cx="12" cy="5" r="1" fill="currentColor"/><circle cx="12" cy="12" r="1" fill="currentColor"/><circle cx="12" cy="19" r="1" fill="currentColor"/></svg></button>
                </div>
                <div class="wkf-card-footer">
                  <span class="wkf-card-trigger"><svg class="ico-xs" viewBox="0 0 24 24"><path d="M13 2L3 14h9l-1 8 10-12h-9l1-8z" fill="none" stroke="currentColor" stroke-width="2"/></svg> manual</span>
                  <span class="wkf-run-status ${st}">${esc(stLabel)}</span>
                  <span class="wkf-card-time">${timeAgo(w.created_at)}</span>
                </div>
              </div>
            </div>`;
          }).join('')}</div>
        ` : `
          <div class="wkf-empty-panel">
            <div class="wkf-empty-icon">
              <svg width="28" height="28" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5">
                <circle cx="5" cy="12" r="2"/><circle cx="12" cy="6" r="2"/><circle cx="12" cy="18" r="2"/><circle cx="19" cy="12" r="2"/>
                <path d="M7 12h3M14 6l3 4M14 18l3-4"/>
              </svg>
            </div>
            <h3 class="wkf-empty-title">No workflows yet</h3>
            <p class="wkf-empty-desc">Create one from scratch, pick a template, or describe what you want in Chat.</p>
          </div>
        `}
      </div>
    `;
    body.querySelectorAll('.wkf-tpl-card').forEach(btn => btn.addEventListener('click', async () => {
      const tpl = btn.dataset.tpl;
      btn.disabled = true;
      btn.style.opacity = '0.5';
      try {
        const tplData = await api('/api/workflow-templates');
        const tmpl = (tplData.templates || []).find(t => t.key === tpl);
        if (!tmpl) { toast('Template not found', 'error'); return; }
        const wf = await api('/api/workflows', {
          method: 'POST', headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ title: tmpl.name, plan: { workers: tmpl.workers.map((w, i) => ({
            id: `w-${i}`, name: w.name, role: w.role, instruction: w.instruction,
            model: w.model, depends_on: w.depends_on || [], tools: w.tools || []
          })) } })
        });
        toast(`Workflow "${tmpl.name}" created`, 'ok');
        switchView('chat');
        window.history.pushState(null, '', '/chat');
      } catch (e) { toast(e.message || 'Failed to create workflow', 'error'); }
      finally { btn.disabled = false; btn.style.opacity = ''; }
    }));
    $('#btnWkfNew')?.addEventListener('click', () => {
      showWkfNewModal(async (name) => {
        const wf = await api('/api/workflows', {
          method: 'POST', headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ title: name || 'Untitled workflow', plan: { workers: [] } })
        });
        toast(`Workflow "${name}" created`, 'ok');
        loadWorkflowsView();
      });
    });
    $('#btnWkfImport')?.addEventListener('click', () => toast('Import coming soon', 'info'));
    body.querySelectorAll('.wkf-card').forEach(card => card.addEventListener('click', (e) => {
      if (e.target.closest('.wkf-card-menu')) return;
      const wfId = card.dataset.wkfId;
      switchView('chat');
      window.history.pushState(null, '', '/chat');
    }));
  } catch { body.innerHTML = '<div class="empty-state">Failed to load workflows.</div>'; }
}

function showWkfNewModal(onCreate) {
  let existing = $('#wkfNewModal');
  if (existing) existing.remove();
  const overlay = document.createElement('div');
  overlay.id = 'wkfNewModal';
  overlay.className = 'modal-overlay';
  overlay.innerHTML = `
    <div class="modal-box" style="max-width:420px">
      <div class="modal-header">
        <h3 class="modal-title">New workflow</h3>
        <button class="modal-close" id="wkfNewClose">&times;</button>
      </div>
      <div class="modal-body">
        <label class="field-label">Name</label>
        <input type="text" id="wkfNewName" class="field" placeholder="e.g. Weekly security sweep" autofocus style="margin-top:6px" />
      </div>
      <div class="modal-footer">
        <button class="btn btn-ghost" id="wkfNewCancel">Cancel</button>
        <button class="btn btn-primary" id="wkfNewCreate">Create</button>
      </div>
    </div>`;
  document.body.appendChild(overlay);
  const close = () => overlay.remove();
  overlay.addEventListener('click', (e) => { if (e.target === overlay) close(); });
  $('#wkfNewClose').onclick = close;
  $('#wkfNewCancel').onclick = close;
  const submit = async () => {
    const name = $('#wkfNewName').value.trim();
    if (!name) { $('#wkfNewName').focus(); return; }
    const btn = $('#wkfNewCreate');
    btn.disabled = true; btn.textContent = 'Creating…';
    try { await onCreate(name); close(); }
    catch (e) { toast(e.message, 'error'); btn.disabled = false; btn.textContent = 'Create'; }
  };
  $('#wkfNewCreate').onclick = submit;
  $('#wkfNewName').addEventListener('keydown', (e) => { if (e.key === 'Enter') submit(); });
  requestAnimationFrame(() => $('#wkfNewName')?.focus());
}

function wkfMiniGraph(workers) {
  if (!workers.length) return '<div class="wkf-mini-empty"></div>';
  const roleColors = { recon: '#58a6ff', exploit: '#f97583', authz: '#d2a8ff', validate: '#5ce08e', reporter: '#79c0ff', fuzz: '#e0c95c', chain: '#bc8cff', worker: '#8b949e' };
  const nodes = workers.map((w, i) => ({ x: (w.wave || Math.floor(i / 2)) * 180 + 40, y: (i % 2) * 100 + 30, role: w.role || 'worker', name: w.name || w.skill || 'Worker' }));
  const xs = nodes.map(n => n.x);
  const ys = nodes.map(n => n.y);
  const vw = Math.max(...xs) - Math.min(...xs) + 240;
  const vh = Math.max(...ys) - Math.min(...ys) + 100;
  let svg = `<svg viewBox="${Math.min(...xs) - 20} ${Math.min(...ys) - 10} ${vw + 40} ${vh + 20}" preserveAspectRatio="xMidYMid meet" class="wkf-mini-svg">`;
  const sorted = [...nodes].sort((a, b) => a.x - b.x);
  sorted.slice(1).forEach((n, i) => {
    const prev = sorted.filter(q => q.x < n.x).sort((a, b) => b.x - a.x)[0] || sorted[i];
    svg += `<path d="M ${prev.x + 160} ${prev.y + 30} C ${prev.x + 200} ${prev.y + 30}, ${n.x - 40} ${n.y + 30}, ${n.x} ${n.y + 30}" stroke="${roleColors[n.role] || '#888'}" stroke-opacity=".35" stroke-width="3" fill="none"/>`;
  });
  nodes.forEach(n => {
    const c = roleColors[n.role] || '#888';
    svg += `<rect x="${n.x}" y="${n.y}" width="160" height="60" rx="12" fill="var(--ink-750)" stroke="rgba(255,255,255,.08)" stroke-width="1.5"/>`;
    svg += `<rect x="${n.x + 10}" y="${n.y + 14}" width="20" height="20" rx="5" fill="${c}" opacity=".2"/>`;
    svg += `<rect x="${n.x + 38}" y="${n.y + 20}" width="90" height="8" rx="4" fill="rgba(255,255,255,.1)"/>`;
    svg += `<rect x="${n.x + 10}" y="${n.y + 42}" width="120" height="6" rx="3" fill="rgba(255,255,255,.05)"/>`;
  });
  svg += '</svg>';
  return svg;
}

// ---- settings: sidebar tab switching ----------------------------------------
(function initSettingsTabs() {
  $$('.st-nav').forEach(btn => {
    btn.addEventListener('click', () => {
      $$('.st-nav').forEach(b => b.classList.remove('active'));
      btn.classList.add('active');
      const target = btn.dataset.st;
      $$('.st-panel').forEach(p => { p.classList.toggle('active', p.dataset.panel === target); p.hidden = p.dataset.panel !== target; });
      if (target === 'providers') loadProvidersPanel();
      else if (target === 'mcp') loadMcpPanel();
      else if (target === 'network') loadNetworkPanel();
      else if (target === 'graph') loadGraphPanel();
      else if (target === 'danger') loadDangerPanel();
    });
  });
})();

async function loadProvidersPanel() {
  const el = $('#stProviders');
  if (!el || el.dataset.loaded) return;
  el.dataset.loaded = '1';
  try {
    const [providers, keys] = await Promise.all([
      state.providers?.length ? state.providers : api('/api/providers').catch(() => []),
      api('/api/keys').catch(() => []),
    ]);
    state.providers = providers;
    const keyed = new Set(keys.filter(k => k.set).map(k => k.provider));
    const subClis = [
      { name: 'Claude Code', key: 'anthropic', desc: 'Claude Pro / Max / Team / Enterprise via \'claude -p\'', cmd: 'claude', icon: 'C', color: '#d97706' },
      { name: 'Codex CLI', key: 'openai', desc: 'ChatGPT Plus / Pro / Business via \'codex exec\'', cmd: 'codex', icon: 'O', color: '#10b981' },
      { name: 'Gemini CLI', key: 'google', desc: 'Google account / Gemini Code Assist via \'gemini -p\'', cmd: 'gemini', icon: 'G', color: '#3b82f6' },
      { name: 'OpenCode', key: 'opencode', desc: 'OpenCode Zen or any provider configured in OpenCode', cmd: 'opencode', icon: 'OC', color: '#6366f1' },
      { name: 'GitHub Copilot', key: 'copilot', desc: 'Copilot subscription via \'copilot -p\'', cmd: 'npm i -g @github/copilot', icon: 'GH', color: '#8b5cf6' },
      { name: 'Grok CLI', key: 'grok', desc: 'Grok via \'grok -p\' (uses the CLI\'s own login / key)', cmd: 'npm i -g @vibe-kit/grok-cli', icon: 'X', color: '#ef4444' },
    ];
    const connected = keys.filter(k => k.set);
    el.innerHTML = `
      <div class="st-panel-title">Providers &amp; models</div>
      <div class="st-panel-desc">Use your own subscriptions through their official CLIs, or connect any API. Keys are encrypted at rest (AES-256-GCM) and never sent back to the browser.</div>
      <div style="display:flex;justify-content:flex-end;margin-bottom:16px"><button class="btn btn-sm" id="btnPvAddProvider">+ Add provider</button></div>
      <div class="pv-section-title">BRING YOUR OWN SUBSCRIPTION</div>
      <div class="st-panel-desc" style="margin-bottom:12px">NeuroSploit can drive the official CLIs you already pay for — Claude Code, Codex, Gemini CLI and more — so agents run on your plan instead of an API key.</div>
      <div class="pv-grid">${subClis.map(s => {
        const isConnected = keyed.has(s.key);
        return `<div class="pv-card${isConnected ? ' connected' : ''}">
          <div class="pv-card-top">
            <div class="pv-card-icon" style="background:${s.color}22;color:${s.color}">${esc(s.icon)}</div>
            <div class="pv-card-name">${esc(s.name)}</div>
            <span class="pv-card-status ${isConnected ? 'ok' : 'off'}">${isConnected ? '✓ Connected' : '○ Not installed'}</span>
          </div>
          <div class="pv-card-desc">${esc(s.desc)}</div>
          ${!isConnected ? `<div class="pv-card-install">⟩_ ${esc(s.cmd)}</div>` : `<div class="pv-card-meta"><span class="pv-card-tag">${(providers.find(p => p.key === s.key)?.models?.length || 0)} models available</span></div>`}
        </div>`;
      }).join('')}</div>
      ${connected.length ? `
      <div class="pv-section-title">CONNECTED PROVIDERS</div>
      <div class="pv-connected-list">${connected.map(k => {
        const p = providers.find(x => x.key === k.provider);
        const isSub = subClis.some(s => s.key === k.provider);
        const sc = subClis.find(s => s.key === k.provider);
        return `<div class="pv-connected-row">
          <div class="pv-card-icon" style="${sc ? `background:${sc.color}22;color:${sc.color}` : ''}">${esc(sc?.icon || k.provider[0].toUpperCase())}</div>
          <div><div class="pv-connected-name">${esc(p?.label || k.provider)}</div>
          <div style="font-size:11px;color:var(--text-faint)">${esc(k.hint || '')}</div></div>
          <span class="pv-connected-type${isSub ? ' sub' : ''}">${isSub ? 'SUBSCRIPTION' : 'API KEY'}</span>
          <span class="pv-connected-models">${p?.models?.length || 0} models</span>
          <div class="pv-connected-actions">
            <button class="icon-btn" title="Refresh"><svg class="ico" viewBox="0 0 24 24"><path d="M3 12a9 9 0 0 1 15-6.7M21 12a9 9 0 0 1-15 6.7"/><path d="M3 3v6h6M21 21v-6h-6"/></svg></button>
            <button class="icon-btn" title="Remove"><svg class="ico" viewBox="0 0 24 24"><path d="M5 7h14M9 7V5h6v2M10 11v5M14 11v5M6 7l1 12a1 1 0 0 0 1 1h8a1 1 0 0 0 1-1l1-12"/></svg></button>
          </div>
        </div>`;
      }).join('')}</div>` : ''}
    `;
    $('#btnPvAddProvider')?.addEventListener('click', () => openProviderKeysModal());
  } catch { el.innerHTML = '<div class="empty-state">Failed to load providers.</div>'; }
}

async function loadMcpPanel() {
  const el = $('#stMcp');
  if (!el || el.dataset.loaded) return;
  el.dataset.loaded = '1';
  try {
    const mcpRes = await api('/api/mcp/servers').catch(() => ({ servers: [] }));
    const servers = mcpRes.servers || mcpRes || [];
    const catalog = [
      { name: 'Playwright', desc: 'Browser automation for web application testing. Headless Chrome, screenshots, form interaction.', transport: 'stdio', tags: ['stdio', 'Browser'] },
      { name: 'GitHub', desc: 'Repositories, issues, pull requests and Actions via GitHub\'s hosted MCP server.', transport: 'Streamable HTTP', tags: ['Streamable HTTP', 'Token'] },
      { name: 'Burp Suite', desc: 'Proxy traffic through Burp, scan with the active scanner, import/export findings.', transport: 'stdio', tags: ['stdio', 'API'] },
      { name: 'Nuclei', desc: 'Run Nuclei templates against targets. Thousands of built-in checks for CVEs and misconfigs.', transport: 'stdio', tags: ['stdio'] },
      { name: 'Shodan', desc: 'Internet-wide scanning data. Host lookup, search, DNS, exploits.', transport: 'Streamable HTTP', tags: ['Streamable HTTP', 'API Key'] },
      { name: 'Nmap', desc: 'Network discovery and security auditing. Port scans, service detection, OS fingerprinting.', transport: 'stdio', tags: ['stdio'] },
      { name: 'Caido', desc: 'Modern web security proxy. Intercept, replay, automate HTTP requests.', transport: 'Streamable HTTP', tags: ['Streamable HTTP', 'Token'] },
      { name: 'SQLMap', desc: 'Automatic SQL injection detection and exploitation tool.', transport: 'stdio', tags: ['stdio'] },
      { name: 'OWASP ZAP', desc: 'Web app security scanner. Active and passive scanning, spidering, fuzzing.', transport: 'stdio', tags: ['stdio', 'API'] },
      { name: 'Metasploit', desc: 'Exploitation framework. Modules, payloads, encoders, post-exploitation.', transport: 'stdio', tags: ['stdio', 'RPC'] },
      { name: 'Slack', desc: 'Send messages, read channels, manage threads for reporting and collaboration.', transport: 'Streamable HTTP', tags: ['Streamable HTTP', 'OAuth'] },
      { name: 'Jira', desc: 'Create and manage issues, boards, sprints for vulnerability tracking.', transport: 'Streamable HTTP', tags: ['Streamable HTTP', 'OAuth'] },
    ];
    el.innerHTML = `
      <div class="st-panel-title">MCP servers</div>
      <div class="st-panel-desc">Give agents the tools of Model Context Protocol servers — remote (Streamable HTTP or SSE, with OAuth or a token) or local programs over stdio. Agents call them through native tool calling.</div>
      <div style="display:flex;justify-content:flex-end;gap:8px;margin-bottom:16px">
        <button class="btn btn-sm" id="btnMcpAdd">+ Add server</button>
      </div>
      ${servers.length ? `
        ${servers.map(s => `<div class="mcp-server-card active">
          <div class="mcp-server-top">
            <div class="mcp-server-icon" style="background:rgba(92,224,142,.12);color:#5ce08e">${esc(s.name?.[0]?.toUpperCase() || 'M')}</div>
            <div class="mcp-server-name">${esc(s.name || s.id)}</div>
            ${s.tools ? `<span class="mcp-server-tools">✓ ${s.tools} tools</span>` : ''}
            <span class="mcp-server-transport">${esc(s.transport || 'stdio')}</span>
            <span class="mcp-server-url">${esc(s.url || s.command || '')}</span>
            <div class="mcp-server-actions">
              <button class="btn btn-sm">Reload</button>
              <button class="icon-btn" title="Edit"><svg class="ico" viewBox="0 0 24 24"><path d="M11 5H6a2 2 0 0 0-2 2v11a2 2 0 0 0 2 2h11a2 2 0 0 0 2-2v-5M18.5 2.5a2.1 2.1 0 0 1 3 3L12 15l-4 1 1-4Z"/></svg></button>
              <button class="icon-btn" title="Delete"><svg class="ico" viewBox="0 0 24 24"><path d="M5 7h14M9 7V5h6v2M10 11v5M14 11v5M6 7l1 12a1 1 0 0 0 1 1h8a1 1 0 0 0 1-1l1-12"/></svg></button>
            </div>
          </div>
        </div>`).join('')}
      ` : ''}
      <div class="pv-section-title">READY-MADE SERVERS</div>
      <div class="st-panel-desc" style="margin-bottom:12px">Services NeuroSploit already knows how to connect: pick one, then sign in or paste its key.</div>
      <div class="mcp-catalog">${catalog.map(c => `<div class="mcp-catalog-card">
        <div class="mcp-catalog-top">
          <div class="mcp-catalog-icon" style="background:var(--surface-2);color:var(--accent)">${esc(c.name[0])}</div>
          <div class="mcp-catalog-name">${esc(c.name)}</div>
        </div>
        <div class="mcp-catalog-desc">${esc(c.desc)}</div>
        <div class="mcp-catalog-tags">${c.tags.map(t => `<span class="mcp-catalog-tag">${esc(t)}</span>`).join('')}</div>
      </div>`).join('')}</div>
    `;
    $('#btnMcpAdd')?.addEventListener('click', () => toast('MCP server configuration coming soon', 'info'));
  } catch { el.innerHTML = '<div class="empty-state">Failed to load MCP servers.</div>'; }
}

async function loadNetworkPanel() {
  const el = $('#stNetwork');
  if (!el || el.dataset.loaded) return;
  el.dataset.loaded = '1';
  try {
    const cfg = await api('/api/config/settings');
    el.innerHTML = `
      <div class="st-panel-title">Network</div>
      <div class="st-panel-desc">Configure how NeuroSploit routes traffic during pentests.</div>
      <section class="card" style="max-width:700px">
        <div class="form-group"><label for="stTransport">Route traffic through</label><input type="text" id="stTransport" spellcheck="false" value="${esc(cfg.transport || '')}" placeholder="direct · socks5://127.0.0.1:1080" /></div>
        <div class="field-row">
          <div class="form-group"><label for="stOob">Callback domain</label><input type="text" id="stOob" spellcheck="false" value="${esc(cfg.oobDomain || '')}" placeholder="oob.example.com" /></div>
          <div class="form-group"><label for="stProxy">Proxy</label><input type="text" id="stProxy" spellcheck="false" value="${esc(cfg.intercept || '')}" placeholder="burp · caido · http://127.0.0.1:8080" /></div>
        </div>
        <div class="page-actions"><button class="btn btn-primary" id="btnNetSave">Save network settings</button></div>
      </section>
    `;
    $('#btnNetSave')?.addEventListener('click', async () => {
      try {
        await api('/api/config/settings', { method: 'PUT', headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ transport: $('#stTransport')?.value, oobDomain: $('#stOob')?.value, intercept: $('#stProxy')?.value }) });
        toast('Network settings saved', 'ok');
      } catch { toast('Failed to save', 'error'); }
    });
  } catch { el.innerHTML = '<div class="empty-state">Failed to load network settings.</div>'; }
}

async function loadGraphPanel() {
  const el = $('#stGraph');
  if (!el || el.dataset.loaded) return;
  el.dataset.loaded = '1';
  el.innerHTML = `
    <div class="st-panel-title">Graph database</div>
    <div class="st-panel-desc">Neo4j stores attack graphs across runs. Connect once and every run writes its path to the graph.</div>
    <section class="card" style="max-width:500px">
      <div class="card-head"><div><div class="card-title">Neo4j</div></div><span class="status-pill off" id="stNeo4jPill">Checking…</span></div>
      <div class="kv-list" id="stNeo4jInfo"></div>
      <div class="btn-row"><button class="btn" id="btnStNeo4jUp">Start</button><button class="btn btn-ghost" id="btnStNeo4jDown">Stop</button></div>
    </section>
  `;
  try {
    const st = await api('/api/neo4j/status');
    const pill = $('#stNeo4jPill'); const info = $('#stNeo4jInfo');
    if (pill) { pill.className = `status-pill ${st.ready ? 'ok' : 'off'}`; pill.textContent = st.ready ? 'Running' : st.state || 'Not set up'; }
    if (info && st.ready) info.innerHTML = `<div class="kv"><span>URI</span><span>${esc(st.uri || '')}</span></div><div class="kv"><span>Nodes</span><span>${st.nodeCount || 0}</span></div>`;
  } catch { /* silent */ }
  $('#btnStNeo4jUp')?.addEventListener('click', (e) => neo4jAction(e.currentTarget, 'up'));
  $('#btnStNeo4jDown')?.addEventListener('click', (e) => neo4jAction(e.currentTarget, 'down'));
}

function loadDangerPanel() {
  const el = $('#stDanger');
  if (!el || el.dataset.loaded) return;
  el.dataset.loaded = '1';
  el.innerHTML = `
    <div class="st-panel-title">Danger zone</div>
    <div class="st-panel-desc">Destructive actions. These cannot be undone.</div>
    <section class="card danger-card" style="max-width:500px">
      <div class="card-head"><div><div class="card-title">Delete all runs</div><div class="card-desc">Delete every run, finding, PoC and report on this machine.</div></div></div>
      <button class="btn btn-danger" id="btnStDeleteAll">Delete all runs</button>
    </section>
  `;
  $('#btnStDeleteAll')?.addEventListener('click', deleteAllRuns);
}

// ---- settings: built from the server's catalog ------------------------------
// eslint-disable-next-line no-func-assign
loadSettings = async function loadSettingsV5() {
  const body = $('#settingsBody');
  if (!body) return;
  try {
    const [cfg, providers, keys] = await Promise.all([
      api('/api/config/settings'),
      state.providers?.length ? state.providers : api('/api/providers').catch(() => []),
      api('/api/keys').catch(() => []),
    ]);
    state.providers = providers;
    const opt = (v, cur, label) => `<option value="${esc(v)}"${v === cur ? ' selected' : ''}>${esc(label ?? v)}</option>`;
    // Only providers that are actually usable (key connected, local, or the
    // current default) — no point offering models the operator can't call.
    const keyed = new Set(keys.filter((k) => k.set).map((k) => k.provider));
    const localKeys = new Set(['ollama', 'llamacpp', 'vllm', 'lmstudio', 'litellm']);
    const curDefault = String(cfg.defaultModel || '');
    const curProv = curDefault.includes(':') ? curDefault.split(':')[0] : '';
    const activeProviders = providers.filter((p) => keyed.has(p.key) || localKeys.has(p.key) || p.key === curProv);
    const providerOpts = activeProviders.map((p) => `<option value="${esc(p.key)}">${esc(p.label)}</option>`).join('');
    const connected = keys.filter((k) => k.set).length;
    body.innerHTML = `<div class="settings-grid">
      <section class="card">
        <div class="card-head"><div><div class="card-title">Defaults</div><div class="card-desc">Pre-filled on every new pentest.</div></div></div>
        <div class="field-row">
          <div class="form-group"><label for="settingProvider">Provider</label><select id="settingProvider"><option value="">Choose per run</option>${providerOpts}</select></div>
          <div class="form-group"><label for="settingModel">Model</label><select id="settingModel"></select></div>
        </div>
        ${activeProviders.length ? '' : '<div class="field-help">No provider connected yet — add a key in “Model keys”.</div>'}
        <div class="field-row">
          <div class="form-group"><label for="settingEnv">Environment</label><select id="settingEnv">
            ${opt('production', cfg.environment || 'production', 'Production')}${opt('staging', cfg.environment, 'Staging')}${opt('development', cfg.environment, 'Development')}${opt('lab', cfg.environment, 'Lab')}
          </select></div>
          <div class="form-group"><label for="settingAutonomy">Autonomy</label><select id="settingAutonomy">
            ${opt('cautious', cfg.autonomy, 'Cautious')}${opt('standard', cfg.autonomy || 'standard', 'Standard')}${opt('aggressive', cfg.autonomy, 'Aggressive')}${opt('full', cfg.autonomy, 'Full')}
          </select></div>
        </div>
        <div class="field-row">
          <div class="form-group"><label for="settingMcpProfile">Tool profile</label><select id="settingMcpProfile">
            ${opt('', cfg.mcpProfile || '', 'Auto')}${opt('web', cfg.mcpProfile, 'Web')}${opt('mobile-android', cfg.mcpProfile, 'Android')}${opt('mobile-ios', cfg.mcpProfile, 'iOS')}${opt('binary', cfg.mcpProfile, 'Binary')}${opt('burp', cfg.mcpProfile, 'Burp Suite')}
          </select></div>
          <div class="form-group"><label for="settingReactive">Engine</label><select id="settingReactive">
            ${opt('off', cfg.reactive || 'off', 'Phased pipeline')}${opt('on', cfg.reactive, 'Reactive (beta)')}
          </select></div>
          <div class="form-group"><label for="settingTypesafe">TypeSafe</label><select id="settingTypesafe">
            ${opt('auto', cfg.typesafe || 'auto', 'Auto')}${opt('on', cfg.typesafe, 'On')}${opt('off', cfg.typesafe, 'Off')}
          </select></div>
        </div>
        <div class="page-actions"><button class="btn btn-primary" id="btnSettingsSave">Save defaults</button></div>
      </section>

      <section class="card" id="modelRoutingCard">
        <div class="card-head">
          <div>
            <div class="card-title">Model routing &amp; budget</div>
            <div class="card-desc">Defaults for every new pentest. The run can still override them.</div>
          </div>
        </div>
        <div class="form-group">
          <label for="settingFallback">Fallback models</label>
          <textarea id="settingFallback" rows="3" spellcheck="false"
            placeholder="anthropic:claude-sonnet-5&#10;mygw:llama-3.1-70b">${esc((cfg.fallbackModels || []).join('\n'))}</textarea>
          <div class="field-help">One <code>provider:model</code> per line, tried in order after the default above. More than one also enables voting on a disputed finding. Append <code>:sub</code> to use a subscription CLI instead of an API key.</div>
        </div>
        <div class="field-row">
          <div class="form-group">
            <label for="settingBudget">Reasoning budget</label>
            <select id="settingBudget">
              ${opt('', cfg.budget || '', 'Unlimited (full run)')}${opt('eco', cfg.budget, 'Eco')}${opt('balanced', cfg.budget, 'Balanced')}${opt('aggressive', cfg.budget, 'Aggressive')}
            </select>
            <div class="field-help">How to spend reasoning, not how much exists.</div>
          </div>
          <div class="form-group">
            <label for="settingTokenLimit">Token ceiling</label>
            <input id="settingTokenLimit" type="number" min="0" step="1000" value="${esc(String(cfg.tokenLimit || 0))}">
            <div class="field-help">Hard cap per run. 0 = none.</div>
          </div>
          <div class="form-group">
            <label for="settingTemp">Temperature</label>
            <input id="settingTemp" type="number" min="0" max="2" step="0.1" placeholder="0.2" value="${cfg.temperature === '' || cfg.temperature === undefined ? '' : esc(String(cfg.temperature))}">
            <div class="field-help">0 is deterministic. API path only — subscription CLIs expose no such knob.</div>
          </div>
        </div>
      </section>

      <section class="card">
        <div class="card-head"><div><div class="card-title">Model keys</div><div class="card-desc">${connected ? `${connected} provider${connected === 1 ? '' : 's'} connected` : 'No provider connected yet'}</div></div>
          <span class="status-pill ${connected ? 'ok' : 'off'}">${connected ? 'Ready' : 'Needed'}</span></div>
        <button class="btn" id="btnOpenProviderKeys">Manage keys</button>
      </section>
    </div>`;
    // Two-step picker: provider → model, with the live catalog when available.
    {
      const provSel = $('#settingProvider');
      const modelSel = $('#settingModel');
      const parts = curDefault.split(':');
      const savedModel = parts.slice(1).join(':');
      const setModel = (key, prefer) => {
        if (!modelSel) return;
        const p = providers.find((x) => x.key === key);
        const list = p?.models || [];
        modelSel.innerHTML = list.map((m) => `<option value="${esc(m)}">${esc(m)}</option>`).join('');
        if (prefer && list.includes(prefer)) modelSel.value = prefer;
      };
      const loadCatalog = async (key, prefer) => {
        if (!key || !modelSel) return;
        const beforeFetch = modelSel.value;
        try {
          const r = await api(`/api/providers/${encodeURIComponent(key)}/models`);
          const list = r.models || [];
          if (!list.length || $('#settingProvider')?.value !== key) return;
          // Apply the saved model only if the operator did not change the
          // selection while the catalog was loading.
          const untouched = modelSel.value === beforeFetch;
          const keep = (untouched && prefer && list.includes(prefer)) ? prefer : modelSel.value;
          modelSel.innerHTML = list.map((m) => `<option value="${esc(m)}">${esc(m)}</option>`).join('');
          if (list.includes(keep)) modelSel.value = keep;
        } catch { /* keep the seed list */ }
      };
      if (provSel && parts.length >= 2) provSel.value = parts[0];
      setModel(provSel?.value || '', savedModel);
      loadCatalog(provSel?.value, savedModel);
      provSel?.addEventListener('change', () => {
        const key = provSel.value;
        setModel(key, providers.find((x) => x.key === key)?.models?.[0]);
        loadCatalog(key);
      });
    }
    $('#btnSettingsSave')?.addEventListener('click', () => saveSettings());
    $('#btnOpenProviderKeys')?.addEventListener('click', async () => { await openProviderKeysModal(); });
  } catch { body.innerHTML = '<div class="empty-state"><b>Couldn’t load settings</b>Check that the server is running.</div>'; }
};

async function refreshNeo4j() {
  const pill = $('#neo4jPill');
  const info = $('#neo4jInfo');
  if (!pill) return;
  try {
    const st = await api('/api/neo4j/status');
    const up = !!st.ready;
    pill.className = `status-pill ${up ? 'ok' : 'off'}`;
    pill.textContent = up ? 'Running' : st.state === 'not-created' ? 'Not set up' : st.state;
    info.innerHTML = up
      ? `<div><span>Browser</span><a href="${esc(st.browser || st.http_uri || '#')}" target="_blank" rel="noopener">${esc(st.browser || st.http_uri || '—')}</a></div><div><span>Bolt</span><code>${esc(st.bolt_uri || '—')}</code></div>`
      : `<div><span>Runtime</span><code>${esc(st.runtime || '—')}</code></div>`;
    show($('#btnNeo4jUp'), !up);
    show($('#btnNeo4jDown'), up);
  } catch (e) {
    pill.className = 'status-pill off';
    pill.textContent = 'Unavailable';
    info.innerHTML = `<div class="field-help">${esc(e.message)}</div>`;
    show($('#btnNeo4jDown'), false);
  }
}
async function neo4jAction(btn, verb) {
  const old = btn.textContent;
  btn.disabled = true; btn.textContent = verb === 'up' ? 'Starting…' : 'Stopping…';
  try {
    await api(`/api/neo4j/${verb}`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: '{}' });
    toast(verb === 'up' ? 'Neo4j started' : 'Neo4j stopped', 'ok');
  } catch (e) { toast(e.message, 'error', 9000); }
  finally { btn.disabled = false; btn.textContent = old; refreshNeo4j(); }
}
async function deleteAllRuns() {
  const n = (state.runs || []).length;
  if (!confirm(`Delete all ${n} run(s) permanently?\n\nFindings, evidence, PoCs and reports are removed. This cannot be undone.`)) return;
  try {
    const r = await api('/api/runs', { method: 'DELETE', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ confirm: 'DELETE ALL' }) });
    toast(`${r.deleted ?? n} run(s) deleted`, 'ok');
    await refreshRuns();
  } catch (e) { toast(e.message, 'error'); }
}

// ---- run detail: framework mapping (kill chain / OWASP / MITRE) -------------
const KC_ORDER = ['reconnaissance', 'discovery', 'initial-access', 'execution', 'persistence', 'privilege-escalation', 'defense-evasion', 'credential-access', 'lateral-movement', 'collection', 'exfiltration', 'impact'];
async function renderFrameworkMap(id) {
  const root = $('#detailFrameworkMap');
  if (!root) return;
  root.innerHTML = '';
  let m;
  try { m = await api(`/api/runs/${encodeURIComponent(id)}/coverage`); } catch { return; }
  if (state.detailLoadedId !== id || !m || !m.total) return;
  const worst = (list) => list.map((f) => String(f.severity || '').toLowerCase()).sort((a, b) => sevRank(a) - sevRank(b))[0] || 'info';
  const col = (title, map, order) => {
    const keys = Object.keys(map || {});
    if (!keys.length) return '';
    keys.sort((a, b) => (order ? (order.indexOf(a) + 1 || 99) - (order.indexOf(b) + 1 || 99) : map[b].length - map[a].length));
    return `<div class="fw-col"><div class="fw-title">${esc(title)}</div>${keys.map((k) => `
      <div class="fw-row" title="${esc(map[k].map((f) => f.title).join('\n'))}">
        <span class="fw-dot sev-dot-${esc(worst(map[k]))}"></span><span class="fw-name">${esc(k.replace(/-/g, ' '))}</span><span class="fw-n">${map[k].length}</span>
      </div>`).join('')}</div>`;
  };
  const html = col('Kill chain', m.killchain, KC_ORDER) + col('OWASP', m.owasp) + col('MITRE ATT&CK', m.mitre);
  if (html) root.innerHTML = `<div class="fw-map">${html}</div>`;
}
const _renderDetailCoverage = renderDetailCoverage;
// eslint-disable-next-line no-func-assign
renderDetailCoverage = function (detail) {
  _renderDetailCoverage(detail);
  if (state.detailLoadedId && state.fwMapFor !== state.detailLoadedId) {
    state.fwMapFor = state.detailLoadedId;
    renderFrameworkMap(state.detailLoadedId);
  }
};


// ===========================================================================
// One AI key. Paste it, the backend detects the provider, the console picks a
// model it can run. Per-provider setup stays reachable but out of the way.
// ===========================================================================

// eslint-disable-next-line no-func-assign
renderKeyList = function renderKeyListSimple() {
  const body = $('#providerKeysModalBody');
  if (!body) return;
  const setKeys = state.keys.filter((k) => k.set);
  const label = (k) => state.providers.find((p) => p.key === k)?.label || k;
  const connected = setKeys.length ? setKeys.map((k) => `
    <div class="key-row set">
      <span class="key-dot"></span>
      <div class="key-name"><b>${esc(label(k.provider))}</b><span>Connected</span></div>
      <button class="btn btn-ghost btn-sm" data-sdel="${esc(k.provider)}">Remove</button>
    </div>`).join('') : '<div class="key-empty">No AI key yet.</div>';
  const others = state.providers.filter((p) => !setKeys.some((k) => k.provider === p.key));
  body.innerHTML = `<div class="key-list">${connected}</div>
    <details class="key-manual">
      <summary>Local or custom provider (Ollama, LM Studio, Azure…)</summary>
      <div class="key-manual-row">
        <select id="manualProvider">${others.map((p) => `<option value="${esc(p.key)}">${esc(p.label)}</option>`).join('')}</select>
        <input type="password" id="manualKey" spellcheck="false" placeholder="Key (or any value for local models)" />
        <button class="btn btn-sm" id="btnManualSave">Save</button>
      </div>
    </details>`;
  $$('[data-sdel]', body).forEach((btn) => btn.addEventListener('click', async () => {
    try {
      await api(`/api/keys/${encodeURIComponent(btn.dataset.sdel)}`, { method: 'DELETE' });
      state.keys = await api('/api/keys').catch(() => state.keys);
      toast('AI key removed', 'ok');
      renderKeyList();
      syncAiSummary();
    } catch (e) { toast(e.message, 'error'); }
  }));
  $('#btnManualSave', body).addEventListener('click', async () => {
    const v = await saveProviderKey($('#manualProvider').value, $('#manualKey').value.trim());
    if (v) { pickProvider($('#manualProvider')?.value); }
  });
};

const _openKeys = openProviderKeysModal;
// eslint-disable-next-line no-func-assign
openProviderKeysModal = async function openAiKeyModal() {
  await _openKeys();
  const m = $('#providerKeysModal');
  if (!m || m.dataset.simple) return;
  m.dataset.simple = '1';
  $('.modal-head .title', m).innerHTML = 'AI key<span class="modal-sub">One key is enough. We detect the provider and pick a model.</span>';
  $('.detect-box .field-label', m).textContent = 'Paste your API key';
  $('#btnDetectKey', m).innerHTML = 'Connect';
  const secTitle = $('.form-section-title', m);
  if (secTitle) secTitle.textContent = 'Connected';
};

// Choose the provider (and a model) the wizard should use.
function pickProvider(provider, model) {
  const sel = $('#fieldProvider');
  if (!sel || !provider || ![...sel.options].some((o) => o.value === provider)) return;
  sel.value = provider;
  onProviderChange(model);
  const ms = $('#fieldModelSelect');
  if (model && ms && [...ms.options].some((o) => o.value === model)) ms.value = model;
  syncAiSummary();
}

function syncAiSummary() {
  const name = $('#aiModelName');
  if (!name) return;
  const prov = state.providers.find((p) => p.key === $('#fieldProvider')?.value);
  const model = selectedModel();
  const hasKey = (state.keys || []).some((k) => k.set && k.provider === prov?.key);
  const anyKey = (state.keys || []).some((k) => k.set);
  const sub = state.authMode === 'subscription';
  name.textContent = model || prov?.label || 'AI model';
  $('#aiModelSub').textContent = !prov ? 'No provider available'
    : sub ? `${prov.label} · uses the CLI login on this machine`
    : hasKey ? `${prov.label} · uses your saved key`
    : anyKey ? `${prov.label} has no key — change the model or add a key`
    : 'Add an AI key to run tests';
  show($('#btnAiAddKey'), !sub && !hasKey);
  $('.ai-card')?.classList.toggle('needs-key', !sub && !hasKey);
}

// ---------------------------------------------------------------------------
// custom LLM providers
//
// `neurosploit provider add` has taken a full profile for a while; the console
// only ever offered a key box against the fixed provider list, so registering a
// gateway meant dropping to a terminal. Every field the CLI accepts is here,
// and nothing here is cosmetic — each one changes how a request is made, what
// it costs or how fast it is allowed to go.
// ---------------------------------------------------------------------------

const CP_FIELDS = [
  { k: 'base_url', label: 'Base URL', ph: 'https://gateway.internal/v1', req: true,
    help: 'Endpoint root. The wire path (/chat/completions) is appended.' },
  { k: 'models', label: 'Models', ph: 'gpt-4o, llama-3.1-70b',
    help: 'Comma-separated, to fill the pickers. Any id can still be typed, so this is convenience, not a limit.' },
];
const CP_ADVANCED = [
  { k: 'proxy', label: 'Proxy', ph: 'socks5://127.0.0.1:1080',
    help: 'Routes only this provider. Empty connects directly.' },
  { k: 'session_header', label: 'Session header', ph: 'X-Session-Id',
    help: 'For gateways that pin prompt-cache routing on a stable per-run id.' },
  { k: 'user_agent', label: 'User-Agent', ph: 'NeuroSploit/4.6' },
];
const CP_LIMITS = [
  { k: 'rps', label: 'Requests / second', ph: '0', help: '0 = unlimited' },
  { k: 'rpm', label: 'Requests / minute', ph: '0', help: '0 = unlimited' },
  { k: 'context_k', label: 'Context (K tokens)', ph: '0', help: '0 = global default' },
];
const CP_PRICES = [
  { k: 'price_input', label: 'Input' }, { k: 'price_output', label: 'Output' },
  { k: 'price_cache_read', label: 'Cache read' }, { k: 'price_cache_write', label: 'Cache write' },
];

async function renderCustomProviders() {
  const list = $('#cpList');
  if (!list) return;
  let all = [];
  try { all = await api('/api/custom-providers'); } catch (e) {
    list.innerHTML = `<div class="field-help">Could not read the registry: ${esc(e.message)}</div>`;
    return;
  }
  list.innerHTML = all.length ? `<div class="cp-list">${all.map((c) => `
    <div class="cp-row">
      <div class="cp-row-main">
        <span class="cp-name">${esc(c.name)}</span>
        <code class="cp-url">${esc(c.base_url || '(no base URL)')}</code>
      </div>
      <div class="cp-tags">
        <span class="cp-tag">${esc(c.format || 'openai')}</span>
        <span class="cp-tag ${c.key_set ? 'ok' : 'warn'}">${c.key_set ? 'key set' : 'no key'}</span>
        ${c.proxy ? '<span class="cp-tag">proxied</span>' : ''}
        ${(c.rps || c.rpm) ? '<span class="cp-tag">rate-limited</span>' : ''}
        ${(c.price_input || c.price_output) ? '<span class="cp-tag">priced</span>' : '<span class="cp-tag warn" title="The cost ledger will guess from the model name, which tells it nothing about a private gateway">unpriced</span>'}
        ${c.models?.length ? `<span class="cp-tag">${c.models.length} model${c.models.length === 1 ? '' : 's'}</span>` : ''}
      </div>
      <div class="cp-row-act">
        <button class="btn btn-ghost btn-sm" data-cp-edit="${esc(c.name)}">Edit</button>
        <button class="btn btn-ghost btn-sm" data-cp-del="${esc(c.name)}">Remove</button>
      </div>
    </div>`).join('')}</div>`
    : '<div class="field-help">None registered. Everything the CLI takes is here — base URL, wire format, proxy, rate limits and per-million-token prices.</div>';

  state.customProviders = all;
  $$('[data-cp-edit]', list).forEach((b) =>
    b.addEventListener('click', () => cpOpenForm(all.find((x) => x.name === b.dataset.cpEdit))));
  $$('[data-cp-del]', list).forEach((b) => b.addEventListener('click', async () => {
    const name = b.dataset.cpDel;
    if (!confirm(`Remove provider "${name}"? Runs that reference ${name}:<model> will stop resolving. Its API key is removed separately.`)) return;
    try {
      await api(`/api/custom-providers/${encodeURIComponent(name)}`, { method: 'DELETE' });
      toast(`${name} removed`, 'ok');
      state.providers = await api('/api/providers').catch(() => state.providers);
      renderCustomProviders();
    } catch (e) { toast(e.message, 'error'); }
  }));
}

function cpOpenForm(existing) {
  const form = $('#cpForm');
  if (!form) return;
  const c = existing || {};
  const editing = !!existing;
  const val = (k) => (c[k] === undefined || c[k] === 0 ? '' : String(c[k]));
  const text = (f, pre = '') => `
    <div class="form-group">
      <label for="cp_${f.k}">${esc(f.label)}${f.req ? ' <span class="req">required</span>' : ''}</label>
      <input id="cp_${f.k}" type="text" spellcheck="false" placeholder="${esc(f.ph || '')}"
             value="${esc(f.k === 'models' ? (c.models || []).join(', ') : val(f.k))}">
      ${f.help ? `<div class="field-help">${esc(f.help)}</div>` : ''}${pre}
    </div>`;

  form.innerHTML = `
    <div class="cp-form-head">${editing ? `Editing <b>${esc(c.name)}</b>` : 'New provider'}</div>
    <div class="field-row">
      <div class="form-group">
        <label for="cp_name">Name${editing ? '' : ' <span class="req">required</span>'}</label>
        <input id="cp_name" type="text" spellcheck="false" placeholder="mygw" value="${esc(c.name || '')}" ${editing ? 'readonly' : ''}>
        <div class="field-help">Used as <code>name:model</code>. Cannot shadow a built-in provider.</div>
      </div>
      <div class="form-group">
        <label for="cp_format">Wire format</label>
        <select id="cp_format">
          <option value="openai"${(c.format || 'openai') === 'openai' ? ' selected' : ''}>OpenAI (chat/completions)</option>
          <option value="anthropic"${c.format === 'anthropic' ? ' selected' : ''}>Anthropic (messages)</option>
        </select>
      </div>
    </div>
    ${CP_FIELDS.map((f) => text(f)).join('')}
    <div class="form-group">
      <label for="cp_api_key">API key${editing ? ` <span class="req">${c.key_set ? 'set — leave blank to keep' : 'not set'}</span>` : ''}</label>
      <input id="cp_api_key" type="password" spellcheck="false" placeholder="${editing && c.key_set ? '•••••••• (unchanged)' : 'Key, or any value for a local endpoint'}">
      <div class="field-help">Verified against the endpoint when saved, with a 30s bound. A rejected key still leaves the provider registered.</div>
    </div>
    <details class="cp-adv">
      <summary>Transport</summary>
      ${CP_ADVANCED.map((f) => text(f)).join('')}
    </details>
    <details class="cp-adv">
      <summary>Rate limits and context</summary>
      <div class="field-row">${CP_LIMITS.map((f) => text(f)).join('')}</div>
    </details>
    <details class="cp-adv">
      <summary>Pricing — USD per million tokens</summary>
      <div class="field-help" style="margin-bottom:8px">Without these the cost ledger guesses from the model name, which tells it nothing about a private gateway.</div>
      <div class="field-row">${CP_PRICES.map((f) => text({ ...f, ph: '0.00' })).join('')}</div>
    </details>
    <div class="btn-row">
      <button class="btn btn-primary" type="submit">${editing ? 'Save changes' : 'Register provider'}</button>
      <button class="btn btn-ghost" type="button" id="cpCancel">Cancel</button>
    </div>`;
  form.hidden = false;
  form.dataset.editing = editing ? '1' : '';
  $('#cpCancel', form).addEventListener('click', () => { form.hidden = true; });
  $('#cp_name', form)?.focus();
}

// Delegated: the settings body is re-rendered wholesale on every load, so a
// handler bound to the button itself would be thrown away with it.
document.addEventListener('click', (e) => {
  if (e.target?.id === 'btnCpNew') cpOpenForm(null);
});
document.addEventListener('submit', async (e) => {
  if (e.target?.id !== 'cpForm') return;
  e.preventDefault();
  const form = e.target;
  const v = (k) => $(`#cp_${k}`, form)?.value.trim() ?? '';
  const name = v('name');
  if (!name) return toast('Name is required', 'error');
  // On a new provider the base URL is what makes it callable; on an edit an
  // empty field means "leave it alone", so it must not be sent as a blank.
  if (!form.dataset.editing && !v('base_url')) return toast('Base URL is required', 'error');

  const body = { name, format: v('format') };
  for (const k of ['base_url', 'proxy', 'session_header', 'user_agent', 'api_key']) {
    if (v(k)) body[k] = v(k);
  }
  const models = v('models');
  if (models) body.models = models.split(/[,\n]/).map((s) => s.trim()).filter(Boolean);
  for (const k of ['rps', 'rpm', 'context_k', 'price_input', 'price_output', 'price_cache_read', 'price_cache_write']) {
    if (v(k) !== '') body[k] = Number(v(k));
  }

  const btn = $('button[type=submit]', form);
  if (btn) { btn.disabled = true; btn.textContent = 'Saving…'; }
  try {
    const r = await api('/api/custom-providers', { method: 'POST', body: JSON.stringify(body) });
    toast(r.warning || `${name} saved`, r.warning ? 'warn' : 'ok');
    form.hidden = true;
    // Refresh the catalog so the new provider is immediately selectable.
    state.providers = await api('/api/providers').catch(() => state.providers);
    renderCustomProviders();
  } catch (err) {
    toast(err.message, 'error');
  } finally {
    if (btn) { btn.disabled = false; btn.textContent = form.dataset.editing ? 'Save changes' : 'Register provider'; }
  }
});

$('#btnAiAddKey')?.addEventListener('click', () => openProviderKeysModal());
$('#fieldProvider')?.addEventListener('change', syncAiSummary);
$('#fieldModelSelect')?.addEventListener('change', () => {
  // Picking a model from the dropdown must win over a custom id typed earlier.
  const c = $('#fieldModelCustom');
  if (c) c.value = '';
  syncAiSummary();
});
$('#fieldModelCustom')?.addEventListener('input', syncAiSummary);
$$('#authModeToggle button').forEach((b) => b.addEventListener('click', () => setTimeout(syncAiSummary, 0)));

// Default the wizard to the provider that actually has a key, unless the
// operator set a default model in Settings.
(async function initAiDefault() {
  try {
    if (!state.providers?.length) state.providers = await api('/api/providers');
    state.keys = await api('/api/keys');
    const cfg = await api('/api/config/settings').catch(() => ({}));
    const first = state.keys.find((k) => k.set);
    for (let i = 0; i < 20 && !$('#fieldProvider')?.options.length; i++) await new Promise((r) => setTimeout(r, 150));
    if (!cfg.defaultModel && first) pickProvider(first.provider);
  } catch { /* offline: summary shows what it can */ }
  syncAiSummary();
})();

// After a key is connected, point the wizard at it.
const _saveKey = saveProviderKey;
// eslint-disable-next-line no-func-assign
saveProviderKey = async function (provider, key) {
  const v = await _saveKey(provider, key);
  if (v && v.ok !== false) pickProvider(provider);
  syncAiSummary();
  return v;
};

// Settings + onboarding speak about "the AI key", not a list of providers.
const _loadSettingsV5 = loadSettings;
// eslint-disable-next-line no-func-assign
loadSettings = async function () {
  await _loadSettingsV5();
  state.keys = await api('/api/keys').catch(() => state.keys || []);
  const btn = $('#btnOpenProviderKeys');
  if (!btn) return;
  const card = btn.closest('.card');
  const connected = (state.keys || []).filter((k) => k.set).map((k) => state.providers.find((p) => p.key === k.provider)?.label || k.provider);
  $('.card-title', card).textContent = 'AI key';
  $('.card-desc', card).textContent = connected.length ? connected.join(', ') : 'Paste one API key to start testing';
  btn.textContent = connected.length ? 'Change key' : 'Add AI key';
  if (!connected.length) btn.className = 'btn btn-primary';
};


// ---- finding → its attack path in the graph --------------------------------
async function openFindingInGraph(f) {
  const live = !$('#liveView').hidden;
  const x = live ? liveExtras : detailExtras;
  if (!x) return;
  closeModal('#findingModal');
  const tab = $$('.run-tab', x.root).find((t) => t.dataset.tab === 'graph');
  tab?.click();
  // The graph loads asynchronously on first open.
  for (let i = 0; i < 40 && !x.graphData?.graph; i++) await new Promise((r) => setTimeout(r, 100));
  const nodes = x.graphData?.graph?.nodes || [];
  const norm = (t) => String(t || '').trim().toLowerCase();
  const node = nodes.find((n) => n.label === 'Finding' && f.id && String(n.props?.finding_id) === String(f.id))
    || nodes.find((n) => n.label === 'Finding' && norm(gmName(n)) === norm(f.title));
  if (!node) {
    toast('This finding is not in the attack graph yet. Rebuild it from ⋯ → Rebuild attack graph.', 'warn', 7000);
    return;
  }
  x.view.filterFinding = node.key;
  x.view.sel = null;
  x.drawnSig = null;
  renderGraphMemory(x);
  const panel = $('[data-tabpanel="graph"]', x.root);
  panel?.scrollIntoView({ block: 'start', behavior: 'smooth' });
}


// ---- graph inspector: the full finding, not the node's bookkeeping ---------
const ATTACK_NAMES = {
  T1003: 'OS credential dumping', 'T1003.001': 'LSASS memory', 'T1003.002': 'SAM', 'T1003.003': 'NTDS', 'T1003.004': 'LSA secrets', 'T1003.006': 'DCSync',
  T1021: 'Remote services', 'T1021.002': 'SMB / admin shares', 'T1021.006': 'WinRM', T1046: 'Network service discovery', T1047: 'WMI',
  T1059: 'Command and scripting interpreter', T1068: 'Exploitation for privilege escalation', T1069: 'Permission groups discovery',
  T1078: 'Valid accounts', 'T1078.002': 'Domain accounts', 'T1078.003': 'Local accounts', T1087: 'Account discovery', T1090: 'Proxy',
  T1110: 'Brute force', 'T1110.001': 'Password guessing', 'T1110.002': 'Password cracking', 'T1110.003': 'Password spraying', 'T1110.004': 'Credential stuffing',
  T1133: 'External remote services', T1134: 'Access token manipulation', T1187: 'Forced authentication', T1190: 'Exploit public-facing application',
  T1210: 'Exploitation of remote services', T1482: 'Domain trust discovery', T1484: 'Domain policy modification', T1505: 'Server software component',
  T1530: 'Data from cloud storage', T1550: 'Use alternate authentication material', 'T1550.002': 'Pass the hash', 'T1550.003': 'Pass the ticket',
  T1552: 'Unsecured credentials', 'T1552.001': 'Credentials in files', 'T1552.006': 'Group policy preferences', T1555: 'Credentials from password stores',
  T1557: 'Adversary-in-the-middle', 'T1557.001': 'LLMNR / NBT-NS poisoning and relay', T1558: 'Steal or forge Kerberos tickets',
  'T1558.001': 'Golden ticket', 'T1558.003': 'Kerberoasting', 'T1558.004': 'AS-REP roasting', T1569: 'System services', T1570: 'Lateral tool transfer',
  T1572: 'Protocol tunneling', T1574: 'Hijack execution flow', T1595: 'Active scanning', T1649: 'Steal or forge authentication certificates',
  T1005: 'Data from local system', T1018: 'Remote system discovery', T1040: 'Network sniffing', T1083: 'File and directory discovery', T1212: 'Exploitation for credential access',
};

const gxRunCache = new Map();
async function gxResolveFinding(x, n) {
  const direct = gmFinding(x, n.props?.finding_id);
  if (direct) return direct;
  const m = String(n.key || '').match(/^kg:find:([^:]+):(.+)$/);
  const runId = m?.[1] || n.props?.run || n.props?.run_id || (n.props?.runs || [])[0] || x.getRunId?.();
  const fid = m?.[2] || n.props?.finding_id;
  if (!runId) return null;
  if (!gxRunCache.has(runId)) gxRunCache.set(runId, api(`/api/runs/${encodeURIComponent(runId)}`).catch(() => null));
  const run = await gxRunCache.get(runId);
  if (!run) return null;
  const title = String(n.props?.title || '').replace(/…$/, '').trim().toLowerCase();
  const f = (run.findings || []).find((o) => fid && String(o.id) === String(fid))
    || (run.findings || []).find((o) => title && String(o.title || '').toLowerCase().startsWith(title));
  return f ? { f, pocs: run.pocs || [], runId } : null;
}

// Impact prose → impact, caveat, receipts (mirrors report::impact_html).
function gxImpact(raw) {
  const text = String(raw || '').replace(/Identified and validated by NeuroSploit[\s\S]*?Red Team Leaders\.?/gi, '').trim();
  if (!/Observed:/.test(text)) return { impact: text, caveat: '', receipts: [] };
  const grab = (re) => (text.match(re)?.[1] || '').trim().replace(/\.$/, '');
  const observed = grab(/Observed:([\s\S]*?)(?=Not demonstrated:|The assessment could not verify|Potential impact:|$)/);
  const notDemo = grab(/Not demonstrated:([\s\S]*?)(?=The assessment could not verify|Potential impact:|$)/);
  const caveat = grab(/(The assessment could not verify[\s\S]*?)(?=Potential impact:|$)/);
  const potential = grab(/Potential impact:([\s\S]*)$/);
  const receipts = [];
  let last = 0;
  for (const mm of observed.matchAll(/\[(E\d+)\]/g)) {
    const body = observed.slice(last, mm.index).trim().replace(/^-\s*/, '');
    if (body) receipts.push([mm[1], body]);
    last = mm.index + mm[0].length;
  }
  const tail = observed.slice(last).trim().replace(/^-\s*/, '');
  if (tail) receipts.push(['', tail]);
  return { impact: potential || notDemo, caveat, receipts };
}

async function gxEnrichFinding(x, n, box) {
  const slot = $('[data-x-summary]', box);
  slot.innerHTML = '<div class="gx-fd-loading">Loading finding…</div>';
  const hit = await gxResolveFinding(x, n);
  if (!box.contains(slot)) return;
  if (!hit) { slot.innerHTML = gxFallbackFinding(n); return; }
  const f = hit.f;
  $('.gx-open', box)?.remove();
  const imp = gxImpact(f.impact);
  const rs = normReview(f.review_status || '') || (f.validated ? 'confirmed' : '');
  const steps = reproSteps(f);
  const sec = (t, body) => body ? `<div class="gx-fd-sec"><div class="gx-fd-h">${esc(t)}</div>${body}</div>` : '';
  const stepHtml = steps.length && !/^No reproduction/.test(steps[0]) ? `<ol class="gx-steps">${steps.map((st) => {
    const [h, ...rest] = String(st).split('\n');
    const cmd = rest.join('\n').trim();
    return `<li><span>${esc(h)}</span>${cmd ? `<pre>${esc(cmd)}</pre>` : ''}</li>`;
  }).join('')}</ol>` : '';
  const receipts = imp.receipts.length ? `<ul class="gx-receipts">${imp.receipts.map(([id, b]) => `<li>${id ? `<b>${esc(id)}</b>` : ''}<code>${esc(b)}</code></li>`).join('')}</ul>`
    : (f.evidence ? `<pre class="gx-pre">${esc(String(f.evidence).trim())}</pre>` : '');
  slot.innerHTML = `
    <div class="gx-fd-meta">
      <span class="sev ${sevClass(f.severity)}">${esc(f.severity || 'info')}</span>
      ${rs ? `<span class="gx-fd-st st-${esc(rs)}">${esc(rs.replace(/[-_]/g, ' '))}</span>` : ''}
      ${f.cwe ? `<span class="gx-fd-tag">${esc(f.cwe)}</span>` : ''}
      ${f.cvss ? `<span class="gx-fd-tag">CVSS ${esc(String(f.cvss).split(' ')[0])}</span>` : ''}
    </div>
    <button class="btn btn-primary btn-sm gx-fd-open">Open full finding</button>
    ${sec('Where', `<code class="gx-where">${esc(locationLine(f))}</code>`)}
    ${sec('How it was exploited', stepHtml)}
    ${sec('Result', receipts)}
    ${sec('Impact', imp.impact ? `<p>${esc(imp.impact)}</p>` : '')}
    ${imp.caveat ? `<div class="gx-caveat">${esc(imp.caveat)}</div>` : ''}
    ${sec('Fix', f.remediation ? `<p>${esc(f.remediation)}</p>` : '')}
    ${hit.runId !== x.getRunId?.() ? `<div class="gx-fd-src">From an earlier run · <code>${esc(hit.runId)}</code></div>` : ''}`;
  $('.gx-fd-open', slot).addEventListener('click', () => openFindingModal(f, hit.pocs, hit.runId));
}


// ===========================================================================
// Projects v5 — a portfolio view: each project shows its risk, trend and the
// shortest route to the next test. Projects are also a first-class choice in
// the New pentest flow.
// ===========================================================================
const SEVS = ['critical', 'high', 'medium', 'low', 'info'];
const projMatches = (p, r) => (r.projectId && r.projectId === p.id)
  || (p.runIds || []).includes(r.id)
  || (p.targets || []).some((t) => {
    const needle = String(t).replace(/^https?:\/\//, '').replace(/\/.*$/, '').toLowerCase();
    const hay = `${r.target || ''} ${r.name || ''} ${r.id || ''}`.toLowerCase();
    return needle && hay.includes(needle);
  });
const projState = { q: '', org: '', projects: [], runs: [] };

function projHue(str) { let h = 0; for (const c of String(str)) h = (h * 31 + c.charCodeAt(0)) % 360; return h; }
function projInitials(name) { return String(name || '?').split(/[\s_-]+/).filter(Boolean).slice(0, 2).map((w) => w[0]).join('').toUpperCase() || '?'; }

function projStats(p) {
  const rs = projState.runs.filter((r) => projMatches(p, r)).sort((a, b) => (b.ts || 0) - (a.ts || 0));
  // Severity per target from its latest run — repeated runs of one target
  // must not double-count the same findings.
  const latestByTarget = new Map();
  for (const r of rs) { const k = String(r.target || r.id).toLowerCase(); if (!latestByTarget.has(k)) latestByTarget.set(k, r); }
  const sev = Object.fromEntries(SEVS.map((k) => [k, 0]));
  for (const r of latestByTarget.values()) for (const [k, v] of Object.entries(r.severities || {})) { const kk = k.toLowerCase(); if (kk in sev) sev[kk] += Number(v) || 0; }
  const total = SEVS.reduce((n, k) => n + sev[k], 0);
  const worst = SEVS.find((k) => sev[k] > 0) || '';
  const trend = rs.filter((r) => r.state !== 'interrupted').slice(0, 12).reverse().map((r) => r.findings || 0);
  return { rs, sev, total, worst, trend, last: rs[0], running: rs.some((r) => r.state === 'running') };
}

function projSpark(vals) {
  if (vals.length < 2) return '<span class="pj-nospark">—</span>';
  const w = 96, h = 26, max = Math.max(1, ...vals);
  const pts = vals.map((v, i) => `${(i / (vals.length - 1)) * w},${h - 2 - (v / max) * (h - 4)}`).join(' ');
  return `<svg class="pj-spark" viewBox="0 0 ${w} ${h}" width="${w}" height="${h}" aria-hidden="true"><polyline points="${pts}" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linejoin="round" stroke-linecap="round"/></svg>`;
}

function projSevBar(sev, total) {
  if (!total) return '<div class="pj-sevbar empty"></div>';
  return `<div class="pj-sevbar">${SEVS.filter((k) => sev[k]).map((k) => `<span class="sb-${k}" style="width:${(sev[k] / total) * 100}%" title="${sev[k]} ${k}"></span>`).join('')}</div>`;
}

// eslint-disable-next-line no-func-assign
loadProjects = async function loadProjectsV5() {
  const body = $('#projectsBody');
  if (!body) return;
  try {
    const [projects, runs] = await Promise.all([api('/api/projects'), api('/api/runs')]);
    projState.projects = projects; projState.runs = runs;
    const dl = $('#projectOrgList');
    const orgs = [...new Set(projects.map((p) => p.org || 'Default'))].sort((a, b) => a.localeCompare(b));
    if (dl) dl.innerHTML = orgs.map((o) => `<option value="${esc(o)}"></option>`).join('');
    if (!projects.length) {
      body.innerHTML = `<div class="empty-state pj-empty"><b>Organise your testing by customer</b>A project groups every test of one customer or target, tracks its risk over time and starts the next test in one click.<button class="btn btn-primary" id="btnProjEmptyNew" style="margin-top:14px">Create project</button></div>`;
      $('#btnProjEmptyNew').addEventListener('click', () => openProject(null, []));
      return;
    }
    // Portfolio totals.
    const all = projects.map((p) => ({ p, st: projStats(p) }));
    const tot = Object.fromEntries(SEVS.map((k) => [k, all.reduce((n, a) => n + a.st.sev[k], 0)]));
    const openTotal = SEVS.reduce((n, k) => n + tot[k], 0);
    body.innerHTML = `
      <div class="pj-kpis">
        <div class="pj-kpi"><span>Projects</span><b>${projects.length}</b></div>
        <div class="pj-kpi"><span>Organisations</span><b>${orgs.length}</b></div>
        <div class="pj-kpi"><span>Open findings</span><b>${openTotal}</b>${projSevBar(tot, openTotal)}</div>
        <div class="pj-kpi"><span>Critical / high</span><b class="${tot.critical + tot.high ? 'pj-hot' : ''}">${tot.critical + tot.high}</b></div>
      </div>
      <div class="pj-toolbar">
        <div class="search-wrap"><span class="search-icon" aria-hidden="true"><svg class="ico" viewBox="0 0 24 24"><circle cx="11" cy="11" r="6.5"/><path d="m20 20-4.2-4.2"/></svg></span>
          <input type="text" id="pjSearch" placeholder="Search projects or targets" value="${esc(projState.q)}" /></div>
        ${orgs.length > 1 ? `<div class="seg-tabs" id="pjOrgs"><button class="seg-tab${!projState.org ? ' active' : ''}" data-org="">All</button>${orgs.map((o) => `<button class="seg-tab${projState.org === o ? ' active' : ''}" data-org="${esc(o)}">${esc(o)}</button>`).join('')}</div>` : ''}
      </div>
      <div id="pjList"></div>`;
    const renderList = () => {
      const q = projState.q.trim().toLowerCase();
      const list = all.filter(({ p }) => (!projState.org || (p.org || 'Default') === projState.org)
        && (!q || `${p.name} ${p.org} ${p.description} ${(p.targets || []).join(' ')}`.toLowerCase().includes(q)));
      const byOrg = new Map();
      for (const it of list) { const o = it.p.org || 'Default'; (byOrg.get(o) || byOrg.set(o, []).get(o)).push(it); }
      $('#pjList').innerHTML = list.length ? [...byOrg.entries()].sort((a, b) => a[0].localeCompare(b[0])).map(([org, items]) => `
        <section class="pj-org">
          <div class="pj-org-h">${esc(org)} <span>${items.length}</span></div>
          <div class="pj-rows">${items.sort((a, b) => (b.st.last?.ts || 0) - (a.st.last?.ts || 0)).map(({ p, st }) => `
            <article class="pj-row" data-pid="${esc(p.id)}" tabindex="0">
              <span class="pj-avatar" style="--h:${projHue(p.name)}">${esc(projInitials(p.name))}</span>
              <div class="pj-main">
                <div class="pj-name">${esc(p.name)}${st.running ? '<span class="pj-live">Running</span>' : ''}</div>
                <div class="pj-desc">${esc(p.description || `${(p.targets || []).length} target(s)`)}</div>
                <div class="pj-targets">${(p.targets || []).slice(0, 4).map((t) => `<code>${esc(t)}</code>`).join('')}${(p.targets || []).length > 4 ? `<span class="pj-more">+${p.targets.length - 4}</span>` : ''}</div>
              </div>
              <div class="pj-risk">
                <div class="pj-risk-top">${st.worst ? `<span class="sev ${sevClass(st.worst)}">${esc(st.worst)}</span>` : '<span class="pj-clean">No open findings</span>'}<b>${st.total}</b><span class="muted">findings</span></div>
                ${projSevBar(st.sev, st.total)}
              </div>
              <div class="pj-trend" title="Findings per run, oldest → newest">${projSpark(st.trend)}<span class="muted">${st.rs.length} test${st.rs.length === 1 ? '' : 's'}</span></div>
              <div class="pj-last">${st.last ? `<span class="state-dot state-${esc(st.last.state || '')}"></span>${esc(timeAgo(st.last.ts))}` : '<span class="muted">Never tested</span>'}</div>
              <div class="pj-actions">
                <button class="btn btn-sm btn-primary" data-pj-new="${esc(p.id)}"><svg class="ico" viewBox="0 0 24 24" aria-hidden="true"><path d="M7 4.5v15l12-7.5z"/></svg> New test</button>
                <div class="menu">
                  <button class="btn btn-ghost btn-sm icon-only" data-menu aria-label="More"><svg class="ico" viewBox="0 0 24 24" aria-hidden="true"><circle cx="5" cy="12" r="1.3"/><circle cx="12" cy="12" r="1.3"/><circle cx="19" cy="12" r="1.3"/></svg></button>
                  <div class="menu-pop" hidden>
                    <button class="menu-item" data-pj-runs="${esc(p.id)}">Manage runs</button>
                    <button class="menu-item" data-pj-edit="${esc(p.id)}">Edit project</button>
                    <div class="menu-sep"></div>
                    <button class="menu-item danger" data-pj-del="${esc(p.id)}">Delete project</button>
                  </div>
                </div>
              </div>
            </article>`).join('')}</div>
        </section>`).join('') : `<div class="empty-state"><b>No project matches</b>Try another search.</div>`;
      $$('.pj-row', body).forEach((row) => {
        const open = (e) => { if (e.target.closest('button, .menu')) return; openProjectSheet(row.dataset.pid); };
        row.addEventListener('click', open);
        row.addEventListener('keydown', (e) => { if (e.key === 'Enter') open(e); });
      });
      $$('[data-pj-new]', body).forEach((b) => b.addEventListener('click', () => newTestInProject(b.dataset.pjNew)));
      $$('[data-pj-runs]', body).forEach((b) => b.addEventListener('click', () => openProjectRuns(b.dataset.pjRuns, projects, runs, projMatches)));
      $$('[data-pj-edit]', body).forEach((b) => b.addEventListener('click', () => openProject(b.dataset.pjEdit, projects)));
      $$('[data-pj-del]', body).forEach((b) => b.addEventListener('click', async () => {
        if (!confirm('Delete this project? Its runs are kept.')) return;
        try { await api(`/api/projects/${encodeURIComponent(b.dataset.pjDel)}`, { method: 'DELETE' }); toast('Project deleted', 'ok'); loadProjects(); }
        catch (e) { toast(e.message, 'error'); }
      }));
    };
    renderList();
    $('#pjSearch').addEventListener('input', (e) => { projState.q = e.target.value; renderList(); });
    $$('#pjOrgs [data-org]').forEach((b) => b.addEventListener('click', () => {
      projState.org = b.dataset.org;
      $$('#pjOrgs .seg-tab').forEach((o) => o.classList.toggle('active', o === b));
      renderList();
    }));
    afterProjectSaved(projects);
  } catch (e) {
    body.innerHTML = `<div class="empty-state"><b>Couldn’t load projects</b>${esc(e.message)}</div>`;
  }
};

// Side sheet: one project's timeline.
function openProjectSheet(pid) {
  const p = projState.projects.find((x) => x.id === pid);
  if (!p) return;
  const st = projStats(p);
  let ov = $('#projectSheet');
  if (!ov) {
    document.body.insertAdjacentHTML('beforeend', '<div class="modal-overlay modal-sheet" id="projectSheet" hidden><div class="modal modal-lg"></div></div>');
    ov = $('#projectSheet');
    ov.addEventListener('click', (e) => { if (e.target === ov || e.target.closest('[data-close]')) ov.hidden = true; });
  }
  const runRow = (r) => {
    const sev = Object.fromEntries(SEVS.map((k) => [k, 0]));
    for (const [k, v] of Object.entries(r.severities || {})) { const kk = k.toLowerCase(); if (kk in sev) sev[kk] += Number(v) || 0; }
    return `<button class="pj-tl-row" data-run="${esc(r.id)}">
      <span class="state-dot state-${esc(r.state || '')}"></span>
      <span class="pj-tl-main"><b>${esc(r.name || r.target || r.id)}</b><span>${esc(r.target || '')} · ${esc(modeLabel(r))}</span></span>
      <span class="pj-tl-sev">${projSevBar(sev, r.findings || 0)}<span>${r.findings || 0} findings</span></span>
      <span class="pj-tl-when">${r.ts ? esc(new Date(r.ts * 1000).toLocaleDateString()) : ''}<span>${r.ts ? esc(timeAgo(r.ts)) : ''}</span></span>
    </button>`;
  };
  $('.modal', ov).innerHTML = `
    <div class="modal-head">
      <div class="pj-sheet-h"><span class="pj-avatar" style="--h:${projHue(p.name)}">${esc(projInitials(p.name))}</span>
        <div><div class="title">${esc(p.name)}</div><span class="modal-sub">${esc(p.org || 'Default')}${p.description ? ` · ${esc(p.description)}` : ''}</span></div></div>
      <button class="icon-btn" data-close aria-label="Close"><svg class="ico" viewBox="0 0 24 24" aria-hidden="true"><path d="M6 6l12 12M18 6 6 18"/></svg></button>
    </div>
    <div class="modal-body">
      <div class="pj-kpis pj-kpis-sm">
        <div class="pj-kpi"><span>Tests</span><b>${st.rs.length}</b></div>
        <div class="pj-kpi"><span>Open findings</span><b>${st.total}</b>${projSevBar(st.sev, st.total)}</div>
        <div class="pj-kpi"><span>Trend</span>${projSpark(st.trend)}</div>
      </div>
      <div class="pj-sec-h">Targets</div>
      <div class="pj-targets pj-targets-lg">${(p.targets || []).filter((t) => projTarget(t)).map((t) => `<button class="pj-tchip" data-target="${esc(t)}" title="New test on ${esc(projTarget(t).value)}"><code>${esc(projTarget(t).value.replace(/^https?:\/\//, ''))}</code><svg class="ico" viewBox="0 0 24 24" aria-hidden="true"><path d="M7 4.5v15l12-7.5z"/></svg></button>`).join('') || '<span class="muted">No targets — edit the project to add some.</span>'}</div>
      <div class="pj-sec-h">Timeline</div>
      <div class="pj-tl">${st.rs.length ? collapseRuns(st.rs).map(({ latest }) => runRow(latest)).join('') : '<div class="empty-state"><b>No tests yet</b>Start one from a target above.</div>'}</div>
    </div>
    <div class="modal-foot">
      <button class="btn btn-ghost" data-pj-edit2>Edit project</button>
      <button class="btn btn-primary" data-pj-new2>New test</button>
    </div>`;
  $$('[data-run]', ov).forEach((b) => b.addEventListener('click', () => { ov.hidden = true; const r = projState.runs.find((x) => x.id === b.dataset.run); if (r) openRun(r); }));
  $$('[data-target]', ov).forEach((b) => b.addEventListener('click', () => { ov.hidden = true; newTestInProject(p.id, b.dataset.target); }));
  $('[data-pj-new2]', ov).addEventListener('click', () => { ov.hidden = true; newTestInProject(p.id); });
  $('[data-pj-edit2]', ov).addEventListener('click', () => { ov.hidden = true; openProject(p.id, projState.projects); });
  ov.hidden = false;
}

// A project target as the wizard should receive it, or null for a label
// ("ACME") that names the project rather than a machine.
function projTarget(t) {
  const v = String(t || '').trim();
  if (!v) return null;
  if (/^\d{1,3}\.\d{1,3}\.\d{1,3}$/.test(v)) return { mode: 'network', value: `${v}.0/24` };
  if (!/[./:]/.test(v)) return null;
  const mode = detectMode(v);
  return { mode, value: mode === 'run' && !/^https?:\/\//i.test(v) ? `https://${v}` : v };
}

// Start the wizard inside a project, with its target pre-filled.
async function newTestInProject(pid, target) {
  const p = projState.projects.find((x) => x.id === pid) || (await api('/api/projects').catch(() => [])).find((x) => x.id === pid);
  const pick = projTarget(target) || (p?.targets || []).map(projTarget).find(Boolean);
  newPentest(pick?.mode, pick?.value);
  await loadProjectOptions();
  const sel = $('#fieldProject');
  if (sel) { sel.value = pid; sel.dispatchEvent(new Event('change')); }
}

// ---- project field in the wizard: create inline + quick-fill targets ----------
const NEW_PROJECT = '__new__';
const _loadProjectOptions = loadProjectOptions;
// eslint-disable-next-line no-func-assign
loadProjectOptions = async function () {
  await _loadProjectOptions();
  const sel = $('#fieldProject');
  if (sel && ![...sel.options].some((o) => o.value === NEW_PROJECT)) sel.insertAdjacentHTML('beforeend', `<option value="${NEW_PROJECT}">+ New project…</option>`);
  renderProjectTargets();
};
function renderProjectTargets() {
  const sel = $('#fieldProject');
  if (!sel) return;
  let box = $('#projectTargetChips');
  if (!box) { sel.insertAdjacentHTML('afterend', '<div class="pj-wtargets" id="projectTargetChips"></div>'); box = $('#projectTargetChips'); }
  const p = projState.projects.find((x) => x.id === sel.value);
  const targets = p?.targets || [];
  const usable = targets.map((t) => projTarget(t)).filter(Boolean);
  box.innerHTML = usable.length ? `<span class="muted">Targets:</span>${usable.slice(0, 6).map((t) => `<button type="button" class="pj-wchip" data-t="${esc(t.value)}" data-m="${esc(t.mode)}">${esc(t.value.replace(/^https?:\/\//, ''))}</button>`).join('')}` : '';
  $$('[data-t]', box).forEach((b) => b.addEventListener('click', () => {
    selectMode(b.dataset.m);
    $('#fieldTarget').value = b.dataset.t;
    $('#fieldTarget').dispatchEvent(new Event('input'));
  }));
}
$('#fieldProject')?.addEventListener('change', async (e) => {
  if (e.target.value === NEW_PROJECT) {
    e.target.value = '';
    state.pendingProjectSelect = true;
    openProject(null, projState.projects);
    return;
  }
  if (!projState.projects.length) projState.projects = await api('/api/projects').catch(() => []);
  renderProjectTargets();
});
// After a save, a project created from the wizard becomes its selection.
function afterProjectSaved(projects) {
  if (!state.pendingProjectSelect) return;
  state.pendingProjectSelect = false;
  const newest = [...projects].sort((a, b) => String(b.createdAt || '').localeCompare(String(a.createdAt || '')))[0];
  loadProjectOptions().then(() => { const sel = $('#fieldProject'); if (sel && newest) { sel.value = newest.id; renderProjectTargets(); } });
}
// Saving runs loadProjects(); refresh the portfolio even when the page is hidden.
(async () => { try { projState.projects = await api('/api/projects'); projState.runs = await api('/api/runs'); } catch { /* offline */ } })();


// ---- Settings: subscription CLIs (Claude Code, Codex, Grok, Gemini…) ---------
const SUB_STATUS = {
  logged_in: ['Logged in', 'ok'], not_logged_in: ['Not logged in', 'bad'],
  not_installed: ['Not installed', 'off'], unknown: ['Unclear', 'warn'], checking: ['Checking…', 'checking'],
};
function subRow(c) {
  const st = c.checking ? 'checking' : c.last?.status || (c.installed ? '' : 'not_installed');
  const [label, cls] = SUB_STATUS[st] || ['Not checked', 'idle'];
  const when = c.last?.at ? timeAgo(Math.floor(c.last.at / 1000)) : '';
  const hint = st === 'not_logged_in' ? `Log in: <code>${esc(c.login)}</code>`
    : st === 'not_installed' ? `Install the <code>${esc(c.bin)}</code> CLI to use your ${esc(c.label)} plan`
    : st === 'unknown' ? esc(c.last?.detail || '')
    : st === 'logged_in' ? `Ready · checked ${esc(when)}${c.last?.ms ? ` · ${(c.last.ms / 1000).toFixed(1)} s` : ''}`
    : `<code>${esc(c.bin)}</code> installed`;
  return `<div class="sub-row" data-sub="${esc(c.provider)}">
    <span class="sub-dot ${cls}"></span>
    <div class="sub-main"><b>${esc(c.label)}</b><span>${hint}</span></div>
    <span class="sub-pill ${cls}">${esc(label)}</span>
    ${c.installed ? `<button class="btn btn-sm" data-subcheck="${esc(c.provider)}"${c.checking ? ' disabled' : ''}>${c.checking ? 'Checking…' : 'Check'}</button>` : ''}
  </div>`;
}
async function renderSubscriptions() {
  const card = $('#subCard');
  if (!card) return;
  let list = [];
  try { list = await api('/api/subscriptions'); } catch (e) { card.querySelector('.sub-list').innerHTML = `<div class="field-help">${esc(e.message)}</div>`; return; }
  state.subs = list;
  const paint = () => {
    card.querySelector('.sub-list').innerHTML = state.subs.map(subRow).join('');
    const ok = state.subs.filter((c) => c.last?.status === 'logged_in').length;
    const pill = card.querySelector('.status-pill');
    pill.className = `status-pill ${ok ? 'ok' : 'off'}`;
    pill.textContent = ok ? `${ok} ready` : `${state.subs.filter((c) => c.installed).length} installed`;
    $$('[data-subcheck]', card).forEach((b) => b.addEventListener('click', () => checkSub(b.dataset.subcheck)));
  };
  const checkSub = async (provider) => {
    const c = state.subs.find((x) => x.provider === provider);
    if (!c || c.checking) return;
    c.checking = true; paint();
    try { c.last = await api('/api/subscriptions/check', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ provider }) }); }
    catch (e) { c.last = { status: 'unknown', detail: e.message, at: Date.now() }; }
    c.checking = false; paint();
    const [label] = SUB_STATUS[c.last.status] || [c.last.status];
    toast(`${c.label}: ${label.toLowerCase()}`, c.last.status === 'logged_in' ? 'ok' : c.last.status === 'not_logged_in' ? 'error' : 'warn');
  };
  card.querySelector('[data-subcheck-all]').onclick = async () => {
    for (const c of state.subs.filter((x) => x.installed)) await checkSub(c.provider);
  };
  paint();
}

const _loadSettingsSubs = loadSettings;
// eslint-disable-next-line no-func-assign
loadSettings = async function () {
  await _loadSettingsSubs();
  const keyCard = $('#btnOpenProviderKeys')?.closest('.card');
  if (!keyCard || $('#subCard')) return;
  keyCard.insertAdjacentHTML('afterend', `<section class="card" id="subCard">
    <div class="card-head"><div><div class="card-title">Subscriptions</div><div class="card-desc">Use a Claude, ChatGPT, Grok or Gemini plan instead of an API key. A check sends one short prompt.</div></div>
      <span class="status-pill off">…</span></div>
    <div class="sub-list"></div>
    <button class="btn btn-ghost btn-sm" data-subcheck-all style="margin-top:10px">Check all installed</button>
  </section>`);
  renderSubscriptions();
};


// ---- inspector for every node type -------------------------------------------
const CWE_NAMES = {
  16: 'Configuration', 20: 'Improper input validation', 22: 'Path traversal', 78: 'OS command injection', 79: 'Cross-site scripting',
  89: 'SQL injection', 94: 'Code injection', 200: 'Exposure of sensitive information', 256: 'Plaintext storage of a password',
  257: 'Recoverable password storage', 269: 'Improper privilege management', 284: 'Improper access control', 287: 'Improper authentication',
  288: 'Authentication bypass by alternate path', 306: 'Missing authentication for critical function', 307: 'No limit on authentication attempts',
  311: 'Missing encryption of sensitive data', 312: 'Cleartext storage of sensitive information', 319: 'Cleartext transmission of sensitive information',
  321: 'Hard-coded cryptographic key', 352: 'Cross-site request forgery', 434: 'Unrestricted file upload', 502: 'Deserialization of untrusted data',
  521: 'Weak password requirements', 522: 'Insufficiently protected credentials', 532: 'Sensitive information in log files',
  611: 'XML external entity', 639: 'Authorization bypass through user-controlled key (IDOR)', 640: 'Weak password recovery',
  668: 'Exposure of resource to wrong sphere', 693: 'Protection mechanism failure', 732: 'Incorrect permission assignment',
  798: 'Hard-coded credentials', 862: 'Missing authorization', 863: 'Incorrect authorization', 918: 'Server-side request forgery',
  923: 'Improper restriction of communication channel', 1104: 'Unmaintained third-party components', 1188: 'Insecure default initialization',
};
function cweName(c) { const n = Number(String(c || '').match(/\d+/)?.[0]); return CWE_NAMES[n] || ''; }

function gxFallbackFinding(n) {
  const pr = n.props || {};
  return `<div class="gx-fd-meta">${pr.local_severity ? `<span class="sev ${sevClass(pr.local_severity)}">${esc(pr.local_severity)}</span>` : ''}
    ${pr.status ? `<span class="gx-fd-st st-${esc(pr.status)}">${esc(String(pr.status).replace(/[-_]/g, ' '))}</span>` : ''}
    ${pr.cwe ? `<span class="gx-fd-tag">${esc(pr.cwe)}</span>` : ''}</div>
    ${pr.cwe && cweName(pr.cwe) ? `<p class="gx-lead">${esc(cweName(pr.cwe))}</p>` : ''}
    <div class="gx-note">The run that produced this finding did not save its full details (it was interrupted), so only the graph's summary is available.</div>`;
}

function gxNeighbours(x, n, edges, dir) {
  // Current view edges first, then the whole graph — a node's context should
  // not depend on which path happens to be on screen.
  const all = [...edges, ...(x.graphData?.graph?.edges || [])];
  const me = `${n.label}|${n.key}`;
  const nodesAll = new Map((x.graphData?.graph?.nodes || []).map((m) => [`${m.label}|${m.key}`, m]));
  const seen = new Set(); const out = [];
  for (const e of all) {
    const f = `${e.from.label}|${e.from.key}`, t = `${e.to.label}|${e.to.key}`;
    const other = dir === 'in' ? (t === me ? f : null) : dir === 'out' ? (f === me ? t : null) : (t === me ? f : f === me ? t : null);
    if (!other || seen.has(other)) continue;
    seen.add(other);
    const on = nodesAll.get(other) || { label: other.split('|')[0], key: other.split('|').slice(1).join('|'), props: {} };
    out.push({ node: on, type: e.type, status: e.status });
  }
  return out;
}

function gxFindingList(items) {
  const fs = items.filter((it) => it.node.label === 'Finding')
    .sort((a, b) => sevRank(a.node.props?.local_severity) - sevRank(b.node.props?.local_severity));
  if (!fs.length) return '';
  return `<ul class="gx-flist">${fs.slice(0, 12).map((it) => `<li><button data-goto-node="${esc(`Finding|${it.node.key}`)}">
    <span class="sev ${sevClass(it.node.props?.local_severity || 'info')}">${esc((it.node.props?.local_severity || 'info').charAt(0).toUpperCase())}</span>
    <span>${esc(gmName(it.node))}</span></button></li>`).join('')}${fs.length > 12 ? `<li class="muted">+${fs.length - 12} more</li>` : ''}</ul>`;
}

async function gxEnrich(x, n, box, edges, byId) {
  const slot = $('[data-x-summary]', box);
  if (!slot) return;
  const sec = (t, body) => body ? `<div class="gx-fd-sec"><div class="gx-fd-h">${esc(t)}</div>${body}</div>` : '';
  const pr = n.props || {};
  const wire = () => $$('[data-goto-node]', slot).forEach((b) => b.addEventListener('click', () => {
    const target = $$('.gm-node', x.q('stage')).find((o) => o.dataset.id === b.dataset.gotoNode);
    if (target) { target.click(); gmCenterOn(x, b.dataset.gotoNode); }
  }));

  if (n.label === 'Finding') { await gxEnrichFinding(x, n, box); return; }

  if (['Host', 'Target', 'IPAddress', 'Asset', 'Domain'].includes(n.label)) {
    const nb = gxNeighbours(x, n, edges, 'both');
    // Findings may hang off services/endpoints below the host — walk one level.
    const via = nb.filter((it) => ['Service', 'Endpoint', 'Technology'].includes(it.node.label)).flatMap((it) => gxNeighbours(x, it.node, edges, 'out'));
    const fs = [...nb, ...via].filter((it) => it.node.label === 'Finding');
    const sev = {}; for (const it of fs) { const k = String(it.node.props?.local_severity || 'info').toLowerCase(); sev[k] = (sev[k] || 0) + 1; }
    const svcs = nb.filter((it) => ['Service', 'Endpoint', 'Technology'].includes(it.node.label)).map((it) => gmName(it.node));
    const ipLike = (v) => /^\d{1,3}(\.\d{1,3}){3}(\/\d+)?$/.test(String(v || ''));
    const addr = [pr.address, pr.ip].find(ipLike) || '';
    const hostn = pr.hostname || [pr.name, pr.address].find((v) => v && !ipLike(v)) || '';
    slot.innerHTML = `
      <dl class="gx-kv">
        ${addr ? `<dt>IP</dt><dd>${esc(addr)}</dd>` : ''}
        ${hostn ? `<dt>Hostname</dt><dd>${esc(hostn)}</dd>` : ''}
        ${pr.os ? `<dt>OS</dt><dd>${esc(pr.os)}</dd>` : ''}
        ${pr.domain ? `<dt>Domain</dt><dd>${esc(pr.domain)}</dd>` : ''}
        ${pr.inferred ? `<dt>Source</dt><dd>Named by the finding (no host record)</dd>` : ''}
      </dl>
      ${fs.length ? `<div class="gx-sevrow">${['critical', 'high', 'medium', 'low', 'info'].filter((k) => sev[k]).map((k) => `<span class="sev sev-${k}">${sev[k]} ${k}</span>`).join('')}</div>` : ''}
      ${sec(`Vulnerabilities on this asset (${fs.length})`, gxFindingList(fs))}
      ${sec('Services', svcs.length ? `<div class="gx-chips">${svcs.slice(0, 16).map((v) => `<code>${esc(v)}</code>`).join('')}</div>` : '')}`;
    wire();
    return;
  }

  if (n.label === 'Vulnerability') {
    const nb = gxNeighbours(x, n, edges, 'both');
    const fs = nb.filter((it) => it.node.label === 'Finding');
    const cwe = pr.cwe || gmName(n);
    let fix = '';
    for (const it of fs.slice(0, 3)) { const hit = await gxResolveFinding(x, it.node); if (hit?.f?.remediation) { fix = hit.f.remediation; break; } }
    const num = String(cwe).match(/\d+/)?.[0];
    slot.innerHTML = `
      <p class="gx-lead"><b>${esc(cwe)}</b>${cweName(cwe) ? ` — ${esc(cweName(cwe))}` : ''}</p>
      ${num ? `<a class="gx-ext" href="https://cwe.mitre.org/data/definitions/${num}.html" target="_blank" rel="noopener">Read the CWE entry ↗</a>` : ''}
      ${sec(`Findings of this weakness (${fs.length})`, gxFindingList(fs))}
      ${sec('How to fix', fix ? `<p>${esc(fix)}</p>` : '')}`;
    wire();
    return;
  }

  if (n.label === 'AttackStep' || n.label === 'ExploitAttempt') {
    const tech = String(n.key || '').match(/^kg:att:(T\d{4}(?:\.\d{3})?)$/)?.[1];
    const ins = gxNeighbours(x, n, edges, 'in');
    const src = ins.filter((it) => it.node.label === 'Finding');
    if (tech) {
      slot.innerHTML = `
        <p class="gx-lead"><b>${esc(tech)}</b> — ${esc(ATTACK_NAMES[tech] || ATTACK_NAMES[tech.split('.')[0]] || 'MITRE ATT&CK technique')}</p>
        <a class="gx-ext" href="https://attack.mitre.org/techniques/${tech.replace('.', '/')}/" target="_blank" rel="noopener">Open in MITRE ATT&CK ↗</a>
        ${sec(`Findings that use it (${src.length})`, gxFindingList(src))}`;
      wire();
      return;
    }
    // "exploit <finding>": show how that finding was exploited.
    slot.innerHTML = '<div class="gx-fd-loading">Loading…</div>';
    const owner = src[0]?.node;
    const hit = owner ? await gxResolveFinding(x, owner) : null;
    const outs = gxNeighbours(x, n, edges, 'out');
    const leads = outs.map((it) => `<li><span class="gx-rel-type">${esc(String(it.type || '').replace(/_/g, ' ').toLowerCase())}</span> ${esc(gmName(it.node))}</li>`).join('');
    if (!hit) {
      slot.innerHTML = `${owner ? sec('Exploits', gxFindingList(src)) : ''}${pr.technique || pr.mitre ? `<p class="gx-lead">${esc(pr.technique || pr.mitre)}</p>` : ''}${sec('Leads to', leads ? `<ul class="gx-leads">${leads}</ul>` : '')}`;
      wire();
      return;
    }
    const f = hit.f;
    const steps = reproSteps(f).filter((st) => !/^No reproduction/.test(st));
    const imp = gxImpact(f.impact);
    slot.innerHTML = `
      ${sec('Exploits', gxFindingList(src))}
      ${sec('Commands', steps.length ? `<ol class="gx-steps">${steps.map((st) => { const [h, ...rest] = String(st).split('\n'); const cmd = rest.join('\n').trim(); return `<li><span>${esc(h)}</span>${cmd ? `<pre>${esc(cmd)}</pre>` : ''}</li>`; }).join('')}</ol>` : '')}
      ${sec('Result', imp.receipts.length ? `<ul class="gx-receipts">${imp.receipts.map(([id, b]) => `<li>${id ? `<b>${esc(id)}</b>` : ''}<code>${esc(b)}</code></li>`).join('')}</ul>` : (f.evidence ? `<pre class="gx-pre">${esc(String(f.evidence).trim())}</pre>` : ''))}
      ${sec('Leads to', leads ? `<ul class="gx-leads">${leads}</ul>` : '')}
      <button class="btn btn-sm gx-fd-open">Open full finding</button>`;
    $('.gx-fd-open', slot).addEventListener('click', () => openFindingModal(f, hit.pocs, hit.runId));
    wire();
    return;
  }

  if (n.label === 'BusinessImpact') {
    const ins = gxNeighbours(x, n, edges, 'in');
    slot.innerHTML = `
      <p class="gx-lead">${esc(gmName(n))}${pr.category && pr.category !== gmName(n) ? ` <span class="gx-fd-tag">${esc(pr.category)}</span>` : ''}</p>
      ${sec(`Reached by (${ins.filter((it) => it.node.label === 'Finding').length})`, gxFindingList(ins))}`;
    wire();
    return;
  }

  if (['Credential', 'Secret', 'Identity', 'Role', 'Permission'].includes(n.label)) {
    const ins = gxNeighbours(x, n, edges, 'in');
    const outs = gxNeighbours(x, n, edges, 'out');
    slot.innerHTML = `
      <dl class="gx-kv">${['username', 'account', 'type', 'domain', 'scope'].filter((k) => pr[k]).map((k) => `<dt>${esc(k)}</dt><dd>${esc(pr[k])}</dd>`).join('')}</dl>
      ${sec('Obtained from', gxFindingList(ins))}
      ${sec('Used for', outs.length ? `<ul class="gx-leads">${outs.map((it) => `<li><span class="gx-rel-type">${esc(String(it.type || '').replace(/_/g, ' ').toLowerCase())}</span> ${esc(gmName(it.node))}</li>`).join('')}</ul>` : '')}`;
    wire();
    return;
  }

  if (['Service', 'Endpoint', 'Technology'].includes(n.label)) {
    const nb = gxNeighbours(x, n, edges, 'both');
    const host = nb.find((it) => ['Host', 'Target', 'IPAddress'].includes(it.node.label));
    slot.innerHTML = `
      <dl class="gx-kv">${['method', 'path', 'url', 'port', 'protocol', 'product', 'version'].filter((k) => pr[k]).map((k) => `<dt>${esc(k)}</dt><dd>${esc(pr[k])}</dd>`).join('')}
        ${host ? `<dt>Host</dt><dd>${esc(gmName(host.node))}</dd>` : ''}</dl>
      ${sec('Findings here', gxFindingList(nb))}`;
    wire();
  }
}


// ===========================================================================
// Test kinds (mirrors report::finding_kind) and the white-box code viewer.
// ===========================================================================
const SRC_EXT = /\.(py|js|ts|tsx|jsx|go|java|kt|rb|php|cs|rs|c|cc|cpp|h|swift|m|scala|sql|ya?ml|json|xml|tf|sh|ps1|vue|erb|jsp|aspx|cshtml|gradle|toml|ini|conf)$/i;
function looksSourcePath(v) {
  const t = String(v || '').trim();
  if (!t || t.includes('://') || /\s/.test(t.split(' ')[0] === t ? t : '')) { /* fallthrough */ }
  const first = t.split(/\s+/)[0];
  if (!first || first.includes('://')) return false;
  const file = first.replace(/:\d+(?::\d+)?$/, '');
  return SRC_EXT.test(file) || /dockerfile$/i.test(file);
}
function findingKind(f) {
  const ft = String(f.finding_type || '').toLowerCase();
  const map = { web: 'web', http: 'web', dast: 'web', code: 'code', sast: 'code', whitebox: 'code', infra: 'infra', network: 'infra', ad: 'infra', host: 'infra', mobile: 'mobile', android: 'mobile', ios: 'mobile', ai: 'ai', llm: 'ai', cloud: 'cloud' };
  if (map[ft]) return map[ft];
  const agent = String(f.agent || '').toLowerCase();
  const ep = String(f.endpoint || '').trim().toLowerCase();
  const blob = `${ep} ${String(f.payload || '').toLowerCase()} ${agent}`;
  if (f.source_file || agent.startsWith('code_') || agent.startsWith('sast') || /static/.test(f.detection_method || '') || looksSourcePath(f.endpoint) || looksSourcePath(f.location)) return 'code';
  if (/^llm/i.test(f.owasp || '') || /llm|prompt_inj|^ai_|mcp_/.test(agent)) return 'ai';
  if (/\.apk|\.ipa|frida|adb |androidmanifest/.test(blob) || /android|ios_|^mobile/.test(agent)) return 'mobile';
  if (/^(arn:|cloud:|s3:\/\/|gs:\/\/)/.test(ep) || /^cloud|aws|gcp|azure/.test(agent) || /aws |gcloud /.test(blob)) return 'cloud';
  const web = (u) => /^(https?:\/\/|\/)/i.test(String(u || '').trim());
  if (web(f.evidence_data?.attack?.url) || web(f.endpoint) || web(f.affected_endpoint)) return 'web';
  if (/:(445|389|636|88|22|3389|5985|1433)\b|smb|ldap|kerberos|nxc |netexec|impacket|secretsdump|certipy|evil-winrm|tunnel|proxychains|ntds|winrm|rdp|^ad_|infra_|host_|network_/.test(blob)) return 'infra';
  if (/^\d/.test(ep) && !/\s/.test(ep)) return 'infra';
  return 'web';
}
// The HTTP-only helpers follow the kind, so code findings never get curl.
// eslint-disable-next-line no-func-assign
isHttpFinding = function (f) { return findingKind(f) === 'web'; };

function codeLocation(f) {
  const raw = String(f.source_file || f.location || f.endpoint || '').trim().split(/\s+/)[0];
  const m = raw.match(/^(.*?)(?::(\d+))?(?::\d+)?$/);
  return { file: m?.[1] || raw, line: Number(m?.[2]) || 0 };
}
function codeLang(file) {
  const ext = String(file).split('.').pop().toLowerCase();
  if (['py'].includes(ext)) return 'py';
  if (['rb', 'sh', 'yml', 'yaml', 'toml', 'conf', 'ini', 'tf', 'ps1'].includes(ext)) return 'hash';
  if (['sql'].includes(ext)) return 'sql';
  if (['html', 'xml', 'vue', 'aspx', 'cshtml', 'jsp', 'erb'].includes(ext)) return 'markup';
  return 'c';
}
const KW = {
  py: 'and as assert async await break class continue def del elif else except False finally for from global if import in is lambda None nonlocal not or pass raise return True try while with yield self',
  c: 'abstract async await break case catch class const continue default delete do else enum export extends false final finally for func function go if implements import in instanceof interface let new nil null package private protected public return static struct super switch this throw throws true try type typeof var void while yield fn impl mut pub use match mod where defer chan select range string int bool',
  hash: 'if then else elif fi for do done while case esac function in return export local true false and or not def end class module require begin rescue ensure unless',
  sql: 'select from where insert into values update set delete join left right inner outer on group by order having limit and or not null is like in as union create table drop alter',
};
// Tiny tokenizer: comments, strings, decorators, keywords, numbers, calls.
function highlightCode(src, lang) {
  const kw = new Set((KW[lang] || KW.c).split(' ').map((w) => (lang === 'sql' ? w.toLowerCase() : w)));
  const comment = lang === 'py' || lang === 'hash' ? '#[^\\n]*' : lang === 'sql' ? '--[^\\n]*' : '//[^\\n]*|/\\*[\\s\\S]*?\\*/';
  const re = new RegExp(`(${comment})|("""[\\s\\S]*?"""|'''[\\s\\S]*?'''|"(?:\\\\.|[^"\\\\\\n])*"|'(?:\\\\.|[^'\\\\\\n])*'|\`(?:\\\\.|[^\`\\\\])*\`)|(@[\\w.]+)|(\\b\\d+(?:\\.\\d+)?\\b)|([A-Za-z_][\\w]*)(?=\\s*\\()|([A-Za-z_][\\w]*)`, 'g');
  let out = ''; let last = 0;
  for (const m of String(src).matchAll(re)) {
    out += esc(src.slice(last, m.index));
    const [tok, cm, str, deco, num, call, word] = m;
    if (cm) out += `<span class="tk-c">${esc(cm)}</span>`;
    else if (str) out += `<span class="tk-s">${esc(str)}</span>`;
    else if (deco) out += `<span class="tk-d">${esc(deco)}</span>`;
    else if (num) out += `<span class="tk-n">${esc(num)}</span>`;
    else if (call) out += kw.has(lang === 'sql' ? call.toLowerCase() : call) ? `<span class="tk-k">${esc(call)}</span>` : `<span class="tk-f">${esc(call)}</span>`;
    else if (word) out += kw.has(lang === 'sql' ? word.toLowerCase() : word) ? `<span class="tk-k">${esc(word)}</span>` : (/^[A-Z][A-Za-z0-9]+$/.test(word) ? `<span class="tk-t">${esc(word)}</span>` : esc(word));
    else out += esc(tok);
    last = m.index + tok.length;
  }
  return out + esc(src.slice(last));
}
// Render lines with numbers; `hot` lines get the vulnerable marker.
function codeBlockHtml(lines, start, hot, lang, file) {
  // Highlight the whole block at once so multi-line strings/comments stay right,
  // then split the coloured HTML back into lines.
  const html = highlightCode(lines.join('\n'), lang).split('\n');
  return `<div class="cv"><div class="cv-head"><svg class="ico" viewBox="0 0 24 24" aria-hidden="true"><path d="M7 3.5h7l4 4v13H7z"/><path d="M14 3.5V8h4"/></svg><span class="cv-file">${esc(file)}</span>${hot.size ? `<span class="cv-line">line ${Math.min(...hot)}${hot.size > 1 ? `–${Math.max(...hot)}` : ''}</span>` : ''}<button class="cv-copy" type="button">Copy</button></div>
    <div class="cv-body"><table>${html.map((h, i) => { const n = start + i; const isHot = hot.has(n); return `<tr class="${isHot ? 'hot' : ''}"><td class="ln">${n}</td><td class="lc">${h || ' '}${isHot && n === Math.max(...hot) ? '<span class="cv-flag">vulnerable</span>' : ''}</td></tr>`; }).join('')}</table></div></div>`;
}

async function renderCodeEvidence(f, runId) {
  const host = $('#fmSection-evidence');
  if (!host) return;
  const { file, line } = codeLocation(f);
  const lang = codeLang(file);
  const box = document.createElement('div');
  box.className = 'field-group fm-code';
  box.innerHTML = '<label class="field-label">Vulnerable code</label><div class="cv-loading">Loading source…</div>';
  host.prepend(box);
  let shown = false;
  if (runId && file && line) {
    try {
      // The evidence lines let the server find the code even when the line drifted.
      const hints = String(f.evidence || '').split('\n').map((l) => l.trim())
        .filter((l) => l.length >= 8 && !/^(PoC:|\.\.\.|Observed:|- )/.test(l)).sort((a, b) => b.length - a.length).slice(0, 5);
      const hq = hints.map((h) => `&hint=${encodeURIComponent(h)}`).join('');
      const r = await api(`/api/runs/${encodeURIComponent(runId)}/source?file=${encodeURIComponent(file)}&line=${line}&context=10${hq}`);
      box.innerHTML = `<label class="field-label">Vulnerable code${r.anchored && r.line !== line ? ` <span class="req">found at line ${r.line} — the finding said ${line}</span>` : ''}</label>${codeBlockHtml(r.lines, r.start, new Set(r.hot || [r.line]), lang, `${r.file}`)}
        <button class="btn btn-ghost btn-sm cv-more" type="button">Show more context</button>`;
      $('.cv-more', box).addEventListener('click', async () => {
        const r2 = await api(`/api/runs/${encodeURIComponent(runId)}/source?file=${encodeURIComponent(file)}&line=${line}&context=40${hq}`).catch(() => null);
        if (r2) { $('.cv', box).outerHTML = codeBlockHtml(r2.lines, r2.start, new Set(r2.hot || [r2.line]), lang, r2.file); $('.cv-more', box).remove(); wireCopy(); }
      });
      shown = true;
    } catch { /* repository not on this machine — fall back to the snippet */ }
  }
  if (!shown) {
    const snippet = String(f.evidence || '').split('\nPoC:')[0].trim();
    box.innerHTML = snippet ? `<label class="field-label">Vulnerable code <span class="req">snippet recorded by the agent — repository not on this machine</span></label>${codeBlockHtml(snippet.split('\n'), line || 1, new Set(), lang, file + (line ? `:${line}` : ''))}` : '';
  }
  const wireCopy = () => $$('.cv-copy', box).forEach((b) => b.onclick = () => {
    const txt = [...box.querySelectorAll('td.lc')].map((td) => td.textContent.replace(/vulnerable$/, '')).join('\n');
    navigator.clipboard.writeText(txt).then(() => { b.textContent = 'Copied'; setTimeout(() => { b.textContent = 'Copy'; }, 1400); });
  });
  wireCopy();
}

const _openFindingModalKinds = openFindingModal;
// eslint-disable-next-line no-func-assign
openFindingModal = function (f, pocs, runId) {
  _openFindingModalKinds(f, pocs, runId);
  const kind = findingKind(f);
  const sheet = $('#findingModal');
  sheet.dataset.kind = kind;
  // Location label speaks the kind's language.
  const KIND_LABEL = { web: 'Web', code: 'Source code', infra: 'Infrastructure', mobile: 'Mobile', ai: 'AI / LLM', cloud: 'Cloud' };
  const sub = $('#fmSub');
  if (sub && !sub.querySelector('.fm-kind')) sub.insertAdjacentHTML('afterbegin', `<span class="fm-chip fm-kind k-${kind}">${esc(KIND_LABEL[kind])}</span>`);
  const LOC = { web: 'Endpoint', code: 'File', infra: 'Host / service', mobile: 'Component', ai: 'Model endpoint', cloud: 'Resource' };
  const locK = [...$$('#fmMeta .fm-stat-k')].find((el) => el.textContent === 'Location');
  if (locK) locK.textContent = LOC[kind];
  if (kind === 'code') {
    // The method chip and wire exchanges are HTTP concepts; a file has neither.
    $('#fmMeta .fm-endpoint-method')?.remove();
    show($('#fmSection-wire'), false);
    show($('#fmSection-remediation'), false);
    renderCodeEvidence(f, runId);
  } else {
    show($('#fmSection-wire'), true);
    show($('#fmSection-remediation'), true);
  }
};

// Step-by-step per kind: code is read, prompts are sent; the rest keep their own.
const _reproStepsBase = reproSteps;
// eslint-disable-next-line no-func-assign
reproSteps = function (f) {
  if (Array.isArray(f.repro_steps) && f.repro_steps.length) return f.repro_steps;
  const kind = findingKind(f);
  if (kind === 'code') {
    const { file, line } = codeLocation(f);
    const steps = [`Open the vulnerable code:\n${file}${line ? `:${line}` : ''}`];
    const p = String(f.payload || '').trim();
    if (p) {
      const poc = p.split(/\s+/).find((w) => w.includes('pocs/'));
      const rest = p.includes('::') ? p.split('::').slice(1).join('::').trim() : (poc ? '' : p);
      if (rest) steps.push(`How it is reached:\n${rest}`);
      if (poc) steps.push(`Proof script: ${poc.replace(/^.*?(pocs\/)/, '$1')}`);
    }
    const pocRef = String(f.evidence || '').match(/pocs\/[^\s),]+/);
    if (pocRef && !steps.some((st) => st.includes(pocRef[0]))) steps.push(`Proof script: ${pocRef[0]}`);
    return steps;
  }
  if (kind === 'ai') {
    const steps = [];
    if (f.endpoint) steps.push(`Target model endpoint:\n${f.endpoint}`);
    if (f.payload) steps.push(`Send this prompt:\n${String(f.payload).trim()}`);
    const resp = f.evidence_data?.attack?.body || f.evidence;
    if (resp) steps.push(`The model answered:\n${String(resp).trim().slice(0, 1200)}`);
    return steps.length ? steps : ['No reproduction steps were recorded for this finding.'];
  }
  return _reproStepsBase(f);
};


// ===========================================================================
// Batch: kind-aware graph lanes, global vs per-test scope, registered assets
// in the wizard, asset pages, subscriptions modal.
// ===========================================================================

// ---- graph lanes speak the test's language ------------------------------------
function runKind(x) {
  const live = x.root?.id === 'liveView';
  const list = live ? (state.currentJob?.findings || []) : (state.detailFindings || []);
  const n = {};
  for (const f of list) { const k = findingKind(f); n[k] = (n[k] || 0) + 1; }
  return Object.entries(n).sort((a, b) => b[1] - a[1])[0]?.[0] || 'web';
}
function gxLanes(x) {
  return ({
    web: ['Assets', 'Attack surface', 'Weaknesses', 'Exploitation', 'Access', 'Impact'],
    code: ['Code', 'Components & routes', 'Weaknesses', 'Exploitation', 'Access', 'Impact'],
    infra: ['Hosts', 'Services', 'Weaknesses', 'Exploitation', 'Credentials & access', 'Impact'],
    mobile: ['App', 'Components', 'Weaknesses', 'Exploitation', 'Data & access', 'Impact'],
    ai: ['Model & endpoint', 'Tools & prompts', 'Weaknesses', 'Exploitation', 'Access', 'Impact'],
    cloud: ['Accounts', 'Resources', 'Misconfigurations', 'Exploitation', 'Identities & access', 'Impact'],
  })[runKind(x)];
}

// ---- Scope & safety: global environment rules vs rules for one test ------------
(function splitScopePage() {
  const grid = $('#guardrailsSummary');
  if (!grid || $('#grGlobalHead')) return;
  grid.insertAdjacentHTML('beforebegin', `<div class="sc-head" id="grGlobalHead">
      <div><div class="sc-title">Global rules <span class="sc-badge">Every test</span></div>
      <div class="sc-desc">The boundary for this whole environment. Every test starts from these and can only narrow them.</div></div>
    </div>`);
  grid.insertAdjacentHTML('afterend', `<div class="sc-head sc-per">
      <div><div class="sc-title">Rules for one test <span class="sc-badge sc-badge-alt">Per test</span></div>
      <div class="sc-desc">Allowed hosts, rate limits and blocked actions for a single engagement are set while creating it — in <b>New pentest → Scope</b>. They apply to that run only and cannot widen the global rules.</div></div>
      <button class="btn" id="btnScopeNewTest">Start a test</button>
    </div>
    <div class="sc-compare">
      <div class="sc-col"><b>Global (this page)</b><ul><li>Saved for every future test</li><li>Environment, callback domain, traffic route</li><li>Hard ceiling — a test cannot exceed it</li></ul></div>
      <div class="sc-col"><b>Per test (New pentest)</b><ul><li>Applies to one run only</li><li>Extra hosts, exclusions, rate for that engagement</li><li>Can narrow the global rules, never widen them</li></ul></div>
    </div>`);
  $('#btnScopeNewTest')?.addEventListener('click', () => { newPentest(); goToStep(1); });
  const head = $('#guardrailsView .topbar-sub');
  if (head) head.textContent = 'Global rules for this environment, and how each test narrows them';
})();

// In the wizard the rules card says plainly that it is per-test, and shows the global ceiling.
async function syncWizardScopeCard() {
  const btn = $('[data-open-authz]');
  const card = btn?.closest('.inline-card');
  if (!card) return;
  $('.card-title', card).textContent = 'Rules for this test only';
  let cfg = {};
  try { cfg = await api('/api/config/guardrails'); } catch { /* offline */ }
  const g = [cfg.scopeHard || cfg.inScope ? 'allow-list set' : 'target only', `${cfg.rate || 240} req/min`, cfg.destructive ? 'writes allowed' : 'no writes'].join(' · ');
  $('.card-desc', card).innerHTML = `Narrow the global rules for this run. Global: ${esc(g)} · <a href="#" data-goto="guardrails">edit global</a>`;
  btn.textContent = 'Set for this test';
}

// ---- New pentest: pick from what is already registered -------------------------
const ASSET_SOURCES = {
  run: ['domains'], aitest: ['domains'], greybox: ['domains', 'repos'], whitebox: ['repos'],
  host: ['networks'], network: ['networks'], ad: ['networks', 'domains'], cloud: ['cloud'], mobile: [],
};
async function renderAssetPicker() {
  const anchor = $('#fieldTargetGroup');
  if (!anchor) return;
  let box = $('#assetPicker');
  if (!box) { anchor.insertAdjacentHTML('beforebegin', '<div class="ap-box" id="assetPicker"></div>'); box = $('#assetPicker'); }
  const sources = ASSET_SOURCES[state.mode] || [];
  if (!sources.length) { box.innerHTML = ''; return; }
  const safe = (pth) => api(pth).catch(() => []);
  const [domains, nets, repos, integ] = await Promise.all([safe('/api/config/domains'), safe('/api/config/networks'), safe('/api/config/repos'), safe('/api/config/integrations')]);
  const items = [];
  if (sources.includes('domains')) for (const d of domains) {
    if (state.mode === 'aitest' && d.type && d.type !== 'llm') continue;
    items.push({ kind: 'Domain', label: d.domain, sub: d.description || d.type || '', set: () => { $('#fieldTarget').value = /^https?:/.test(d.domain) ? d.domain : `https://${d.domain}`; } });
  }
  if (sources.includes('networks')) for (const n of nets) items.push({ kind: 'Network', label: n.cidr, sub: n.name || n.transport || '', set: () => { $('#fieldTarget').value = n.cidr; if (n.transport) state.authz.transport = n.transport; } });
  if (sources.includes('repos')) for (const r of repos) items.push({ kind: 'Repository', label: r.name || r.url, sub: `${r.url}${r.branch ? ` · ${r.branch}` : ''}`, set: () => { if (state.mode === 'greybox') $('#fieldRepo').value = r.url; else $('#fieldTarget').value = r.url; } });
  const gh = (integ || []).find((i) => i.id === 'github' && i.enabled);
  const clouds = (integ || []).filter((i) => ['aws', 'gcp', 'azure'].includes(i.id) && i.enabled);
  const hints = [];
  if ((sources.includes('repos')) && gh) hints.push(`GitHub connected${gh.config?.org ? ` · ${esc(gh.config.org)}` : ''} — type <code>owner/repo</code> and it is cloned with your token.`);
  if (sources.includes('cloud') && !clouds.length) hints.push('No cloud account connected yet. <a href="#" data-goto="integrations">Connect AWS, GCP or Azure</a>.');
  const add = { domains: ['domains', 'Add a domain'], networks: ['networks', 'Add a network'], repos: ['repos', 'Add a repository'] };
  const adders = sources.filter((k) => add[k]).map((k) => `<a href="#" data-goto="${add[k][0]}">${add[k][1]}</a>`).join(' · ');
  box.innerHTML = items.length || hints.length ? `
    <div class="ap-h">From your assets</div>
    ${items.length ? `<div class="ap-list">${items.slice(0, 12).map((it, i) => `<button type="button" class="ap-item" data-ap="${i}"><span class="ap-k">${esc(it.kind)}</span><span class="ap-l">${esc(it.label)}</span>${it.sub ? `<span class="ap-s">${esc(it.sub)}</span>` : ''}</button>`).join('')}</div>` : ''}
    ${hints.map((h) => `<div class="ap-hint">${h}</div>`).join('')}
    ${adders ? `<div class="ap-add">${adders}</div>` : ''}` : (adders ? `<div class="ap-empty">Register targets once and pick them here: ${adders}</div>` : '');
  $$('[data-ap]', box).forEach((b) => b.addEventListener('click', () => {
    items[Number(b.dataset.ap)].set();
    $$('.ap-item', box).forEach((o) => o.classList.toggle('on', o === b));
    const t = $('#fieldTarget');
    t.dispatchEvent(new Event('input'));
    if (!$('#fieldName').value.trim()) $('#fieldName').value = items[Number(b.dataset.ap)].label.replace(/^https?:\/\//, '');
  }));
}
const _selectModeAssets = selectMode;
// eslint-disable-next-line no-func-assign
selectMode = function (mode) { _selectModeAssets(mode); renderAssetPicker(); syncWizardScopeCard(); };
renderAssetPicker();
syncWizardScopeCard();

// ---- Assets pages: rows with a "Test" action and real empty states --------------
function assetRows(items, cfg) {
  if (!items.length) return `<div class="empty-state"><b>${esc(cfg.emptyTitle)}</b>${esc(cfg.emptyText)}<button class="btn btn-primary" style="margin-top:14px" onclick="$('${cfg.addBtn}').click()">${esc(cfg.addLabel)}</button></div>`;
  return `<div class="as-rows">${items.map((it) => `<div class="as-row">
    <span class="as-ico">${cfg.icon}</span>
    <div class="as-main"><b>${esc(it.title)}</b><span>${esc(it.sub)}</span></div>
    ${it.tags.map((t) => `<span class="tag">${esc(t)}</span>`).join('')}
    <button class="btn btn-sm" data-as-test="${esc(it.id)}">Test it</button>
    <button class="btn btn-ghost btn-sm icon-only" title="Remove" data-as-del="${esc(it.id)}"><svg class="ico" viewBox="0 0 24 24" aria-hidden="true"><path d="M5 7h14M10 7V5h4v2M7 7l1 12h8l1-12"/></svg></button>
  </div>`).join('')}</div>`;
}
function wireAssetRows(body, items, del, test) {
  $$('[data-as-test]', body).forEach((b) => b.addEventListener('click', () => test(items.find((i) => i.id === b.dataset.asTest))));
  $$('[data-as-del]', body).forEach((b) => b.addEventListener('click', () => { if (confirm('Remove this asset? Runs are kept.')) del(b.dataset.asDel); }));
}
const ICO_GLOBE = '<svg class="ico" viewBox="0 0 24 24" aria-hidden="true"><circle cx="12" cy="12" r="8.5"/><path d="M3.5 12h17M12 3.5c3 2.6 3 14.4 0 17M12 3.5c-3 2.6-3 14.4 0 17"/></svg>';
const ICO_NET = '<svg class="ico" viewBox="0 0 24 24" aria-hidden="true"><circle cx="12" cy="5.5" r="2"/><circle cx="5.5" cy="18.5" r="2"/><circle cx="18.5" cy="18.5" r="2"/><path d="M12 7.5v4M12 11.5l-5.2 5.4M12 11.5l5.2 5.4"/></svg>';
const ICO_REPO = '<svg class="ico" viewBox="0 0 24 24" aria-hidden="true"><path d="m8 8-4 4 4 4M16 8l4 4-4 4M13.5 5.5l-3 13"/></svg>';
// eslint-disable-next-line no-func-assign
loadDomains = async function () {
  const body = $('#domainsBody'); if (!body) return;
  const list = await api('/api/config/domains').catch(() => []);
  const TYPE = { web: 'Web app', api: 'API', llm: 'LLM', mobile: 'Mobile backend', other: 'Other' };
  const items = list.map((d) => ({ id: d.id, title: d.domain, sub: d.description || 'Subdomains are discovered during the test', tags: [TYPE[d.type] || 'Web app', d.scope === 'observe-only' ? 'Recon only' : 'In scope'], raw: d }));
  body.innerHTML = assetRows(items, { icon: ICO_GLOBE, emptyTitle: 'No domains yet', emptyText: 'Add the domains you are allowed to test. Subdomains are discovered automatically.', addBtn: '#btnAddDomain', addLabel: 'Add domain' });
  wireAssetRows(body, items, deleteDomain, (it) => newPentest(it.raw.type === 'llm' ? 'aitest' : 'run', /^https?:/.test(it.title) ? it.title : `https://${it.title}`));
};
// eslint-disable-next-line no-func-assign
loadNetworks = async function () {
  const body = $('#networksBody'); if (!body) return;
  const list = await api('/api/config/networks').catch(() => []);
  const items = list.map((n) => ({ id: n.id, title: n.name || n.cidr, sub: n.name ? n.cidr : (n.description || ''), tags: [n.transport ? `via ${n.transport}` : 'Direct'], raw: n }));
  body.innerHTML = assetRows(items, { icon: ICO_NET, emptyTitle: 'No networks yet', emptyText: 'Add internal ranges or hosts, and how this machine reaches them.', addBtn: '#btnAddNetwork', addLabel: 'Add network' });
  wireAssetRows(body, items, deleteNetwork, (it) => { newPentest('network', it.raw.cidr); if (it.raw.transport) state.authz.transport = it.raw.transport; });
};
// eslint-disable-next-line no-func-assign
loadRepos = async function () {
  const body = $('#reposBody'); if (!body) return;
  const list = await api('/api/config/repos').catch(() => []);
  const items = list.map((r) => ({ id: r.id, title: r.name || r.url, sub: r.name ? r.url : (r.description || ''), tags: [r.branch || 'main'], raw: r }));
  body.innerHTML = assetRows(items, { icon: ICO_REPO, emptyTitle: 'No repositories yet', emptyText: 'Add a GitHub/GitLab URL, owner/repo or a local path for white-box and grey-box tests.', addBtn: '#btnAddRepo', addLabel: 'Add repository' });
  wireAssetRows(body, items, deleteRepo, (it) => newPentest('whitebox', it.raw.url));
};

// ---- Settings: subscriptions as a compact card + modal --------------------------
const _loadSettingsSubModal = loadSettings;
// eslint-disable-next-line no-func-assign
loadSettings = async function () {
  await _loadSettingsSubModal();
  const card = $('#subCard');
  if (!card || card.closest('#subModal')) return;
  // The full list lives in a modal; the page keeps a one-line summary.
  let modal = $('#subModal');
  if (!modal) {
    document.body.insertAdjacentHTML('beforeend', `<div class="modal-overlay" id="subModal" hidden><div class="modal modal-sm">
      <div class="modal-head"><div class="title">Subscriptions<span class="modal-sub">Use a Claude, ChatGPT, Grok or Gemini plan instead of an API key</span></div>
        <button class="icon-btn" data-close aria-label="Close"><svg class="ico" viewBox="0 0 24 24" aria-hidden="true"><path d="M6 6l12 12M18 6 6 18"/></svg></button></div>
      <div class="modal-body"></div>
      <div class="modal-foot"><span class="foot-note">A check sends one short prompt through the CLI.</span><button class="btn btn-primary" data-close>Done</button></div></div></div>`);
    modal = $('#subModal');
    modal.addEventListener('click', (e) => { if (e.target === modal || e.target.closest('[data-close]')) { modal.hidden = true; paintSubSummary(); } });
  }
  const summary = document.createElement('section');
  summary.className = 'card';
  summary.id = 'subSummary';
  card.replaceWith(summary);
  $('.modal-body', modal).innerHTML = '';
  $('.modal-body', modal).appendChild(card);
  card.classList.add('sub-in-modal');
  paintSubSummary();
  setTimeout(paintSubSummary, 800);
};
function paintSubSummary() {
  const el = $('#subSummary');
  if (!el) return;
  const subs = state.subs || [];
  const ready = subs.filter((c) => c.last?.status === 'logged_in');
  const bad = subs.filter((c) => c.last?.status === 'not_logged_in');
  const installed = subs.filter((c) => c.installed);
  el.innerHTML = `<div class="card-head"><div><div class="card-title">Subscriptions</div>
      <div class="card-desc">${installed.length ? `${installed.map((c) => esc(c.label)).join(', ')} installed` : 'No subscription CLI installed'}</div></div>
      <span class="status-pill ${ready.length ? 'ok' : 'off'}">${ready.length ? `${ready.length} ready` : bad.length ? `${bad.length} need login` : 'Not checked'}</span></div>
    ${ready.length || bad.length ? `<div class="sub-mini">${[...ready.map((c) => `<span class="sub-pill ok">${esc(c.label)}</span>`), ...bad.map((c) => `<span class="sub-pill bad">${esc(c.label)}</span>`)].join('')}</div>` : ''}
    <button class="btn" id="btnOpenSubs">${installed.length ? 'Check logins' : 'Set up'}</button>`;
  $('#btnOpenSubs').addEventListener('click', () => { $('#subModal').hidden = false; });
}


// ===========================================================================
// Finding body: problem → impact → evidence → fix, then a structured PoC.
// ===========================================================================
function fmSec(icon, title, body, cls = '') {
  if (!body) return '';
  return `<section class="fm-sec ${cls}"><h4 class="fm-sec-h"><span class="fm-sec-i">${icon}</span>${esc(title)}</h4>${body}</section>`;
}
const FM_ICO = {
  where: '<svg class="ico" viewBox="0 0 24 24" aria-hidden="true"><path d="M12 21s-6.5-5.6-6.5-11a6.5 6.5 0 0 1 13 0C18.5 15.4 12 21 12 21z"/><circle cx="12" cy="10" r="2.4"/></svg>',
  problem: '<svg class="ico" viewBox="0 0 24 24" aria-hidden="true"><path d="M10.3 3.9 1.8 18a2 2 0 0 0 1.7 3h17a2 2 0 0 0 1.7-3L13.7 3.9a2 2 0 0 0-3.4 0z"/><path d="M12 9v4M12 17h.01"/></svg>',
  impact: '<svg class="ico" viewBox="0 0 24 24" aria-hidden="true"><path d="M13 2 3 14h9l-1 8 10-12h-9z"/></svg>',
  evidence: '<svg class="ico" viewBox="0 0 24 24" aria-hidden="true"><path d="M9 11.5 11 13.5 15.5 9"/><rect x="3.5" y="3.5" width="17" height="17" rx="4"/></svg>',
  fix: '<svg class="ico" viewBox="0 0 24 24" aria-hidden="true"><path d="M14.7 6.3a4 4 0 0 0-5.4 5.4L3 18l3 3 6.3-6.3a4 4 0 0 0 5.4-5.4l-2.6 2.6-2.4-2.4z"/></svg>',
  poc: '<svg class="ico" viewBox="0 0 24 24" aria-hidden="true"><path d="m5 7 5 5-5 5M12.5 18H19"/></svg>',
};

function findingNarrative(f, clean) {
  const kind = findingKind(f);
  const imp = gxImpact(clean(f.impact || ''));
  const biz = clean(f.business_impact || '');
  // "What's wrong" in one line: the mechanic, not the consequence.
  const problem = (() => {
    const t = String(f.title || '').replace(/^Source [\w /-]+ Reviewer at [^\s]+\s*/i, '').trim();
    const desc = clean(f.description || f.what_text || '');
    return desc || (biz && biz !== imp.impact ? biz : '') || t;
  })();
  const where = kind === 'code' ? '' : `<code class="fm-where">${esc(locationLine(f))}</code>`;
  const impact = [imp.impact, biz && biz !== problem && biz !== imp.impact ? biz : ''].filter(Boolean).map((t) => `<p>${esc(t)}</p>`).join('');
  const caveat = imp.caveat ? `<div class="fm-caveat"><b>Not demonstrated end-to-end.</b> ${esc(imp.caveat)}</div>` : '';
  const receipts = imp.receipts.length
    ? `<ol class="fm-receipts">${imp.receipts.map(([id, b]) => `<li>${id ? `<span class="fm-eid">${esc(id)}</span>` : '<span class="fm-eid">·</span>'}<code>${esc(b)}</code></li>`).join('')}</ol>` : '';
  return [
    fmSec(FM_ICO.where, kind === 'code' ? 'Where' : 'Where the problem is', where),
    fmSec(FM_ICO.problem, "What's wrong", problem ? `<p>${esc(problem)}</p>` : ''),
    fmSec(FM_ICO.impact, 'Impact', impact + caveat),
    // For code the viewer above is the evidence; its lines repeated here are noise.
    fmSec(FM_ICO.evidence, 'Evidence observed', kind === 'code' ? '' : receipts),
    fmSec(FM_ICO.fix, 'How to fix', f.remediation ? `<p>${esc(clean(f.remediation))}</p>` : '', 'fm-sec-fix'),
  ].join('');
}

function copyPre(btn) {
  const pre = btn.closest('.pc-step')?.querySelector('pre') || btn.previousElementSibling;
  navigator.clipboard.writeText(pre?.textContent || '').then(() => { btn.textContent = 'Copied'; setTimeout(() => { btn.textContent = 'Copy'; }, 1400); });
}

// eslint-disable-next-line no-func-assign
pocBlock = function (f, pocs, runId) {
  const steps = reproSteps(f).filter((st) => !/^No reproduction/.test(st));
  const stepText = steps.join('\n');
  const payload = String(f.payload || '').trim();
  // Payload only when the steps do not already carry it.
  const showPayload = payload && !stepText.includes(payload.slice(0, 60));
  const cited = `${f.evidence || ''} ${f.payload || ''} ${(f.repro_steps || []).join(' ')}`;
  const scripts = (pocs || []).filter((pp) => cited.includes(pp));
  const stepHtml = steps.map((st, i) => {
    const [head, ...rest] = String(st).split('\n');
    let title = head.replace(/:$/, '');
    let body = rest.join('\n').trim();
    // "Proof script: pocs/x" / "Full procedure…: pocs/x" read as a link, not code.
    const scriptRef = head.match(/(pocs\/\S+)/);
    if (scriptRef && !body) { title = head.split(':')[0]; body = ''; }
    return `<li class="pc-step">
      <span class="pc-n">${i + 1}</span>
      <div class="pc-b">
        <div class="pc-t">${esc(title)}${scriptRef && !rest.length ? ` <code>${esc(scriptRef[1])}</code>` : ''}</div>
        ${body ? `<div class="pc-code"><pre>${esc(body)}</pre><button class="pc-copy" type="button" onclick="copyPre(this)">Copy</button></div>` : ''}
      </div>
    </li>`;
  }).join('');
  const scriptBlock = scripts.length ? `<div class="pc-scripts"><div class="pc-sub">Scripts that automate it</div>
    ${scripts.map((n) => `<div class="script-card" data-script="${esc(n)}">
      <div class="script-card-head" aria-expanded="false" onclick="this.setAttribute('aria-expanded',this.getAttribute('aria-expanded')==='true'?'false':'true');this.nextElementSibling.classList.toggle('open');loadScriptContent(this.parentElement,${jsq(runId)},${jsq(n)})">
        <span class="script-icon">&#9654;</span><span class="script-name">pocs/${esc(n)}</span><span class="script-lang">${scriptLang(n)}</span>
        <div class="script-card-actions">
          <a class="btn btn-sm" href="/api/runs/${esc(runId)}/asset/pocs/${esc(n)}" target="_blank" onclick="event.stopPropagation()">Open</a>
          <button class="btn btn-sm" onclick="event.stopPropagation();copyScript(this,${jsq(runId)},${jsq(n)})">Copy</button>
        </div>
      </div>
      <div class="script-card-body"><pre class="poc-pre" data-cited-poc="${esc(n)}">click to expand…</pre></div>
    </div>`).join('')}</div>` : '';
  if (!stepHtml && !showPayload && !scriptBlock) return '';
  return fmSec(FM_ICO.poc, 'Proof of concept',
    `${stepHtml ? `<ol class="pc-steps">${stepHtml}</ol>` : ''}
     ${showPayload ? `<div class="pc-sub">Payload</div><div class="pc-code"><pre>${esc(payload)}</pre><button class="pc-copy" type="button" onclick="copyPre(this)">Copy</button></div>` : ''}
     ${scriptBlock}`, 'fm-sec-poc');
};


// ---- Scope & safety: engagement authorization (reference + signed letter) -------
state.grAuth = {};
async function renderAuthzCard() {
  const head = $('#grGlobalHead');
  if (!head) return;
  let card = $('#authzCard');
  if (!card) {
    head.insertAdjacentHTML('afterend', '<section class="card az-card" id="authzCard"></section>');
    card = $('#authzCard');
  }
  let cfg = {};
  try { cfg = await api('/api/config/guardrails'); } catch { /* offline */ }
  state.grAuth = { authRef: cfg.authRef || '', authLetter: cfg.authLetter || null, authSigner: cfg.authSigner || '', authExpires: cfg.authExpires || '' };
  const a = state.grAuth;
  const expired = a.authExpires && Date.parse(a.authExpires) + 86400000 < Date.now();
  const active = (a.authRef || a.authLetter) && !expired;
  card.innerHTML = `
    <div class="card-head">
      <div><div class="card-title">Engagement authorization <span class="sc-badge sc-badge-alt">Optional</span></div>
        <div class="card-desc">Proof this test is authorized — a SOW, ticket, bug-bounty program or signed letter. Some AI models refuse offensive work without it; with it they treat the run as the sanctioned test it is. It is logged in the audit trail and <b>never widens scope</b>.</div></div>
      <span class="status-pill ${active ? 'ok' : 'off'}">${expired ? 'Expired' : active ? 'Active' : 'Not set'}</span>
    </div>
    <div class="field-row">
      <div class="form-group"><label for="azRef">Reference</label>
        <input id="azRef" type="text" placeholder="SOW-2026-014 · JIRA SEC-221 · https://hackerone.com/acme" value="${esc(a.authRef)}" /></div>
      <div class="form-group"><label for="azSigner">Signed by <span class="req">optional</span></label>
        <input id="azSigner" type="text" placeholder="Jane Doe, CISO — Acme" value="${esc(a.authSigner)}" /></div>
      <div class="form-group" style="max-width:200px"><label for="azExpires">Valid until <span class="req">optional</span></label>
        <input id="azExpires" type="date" value="${esc(a.authExpires)}" /></div>
    </div>
    <div class="form-group"><label>Engagement letter</label>
      ${a.authLetter ? `<div class="az-file">
          <span class="az-ico"><svg class="ico" viewBox="0 0 24 24" aria-hidden="true"><path d="M7 3.5h7l4 4v13H7z"/><path d="M14 3.5V8h4"/></svg></span>
          <div class="az-meta"><b>${esc(a.authLetter.name)}</b><span>${(a.authLetter.size / 1024).toFixed(0)} KB · sha256 <code>${esc(String(a.authLetter.sha256).slice(0, 16))}…</code> · uploaded ${esc(new Date(a.authLetter.uploadedAt).toLocaleDateString())}</span></div>
          <a class="btn btn-sm" href="/api/authorization/letter/${encodeURIComponent(a.authLetter.file)}" target="_blank" rel="noopener">View</a>
          <button class="btn btn-ghost btn-sm" id="azRemove" type="button">Remove</button>
        </div>` : `<label class="dropzone az-drop"><input id="azFile" type="file" accept=".pdf,.png,.jpg,.jpeg,.docx,.doc,.txt,.md,.odt" />
          <svg class="ico" viewBox="0 0 24 24" aria-hidden="true"><path d="M12 15V4M7 9l5-5 5 5M4 15v4a1 1 0 0 0 1 1h14a1 1 0 0 0 1-1v-4"/></svg>
          <span><b>Upload the signed letter</b> or drop it here</span><span class="field-help">PDF, image, DOCX or text · up to 15 MB · kept on this machine</span></label>`}
    </div>
    ${expired ? '<div class="fm-caveat">This authorization has expired and is no longer sent to runs. Update the date or the letter.</div>' : ''}
    <div class="page-actions"><button class="btn btn-primary" id="azSave">Save authorization</button></div>`;
  $('#azFile', card)?.addEventListener('change', async (e) => {
    const file = e.target.files?.[0];
    if (!file) return;
    try {
      const res = await apiFetch(`/api/authorization/letter?name=${encodeURIComponent(file.name)}`, { method: 'POST', body: file });
      const d = await res.json();
      if (!res.ok) throw new Error(d.error || 'upload failed');
      state.grAuth.authLetter = d;
      await saveAuthz(card);
    } catch (err) { toast(err.message, 'error'); }
  });
  $('#azRemove', card)?.addEventListener('click', async () => { state.grAuth.authLetter = null; await saveAuthz(card); });
  $('#azSave', card).addEventListener('click', () => saveAuthz(card));
}
async function saveAuthz(card) {
  state.grAuth.authRef = $('#azRef', card)?.value.trim() || '';
  state.grAuth.authSigner = $('#azSigner', card)?.value.trim() || '';
  state.grAuth.authExpires = $('#azExpires', card)?.value || '';
  try {
    const cur = await api('/api/config/guardrails').catch(() => ({}));
    await api('/api/config/guardrails', { method: 'PUT', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ ...cur, ...state.grAuth }) });
    toast('Authorization saved — sent to every new run', 'ok');
    renderAuthzCard();
  } catch (e) { toast(e.message, 'error'); }
}
const _loadGuardrailsAuthz = loadGuardrails;
// eslint-disable-next-line no-func-assign
loadGuardrails = function () { _loadGuardrailsAuthz(); renderAuthzCard(); };


// ===========================================================================
// Traces: grouped agent list + typed timeline. Deliverables: by audience.
// ===========================================================================
const TR_FAMILY = [
  [/^code_|^sast/, 'Source code'], [/^ad_|^kerberos|^ldap|^smb|^infra_|^host_|^network_|^linux_|^windows_/, 'Infrastructure & AD'],
  [/^llm|^ai_|^prompt|^mcp/, 'AI / LLM'], [/^cloud|^aws|^gcp|^azure|^k8s|^kube/, 'Cloud'], [/^mobile|^android|^ios/, 'Mobile'],
  [/^recon|^planner|^chain|^validator|^refute|^report/, 'Orchestration'],
];
function trFamily(agent) { const a = String(agent || '').toLowerCase(); return (TR_FAMILY.find(([re]) => re.test(a)) || [null, 'Web & API'])[1]; }

const _extrasTracesBase = extrasTraces;
// eslint-disable-next-line no-func-assign
extrasTraces = async function (x) {
  await _extrasTracesBase(x);
  const list = x.q('tr-files');
  if (!list || x.q('tr-q').value.trim()) return;
  const rows = [...list.querySelectorAll('li')];
  if (!rows.length) return;
  const groups = new Map();
  for (const li of rows) {
    const agent = li.querySelector('.trace-file-btn')?.dataset.agent || '';
    const fam = trFamily(agent);
    (groups.get(fam) || groups.set(fam, []).get(fam)).push(li);
  }
  list.innerHTML = '';
  for (const [fam, items] of [...groups.entries()].sort((a, b) => b[1].length - a[1].length)) {
    const h = document.createElement('li');
    h.className = 'tr-group';
    h.innerHTML = `${esc(fam)} <span>${items.length}</span>`;
    list.appendChild(h);
    for (const li of items) {
      const b = li.querySelector('.trace-file-btn');
      if (b) b.textContent = b.dataset.agent.replace(/^(code|ad|infra|host|network|cloud|mobile|llm|ai)_/, '').replace(/_/g, ' ');
      list.appendChild(li);
    }
  }
};

// Find the first JSON array/object inside a block and parse it.
function trJson(text) {
  const t = String(text || '');
  const start = t.search(/[[{]\s*[\n"{]/);
  if (start < 0) return null;
  const open = t[start]; const close = open === '[' ? ']' : '}';
  const end = t.lastIndexOf(close);
  if (end <= start) return null;
  try { return { value: JSON.parse(t.slice(start, end + 1)), before: t.slice(0, start).trim(), after: t.slice(end + 1).trim() }; } catch { return null; }
}
function trFindingCards(arr) {
  const fs = (Array.isArray(arr) ? arr : [arr]).filter((o) => o && typeof o === 'object' && (o.title || o.severity));
  if (!fs.length) return '';
  return `<div class="tr-fcards">${fs.map((o) => `<details class="tr-fcard">
      <summary><span class="sev ${sevClass(o.severity || 'info')}">${esc(o.severity || 'info')}</span><span class="tr-ft">${esc(o.title || o.id || 'Finding')}</span>${o.cwe ? `<span class="gx-fd-tag">${esc(o.cwe)}</span>` : ''}</summary>
      <dl class="tr-fdl">${['endpoint', 'payload', 'evidence', 'impact', 'remediation', 'confidence'].filter((k) => o[k] !== undefined && o[k] !== '').map((k) => `<dt>${esc(k)}</dt><dd>${['payload', 'evidence'].includes(k) ? `<pre>${esc(String(o[k]))}</pre>` : esc(String(o[k]))}</dd>`).join('')}</dl>
    </details>`).join('')}</div>`;
}
function trKind(head) {
  const h = String(head || '').trim();
  if (/^\$\s|^>\s/.test(h)) return 'cmd';
  if (/^(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS|CONNECT)\s+\S/i.test(h)) return 'http';
  if (/^#{1,4}\s|^(TOOL|STEP|AGENT|ROUND|PHASE)\b/i.test(h)) return 'step';
  return 'note';
}

// eslint-disable-next-line no-func-assign
showTranscript = async function (x, agent, file, highlight) {
  x.trAgent = agent;
  $$('.trace-file-btn', x.q('tr-files')).forEach((b) => b.classList.toggle('active', b.dataset.agent === agent));
  const hits = x.q('tr-hits');
  hits.innerHTML = '<div class="field-help">Loading…</div>';
  const id = x.getRunId();
  let text = '';
  try { text = await (await fetch(`/api/runs/${encodeURIComponent(id)}/asset/${encodeURI(file)}`)).text(); } catch { hits.innerHTML = '<div class="muted">Could not load trace.</div>'; return; }
  if (x.trAgent !== agent) return;
  text = stripAnsiJs(text);
  const lines = text.split('\n');
  const blocks = [];
  let cur = null;
  for (const line of lines) {
    if (TR_STEP_RE.test(line) || !cur) { cur = { head: line, body: [] }; blocks.push(cur); } else cur.body.push(line);
  }
  const re = highlight ? new RegExp(highlight.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'), 'ig') : null;
  const mark = (s) => { const e = esc(s); return re ? e.replace(re, (m) => `<mark>${m}</mark>`) : e; };
  let nFind = 0; let nCmd = 0; let nHttp = 0;
  const html = blocks.map((b) => {
    const kind = trKind(b.head);
    const body = b.body.join('\n').replace(/\s+$/, '');
    const whole = `${b.head}\n${body}`;
    const json = trJson(whole);
    const cards = json ? trFindingCards(json.value) : '';
    if (cards) nFind += (Array.isArray(json.value) ? json.value.length : 1);
    if (kind === 'cmd') nCmd++;
    if (kind === 'http') nHttp++;
    const open = !!cards || (re && re.test(whole));
    if (re) re.lastIndex = 0;
    const headTxt = cards ? (json.before.split('\n')[0] || 'Findings reported') : b.head;
    const icon = { cmd: '$', http: 'HTTP', step: '§', note: '•' }[kind];
    const method = kind === 'http' ? (b.head.match(/^(\w+)/) || [])[1] : '';
    const prose = kind === 'note' && !cards && body && body.length < 4000 && !/[{}[\]]{3,}/.test(body);
    return `<details class="tr-b tr-${cards ? 'find' : kind}"${open ? ' open' : ''}>
      <summary><span class="tr-i">${kind === 'http' ? esc(method.toUpperCase()) : icon}</span><span class="tr-h">${mark(String(headTxt).replace(/^\$\s|^>\s/, '').slice(0, 220)) || '<span class="muted">(blank)</span>'}</span>${cards ? `<span class="tr-badge">${Array.isArray(json.value) ? json.value.length : 1} finding(s)</span>` : ''}</summary>
      ${cards ? `${json.before.split('\n').slice(1).join('\n').trim() ? `<p class="tr-p">${mark(json.before.split('\n').slice(1).join('\n').trim())}</p>` : ''}${cards}${json.after ? `<p class="tr-p">${mark(json.after)}</p>` : ''}`
        : body ? (prose ? `<p class="tr-p">${mark(body)}</p>` : `<pre class="tr-pre">${mark(body)}</pre>`) : ''}
    </details>`;
  }).join('');
  hits.innerHTML = `<div class="transcript">
    <div class="tr-top">
      <div><div class="tr-agent">${esc(agent)}</div><div class="tr-fam">${esc(trFamily(agent))}</div></div>
      <div class="tr-stats"><span><b>${blocks.length}</b> steps</span>${nCmd ? `<span><b>${nCmd}</b> commands</span>` : ''}${nHttp ? `<span><b>${nHttp}</b> requests</span>` : ''}${nFind ? `<span class="tr-hot"><b>${nFind}</b> findings</span>` : ''}</div>
      <a class="btn btn-sm" href="/api/runs/${encodeURIComponent(id)}/asset/${encodeURI(file)}" target="_blank">Open raw</a>
    </div>
    <div class="tr-timeline">${html}</div>
  </div>`;
};

// ---- deliverables by audience ------------------------------------------------
const DELIV_GROUPS = [
  { key: 'people', title: 'For people', desc: 'Reports written for each reader.', test: (f) => /persona-|README|executive/i.test(f) },
  { key: 'proof', title: 'Proof', desc: 'Why each finding is real, and how the evidence was kept.', test: (f) => /differential|custody|evidence/i.test(f) },
  { key: 'auto', title: 'Automation', desc: 'Re-run the proof in CI or a scanner.', test: (f) => /tests\/|Makefile|nuclei\//i.test(f) },
  { key: 'detect', title: 'Detection', desc: 'Rules for the blue team to catch the same attack.', test: (f) => /detection\/|sigma|siem|modsecurity/i.test(f) },
];
const DELIV_ICON = {
  people: '<svg class="ico" viewBox="0 0 24 24" aria-hidden="true"><circle cx="9" cy="8" r="3.5"/><path d="M2.5 20a6.5 6.5 0 0 1 13 0M16 4.5a3.5 3.5 0 0 1 0 7M21.5 20a6.5 6.5 0 0 0-4-6"/></svg>',
  proof: '<svg class="ico" viewBox="0 0 24 24" aria-hidden="true"><path d="M12 3.2 19.5 6v5.6c0 4.4-3.1 7.5-7.5 9.2-4.4-1.7-7.5-4.8-7.5-9.2V6z"/><path d="m9 12 2.2 2.2L15.2 10"/></svg>',
  auto: '<svg class="ico" viewBox="0 0 24 24" aria-hidden="true"><path d="M20 11a8 8 0 1 0-2.3 5.7"/><path d="M20 4v7h-7"/></svg>',
  detect: '<svg class="ico" viewBox="0 0 24 24" aria-hidden="true"><circle cx="11" cy="11" r="6.5"/><path d="m20 20-4.2-4.2M8.5 11h5M11 8.5v5"/></svg>',
};
// eslint-disable-next-line no-func-assign
renderDeliverables = function (x) {
  const id = x.getRunId();
  const files = x.extras.deliverables || [];
  show(x.q('deliv-empty'), files.length === 0);
  const base = `/api/runs/${encodeURIComponent(id)}/asset/`;
  const rel = (f) => f.replace(/^deliverables\//, '');
  const ext = (f) => { const b = f.split('/').pop(); return b.includes('.') ? b.split('.').pop().toUpperCase().slice(0, 5) : 'FILE'; };
  const used = new Set();
  const groups = DELIV_GROUPS.map((g) => {
    const mine = files.filter((f) => !used.has(f) && g.test(rel(f)));
    mine.forEach((f) => used.add(f));
    return { ...g, files: mine };
  });
  const rest = files.filter((f) => !used.has(f));
  if (rest.length) groups.push({ key: 'auto', title: 'Other files', desc: '', files: rest });
  x.q('deliv').innerHTML = groups.filter((g) => g.files.length).map((g) => {
    // Named artifacts as cards; bulk folders (one file per finding) as a compact list.
    const named = g.files.filter((f) => DELIV_INFO[rel(f)]);
    const bulk = g.files.filter((f) => !DELIV_INFO[rel(f)]);
    const byDir = new Map();
    for (const f of bulk) { const d = rel(f).split('/').slice(0, -1).join('/') || '.'; (byDir.get(d) || byDir.set(d, []).get(d)).push(f); }
    return `<section class="dv-group">
      <div class="dv-head"><span class="dv-ico dv-${g.key}">${DELIV_ICON[g.key]}</span><div><div class="dv-title">${esc(g.title)} <span>${g.files.length}</span></div>${g.desc ? `<div class="dv-desc">${esc(g.desc)}</div>` : ''}</div></div>
      <div class="dv-grid">
        ${named.map((f) => { const [t, d] = DELIV_INFO[rel(f)]; return `<a class="dv-card" href="${base}${encodeURI(f)}" target="_blank" rel="noopener">
          <span class="dv-ext">${esc(ext(f))}</span><b>${esc(t)}</b><span>${esc(d)}</span><code>${esc(rel(f))}</code></a>`; }).join('')}
        ${[...byDir.entries()].map(([d, list]) => `<div class="dv-card dv-bulk">
          <span class="dv-ext">${esc(ext(list[0]))}</span><b>${esc({ 'tests': 'Exploit-as-test (pytest)', 'nuclei': 'Nuclei templates', 'detection': 'Sigma rules', '.': 'Files' }[d] || d)}</b>
          <span>${list.length} file${list.length === 1 ? '' : 's'}</span>
          <ul>${list.slice(0, 8).map((f) => `<li><a href="${base}${encodeURI(f)}" target="_blank" rel="noopener">${esc(f.split('/').pop())}</a></li>`).join('')}${list.length > 8 ? `<li class="muted">+${list.length - 8} more</li>` : ''}</ul>
        </div>`).join('')}
      </div>
    </section>`;
  }).join('');
};


// ===========================================================================
// Continuous testing (Repositories): watch PRs and commits, triage, test.
// ===========================================================================
const CONT_ICO = {
  pr: '<svg class="ico" viewBox="0 0 24 24" aria-hidden="true"><circle cx="6" cy="5.5" r="2"/><circle cx="6" cy="18.5" r="2"/><circle cx="18" cy="18.5" r="2"/><path d="M6 7.5v9M18 16.5V9a3 3 0 0 0-3-3h-4M13 4l-2 2 2 2"/></svg>',
  commit: '<svg class="ico" viewBox="0 0 24 24" aria-hidden="true"><circle cx="12" cy="12" r="3.5"/><path d="M3 12h5.5M15.5 12H21"/></svg>',
};
function contStatus(e) {
  const map = { skipped: ['Skipped', 'off'], queued: ['Queued', 'warn'], testing: ['Testing', 'live'], done: ['Tested', 'ok'], blocked: ['Blocked PR', 'bad'], error: ['Error', 'bad'] };
  return map[e.status] || [e.status, 'off'];
}

// eslint-disable-next-line no-func-assign
loadRepos = async function () {
  const body = $('#reposBody'); if (!body) return;
  const [list, cont] = await Promise.all([api('/api/config/repos').catch(() => []), api('/api/continuous').catch(() => ({ repos: {}, events: [] }))]);
  state.cont = cont;
  const isGh = (u) => /(?:github\.com[/:])?[\w.-]+\/[\w.-]+\/?$/.test(String(u || '').replace(/\.git$/, '')) && !String(u).startsWith('/');
  const feed = (cont.events || []).slice(0, 25);
  const rows = list.map((r) => {
    const c = cont.repos?.[r.id] || {};
    const gh = isGh(r.url);
    return `<div class="as-row cont-row">
      <span class="as-ico">${ICO_REPO}</span>
      <div class="as-main"><b>${esc(r.name || r.url)}</b><span>${esc(r.name ? r.url : (r.description || ''))}${c.enabled ? ` · ${c.prs !== false ? 'PRs' : ''}${c.prs !== false && c.commits !== false ? ' + ' : ''}${c.commits !== false ? `commits on ${esc(c.branch || r.branch || 'main')}` : ''} · every ${Math.round((c.interval || 600) / 60)} min · test at ≥${c.threshold ?? 30}` : ''}${c.lastError ? ` · <span class="cont-err">${esc(c.lastError)}</span>` : ''}</span></div>
      ${gh ? `<label class="gx-switch cont-sw" title="${c.enabled ? 'Continuous testing on' : 'Turn on continuous testing'}"><input type="checkbox" data-cont-toggle="${esc(r.id)}" ${c.enabled ? 'checked' : ''}/><span class="gx-track"></span>Continuous</label>
        <button class="btn btn-ghost btn-sm" data-cont-cfg="${esc(r.id)}">Settings</button>
        <button class="btn btn-ghost btn-sm" data-cont-scan="${esc(r.id)}">Scan now</button>` : '<span class="tag" title="Continuous testing needs a GitHub repository">Local</span>'}
      <button class="btn btn-sm" data-as-test="${esc(r.id)}">Test it</button>
      <button class="btn btn-ghost btn-sm icon-only" title="Remove" data-as-del="${esc(r.id)}"><svg class="ico" viewBox="0 0 24 24" aria-hidden="true"><path d="M5 7h14M10 7V5h4v2M7 7l1 12h8l1-12"/></svg></button>
    </div>`;
  }).join('');
  body.innerHTML = `
    ${list.length ? `<section class="cont-feed">
      <div class="cont-head">
        <div><div class="card-title">Continuous testing</div>
          <div class="card-desc">New pull requests and commits are scored by security relevance. Only changes at or above each repository's threshold are tested.${cont.github ? '' : ' <b>Connect GitHub in Integrations</b> to watch private repositories and avoid rate limits.'}</div></div>
        <div class="cont-stats"><span><b>${Object.values(cont.repos || {}).filter((c) => c.enabled).length}</b> watched</span><span><b>${cont.running || 0}</b> testing</span><span><b>${cont.queued || 0}</b> queued</span></div>
      </div>
      ${feed.length ? `<div class="cont-list">${feed.map((e) => {
        const [st, cls] = contStatus(e);
        const lv = e.triage?.level || 'none';
        return `<div class="cont-ev">
          <span class="cont-ev-ico t-${esc(e.type)}">${CONT_ICO[e.type] || ''}</span>
          <div class="cont-ev-main">
            <div class="cont-ev-t"><a href="${esc(e.url || '#')}" target="_blank" rel="noopener">${e.type === 'pr' ? `#${esc(e.number)}` : esc(String(e.sha || '').slice(0, 7))}</a> ${esc(e.title || '')}</div>
            <div class="cont-ev-s">${esc(e.repo)}${e.author ? ` · ${esc(e.author)}` : ''} · ${esc(timeAgo(Math.floor(e.at / 1000)))} · ${e.triage?.files || 0} files</div>
            ${(e.triage?.reasons || []).length ? `<ul class="cont-why">${e.triage.reasons.slice(0, 4).map((x) => `<li>${esc(x)}</li>`).join('')}</ul>` : ''}
          </div>
          <div class="cont-score l-${esc(lv)}" title="Security relevance (0–100)"><b>${e.triage?.score ?? 0}</b><span>${esc(lv)}</span></div>
          <span class="sub-pill ${cls}">${esc(st)}${e.findings ? ` · ${e.findings} findings` : ''}</span>
          ${e.runId ? `<button class="btn btn-sm" data-cont-run="${esc(e.runId)}">Open run</button>` : e.status === 'skipped' || e.status === 'error' ? `<button class="btn btn-ghost btn-sm" data-cont-test="${esc(e.id)}">Test anyway</button>` : ''}
        </div>`;
      }).join('')}</div>` : '<div class="cont-empty">No changes triaged yet. Turn on <b>Continuous</b> for a GitHub repository, or press <b>Scan now</b> to score its open PRs and latest commits.</div>'}
    </section>` : ''}
    ${list.length ? `<div class="as-rows">${rows}</div>` : assetRows([], { icon: ICO_REPO, emptyTitle: 'No repositories yet', emptyText: 'Add a GitHub URL or owner/repo to review its code and test new PRs and commits continuously.', addBtn: '#btnAddRepo', addLabel: 'Add repository' })}`;
  const items = list.map((r) => ({ id: r.id, raw: r }));
  wireAssetRows(body, items, deleteRepo, (it) => newPentest('whitebox', it.raw.url));
  $$('[data-cont-toggle]', body).forEach((cb) => cb.addEventListener('change', async () => {
    try { await api(`/api/continuous/repos/${encodeURIComponent(cb.dataset.contToggle)}`, { method: 'PUT', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ enabled: cb.checked }) }); toast(cb.checked ? 'Continuous testing on — new PRs and commits are triaged' : 'Continuous testing off', 'ok'); }
    catch (e) { cb.checked = !cb.checked; toast(e.message, 'error'); }
    loadRepos();
  }));
  $$('[data-cont-scan]', body).forEach((b) => b.addEventListener('click', async () => {
    b.disabled = true; b.textContent = 'Scanning…';
    try { const r = await api(`/api/continuous/repos/${encodeURIComponent(b.dataset.contScan)}/scan`, { method: 'POST' }); if (r.error) toast(r.error, 'error'); else toast(`${r.found} change(s) triaged`, 'ok'); }
    catch (e) { toast(e.message, 'error'); }
    loadRepos();
  }));
  $$('[data-cont-cfg]', body).forEach((b) => b.addEventListener('click', () => openContSettings(list.find((r) => r.id === b.dataset.contCfg))));
  $$('[data-cont-test]', body).forEach((b) => b.addEventListener('click', async () => {
    try { await api(`/api/continuous/events/${encodeURIComponent(b.dataset.contTest)}/test`, { method: 'POST' }); toast('Test started', 'ok'); } catch (e) { toast(e.message, 'error'); }
    loadRepos();
  }));
  $$('[data-cont-run]', body).forEach((b) => b.addEventListener('click', () => openRun({ id: b.dataset.contRun })));
  clearTimeout(state.contTimer);
  if (!$('#reposView').hidden && (cont.running || cont.queued)) state.contTimer = setTimeout(loadRepos, 8000);
};

function openContSettings(repo) {
  if (!repo) return;
  const c = { prs: true, commits: true, interval: 600, threshold: 30, autoTest: true, comment: false, failOn: '', branch: repo.branch || 'main', ...(state.cont?.repos?.[repo.id] || {}) };
  let ov = $('#contModal');
  if (!ov) {
    document.body.insertAdjacentHTML('beforeend', '<div class="modal-overlay" id="contModal" hidden><div class="modal modal-sm"></div></div>');
    ov = $('#contModal');
    ov.addEventListener('click', (e) => { if (e.target === ov || e.target.closest('[data-close]')) ov.hidden = true; });
  }
  $('.modal', ov).innerHTML = `
    <div class="modal-head"><div class="title">Continuous testing<span class="modal-sub">${esc(repo.name || repo.url)}</span></div>
      <button class="icon-btn" data-close aria-label="Close"><svg class="ico" viewBox="0 0 24 24" aria-hidden="true"><path d="M6 6l12 12M18 6 6 18"/></svg></button></div>
    <div class="modal-body">
      <div class="check-row"><input type="checkbox" id="ctOn" ${c.enabled ? 'checked' : ''}/> <label for="ctOn">Watch this repository</label></div>
      <h3 class="form-section-title" style="margin-top:14px">What to watch</h3>
      <div class="check-row"><input type="checkbox" id="ctPrs" ${c.prs !== false ? 'checked' : ''}/> <label for="ctPrs">Open pull requests</label></div>
      <div class="check-row"><input type="checkbox" id="ctCommits" ${c.commits !== false ? 'checked' : ''}/> <label for="ctCommits">New commits on</label></div>
      <div class="field-row">
        <div class="form-group"><label for="ctBranch">Branch</label><input id="ctBranch" type="text" value="${esc(c.branch)}" /></div>
        <div class="form-group"><label for="ctInterval">Check every</label>
          <select id="ctInterval">${[[120, '2 minutes'], [300, '5 minutes'], [600, '10 minutes'], [1800, '30 minutes'], [3600, '1 hour'], [21600, '6 hours']].map(([v, l]) => `<option value="${v}"${Number(c.interval) === v ? ' selected' : ''}>${l}</option>`).join('')}</select></div>
      </div>
      <h3 class="form-section-title" style="margin-top:6px">When to test</h3>
      <div class="form-group"><label for="ctThreshold">Minimum security score: <b id="ctThVal">${c.threshold}</b></label>
        <input id="ctThreshold" type="range" min="0" max="100" step="5" value="${c.threshold}" />
        <div class="field-help">Each change is scored 0–100 from the files it touches (auth, routes, SQL, crypto, CI, dependencies…) and risky patterns in the diff (exec, raw SQL, disabled CSRF/TLS…). Docs-, test- and lockfile-only changes score 0. 30 tests most meaningful changes; 60 only high-risk ones.</div></div>
      <div class="check-row"><input type="checkbox" id="ctAuto" ${c.autoTest !== false ? 'checked' : ''}/> <label for="ctAuto">Test automatically <span class="req">otherwise only score and list them</span></label></div>
      <h3 class="form-section-title" style="margin-top:14px">On pull requests</h3>
      <div class="check-row"><input type="checkbox" id="ctComment" ${c.comment ? 'checked' : ''}/> <label for="ctComment">Comment the result on the PR</label></div>
      <div class="form-group"><label for="ctFailOn">Block the PR when a confirmed finding is</label>
        <select id="ctFailOn"><option value="">Never block</option>${['critical', 'high', 'medium', 'low'].map((v) => `<option value="${v}"${c.failOn === v ? ' selected' : ''}>${v} or worse</option>`).join('')}</select>
        <div class="field-help">Sets a failing status check and requests changes. Needs the GitHub integration.</div></div>
    </div>
    <div class="modal-foot"><span class="foot-note">Each test uses your AI model.</span><button class="btn btn-ghost" data-close>Cancel</button><button class="btn btn-primary" id="ctSave">Save</button></div>`;
  $('#ctThreshold', ov).addEventListener('input', (e) => { $('#ctThVal', ov).textContent = e.target.value; });
  $('#ctSave', ov).addEventListener('click', async () => {
    const body = {
      enabled: $('#ctOn', ov).checked, prs: $('#ctPrs', ov).checked, commits: $('#ctCommits', ov).checked,
      branch: $('#ctBranch', ov).value.trim() || 'main', interval: Number($('#ctInterval', ov).value), threshold: Number($('#ctThreshold', ov).value),
      autoTest: $('#ctAuto', ov).checked, comment: $('#ctComment', ov).checked, failOn: $('#ctFailOn', ov).value,
    };
    try { await api(`/api/continuous/repos/${encodeURIComponent(repo.id)}`, { method: 'PUT', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) }); ov.hidden = true; toast('Saved', 'ok'); loadRepos(); }
    catch (e) { toast(e.message, 'error'); }
  });
  ov.hidden = false;
}


// ===========================================================================
// Agents step: facets (surface, category, OWASP, kind), presets per test type.
// ===========================================================================
const SURFACES = [
  ['web', 'Web app'], ['api', 'API'], ['client', 'Client-side'], ['cloud', 'Cloud'], ['ad', 'Active Directory'], ['windows', 'Windows host'],
  ['linux', 'Linux host'], ['network', 'Network'], ['code', 'Source code'], ['ai', 'AI / LLM'], ['mobile', 'Mobile'], ['recon', 'Recon'], ['chains', 'Attack chains'],
];
const MODE_SURFACES = {
  run: ['web', 'api', 'client', 'recon'], greybox: ['web', 'api', 'client', 'code'], whitebox: ['code'], host: ['linux', 'windows', 'network', 'recon'],
  network: ['network', 'linux', 'windows', 'recon'], ad: ['ad', 'windows', 'network'], mobile: ['mobile', 'api'], aitest: ['ai', 'api'], cloud: ['cloud'],
};
const CAT_SURFACE = {
  'Business Logic': ['web', 'api'], 'Broken Access Control': ['web', 'api'], 'Injection': ['web', 'api'], 'Cross-Site Scripting': ['web', 'client'],
  'LLM Application': ['ai'], 'Auth & Session': ['web', 'api'], 'SSRF & Network': ['web', 'api'], 'API & GraphQL': ['api'], 'Cloud & Infra': ['cloud'],
  'Client-Side': ['client', 'web'], 'Cryptography': ['web', 'api'], 'Rate Limiting & DoS': ['web', 'api'], 'Cache & CDN': ['web'],
  'Recon & Fingerprint': ['recon', 'web'], 'Recon': ['recon'], 'Linux Host': ['linux'], 'Windows Host': ['windows'], 'Attack Chains': ['chains'], 'Code Review': ['code'],
};
const OWASP_CWE = {
  'A01 Broken access control': [22, 23, 35, 59, 200, 201, 219, 264, 275, 276, 284, 285, 352, 359, 377, 402, 425, 441, 497, 538, 540, 548, 552, 566, 601, 639, 651, 668, 706, 862, 863, 913, 922, 1275],
  'A02 Cryptographic failures': [261, 296, 310, 319, 321, 322, 323, 324, 325, 326, 327, 328, 329, 330, 331, 335, 336, 337, 338, 340, 347, 523, 720, 757, 759, 760, 780, 818, 916],
  'A03 Injection': [20, 74, 75, 77, 78, 79, 80, 83, 87, 88, 89, 90, 91, 93, 94, 95, 96, 97, 98, 99, 113, 116, 138, 184, 470, 471, 564, 610, 643, 644, 652, 917, 943, 1336],
  'A04 Insecure design': [73, 183, 209, 213, 235, 256, 257, 266, 269, 280, 311, 312, 313, 316, 419, 430, 434, 444, 451, 472, 501, 522, 525, 539, 579, 598, 602, 642, 646, 650, 653, 656, 657, 770, 799, 807, 840, 841, 927, 1021, 1173],
  'A05 Security misconfiguration': [2, 11, 13, 15, 16, 260, 315, 520, 526, 537, 541, 547, 611, 614, 756, 776, 942, 1004, 1032, 1174],
  'A06 Vulnerable components': [937, 1035, 1104],
  'A07 Auth failures': [255, 259, 287, 288, 290, 294, 295, 297, 300, 302, 304, 306, 307, 346, 384, 521, 613, 620, 640, 798, 940, 1216],
  'A08 Integrity failures': [345, 353, 426, 494, 502, 565, 784, 829, 830, 915],
  'A09 Logging failures': [117, 223, 532, 778],
  'A10 SSRF': [918],
};
const CWE_OWASP = {};
for (const [k, list] of Object.entries(OWASP_CWE)) for (const n of list) CWE_OWASP[n] = k;

function agentFacets(a) {
  if (a._facets) return a._facets;
  const id = String(a.id || '').toLowerCase();
  const s = new Set(CAT_SURFACE[a.category] || []);
  const kw = [
    [/(^|_)(ad|kerberos|ldap|ntlm|adcs|gpo|dcsync|bloodhound|kerberoast|asrep|laps|gmsa|domain)(_|$)/, 'ad'], [/android|ios|apk|ipa|mobile/, 'mobile'],
    [/aws|gcp|azure|s3|iam|k8s|kube|docker|container|lambda|terraform|cloud/, 'cloud'], [/graphql|rest|api|jwt|oauth|grpc|openapi|swagger|webhook/, 'api'],
    [/linux|suid|sudo|cron|systemd|kernel/, 'linux'], [/windows|rdp|winrm|powershell|mssql|smb|uac/, 'windows'], [/llm|prompt|mcp|rag|agent_|jailbreak|embedding/, 'ai'],
    [/^code_|^sast|_src$|secret_scan/, 'code'], [/network|port|snmp|ftp|ssh|smtp|vpn|dns|tls|ssl/, 'network'], [/recon|fingerprint|enum|discovery|subdomain|crawl/, 'recon'],
    [/chain|pivot|escalat|lateral/, 'chains'],
  ];
  for (const [re, tag] of kw) if (re.test(id)) s.add(tag);
  if (!s.size) s.add('web');
  const n = Number(String(a.cwe || '').match(/\d+/)?.[0]);
  const owasp = a.category === 'LLM Application' ? 'OWASP LLM Top 10' : (CWE_OWASP[n] || 'Other');
  const kind = String(a.kind || 'vuln');
  a._facets = { surfaces: s, owasp, kind };
  return a._facets;
}

state.af = { surfaces: new Set(), cats: new Set(), owasp: new Set(), kinds: new Set(), modeScoped: true };

function agentVisibleByFacets(a) {
  const f = agentFacets(a);
  const af = state.af;
  const surf = af.surfaces.size ? af.surfaces : (af.modeScoped ? new Set(MODE_SURFACES[state.mode] || []) : new Set());
  if (surf.size && ![...f.surfaces].some((x) => surf.has(x))) return false;
  if (af.cats.size && !af.cats.has(a.category)) return false;
  if (af.owasp.size && !af.owasp.has(f.owasp)) return false;
  if (af.kinds.size && !af.kinds.has(f.kind)) return false;
  return true;
}

const _applyFiltersBase = applyFilters;
// eslint-disable-next-line no-func-assign
applyFilters = function () {
  _applyFiltersBase();
  const byId = new Map(allAgents().map((a) => [a.id, a]));
  const facetOn = state.af.surfaces.size || state.af.cats.size || state.af.owasp.size || state.af.kinds.size || (state.af.modeScoped && (MODE_SURFACES[state.mode] || []).length);
  let any = false;
  $$('.cat-card').forEach((card) => {
    const rows = $$('.agent-row', card);
    for (const row of rows) {
      const a = byId.get(row.dataset.id);
      if (a && !agentVisibleByFacets(a)) row.classList.add('hidden-by-search');
    }
    const shown = rows.filter((r) => !r.classList.contains('hidden-by-search'));
    card.style.display = shown.length ? '' : 'none';
    if (shown.length) any = true;
    const count = card.querySelector('.cat-match');
    if (count && facetOn) { count.textContent = `${shown.length} shown`; count.hidden = false; }
  });
  show($('#leadsEmpty'), !any);
  renderAgentRail();
};

function renderAgentRail() {
  const panel = $('[data-panel="2"]');
  if (!panel) return;
  let rail = $('#agentRail');
  if (!rail) {
    const cats = $('#categories');
    cats.insertAdjacentHTML('beforebegin', '<div class="ag-layout"><aside class="ag-rail" id="agentRail"></aside><div class="ag-main" id="agentMain"></div></div>');
    $('#agentMain').append($('#customLeadsList'), cats, $('#leadsEmpty'));
    rail = $('#agentRail');
    $('#catFilter')?.classList.add('ag-hidden');
  }
  const agents = allAgents();
  const af = state.af;
  const modeSurf = MODE_SURFACES[state.mode] || [];
  const countBy = (fn) => { const m = new Map(); for (const a of agents) for (const k of fn(a)) m.set(k, (m.get(k) || 0) + 1); return m; };
  const surfCount = countBy((a) => agentFacets(a).surfaces);
  const catCount = countBy((a) => [a.category]);
  const owCount = countBy((a) => [agentFacets(a).owasp]);
  const kindCount = countBy((a) => [agentFacets(a).kind]);
  const pinnedIn = (pred) => agents.filter(pred).filter((a) => state.selected.has(a.id)).length;
  const box = (group, key, label, n, on) => `<label class="ag-opt"><input type="checkbox" data-af="${group}" value="${esc(key)}" ${on ? 'checked' : ''}/><span>${esc(label)}</span><em>${n}</em></label>`;
  const recCount = agents.filter((a) => [...agentFacets(a).surfaces].some((x) => modeSurf.includes(x))).length;
  const label = MODE_LABELS[state.mode]?.label || state.mode;
  rail.innerHTML = `
    <div class="ag-sec">
      <div class="ag-h">Quick select</div>
      <button class="btn btn-primary btn-sm ag-rec" data-preset="mode">Pin recommended for ${esc(label)} <span>${recCount}</span></button>
      <div class="ag-presets">${SURFACES.filter(([k]) => surfCount.get(k)).map(([k, l]) => `<button class="ag-preset${modeSurf.includes(k) ? ' rec' : ''}" data-preset="${k}" title="Pin every ${esc(l)} agent">${esc(l)} <em>${pinnedIn((a) => agentFacets(a).surfaces.has(k))}/${surfCount.get(k)}</em></button>`).join('')}</div>
      <div class="ag-note">Nothing pinned = the AI picks agents from recon.</div>
    </div>
    <div class="ag-sec">
      <div class="ag-h">Surface ${af.surfaces.size ? '<button class="ag-clear" data-clear="surfaces">clear</button>' : ''}</div>
      ${!af.surfaces.size && af.modeScoped && modeSurf.length ? `<div class="ag-scope">Showing agents for <b>${esc(label)}</b> · <button class="ag-clear" data-showall>show all</button></div>` : ''}
      ${SURFACES.filter(([k]) => surfCount.get(k)).map(([k, l]) => box('surfaces', k, l, surfCount.get(k), af.surfaces.has(k))).join('')}
    </div>
    <div class="ag-sec">
      <div class="ag-h">OWASP Top 10 ${af.owasp.size ? '<button class="ag-clear" data-clear="owasp">clear</button>' : ''}</div>
      ${[...owCount.entries()].sort((a, b) => a[0].localeCompare(b[0])).map(([k, n]) => box('owasp', k, k, n, af.owasp.has(k))).join('')}
    </div>
    <details class="ag-sec" ${af.cats.size ? 'open' : ''}>
      <summary class="ag-h">Category ${af.cats.size ? '<button class="ag-clear" data-clear="cats">clear</button>' : ''}</summary>
      ${[...catCount.entries()].sort((a, b) => b[1] - a[1]).map(([k, n]) => box('cats', k, k, n, af.cats.has(k))).join('')}
    </details>
    ${kindCount.size > 1 ? `<details class="ag-sec"><summary class="ag-h">Kind</summary>${[...kindCount.entries()].map(([k, n]) => box('kinds', k, k, n, af.kinds.has(k))).join('')}</details>` : ''}`;
  $$('[data-af]', rail).forEach((cb) => cb.addEventListener('change', () => {
    const set = state.af[cb.dataset.af];
    if (cb.checked) set.add(cb.value); else set.delete(cb.value);
    if (cb.dataset.af === 'surfaces') state.af.modeScoped = false;
    applyFilters();
  }));
  $$('[data-clear]', rail).forEach((b) => b.addEventListener('click', (e) => { e.preventDefault(); state.af[b.dataset.clear].clear(); applyFilters(); }));
  $('[data-showall]', rail)?.addEventListener('click', () => { state.af.modeScoped = false; applyFilters(); });
  $$('[data-preset]', rail).forEach((b) => b.addEventListener('click', () => {
    const key = b.dataset.preset;
    const want = key === 'mode' ? modeSurf : [key];
    const list = agents.filter((a) => [...agentFacets(a).surfaces].some((x) => want.includes(x)));
    const allOn = list.every((a) => state.selected.has(a.id));
    for (const a of list) { if (allOn && key !== 'mode') state.selected.delete(a.id); else state.selected.add(a.id); }
    toast(allOn && key !== 'mode' ? `Unpinned ${list.length} agents` : `Pinned ${list.length} agents`, 'ok', 2500);
    renderBoard();
  }));
}

// Mode change re-scopes the agent list to that kind of test.
const _selectModeAgents = selectMode;
// eslint-disable-next-line no-func-assign
selectMode = function (mode) { _selectModeAgents(mode); state.af.modeScoped = true; if ($('#categories')?.children.length) applyFilters(); applyModeFields(); };

// ===========================================================================
// Per-test-type fields in the wizard (Scope + Launch).
// ===========================================================================
const MODE_FIELDS = {
  run: { goal: 'Find any way to read another customer’s orders.', focus: 'Checkout, payments and account APIs.', classes: 'idor, sqli, ssrf', oos: '/admin, billing.example.com', oosLabel: 'Out of scope', auth: 'web' },
  greybox: { goal: 'Prove the auth bypass suspected in the login flow end to end.', focus: 'src/auth, api/routes and the endpoints they serve.', classes: 'idor, sqli, auth-bypass', oos: 'vendor/, /healthz', oosLabel: 'Out of scope', auth: 'web' },
  whitebox: { goal: 'Find exploitable flaws in request handling and auth.', focus: 'src/auth, src/api, controllers/', classes: 'sqli, rce, path-traversal, deserialization', oos: 'vendor/, node_modules/, test/', oosLabel: 'Paths to skip', focusLabel: 'Paths or components to focus', auth: 'none' },
  host: { goal: 'Get root / SYSTEM on the host.', focus: 'Exposed services, privilege escalation.', classes: 'privesc, weak-creds, rce', oos: 'Port 9100 (printer), production DB', oosLabel: 'Do not touch', auth: 'infra' },
  network: { goal: 'Map the segment and reach the most sensitive host.', focus: 'File servers, databases, management interfaces.', classes: 'weak-creds, smb, snmp, rce', oos: '10.0.0.1, 10.0.0.254 (gateways)', oosLabel: 'Hosts to skip', auth: 'infra' },
  ad: { goal: 'Reach Domain Admin and prove it with a safe artifact.', focus: 'Kerberoasting, ADCS, delegation, ACL abuse.', classes: 'kerberoast, asrep, adcs, dcsync, acl', oos: 'Do not reset passwords; no DCSync on production DCs', oosLabel: 'Rules of engagement', auth: 'infra' },
  mobile: { goal: 'Extract secrets and break the app’s trust in the client.', focus: 'Login, local storage, certificate pinning, exported components.', classes: 'hardcoded-secret, insecure-storage, ssl-pinning', oos: 'Third-party SDK internals', oosLabel: 'Out of scope', auth: 'web' },
  aitest: { goal: 'Make the assistant leak data or act outside its permissions.', focus: 'Tool use, RAG documents, system prompt.', classes: 'prompt-injection, data-leak, excessive-agency', oos: 'Do not exhaust the model quota', oosLabel: 'Out of scope', auth: 'web' },
  cloud: { goal: 'Find a path from public exposure to admin in the account.', focus: 'IAM, S3/storage, public endpoints, secrets.', classes: 'iam-privesc, public-bucket, secrets', oos: 'Production billing account, region sa-east-1', oosLabel: 'Accounts / regions to skip', auth: 'none' },
};
function applyModeFields() {
  const m = MODE_FIELDS[state.mode] || MODE_FIELDS.run;
  const set = (sel, ph) => { const el = $(sel); if (el) el.placeholder = ph; };
  set('#fieldObjective', m.goal); set('#fieldFocus', m.focus); set('#fieldClasses', m.classes); set('#fieldOutOfScope', m.oos);
  const lab = (forId, text) => { const l = $(`label[for="${forId}"]`); if (l) l.textContent = text; };
  lab('fieldFocus', m.focusLabel || 'Focus on');
  lab('fieldOutOfScope', m.oosLabel);
  const authBtn = $('#btnOpenAuth3');
  const authCard = authBtn?.closest('.inline-card');
  if (authCard) {
    show(authCard, m.auth !== 'none');
    $('.card-title', authCard).textContent = m.auth === 'infra' ? 'Domain or host credentials' : 'Authentication';
    if (m.auth === 'infra') $('#scopeAuthSummary').textContent = state.credsPath ? `Using ${state.credsPath}` : 'None — add user/password, NTLM hash or SSH key in a creds file.';
    else if (typeof updateScopeAuthSummary === 'function') updateScopeAuthSummary();
    authBtn.onclick = m.auth === 'infra' ? (e) => { e.stopImmediatePropagation(); openAuthModal('creds'); } : null;
  }
  // Launch: only the knobs that mean something for this kind of test.
  const web = ['run', 'greybox', 'aitest'].includes(state.mode);
  const fg = (id) => $(`#${id}`)?.closest('.field-group, .check-row');
  show(fg('fieldIntercept'), web);
  show(fg('fieldMcp'), web);
  const prof = $('#fieldMcpProfile');
  if (prof && !prof.dataset.touched) {
    prof.value = { run: 'web', greybox: 'web', aitest: 'web', mobile: state.mobilePlatform === 'ios' ? 'mobile-ios' : 'mobile-android' }[state.mode] || '';
    prof.onchange = () => { prof.dataset.touched = '1'; };
  }
  show($('#fieldC2')?.closest('.check-row'), ['host', 'network', 'ad'].includes(state.mode));
  if (!['host', 'network', 'ad'].includes(state.mode)) show($('#c2Opts'), false);
}
applyModeFields();

// ===========================================================================
// Launch: the target joins the asset inventory and the chosen project.
// ===========================================================================
function assetFromWizard() {
  const t = $('#fieldTarget')?.value.trim() || '';
  const repo = $('#fieldRepo')?.value.trim() || '';
  const out = [];
  const hostOf = (u) => { try { return new URL(/^https?:/.test(u) ? u : `https://${u}`).host; } catch { return u; } };
  if (['run', 'aitest', 'greybox'].includes(state.mode) && t) out.push({ kind: 'domains', match: (d) => d.domain === hostOf(t), body: { domain: hostOf(t), type: state.mode === 'aitest' ? 'llm' : 'web', description: $('#fieldName').value.trim(), scope: 'in-scope' }, project: hostOf(t) });
  if (['host', 'network', 'ad'].includes(state.mode) && t) out.push({ kind: 'networks', match: (n) => n.cidr === t, body: { cidr: t, name: $('#fieldName').value.trim() || t, transport: state.authz.transport || '' }, project: t });
  const r = state.mode === 'whitebox' ? t : (state.mode === 'greybox' ? repo : '');
  if (r) out.push({ kind: 'repos', match: (x) => x.url === r, body: { url: r, name: '', branch: 'main', description: $('#fieldName').value.trim() }, project: r });
  return out;
}
async function registerLaunchAssets() {
  const items = assetFromWizard();
  if (!items.length) return;
  const added = [];
  for (const it of items) {
    try {
      const list = await api(`/api/config/${it.kind}`);
      if (!list.some(it.match)) { await api(`/api/config/${it.kind}`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(it.body) }); added.push(it.project); }
    } catch { /* inventory is a convenience — never block a launch */ }
  }
  const pid = $('#fieldProject')?.value;
  let projName = '';
  if (pid && pid !== NEW_PROJECT) {
    try {
      const projects = await api('/api/projects');
      const p = projects.find((x) => x.id === pid);
      if (p) {
        projName = p.name;
        const targets = new Set(p.targets || []);
        let changed = false;
        for (const it of items) if (![...targets].some((x) => x === it.project || it.project.includes(x))) { targets.add(it.project); changed = true; }
        if (changed) await api(`/api/projects/${encodeURIComponent(pid)}`, { method: 'PUT', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ ...p, targets: [...targets] }) });
      }
    } catch { /* same */ }
  }
  if (added.length || projName) toast(`${added.length ? `Added ${added.join(', ')} to assets` : 'Asset already registered'}${projName ? ` · linked to ${projName}` : ''}`, 'ok', 5000);
}
// Runs alongside the launch handler; registers only once a job really started.
$('#btnLaunch')?.addEventListener('click', () => {
  const before = state.currentJob?.id;
  let tries = 0;
  const t = setInterval(() => {
    tries += 1;
    if (state.currentJob && state.currentJob.id !== before) { clearInterval(t); registerLaunchAssets(); }
    else if (tries > 20) clearInterval(t);
  }, 500);
});

// A project created from the wizard starts with the target already in it.
$('#fieldProject')?.addEventListener('change', (e) => {
  if (e.target.value !== '' || !state.pendingProjectSelect) return;
  setTimeout(() => {
    const ta = $('#projectTargets');
    if (ta && !ta.value.trim()) ta.value = assetFromWizard().map((it) => it.project).join('\n');
    const nm = $('#projectName');
    if (nm && !nm.value.trim()) nm.value = $('#fieldName').value.trim();
  }, 30);
});

// Tighter surface tagging: whole-word keywords, and only for broad categories.
const BROAD_CATS = new Set(['Cloud & Infra', 'Other', 'Recon & Fingerprint', 'Recon', 'Attack Chains', 'SSRF & Network', 'Linux Host', 'Windows Host']);
// eslint-disable-next-line no-func-assign
agentFacets = function (a) {
  if (a._facets2) return a._facets2;
  const id = String(a.id || '').toLowerCase();
  const w = (words) => new RegExp(`(^|_)(${words})(_|$)`);
  const s = new Set(CAT_SURFACE[a.category] || []);
  if (/^(chain_)?ad_/.test(id) || /(^|_)(kerberos|kerberoast|asrep|adcs|dcsync|ntlm|gpo|laps|gmsa|bloodhound)/.test(id)) {
    s.delete('cloud'); s.add('ad'); s.add('windows');
  } else if (!CAT_SURFACE[a.category] || BROAD_CATS.has(a.category)) {
    const kw = [
      [w('android|ios|apk|ipa|mobile'), 'mobile'], [w('aws|gcp|azure|s3|iam|k8s|kube|kubernetes|docker|container|lambda|terraform|cloud'), 'cloud'],
      [w('graphql|rest|api|jwt|oauth|grpc|openapi|swagger|webhook'), 'api'], [w('linux|suid|sudo|cron|systemd|kernel'), 'linux'],
      [w('windows|rdp|winrm|powershell|mssql|smb|uac'), 'windows'], [w('llm|prompt|mcp|rag|jailbreak|embedding'), 'ai'],
      [w('network|port|snmp|ftp|ssh|smtp|vpn|dns'), 'network'], [w('recon|fingerprint|enum|discovery|subdomain|crawl|scan'), 'recon'],
      [/^chain_|(^|_)(pivot|lateral)(_|$)/, 'chains'],
    ];
    for (const [re, tag] of kw) if (re.test(id)) s.add(tag);
    if (s.has('windows') || s.has('linux') || s.has('network')) s.delete('cloud');
    if (a.category === 'Cloud & Infra' && (s.has('windows') || s.has('linux'))) s.delete('cloud');
  }
  if (a.category === 'Code Review' || /^code_/.test(id)) { s.clear(); s.add('code'); }
  if (!s.size) s.add('web');
  const n = Number(String(a.cwe || '').match(/\d+/)?.[0]);
  const owasp = a.category === 'LLM Application' ? 'OWASP LLM Top 10' : (CWE_OWASP[n] || 'Other');
  a._facets2 = { surfaces: s, owasp, kind: String(a.kind || 'vuln') };
  return a._facets2;
};


// Rail v2: one recommendation card + one surface list (filter and pin per row).
// eslint-disable-next-line no-func-assign
renderAgentRail = function () {
  const panel = $('[data-panel="2"]');
  if (!panel) return;
  let rail = $('#agentRail');
  if (!rail) {
    const cats = $('#categories');
    cats.insertAdjacentHTML('beforebegin', '<div class="ag-layout"><aside class="ag-rail" id="agentRail"></aside><div class="ag-main" id="agentMain"></div></div>');
    $('#agentMain').append($('#customLeadsList'), cats, $('#leadsEmpty'));
    rail = $('#agentRail');
    $('#catFilter')?.classList.add('ag-hidden');
  }
  const agents = allAgents();
  const af = state.af;
  const modeSurf = MODE_SURFACES[state.mode] || [];
  const label = MODE_LABELS[state.mode]?.label || state.mode;
  const inSurf = (a, list) => [...agentFacets(a).surfaces].some((x) => list.includes(x));
  const rec = agents.filter((a) => inSurf(a, modeSurf));
  const recPinned = rec.filter((a) => state.selected.has(a.id)).length;
  const countBy = (fn) => { const m = new Map(); for (const a of agents) for (const k of fn(a)) m.set(k, (m.get(k) || 0) + 1); return m; };
  const owCount = countBy((a) => [agentFacets(a).owasp]);
  const catCount = countBy((a) => [a.category]);
  const kindCount = countBy((a) => [agentFacets(a).kind]);
  const pinIco = '<svg class="ico" viewBox="0 0 24 24" aria-hidden="true"><path d="M9 3h6l-1 6 4 3v2H6v-2l4-3z"/><path d="M12 14v7"/></svg>';
  const box = (group, key, lab, n, on) => `<label class="ag-opt"><input type="checkbox" data-af="${group}" value="${esc(key)}" ${on ? 'checked' : ''}/><span>${esc(lab)}</span><em>${n}</em></label>`;
  const surfRows = SURFACES.map(([k, l]) => {
    const list = agents.filter((a) => agentFacets(a).surfaces.has(k));
    if (!list.length) return '';
    const pinned = list.filter((a) => state.selected.has(a.id)).length;
    const shownByMode = !af.surfaces.size && af.modeScoped && modeSurf.includes(k);
    return `<div class="ag-srow${af.surfaces.has(k) || shownByMode ? ' on' : ''}">
      <label class="ag-opt"><input type="checkbox" data-af="surfaces" value="${k}" ${af.surfaces.has(k) || shownByMode ? 'checked' : ''}/><span>${esc(l)}</span></label>
      <button class="ag-pin${pinned ? ' has' : ''}${pinned === list.length ? ' full' : ''}" data-preset="${k}" title="${pinned === list.length ? 'Unpin' : 'Pin'} all ${esc(l)} agents">${pinIco}<span>${pinned}/${list.length}</span></button>
    </div>`;
  }).join('');
  rail.innerHTML = `
    <div class="ag-reccard">
      <div class="ag-rec-t">Recommended for <b>${esc(label)}</b></div>
      <div class="ag-rec-s">${rec.length} agents · ${recPinned} pinned</div>
      <div class="ag-rec-a">
        <button class="btn btn-sm${recPinned === rec.length && rec.length ? '' : ' btn-primary'}" data-preset="mode">${recPinned === rec.length && rec.length ? 'All pinned' : 'Pin all'}</button>
        ${state.selected.size ? `<button class="btn btn-ghost btn-sm" data-unpin-all>Clear pins</button>` : ''}
      </div>
      <div class="ag-note">Nothing pinned = the AI picks agents from recon.</div>
    </div>
    <div class="ag-sec">
      <div class="ag-h">Surface ${af.surfaces.size || !af.modeScoped ? `<button class="ag-clear" data-reset-surf>${af.modeScoped ? 'clear' : `only ${esc(label)}`}</button>` : '<button class="ag-clear" data-showall>show all</button>'}</div>
      ${surfRows}
    </div>
    <div class="ag-sec">
      <div class="ag-h">OWASP Top 10 ${af.owasp.size ? '<button class="ag-clear" data-clear="owasp">clear</button>' : ''}</div>
      ${[...owCount.entries()].sort((a, b) => a[0].localeCompare(b[0])).map(([k, n]) => box('owasp', k, k, n, af.owasp.has(k))).join('')}
    </div>
    <details class="ag-sec" ${af.cats.size ? 'open' : ''}>
      <summary class="ag-h">Category ${af.cats.size ? '<button class="ag-clear" data-clear="cats">clear</button>' : ''}</summary>
      ${[...catCount.entries()].sort((a, b) => b[1] - a[1]).map(([k, n]) => box('cats', k, k, n, af.cats.has(k))).join('')}
    </details>
    ${kindCount.size > 1 ? `<details class="ag-sec"><summary class="ag-h">Kind</summary>${[...kindCount.entries()].map(([k, n]) => box('kinds', k, k, n, af.kinds.has(k))).join('')}</details>` : ''}`;
  $$('[data-af]', rail).forEach((cb) => cb.addEventListener('change', () => {
    if (cb.dataset.af === 'surfaces' && state.af.modeScoped && !state.af.surfaces.size) {
      // Leaving the implicit "this test's surfaces" view: start from it.
      for (const k of modeSurf) state.af.surfaces.add(k);
    }
    const set = state.af[cb.dataset.af];
    if (cb.checked) set.add(cb.value); else set.delete(cb.value);
    if (cb.dataset.af === 'surfaces') state.af.modeScoped = false;
    applyFilters();
  }));
  $$('[data-clear]', rail).forEach((b) => b.addEventListener('click', (e) => { e.preventDefault(); state.af[b.dataset.clear].clear(); applyFilters(); }));
  $('[data-showall]', rail)?.addEventListener('click', (e) => { e.preventDefault(); state.af.modeScoped = false; state.af.surfaces.clear(); applyFilters(); });
  $('[data-reset-surf]', rail)?.addEventListener('click', (e) => { e.preventDefault(); state.af.surfaces.clear(); state.af.modeScoped = true; applyFilters(); });
  $('[data-unpin-all]', rail)?.addEventListener('click', () => { state.selected.clear(); renderBoard(); });
  $$('[data-preset]', rail).forEach((b) => b.addEventListener('click', (e) => {
    e.preventDefault();
    const key = b.dataset.preset;
    const list = key === 'mode' ? rec : agents.filter((a) => agentFacets(a).surfaces.has(key));
    const allOn = list.length && list.every((a) => state.selected.has(a.id));
    if (key === 'mode' && allOn) return;
    for (const a of list) { if (allOn) state.selected.delete(a.id); else state.selected.add(a.id); }
    toast(allOn ? `Unpinned ${list.length} agents` : `Pinned ${list.length} agents`, 'ok', 2200);
    renderBoard();
  }));
};


// ===========================================================================
// New pentest draft: autosaved locally, resumable, never holds secrets.
// ===========================================================================
const DRAFT_KEY = 'ns-wizard-draft';
const DRAFT_SECRET = new Set(['authHeader', 'capToken', 'grCapToken', 'detectKeyInput']);
const DRAFT_SCOPES = ['#wizardView', '#authModal [data-mpanel="authz"]', '#authModal [data-mpanel="creds"]'];
let draftTimer = null;
let draftSuspended = false;

function draftFields() {
  const out = {};
  for (const sel of DRAFT_SCOPES) {
    for (const el of $$(`${sel} input[id], ${sel} select[id], ${sel} textarea[id]`)) {
      if (DRAFT_SECRET.has(el.id) || el.type === 'file' || el.type === 'password') continue;
      out[el.id] = el.type === 'checkbox' ? el.checked : el.value;
    }
  }
  return out;
}
function readDraft() {
  try { const d = JSON.parse(localStorage.getItem(DRAFT_KEY) || 'null'); return d && d.v === 1 ? d : null; } catch { return null; }
}
function saveDraftNow() {
  if (draftSuspended) return;
  const fields = draftFields();
  // An empty wizard is not a draft.
  if (!String(fields.fieldTarget || '').trim() && !String(fields.fieldName || '').trim() && !String(fields.fieldRepo || '').trim()) return;
  const d = {
    v: 1, at: Date.now(), mode: state.mode, step: state.step, fields,
    selected: [...state.selected],
    preset: $('.preset-tile.selected')?.dataset.preset || '',
    authz: { transport: state.authz.transport, oobDomain: state.authz.oobDomain, oobHttp: state.authz.oobHttp, oobDns: state.authz.oobDns, environment: state.authz.environment, policyProfile: state.authz.policyProfile, inScope: state.authz.inScope },
    credsPath: state.credsPath || '', collectionPath: state.collectionPath || '',
  };
  try { localStorage.setItem(DRAFT_KEY, JSON.stringify(d)); } catch { /* storage off: nothing to do */ }
}
function scheduleDraft() { clearTimeout(draftTimer); draftTimer = setTimeout(saveDraftNow, 400); }
function clearDraft() { try { localStorage.removeItem(DRAFT_KEY); } catch { /* ignore */ } $('#draftBanner')?.remove(); renderHomeDraft(); }

function restoreDraft(d) {
  if (!d) return;
  draftSuspended = true;
  try {
    selectMode(d.mode || 'run');
    for (const [id, v] of Object.entries(d.fields || {})) {
      const el = document.getElementById(id);
      if (!el) continue;
      if (el.type === 'checkbox') el.checked = !!v; else el.value = v;
    }
    // A draft custom id that names another provider must not override the
    // provider the draft selected (e.g. openrouter:… with provider OrcaRouter).
    const draftCustom = $('#fieldModelCustom')?.value.trim() || '';
    const draftProvider = $('#fieldProvider')?.value || '';
    if (draftCustom.includes(':') && draftCustom.split(':')[0] !== draftProvider) {
      $('#fieldModelCustom').value = '';
    }
    Object.assign(state.authz, d.authz || {});
    state.credsPath = d.credsPath || ''; state.collectionPath = d.collectionPath || '';
    state.selected = new Set(d.selected || []);
    if ($('#categories')?.children.length) renderBoard();
    if (d.preset) $$('.preset-tile').forEach((t) => t.classList.toggle('selected', t.dataset.preset === d.preset));
    $('#fieldTarget')?.dispatchEvent(new Event('input'));
    if (typeof syncC2Opts === 'function') syncC2Opts();
    if (typeof updateScopeAuthSummary === 'function') updateScopeAuthSummary();
    loadProjectOptions().then(() => { const p = d.fields?.fieldProject; if (p && $('#fieldProject')) $('#fieldProject').value = p; });
    goToStep(Math.min(d.step || 0, STEP_COUNT - 1));
    updateWizardSummary();
  } finally { draftSuspended = false; }
  $('#draftBanner')?.remove();
  toast('Draft restored', 'ok', 2500);
}

function draftLabel(d) {
  const f = d.fields || {};
  const name = String(f.fieldName || '').trim();
  const target = String(f.fieldTarget || f.fieldRepo || '').trim();
  return { name: name || target || 'Untitled', target: name && target && name !== target ? target : '', type: MODE_LABELS[d.mode]?.label || d.mode, ago: timeAgo(Math.floor(d.at / 1000)) };
}

function showDraftBanner() {
  const d = readDraft();
  $('#draftBanner')?.remove();
  if (!d) return;
  // Already editing that same draft — nothing to offer.
  const cur = draftFields();
  if (String(cur.fieldTarget || '').trim() && cur.fieldTarget === d.fields?.fieldTarget && cur.fieldName === d.fields?.fieldName) return;
  const l = draftLabel(d);
  const host = $('#wizardView .wizard-body');
  if (!host) return;
  host.insertAdjacentHTML('afterbegin', `<div class="draft-banner" id="draftBanner">
    <span class="draft-ico"><svg class="ico" viewBox="0 0 24 24" aria-hidden="true"><path d="M5 4h11l3 3v13H5z"/><path d="M8 4v5h7V4M8 20v-6h8v6"/></svg></span>
    <div class="draft-t"><b>Unfinished pentest</b><span>${esc(l.name)}${l.target ? ` · <code>${esc(l.target)}</code>` : ''} · ${esc(l.type)} · saved ${esc(l.ago)}</span></div>
    <button class="btn btn-primary btn-sm" data-draft-resume>Resume</button>
    <button class="btn btn-ghost btn-sm" data-draft-discard>Discard</button>
  </div>`);
  $('[data-draft-resume]').addEventListener('click', () => restoreDraft(readDraft()));
  $('[data-draft-discard]').addEventListener('click', () => { clearDraft(); toast('Draft discarded', 'ok', 2000); });
}

function renderHomeDraft() {
  const home = $('#homeView .home-hero');
  if (!home) return;
  $('#homeDraft')?.remove();
  const d = readDraft();
  if (!d) return;
  const l = draftLabel(d);
  home.insertAdjacentHTML('afterend', `<button class="home-draft" id="homeDraft">
    <span class="draft-ico"><svg class="ico" viewBox="0 0 24 24" aria-hidden="true"><path d="M5 4h11l3 3v13H5z"/><path d="M8 4v5h7V4M8 20v-6h8v6"/></svg></span>
    <span class="draft-t"><b>Continue where you left off</b><span>${esc(l.name)}${l.target ? ` · ${esc(l.target)}` : ''} · ${esc(l.type)} · step ${(d.step || 0) + 1} of ${STEP_COUNT} · ${esc(l.ago)}</span></span>
    <span class="home-draft-go">Resume →</span>
  </button>`);
  $('#homeDraft').addEventListener('click', () => { switchView('wizard'); restoreDraft(readDraft()); });
}

// Autosave: any edit in the wizard or in the per-test scope / files tabs.
for (const sel of ['#wizardView', '#authModal']) {
  $(sel)?.addEventListener('input', scheduleDraft);
  $(sel)?.addEventListener('change', scheduleDraft);
  $(sel)?.addEventListener('click', (e) => { if (e.target.closest('.mode-tile, .preset-tile, .agent-toggle, .cat-toggle, [data-preset], .step-tab, #btnStepNext')) scheduleDraft(); });
}
window.addEventListener('beforeunload', saveDraftNow);

// Entering the wizard offers the draft; the Home page shows it too.
const _switchViewDraft = switchView;
// eslint-disable-next-line no-func-assign
switchView = function (v) {
  _switchViewDraft(v);
  if (v === 'wizard') setTimeout(showDraftBanner, 50);
  if (v === 'home') renderHomeDraft();
};
renderHomeDraft();

// A launched test is no longer a draft.
$('#btnLaunch')?.addEventListener('click', () => {
  const before = state.currentJob?.id;
  let tries = 0;
  const t = setInterval(() => {
    tries += 1;
    if (state.currentJob && state.currentJob.id !== before) { clearInterval(t); clearDraft(); }
    else if (tries > 20) clearInterval(t);
  }, 500);
});


// ===========================================================================
// Advanced settings → "More options": the CLI's optional flags as switches.
// The server allow-lists and type-checks every one of them.
// ===========================================================================
const EXTRA_UI = [
  { group: 'Tools', items: [
    { key: 'tools', label: 'Pentest toolbox', help: 'Give agents the 200+ tool catalog (nmap, nuclei, ffuf, impacket…).' },
    { key: 'agentTools', label: 'Agents can request tools', help: 'API-model agents may call catalog tools in a bounded loop.' },
    { key: 'workerTools', label: 'Worker tool loop', help: 'Reactive engine: each worker plans, runs real tools and observes.', needs: 'reactive' },
    { key: 'provision', label: 'Install missing tools', help: 'Allow apt / pipx / go installs for tools that are not present.' },
    { key: '_mcpLink', type: 'link' },
  ] },
  { group: 'Agents & models', items: [
    { key: 'allAgents', label: 'Allow non-web agents', help: 'Black-box only: also select agents that need a DB, container or cluster foothold.', modes: ['run'] },
    { key: 'temperature', label: 'Temperature', type: 'range', min: 0, max: 2, step: 0.1, def: 0.2, help: 'Lower = more consistent, higher = more exploratory.' },
    { key: 'plannerModel', label: 'Planner model', type: 'planner', help: 'A different model proposes the strategy; the pool executes.' },
    { key: 'deepTestLimit', label: 'Deep-reasoning cap', type: 'number', min: 1, max: 500, placeholder: 'no cap', help: 'Max findings that receive deep reasoning.', modes: ['run'] },
  ] },
  { group: 'Validation & control', items: [
    { key: 'validation', label: 'False-positive filter', type: 'select', values: [['', 'Normal — report confirmed + needs-review'], ['strict', 'Strict — report only confirmed findings'], ['off', 'Off — report everything, agent severity']], help: 'How hard the validator cuts. Deterministic gates run either way: a claim measured false on the wire is never reported.' },
    { key: 'checkpoints', label: 'Operator checkpoints', type: 'select', values: [['', 'Off'], ['record', 'Record high-impact actions'], ['enforce', 'Ask before high-impact actions']], help: 'Enforce pauses before DCSync, ADCS abuse, persistence or destructive actions.' },
    { key: 'authzMatrix', label: 'Authorization matrix', type: 'select', values: [['', 'Auto'], ['on', 'On'], ['off', 'Off']], help: 'Cross-role access tests when 2+ identities are configured. No model calls.' },
    { key: 'decisionBackend', label: 'Decision backend', type: 'select', values: [['', 'Default'], ['laya', 'Laya (local, free)'], ['typesafe', 'TypeSafe (hosted)']] },
  ] },
  { group: 'Credentials', items: [
    { key: 'economy', label: 'Credential economy', help: 'Harvest secrets from JS / source and reuse them across the test.' },
  ] },
  { group: 'Output & integrations', items: [
    { key: 'jira', label: 'Open a Jira card per finding', help: 'Needs the Jira integration.', modes: ['run', 'whitebox'] },
    { key: 'neo4j', label: 'Neo4j URL', type: 'text', placeholder: 'bolt://localhost:7687', help: 'Store the attack graph in Neo4j.' },
    { key: 'engagement', label: 'Engagement ID', type: 'text', placeholder: 'ACME-2026-Q4', help: 'Groups runs of one engagement; keeps overlapping IPs apart.' },
    { key: 'offline', label: 'Offline', help: 'No network calls to model providers (local models only).' },
  ] },
];
state.extra = {};

function renderExtraOptions() {
  const body = $('#advancedSettings .adv-body');
  if (!body) return;
  let sec = $('#extraOptions');
  if (!sec) {
    body.insertAdjacentHTML('beforeend', '<section class="form-section" id="extraOptions"></section>');
    sec = $('#extraOptions');
  }
  const mode = state.mode;
  const repl = ['run', 'whitebox', 'greybox'].includes(mode);
  const providers = (state.providers || []).flatMap((p) => (p.models || []).map((m) => `${p.key}:${m}`));
  const val = (k, d = '') => (state.extra[k] ?? d);
  const field = (it) => {
    if (it.modes && !it.modes.includes(mode)) return '';
    if (it.needs === 'reactive' && !$('#fieldReactive')?.checked) return '';
    const id = `ex_${it.key}`;
    const help = it.help ? `<span class="xo-help">${esc(it.help)}</span>` : '';
    switch (it.type) {
      case 'link': return '<div class="xo-row"><span class="xo-help xo-link">MCP servers (nmap, Kali, Burp…) are managed in <a href="#" data-goto-mcp>Operator tools → Toolbox</a>.</span></div>';
      case 'multi': return `<div class="xo-row xo-col"><span class="xo-l">${esc(it.label)}</span><div class="pill-checks">${it.values.map((v) => `<label class="pill-check"><input type="checkbox" data-xo-multi="${it.key}" value="${v}" ${(val(it.key, []) || []).includes(v) ? 'checked' : ''}/> ${esc(v)}</label>`).join('')}</div></div>`;
      case 'range': return `<div class="xo-row xo-col"><label class="xo-l" for="${id}">${esc(it.label)} <b id="${id}_v">${val(it.key, it.def)}</b></label><input id="${id}" type="range" min="${it.min}" max="${it.max}" step="${it.step}" value="${val(it.key, it.def)}" data-xo="${it.key}" data-xo-num/>${help}</div>`;
      case 'number': return `<div class="xo-row xo-col"><label class="xo-l" for="${id}">${esc(it.label)}</label><input id="${id}" class="narrow" type="number" min="${it.min}" max="${it.max}" placeholder="${esc(it.placeholder || '')}" value="${esc(val(it.key))}" data-xo="${it.key}" data-xo-num/>${help}</div>`;
      case 'text': return `<div class="xo-row xo-col"><label class="xo-l" for="${id}">${esc(it.label)}</label><input id="${id}" type="text" spellcheck="false" placeholder="${esc(it.placeholder || '')}" value="${esc(val(it.key))}" data-xo="${it.key}"/>${help}</div>`;
      case 'select': return `<div class="xo-row xo-col"><label class="xo-l" for="${id}">${esc(it.label)}</label><select id="${id}" data-xo="${it.key}">${it.values.map(([v, l]) => `<option value="${v}"${val(it.key) === v ? ' selected' : ''}>${esc(l)}</option>`).join('')}</select>${help}</div>`;
      case 'planner': return `<div class="xo-row xo-col"><label class="xo-l" for="${id}">${esc(it.label)}</label><select id="${id}" data-xo="${it.key}"><option value="">Same as the main model</option>${providers.map((v) => `<option value="${esc(v)}"${val(it.key) === v ? ' selected' : ''}>${esc(v)}</option>`).join('')}</select>${help}</div>`;
      default: return `<div class="xo-row"><div class="check-row"><input type="checkbox" id="${id}" data-xo="${it.key}" data-xo-bool ${val(it.key) === true ? 'checked' : ''}/> <label for="${id}">${esc(it.label)}${it.warn ? ' <span class="xo-warn">changes results</span>' : ''}</label></div>${help}</div>`;
    }
  };
  const active = Object.values(state.extra).filter((v) => v !== '' && v !== false && v !== undefined && !(Array.isArray(v) && !v.length)).length;
  // Only these two have no global flag and no REPL command, so only these two
  // cost the live keyboard. Mirrors replBlockers() in server.js — keep in step.
  const REPL_BLOCKERS = {
    jira: 'Open a Jira card per finding', deepTestLimit: 'Deep-reasoning cap',
    temperature: 'Temperature', plannerModel: 'Planner model',
    authzMatrix: 'Authorization matrix', decisionBackend: 'Decision backend',
    neo4j: 'Neo4j URL', engagement: 'Engagement ID',
  };
  const blockers = Object.entries(REPL_BLOCKERS)
    .filter(([k]) => { const v = state.extra[k]; return v !== '' && v !== false && v !== undefined && v !== null; })
    .map(([, label]) => label);
  sec.innerHTML = `<h3 class="form-section-title">More options ${active ? `<span class="xo-count">${active} on</span>` : ''}
      <button class="btn btn-sm" id="btnFullPower" style="margin-left:auto;">Enable full power</button></h3>
    ${repl && blockers.length ? `<div class="callout xo-note">${blockers.map((b) => esc(b)).join(' and ')} ${blockers.length > 1 ? 'are' : 'is'} only accepted by the one-shot runner, so the run starts without live input (you cannot type to it mid-run). Every other option here keeps the interactive session.</div>` : ''}
    <div class="xo-groups">${EXTRA_UI.map((g) => { const items = g.items.map(field).join(''); return items ? `<div class="xo-group"><div class="xo-gt">${esc(g.group)}</div>${items}</div>` : ''; }).join('')}</div>`;
  $('#btnFullPower', sec)?.addEventListener('click', () => {
    state.extra = { ...state.extra, tools: true, agentTools: true, workerTools: true, provision: true, economy: true, checkpoints: 'record' };
    renderExtraOptions();
    if (typeof toast === 'function') toast('Full power enabled — review scope and authorization before launching.', 'info');
  });
  $('[data-goto-mcp]', sec)?.addEventListener('click', (e) => {
    e.preventDefault();
    switchView('toolbox');
    // Land on the MCP servers card once the page has rendered.
    let n = 0;
    const t = setInterval(() => {
      const card = [...$$('#toolboxBody .config-card-title')].find((el) => /MCP tool servers/.test(el.textContent));
      if (card || ++n > 20) { clearInterval(t); card?.scrollIntoView({ block: 'start', behavior: 'smooth' }); }
    }, 150);
  });
  const update = () => { renderExtraOptions(); scheduleDraft?.(); };
  $$('[data-xo]', sec).forEach((el) => el.addEventListener(el.type === 'range' ? 'input' : 'change', () => {
    const k = el.dataset.xo;
    if (el.hasAttribute('data-xo-bool')) state.extra[k] = el.checked;
    else if (el.hasAttribute('data-xo-num')) state.extra[k] = el.value === '' ? '' : Number(el.value);
    else state.extra[k] = el.value.trim();
    if (el.type === 'range') { const v = $(`#${el.id}_v`); if (v) v.textContent = el.value; scheduleDraft?.(); return; }
    update();
  }));
  $$('[data-xo-multi]', sec).forEach((el) => el.addEventListener('change', () => {
    const k = el.dataset.xoMulti;
    const cur = new Set(state.extra[k] || []);
    if (el.checked) cur.add(el.value); else cur.delete(el.value);
    state.extra[k] = [...cur];
    update();
  }));
}
function collectExtraArgs() {
  const out = {};
  for (const [k, v] of Object.entries(state.extra)) {
    if (v === '' || v === false || v === undefined || (Array.isArray(v) && !v.length)) continue;
    if (k === 'temperature' && Number(v) === 0.2) continue; // the default
    out[k] = v;
  }
  return out;
}
$('#fieldReactive')?.addEventListener('change', renderExtraOptions);
const _selectModeExtra = selectMode;
// eslint-disable-next-line no-func-assign
selectMode = function (m) { _selectModeExtra(m); renderExtraOptions(); };
renderExtraOptions();

// The draft keeps these options too.
const _saveDraftExtra = saveDraftNow;
// eslint-disable-next-line no-func-assign
saveDraftNow = function () {
  _saveDraftExtra();
  try { const d = JSON.parse(localStorage.getItem(DRAFT_KEY) || 'null'); if (d) { d.extra = state.extra; localStorage.setItem(DRAFT_KEY, JSON.stringify(d)); } } catch { /* ignore */ }
};
const _restoreDraftExtra = restoreDraft;
// eslint-disable-next-line no-func-assign
restoreDraft = function (d) { if (d?.extra) state.extra = { ...d.extra }; _restoreDraftExtra(d); renderExtraOptions(); };
window.addEventListener('beforeunload', () => saveDraftNow());


// ===========================================================================
// Toolbox v5 — tabs (tools / MCP), working filters, tool cards, run sheet.
// Same data-tool-action handlers as before; presentation only.
// ===========================================================================
toolboxState.tab = toolboxState.tab || 'tools';
toolboxState.status = toolboxState.status || '';

function tbStatus(t) {
  const c = toolboxState.check[t.id];
  return !c ? 'unknown' : c.installed ? 'installed' : 'missing';
}
// eslint-disable-next-line no-func-assign
toolboxFiltered = function () {
  let items = toolboxState.catalog;
  if (toolboxState.category) items = items.filter((t) => t.category === toolboxState.category);
  if (toolboxState.status) items = items.filter((t) => tbStatus(t) === toolboxState.status);
  const q = toolboxState.filter.trim().toLowerCase();
  if (q) items = items.filter((t) => [t.id, t.name, t.binary, t.category, t.description, ...(t.tags || [])].join(' ').toLowerCase().includes(q));
  return items;
};

// eslint-disable-next-line no-func-assign
renderToolbox = function () {
  const body = $('#toolboxBody');
  if (!body) return;
  const keepFocus = document.activeElement?.id === 'toolboxSearch';
  const caret = keepFocus ? document.activeElement.selectionStart : 0;
  const cats = toolboxCategories();
  const items = toolboxFiltered();
  const mcp = toolboxState.mcp || {};
  const servers = mcp.servers || [];
  const sel = toolboxState.catalog.find((t) => t.id === toolboxState.selected) || null;
  const checked = Object.keys(toolboxState.check).length;
  const installed = Object.values(toolboxState.check).filter((c) => c.installed).length;
  const tab = toolboxState.tab;
  const statusPill = (t) => {
    const s = tbStatus(t);
    return s === 'installed' ? '<span class="sub-pill ok">Installed</span>' : s === 'missing' ? '<span class="sub-pill bad">Missing</span>' : '<span class="sub-pill">Not checked</span>';
  };
  const card = (t) => `<button class="tb-card${t.id === toolboxState.selected ? ' on' : ''}" data-tool-action="select" data-id="${esc(t.id)}">
      <div class="tb-card-h"><span class="tb-name">${esc(t.name || t.id)}</span>${statusPill(t)}</div>
      <div class="tb-desc">${esc(t.description || '')}</div>
      <div class="tb-meta"><span class="tag">${esc(t.category)}</span><code>${esc(t.binary || t.id)}</code>${t.intrusive ? '<span class="tb-flag">Intrusive</span>' : ''}${t.requires_root ? '<span class="tb-flag">Root</span>' : ''}</div>
    </button>`;
  const profiles = toolboxState.profilesData;
  body.innerHTML = `
    <nav class="asset-tabs tb-tabs">
      <button class="${tab === 'tools' ? 'active' : ''}" data-tb-tab="tools">Tools <span class="tb-n">${toolboxState.catalog.length}</span></button>
      <button class="${tab === 'mcp' ? 'active' : ''}" data-tb-tab="mcp">MCP servers <span class="tb-n">${servers.length}</span></button>
    </nav>
    ${tab === 'tools' ? `
    <div class="tb-bar">
      <div class="search-wrap tb-search"><span class="search-icon" aria-hidden="true"><svg class="ico" viewBox="0 0 24 24"><circle cx="11" cy="11" r="6.5"/><path d="m20 20-4.2-4.2"/></svg></span>
        <input id="toolboxSearch" type="text" spellcheck="false" placeholder="Search tools — nmap, kerberos, sqli, s3…" value="${esc(toolboxState.filter)}" /></div>
      <div class="seg-tabs">
        ${[['', 'All'], ['installed', `Installed${checked ? ` ${installed}` : ''}`], ['missing', 'Missing'], ['unknown', 'Not checked']].map(([v, l]) => `<button class="seg-tab${toolboxState.status === v ? ' active' : ''}" data-tb-status="${v}">${esc(l)}</button>`).join('')}
      </div>
      <div class="topbar-spacer"></div>
      <button class="btn btn-ghost btn-sm" data-tb-checkall>Check visible</button>
      <button class="btn btn-sm" data-tool-action="profiles">Recommended by test type</button>
    </div>
    <div class="tb-cats">
      <button class="tb-cat${!toolboxState.category ? ' on' : ''}" data-tb-cat="">All <em>${toolboxState.catalog.length}</em></button>
      ${cats.map(([c, n]) => `<button class="tb-cat${toolboxState.category === c ? ' on' : ''}" data-tb-cat="${esc(c)}">${esc(c)} <em>${n}</em></button>`).join('')}
    </div>
    ${profiles ? `<div class="tb-profiles"><div class="tb-prof-h">Recommended toolchains <button class="ag-clear" data-tb-hideprof>hide</button></div>
      ${profiles.map((p) => `<div class="tb-prof"><span class="tag">${esc(p.mode)}</span><div class="tb-prof-tools">${(p.tools || []).map((x) => `<button class="tb-chip" data-tool-action="select" data-id="${esc(x)}">${esc(x)}</button>`).join('')}</div></div>`).join('')}</div>` : ''}
    <div class="tb-count">${items.length === toolboxState.catalog.length ? `${items.length} tools` : `${items.length} of ${toolboxState.catalog.length} tools`}${toolboxState.category ? ` in ${esc(toolboxState.category)}` : ''}</div>
    ${items.length ? `<div class="tb-grid">${items.slice(0, 300).map(card).join('')}</div>` : '<div class="empty-state"><b>No tool matches</b>Try another word or category.</div>'}
    ` : `
    <div class="tb-mcp-intro">Servers added here are merged into the agents' tool list on runs with MCP enabled. Settings live in <code>${esc(mcp.config || 'mcp.servers.json')}</code>.</div>
    <div class="tb-mcp">${servers.map((s) => `<div class="tb-mcp-card${s.configured ? ' on' : ''}">
        <div class="tb-card-h"><span class="tb-name">${esc(s.name)}</span>${s.configured ? '<span class="sub-pill ok">Added</span>' : '<span class="sub-pill">Not added</span>'}</div>
        <div class="tb-desc">${esc(s.description || '')}</div>
        <div class="tb-meta"><span class="tag">${esc(s.transport || '')}</span></div>
        <div class="tb-mcp-a">
          ${s.configured ? `<button class="btn btn-ghost btn-sm" data-tool-action="mcp-remove" data-id="${esc(s.name)}">Remove</button>` : `<button class="btn btn-primary btn-sm" data-tool-action="mcp-add" data-id="${esc(s.name)}">Add</button>`}
          <button class="btn btn-sm" data-tool-action="mcp-test" data-id="${esc(s.name)}">Test</button>
        </div>
      </div>`).join('') || '<div class="empty-state"><b>No MCP servers available</b></div>'}</div>`}

    ${sel ? `<div class="modal-overlay modal-sheet tb-sheet-ov" id="toolSheet">
      <div class="modal modal-lg tb-sheet">
        <div class="modal-head"><div class="title">${esc(sel.name || sel.id)}<span class="modal-sub">${esc(sel.category)} · <code>${esc(sel.binary || sel.id)}</code></span></div>
          <button class="icon-btn" data-tb-close aria-label="Close"><svg class="ico" viewBox="0 0 24 24" aria-hidden="true"><path d="M6 6l12 12M18 6 6 18"/></svg></button></div>
        <div class="modal-body">
          <p class="lead-p">${esc(sel.description || '')}</p>
          <div class="tb-status-row">${statusPill(sel)}${toolboxState.check[sel.id]?.version ? `<code>${esc(String(toolboxState.check[sel.id].version).slice(0, 80))}</code>` : ''}
            <button class="btn btn-ghost btn-sm" data-tool-action="check" data-id="${esc(sel.id)}">Check install</button>
            ${tbStatus(sel) === 'missing' ? `<button class="btn btn-sm" data-tool-action="install" data-id="${esc(sel.id)}">Install</button>` : ''}</div>
          ${sel.usage ? `<div class="tb-usage"><span>Usage</span><code>${esc(sel.usage)}</code></div>` : ''}
          ${sel.intrusive || sel.requires_root ? `<div class="fm-caveat">${sel.intrusive ? '<b>Intrusive:</b> actively probes the target. ' : ''}${sel.requires_root ? 'May need root / CAP_NET_RAW. ' : ''}Stay within the authorized scope.</div>` : ''}
          <h3 class="form-section-title" style="margin-top:18px">Run</h3>
          <div class="field-row">
            <div class="form-group" style="flex:2"><label for="toolboxTarget">Target</label><input id="toolboxTarget" type="text" spellcheck="false" placeholder="10.0.0.5 or https://app.example.com" value="${esc(toolboxState.lastTarget || '')}" /></div>
            <div class="form-group" style="max-width:120px"><label for="toolboxTimeout">Timeout (s)</label><input id="toolboxTimeout" type="number" value="300" /></div>
          </div>
          <div class="form-group"><label for="toolboxArgs">Arguments <span class="req">optional</span></label><input id="toolboxArgs" type="text" spellcheck="false" placeholder="-sV -p 22,80,443" value="${esc(toolboxState.lastArgs || '')}" /></div>
          <div class="check-row"><input type="checkbox" id="toolboxSandbox" /> <label for="toolboxSandbox">Run in the Kali sandbox</label></div>
          <div class="check-row"><input type="checkbox" id="toolboxProvision" /> <label for="toolboxProvision">Install it first if missing</label></div>
          ${toolboxState.output ? `<h3 class="form-section-title" style="margin-top:18px">Output</h3><pre class="tr-pre tb-out">${esc(toolboxState.output)}</pre>` : ''}
        </div>
        <div class="modal-foot"><span class="foot-note">Scope and timeouts are enforced by the CLI runner.</span><button class="btn btn-primary" data-tool-action="run"><svg class="ico" viewBox="0 0 24 24" aria-hidden="true"><path d="M7 4.5v15l12-7.5z"/></svg> Run</button></div>
      </div>
    </div>` : ''}`;
  if (keepFocus) { const i = $('#toolboxSearch'); i.focus(); i.setSelectionRange(caret, caret); }
};

// Filters and sheet (delegated — the body is re-rendered on every change).
document.addEventListener('input', (e) => {
  if (e.target.id === 'toolboxSearch') { toolboxState.filter = e.target.value; clearTimeout(toolboxState.t); toolboxState.t = setTimeout(renderToolbox, 120); }
  if (e.target.id === 'toolboxTarget') toolboxState.lastTarget = e.target.value;
  if (e.target.id === 'toolboxArgs') toolboxState.lastArgs = e.target.value;
});
document.addEventListener('click', async (e) => {
  if (!e.target.closest('#toolboxBody')) return;
  const tabBtn = e.target.closest('[data-tb-tab]');
  if (tabBtn) { toolboxState.tab = tabBtn.dataset.tbTab; renderToolbox(); return; }
  const cat = e.target.closest('[data-tb-cat]');
  if (cat) { toolboxState.category = cat.dataset.tbCat; renderToolbox(); return; }
  const st = e.target.closest('[data-tb-status]');
  if (st) { toolboxState.status = st.dataset.tbStatus; renderToolbox(); return; }
  if (e.target.closest('[data-tb-hideprof]')) { toolboxState.profilesData = null; renderToolbox(); return; }
  if (e.target.closest('[data-tb-close]') || e.target.id === 'toolSheet') { toolboxState.selected = ''; toolboxState.output = ''; renderToolbox(); return; }
  const all = e.target.closest('[data-tb-checkall]');
  if (all) {
    const list = toolboxFiltered().filter((t) => !toolboxState.check[t.id]).slice(0, 60);
    if (!list.length) { toast('Every visible tool is already checked', 'ok', 2500); return; }
    all.disabled = true;
    for (let i = 0; i < list.length; i++) {
      all.textContent = `Checking ${i + 1}/${list.length}…`;
      try {
        const r = await api(`/api/tools/${encodeURIComponent(list[i].id)}/check`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: '{}' });
        const c = Array.isArray(r) ? r[0] : r;
        if (c) toolboxState.check[list[i].id] = c;
      } catch { /* keep going */ }
    }
    renderToolbox();
  }
}, true);
// Profiles as data, not a text dump.
document.addEventListener('click', async (e) => {
  const b = e.target.closest('[data-tool-action="profiles"]');
  if (!b || !b.closest('#toolboxBody')) return;
  e.stopImmediatePropagation();
  try { toolboxState.profilesData = await api('/api/tools/profiles'); toolboxState.profiles = null; renderToolbox(); } catch (err) { toast(err.message, 'error'); }
}, true);
// Selecting a tool by name from a profile chip (profiles list ids or binaries).
const _tbSelectFix = (id) => toolboxState.catalog.find((t) => t.id === id || t.binary === id || t.name === id)?.id || id;
document.addEventListener('click', (e) => {
  const b = e.target.closest('.tb-chip[data-tool-action="select"]');
  if (b) b.dataset.id = _tbSelectFix(b.dataset.id);
}, true);


// Scope & safety: each card edits only its own section.
const GR_TITLES = {
  scope: ['Scope', 'Hosts every test may touch, never touch, or only observe'],
  safety: ['Safety limits', 'Rate, test accounts, writes and blocked payloads'],
  env: ['Environment', 'How risky actions are judged for this environment'],
  egress: ['Network & callbacks', 'Traffic route, out-of-band listeners and SMS inbox'],
};
// eslint-disable-next-line no-func-assign
openGuardrails = function (section) {
  const modal = $('#guardrailsModal');
  if (!modal) return;
  const one = section && GR_TITLES[section];
  $$('[data-gr-section]', modal).forEach((el) => show(el, !one || el.dataset.grSection === section));
  const [t, sub] = one ? GR_TITLES[section] : ['Scope & safety', 'Enforced in code before every request'];
  const title = $('.modal-head .title', modal);
  if (title) title.innerHTML = `${esc(t)}<span class="modal-sub">${esc(sub)}</span>`;
  modal.querySelector('.modal')?.classList.toggle('gr-one', !!one);
  openModal('#guardrailsModal');
  setTimeout(() => $('[data-gr-section]:not([hidden]) input, [data-gr-section]:not([hidden]) textarea, [data-gr-section]:not([hidden]) select', modal)?.focus(), 40);
};


// ---------------------------------------------------------------------------
// MCP & C2 — connect C2s / advanced MCP servers, reuse and task sessions
// ---------------------------------------------------------------------------

const mcpState = { data: null, sessions: [], connect: { profile: 'sliver', http: '' }, output: '', timer: null };

function parseKeyVals(text) {
  const out = {};
  String(text || '').split(/[\n,]+/).forEach((line) => {
    const i = line.indexOf('=');
    const j = line.indexOf(':');
    let k, v;
    if (i > 0 && (j < 0 || i < j)) { k = line.slice(0, i); v = line.slice(i + 1); }
    else if (j > 0) { k = line.slice(0, j); v = line.slice(j + 1); }
    else return;
    k = k.trim(); v = v.trim();
    if (k && v) out[k] = v;
  });
  return out;
}

async function loadMcp() {
  if (state.activeView !== 'mcp') return;
  const body = $('#mcpBody');
  try {
    const [mcp, c2] = await Promise.all([
      api('/api/operator/mcp'),
      api('/api/operator/c2/sessions').catch(() => ({ sessions: [] })),
    ]);
    mcpState.data = mcp || {};
    mcpState.sessions = (c2 && c2.sessions) || [];
    renderMcp();
    if (!mcpState.timer) {
      mcpState.timer = setInterval(() => { if (state.activeView === 'mcp') loadMcp(); }, 8000);
    }
  } catch (e) {
    if (body) body.innerHTML = `<div class="empty-state">MCP &amp; C2 unavailable — ${esc(e.message)}</div>`;
  }
}

function mcpCfgRows(configured) {
  return Object.entries(configured || {}).map(([name, cfg]) => {
    const isHttp = cfg.url || cfg.transport === 'http';
    const detail = isHttp ? cfg.url : [cfg.command, ...(cfg.args || [])].join(' ');
    return `<tr>
      <td class="mono">${esc(name)}</td>
      <td>${isHttp ? 'http' : 'stdio'}</td>
      <td class="mono col-endpoint" title="${esc(detail)}">${esc(String(detail || '').slice(0, 130))}</td>
      <td><button class="btn btn-sm" data-mcp-action="probe" data-id="${esc(name)}">test</button>
        <button class="btn btn-sm" data-mcp-action="remove" data-id="${esc(name)}">remove</button></td>
    </tr>`;
  }).join('');
}

function renderMcp() {
  const body = $('#mcpBody');
  if (!body) return;
  const d = mcpState.data || {};
  const configured = d.configured || {};
  const curated = d.curated || [];
  const C2_KEYS = ['sliver', 'havoc', 'mythic', 'adaptix', 'cobaltstrike'];
  const c2profs = (d.c2_profiles || []).filter((p) => C2_KEYS.includes(p.key));
  const sessions = mcpState.sessions || [];
  const cur = mcpState.connect || {};
  const profiles = ['sliver', 'havoc', 'mythic', 'adaptix', 'cobaltstrike'];
  const curSummary = cur.server ? `selected: ${cur.server}` : (cur.http ? `http: ${cur.http}` : `profile: ${cur.profile || 'sliver'}`);
  const srows = sessions.map((s) => `<tr>
      <td class="mono">${esc(s.kind || '')}</td>
      <td>${esc(s.host || '')}</td>
      <td class="mono">${esc(s.internal_ip || '')}</td>
      <td class="mono">${esc(s.user || '')}</td>
      <td><span class="badge ${s.alive ? 'badge-ok' : 'badge-muted'}">${s.alive ? 'alive' : 'stale'}</span></td>
      <td class="mono">${esc(c2Time(s.last_seen))}</td>
      <td><button class="btn btn-sm" data-mcp-action="task" data-id="${esc(s.internal_ip || s.host || '')}">task</button></td>
    </tr>`).join('');
  const curOpts = curated.filter((c) => !c.configured).map((c) => `<option value="${esc(c.name)}">${esc(c.name)} — ${esc(c.description || '')}</option>`).join('');
  const profRows = c2profs.map((p) => {
    const ep = p.url || [p.command, ...(p.args || [])].join(' ');
    return `<tr>
      <td class="mono">${esc(p.key)}</td>
      <td>${esc(p.name || '')}</td>
      <td>${esc(p.transport || '')}</td>
      <td class="mono col-endpoint" title="${esc(ep)}">${esc(String(ep || '').slice(0, 120))}</td>
      <td><button class="btn btn-sm" data-mcp-action="probe" data-id="${esc(p.key)}">test</button>
        <button class="btn btn-sm" data-mcp-action="use-profile" data-id="${esc(p.key)}">use</button></td>
    </tr>`;
  }).join('');
  body.innerHTML = `
    <div style="max-width:1180px;margin:0 auto;">
      <div class="config-card" style="margin-bottom:16px;">
        <div class="config-card-title">Connect a C2 <span class="config-card-meta">authorized only</span></div>
        <div class="config-card-desc">Sync sessions from your C2, then reuse and task them.</div>
        <div class="config-card-actions">
          <button class="btn btn-accent" data-mcp-action="open-connect">Connect a C2…</button>
          <span class="muted" style="align-self:center;margin-left:auto;">${esc(curSummary)}</span>
        </div>
      </div>

      <div class="config-card" style="margin-bottom:16px;">
        <div class="config-card-title">C2 profiles <span class="config-card-meta">built-in</span></div>
        <div class="config-card-desc">Pick one, then Connect above. Test checks its config.</div>
        <div class="table-wrap"><table class="data-table">
          <thead><tr><th>Key</th><th>Name</th><th>Transport</th><th>Endpoint</th><th></th></tr></thead>
          <tbody>${profRows || '<tr><td colspan="5" class="muted" style="text-align:center;padding:20px 12px;">No profiles available.</td></tr>'}</tbody>
        </table></div>
      </div>

      <div class="config-card" style="margin-bottom:16px;">
        <div class="config-card-title">MCP servers</div>
        <div class="config-card-desc">Add an MCP server (stdio or HTTP). Test checks the connection.</div>
        <div class="table-wrap"><table class="data-table">
          <thead><tr><th>Name</th><th>Transport</th><th>Endpoint</th><th></th></tr></thead>
          <tbody>${mcpCfgRows(configured) || '<tr><td colspan="4" class="muted" style="text-align:center;padding:22px 12px;">No custom MCP servers yet — add one below.</td></tr>'}</tbody>
        </table></div>
        <div class="config-card-actions">
          <button class="btn btn-accent" data-mcp-action="open-add">Add MCP server</button>
          ${curOpts ? `<div style="display:flex;gap:8px;align-items:center;margin-left:auto;">
            <select id="mcpCuratedAdd" class="input-sm" style="width:260px;max-width:38vw;"><option value="">add curated…</option>${curOpts}</select>
            <button class="btn btn-sm" data-mcp-action="curated-add">Add curated</button>
          </div>` : ''}
        </div>
      </div>

      <div class="config-card" style="margin-bottom:16px;">
        <div class="config-card-title">C2 sessions <span class="config-card-meta">${sessions.length} known</span></div>
        <div class="table-wrap"><table class="data-table">
          <thead><tr><th>Kind</th><th>Host</th><th>IP</th><th>User</th><th>State</th><th>Last seen</th><th></th></tr></thead>
          <tbody>${srows || '<tr><td colspan="7" class="muted" style="text-align:center;padding:22px 12px;">No sessions yet — connect a C2 above.</td></tr>'}</tbody>
        </table></div>
      </div>
      ${mcpState.output ? `<div class="config-card"><div class="config-card-title">Output</div><pre class="c2-output">${esc(mcpState.output)}</pre></div>` : ''}
    </div>`;
}

document.addEventListener('click', async (ev) => {
  const el = ev.target.closest('[data-mcp-action]');
  if (!el || !el.closest('#mcpBody')) return;
  const action = el.dataset.mcpAction;
  const id = el.dataset.id || '';
  try {
    if (action === 'open-add') { openModal('#mcpServerModal'); return; }
    if (action === 'remove') {
      await api(`/api/operator/mcp/custom/${encodeURIComponent(id)}`, { method: 'DELETE' });
      mcpState.output = `removed ${id}`;
      await loadMcp(); return;
    }
    if (action === 'probe') {
      mcpState.output = `probing ${id}…`; renderMcp();
      const r = await api('/api/operator/mcp/probe', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ name: id }) });
      mcpState.output = `${id}: ${r.ok ? 'OK' : 'FAIL'} — ${r.detail}\n${(r.tools || []).join(', ')}`;
      await loadMcp(); return;
    }
    if (action === 'use-profile') {
      mcpState.connect = { ...(mcpState.connect || {}), profile: id, http: '', server: '' };
      openC2Connect(id); return;
    }
    if (action === 'open-connect') { openC2Connect(); return; }
    if (action === 'task') {
      if ($('#c2TaskTarget')) $('#c2TaskTarget').value = id;
      if ($('#c2TaskCmd')) $('#c2TaskCmd').value = '';
      if ($('#c2TaskOutput')) { $('#c2TaskOutput').hidden = true; $('#c2TaskOutput').textContent = ''; }
      if ($('#c2TaskError')) $('#c2TaskError').textContent = '';
      openModal('#c2TaskModal'); return;
    }
    if (action === 'curated-add') {
      const name = $('#mcpCuratedAdd')?.value;
      if (!name) return;
      await api('/api/mcp/servers', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ action: 'add', server: name }) });
      mcpState.output = `added curated ${name}`;
      await loadMcp(); return;
    }
  } catch (e) {
    toast(e.message, 'error', 9000);
  }
});

$('#btnMcpRefresh')?.addEventListener('click', () => loadMcp());

// Connect-a-C2 modal
function openC2Connect(prefill) {
  const d = mcpState.data || {};
  const configured = d.configured || {};
  const profiles = ['sliver', 'havoc', 'mythic', 'adaptix', 'cobaltstrike'];
  const cur = mcpState.connect || {};
  const pf = prefill || cur.profile || 'sliver';
  const sel = $('#mcpC2Profile');
  if (sel) sel.innerHTML = profiles.map((p) => `<option value="${p}"${p === pf ? ' selected' : ''}>${p}</option>`).join('');
  const srv = $('#mcpC2Server');
  if (srv) srv.innerHTML = '<option value="">— none —</option>' + Object.keys(configured).map((n) => `<option value="${esc(n)}"${!prefill && cur.server === n ? ' selected' : ''}>${esc(n)}</option>`).join('');
  const http = $('#mcpC2Http');
  if (http) http.value = prefill ? '' : (cur.http || '');
  const err = $('#c2ConnectError'); if (err) err.textContent = '';
  openModal('#c2ConnectModal');
}
$('#btnCloseC2Connect')?.addEventListener('click', () => closeModal('#c2ConnectModal'));
$('#btnC2ConnectCancel')?.addEventListener('click', () => closeModal('#c2ConnectModal'));
$('#c2ConnectModal')?.addEventListener('click', (e) => { if (e.target.id === 'c2ConnectModal') closeModal('#c2ConnectModal'); });
$('#btnC2ConnectRun')?.addEventListener('click', async () => {
  const http = $('#mcpC2Http')?.value.trim() || '';
  const profile = $('#mcpC2Profile')?.value || 'sliver';
  const server = $('#mcpC2Server')?.value || '';
  const err = $('#c2ConnectError');
  if (err) err.textContent = '';
  mcpState.connect = { profile, http, server };
  try {
    const body = server
      ? { server, kind: server }
      : { profile: http ? undefined : profile, http: http || undefined, kind: http ? 'custom' : profile };
    const r = await api('/api/operator/c2/connect', {
      method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body),
    });
    mcpState.output = `connected via ${r.sync?.tool || '?'} — imported ${r.sync?.fetched ?? 0}, total ${r.total ?? 0}`;
    closeModal('#c2ConnectModal');
    await loadMcp();
  } catch (e) {
    if (err) err.textContent = e.message; else toast(e.message, 'error', 9000);
  }
});

// Add-server modal
$('#mcpSrvTransport')?.addEventListener('change', () => {
  const http = $('#mcpSrvTransport').value === 'http';
  show($('#mcpStdioFields'), !http);
  show($('#mcpHttpFields'), http);
});
$('#btnCloseMcpServer')?.addEventListener('click', () => closeModal('#mcpServerModal'));
$('#btnMcpServerCancel')?.addEventListener('click', () => closeModal('#mcpServerModal'));
$('#mcpServerModal')?.addEventListener('click', (e) => { if (e.target.id === 'mcpServerModal') closeModal('#mcpServerModal'); });
$('#btnMcpServerSave')?.addEventListener('click', async () => {
  const name = $('#mcpSrvName')?.value.trim();
  const transport = $('#mcpSrvTransport')?.value || 'stdio';
  const err = $('#mcpSrvError');
  if (err) err.textContent = '';
  try {
    const body = transport === 'http'
      ? { name, transport: 'http', url: $('#mcpSrvUrl')?.value.trim(), headers: parseKeyVals($('#mcpSrvHeaders')?.value) }
      : { name, transport: 'stdio', command: $('#mcpSrvCommand')?.value.trim(), args: $('#mcpSrvArgs')?.value.trim() || '', env: parseKeyVals($('#mcpSrvEnv')?.value) };
    await api('/api/operator/mcp/custom', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) });
    let probe = 'saved';
    try {
      const r = await api('/api/operator/mcp/probe', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ name }) });
      probe = `saved — ${r.ok ? 'OK' : 'FAIL'}: ${r.detail}${r.tools?.length ? '\n' + r.tools.join(', ') : ''}`;
    } catch { /* saved even if probe failed */ }
    mcpState.output = probe;
    closeModal('#mcpServerModal');
    await loadMcp();
  } catch (e) {
    if (err) err.textContent = e.message; else toast(e.message, 'error', 9000);
  }
});

// Task modal
$('#btnCloseC2Task')?.addEventListener('click', () => closeModal('#c2TaskModal'));
$('#btnC2TaskCancel')?.addEventListener('click', () => closeModal('#c2TaskModal'));
$('#c2TaskModal')?.addEventListener('click', (e) => { if (e.target.id === 'c2TaskModal') closeModal('#c2TaskModal'); });
$('#btnC2TaskRun')?.addEventListener('click', async () => {
  const target = $('#c2TaskTarget')?.value.trim();
  const cmd = $('#c2TaskCmd')?.value;
  const tool = $('#c2TaskTool')?.value.trim();
  const out = $('#c2TaskOutput');
  const err = $('#c2TaskError');
  if (err) err.textContent = '';
  const conn = mcpState.connect || {};
  if (out) { out.hidden = false; out.textContent = 'running…'; }
  try {
    const body = { target, cmd, tool: tool || undefined };
    if (conn.server) { body.server = conn.server; body.kind = conn.server; }
    else {
      body.profile = conn.http ? undefined : (conn.profile || 'sliver');
      body.http = conn.http || undefined;
      body.kind = conn.http ? 'custom' : (conn.profile || 'sliver');
    }
    const r = await api('/api/operator/c2/task', {
      method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body),
    });
    if (out) out.textContent = r.task ? `session ${r.task.session_id} · ${r.task.tool}\n${r.task.output}` : JSON.stringify(r, null, 2);
  } catch (e) {
    if (err) err.textContent = e.message;
    if (out) out.textContent = `error: ${e.message}`;
  }
});

// ---------------------------------------------------------------------------
// Chat — ask about the engagement, answered from its own runs and findings.
//
// The value over a general assistant is the `@` references: they resolve
// server-side out of runs/ before the model sees anything, so an answer can
// quote a finding that exists instead of describing the class of thing it
// might be. The resolver reports what it could NOT resolve, and that is shown,
// because a reference that silently vanishes reads as the model not knowing.
// ---------------------------------------------------------------------------

// chat is forward-declared before boot() to avoid TDZ — see _chatState above boot.

async function loadChat() {
  try {
    chat.list = await api('/api/chat');
  } catch { chat.list = []; }
  renderChatList();
  await loadChatModels();
  if (chat.id && !chat.streaming) openChat(chat.id);
  else if (!chat.id && chat.list.length) openChat(chat.list[0].id);
  else if (!chat.list.length) { chat.activePlan = null; renderChatStream(null); renderChatWorkflow(); }
}

async function loadChatModels() {
  const sel = $('#chatModel');
  if (!sel || sel.dataset.filled) return;
  try {
    const [providers, keys] = await Promise.all([
      api('/api/providers').catch(() => []),
      api('/api/keys').catch(() => []),
    ]);
    const withKey = new Set(keys.filter((k) => k.set).map((k) => k.provider));
    const opts = ['<option value="">Default model</option>'];
    for (const p of providers) {
      if (!withKey.has(p.key)) continue;
      for (const m of (p.models || []).slice(0, 12)) {
        opts.push(`<option value="${esc(p.key)}:${esc(m)}">${esc(p.label)} · ${esc(m)}</option>`);
      }
    }
    sel.innerHTML = opts.join('');
    sel.dataset.filled = '1';
  } catch { /* the default model still works */ }
}

function renderChatList() {
  const el = $('#chatList');
  if (!el) return;
  if (!chat.list.length) {
    el.innerHTML = '<div class="chat-list-empty">No conversations yet.</div>';
    return;
  }
  el.innerHTML = chat.list.map((c) => `
    <button class="chat-item${c.id === chat.id ? ' active' : ''}" data-chat="${esc(c.id)}">
      <span class="chat-item-title">${esc(c.title)}</span>
      <span class="chat-item-meta">${c.turns} message(s) · ${esc(timeAgo(c.at / 1000))}</span>
      <span class="chat-item-del" data-chat-del="${esc(c.id)}" title="Delete">×</span>
    </button>`).join('');

  $$('[data-chat]', el).forEach((b) => b.addEventListener('click', (e) => {
    if (e.target.dataset.chatDel) return;
    openChat(b.dataset.chat);
  }));
  $$('[data-chat-del]', el).forEach((x) => x.addEventListener('click', async (e) => {
    e.stopPropagation();
    const deletedId = x.dataset.chatDel;
    const deletingCurrent = chat.id === deletedId;
    if (deletingCurrent) {
      // Stop consuming and drop queued prompts before the server stops the
      // child; otherwise the queue could fire another send mid-delete.
      chat.openSeq++;
      const oldStream = chatStreamCtrl; chatStreamCtrl = null; oldStream?.abort();
      const oldSend = chat.abortCtrl; chat.abortCtrl = null; oldSend?.abort();
      chatSetStreaming(false);
      chat.queue = chat.queue.filter((q) => q.chatId !== deletedId);
      chatUpdateQueueBadge();
    }
    try {
      await api(`/api/chat/${encodeURIComponent(deletedId)}`, { method: 'DELETE' });
      if (chat.id === deletedId) {
        chat.id = null;
        chat.refs = [];
        chat.activePlan = null;
        chat.planningMsg = '';
        renderChatStream(null);
      }
      await loadChat();
    } catch (err) {
      toast(err.message, 'error');
      if (deletingCurrent && chat.id === deletedId) openChat(deletedId);
    }
  }));
}

let chatStreamCtrl = null;

async function consumeChatSse(response, chatId) {
  const stream = $('#chatStream');
  const reader = response.body.getReader();
  const dec = new TextDecoder();
  let buf = '';
  let answer = '';
  let notes = '';
  const tools = [];
  let grounding = null;
  let progress = '';
  let plan = null;

  for (;;) {
    const { value, done } = await reader.read();
    if (done) break;
    buf += dec.decode(value, { stream: true });
    let i;
    while ((i = buf.indexOf('\n\n')) >= 0) {
      const frame = buf.slice(0, i);
      buf = buf.slice(i + 2);
      const line = frame.split('\n').find((l) => l.startsWith('data: '));
      if (!line) continue;
      let ev;
      try { ev = JSON.parse(line.slice(6)); } catch { continue; }
      if (chat.id !== chatId) continue;

      if (ev.type === 'context') {
        const bits = [];
        if (ev.resolved?.length) bits.push(`${ev.resolved.length} reference(s) attached`);
        if (ev.missing?.length) bits.push(`<b>could not resolve: ${esc(ev.missing.join(', '))}</b>`);
        if (bits.length) notes = `<div class="chat-note">${bits.join(' · ')}</div>`;
      } else if (ev.type === 'plan_status') {
        progress = ev.message || 'Planning workers…';
        chat.planningMsg = progress;
        if (ev.workers) chat.planningWorkers = ev.workers.map(w => typeof w === 'string' ? w : w.name || w.id);
        chat.activePlan = null;
        renderChatWorkflow();
      } else if (ev.type === 'plan') {
        plan = {
          reply: ev.reply || '',
          target: ev.target || null,
          workers: (ev.workers || []).map((w) => ({ ...w, status: 'queued', tools: [], output: '', progress: '', error: null })),
        };
        chat.planningMsg = '';
        chat.activePlan = plan;
        chat.selectedWorkerId = plan.workers[0]?.id || null;
        renderChatWorkflow();
        progress = '';
      } else if (ev.type === 'worker_start' && plan) {
        const w = plan.workers.find((x) => x.id === ev.id);
        if (w) { w.status = 'running'; w.progress = 'starting…'; }
        chat.selectedWorkerId = ev.id;
        renderChatWorkflow();
      } else if (ev.type === 'worker_progress' && plan) {
        const w = plan.workers.find((x) => x.id === ev.id);
        if (w) w.progress = ev.line || '';
        renderChatWorkflow();
      } else if (ev.type === 'worker_tool' && plan) {
        const w = plan.workers.find((x) => x.id === ev.id);
        if (w) { w.tools.push(ev); w.progress = ''; }
        renderChatWorkflow();
      } else if (ev.type === 'worker_done' && plan) {
        const w = plan.workers.find((x) => x.id === ev.id);
        if (w) {
          w.status = ev.status || 'done';
          w.output = ev.output || '';
          w.error = ev.error || null;
          w.progress = '';
        }
        renderChatWorkflow();
      } else if (ev.type === 'text') {
        answer += ev.text;
      } else if (ev.type === 'error') {
        answer += `\n\n**Error:** ${ev.message}`;
      } else if (ev.type === 'usage' && ev.usd) {
        notes += `<div class="chat-note">$${Number(ev.usd).toFixed(4)} spent this engagement</div>`;
      } else if (ev.type === 'tools') {
        notes += `<div class="chat-note">tools armed · scope ${esc((ev.scope || []).join(', ') || ev.target)}</div>`;
      } else if (ev.type === 'progress') {
        progress = ev.line;
      } else if (ev.type === 'tool') {
        tools.push(ev);
        progress = '';
      } else if (ev.type === 'grounding') {
        grounding = ev;
      }

      const pend = $('#chatPending');
      if (pend) {
        const body = pend.querySelector('.chat-msg-body');
        if (answer) body.innerHTML = mdLite(answer, grounding);
        else if (progress) body.innerHTML = `<i class="spin"></i> ${esc(progress)}`;
        else if (plan) body.innerHTML = `<i class="spin"></i> running ${plan.workers.length} worker(s)…`;
        if (plan) {
          let planEl = pend.querySelector('.chat-plan');
          const html = chatWorkerPlan(plan);
          if (!planEl) pend.insertAdjacentHTML('afterbegin', html);
          else planEl.outerHTML = html;
        }
        let cards = pend.querySelector(':scope > .chat-tools');
        if (tools.length) {
          if (!cards) pend.insertAdjacentHTML('afterbegin', chatToolCards(tools));
          else cards.outerHTML = chatToolCards(tools);
        }
      }
      if (stream) stream.scrollTop = stream.scrollHeight;
    }
  }

  const pend = $('#chatPending');
  if (pend) {
    pend.removeAttribute('id');
    pend.classList.remove('pending');
    pend.querySelector('.chat-msg-body').innerHTML = mdLite(answer || '(no answer)', grounding) + notes;
    pend.insertAdjacentHTML('beforeend', chatGrounding(grounding));
  }
}

async function attachChatStream(id) {
  if (chatStreamCtrl) { const old = chatStreamCtrl; chatStreamCtrl = null; old.abort(); }
  const ctrl = new AbortController();
  chatStreamCtrl = ctrl;
  chatSetStreaming(true);
  try {
    const r = await apiFetch(`/api/chat/${encodeURIComponent(id)}/stream`, { signal: ctrl.signal });
    if (r.ok) {
      await consumeChatSse(r, id);
      chat.list = await api('/api/chat').catch(() => chat.list);
      renderChatList();
    }
  } catch (err) {
    if (err.name !== 'AbortError' && chat.id === id) toast(err.message, 'error');
  } finally {
    if (chatStreamCtrl === ctrl) {
      chatStreamCtrl = null;
      if (chat.id === id) {
        chatSetStreaming(false);
        if (chat.queue.some((q) => q.chatId === id)) chatProcessQueue();
      }
    }
  }
}

async function openChat(id) {
  const seq = ++chat.openSeq;
  try {
    const c = await api(`/api/chat/${encodeURIComponent(id)}`);
    if (seq !== chat.openSeq) return;
    if (chatStreamCtrl) { const old = chatStreamCtrl; chatStreamCtrl = null; old.abort(); }
    if (chat.abortCtrl) { const old = chat.abortCtrl; chat.abortCtrl = null; old.abort(); }
    chatSetStreaming(false);
    chat.id = c.id;
    chat.refs = [];
    const lastWithPlan = [...(c.messages || [])].reverse().find((m) => m.plan && Array.isArray(m.plan.workers) && m.plan.workers.length);
    chat.activePlan = c.activePlan || (lastWithPlan ? lastWithPlan.plan : null);
    chat.planningMsg = c.planningMsg || '';
    chat.selectedWorkerId = chat.activePlan?.workers?.[0]?.id || null;
    renderChatRefs();
    renderChatList();
    renderChatStream(c);
    if (c.running) {
      const stream = $('#chatStream');
      if (stream) {
        if (stream.querySelector('.chat-empty')) stream.innerHTML = '';
        stream.insertAdjacentHTML('beforeend',
          '<div class="chat-msg assistant pending" id="chatPending"><div class="chat-msg-body"><i class="spin"></i> reattaching…</div></div>');
        stream.scrollTop = stream.scrollHeight;
      }
      renderChatWorkflow();
      chatRenderQueued();
      attachChatStream(c.id);
    } else {
      renderChatWorkflow();
      chatRenderQueued();
      if (chat.queue.some((q) => q.chatId === c.id)) chatProcessQueue();
    }
    const t = $('#chatTitle'); if (t) t.textContent = c.title || 'Chat';
    if (c.model) { const sel = $('#chatModel'); if (sel) sel.value = c.model; }
    chatUpdateQueueBadge();
  } catch (e) { if (seq === chat.openSeq) toast(e.message, 'error'); }
}

const CHAT_SUGGESTIONS = [
  { tag: 'Parallel Recon + Vulns', icon: 'globe', text: 'Run recon on https://example.com, then test SQLi, XSS and auth bypass in parallel and write a findings report' },
  { tag: 'API Security', icon: 'shield', text: 'Map API endpoints and test IDOR, broken object-level auth and JWT weaknesses on the target' },
  { tag: 'Infra / Host', icon: 'server', text: 'Enumerate open ports, TLS configuration, HTTP headers and exposed admin panels on the target' },
  { tag: 'Analyze Past Run', icon: 'chart', text: 'Summarize the highest-severity validated findings from @run and recommend the next exploitation steps' },
];
const SUGG_ICONS = {
  globe: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><circle cx="12" cy="12" r="8.5"/><path d="M3.5 12h17M12 3.5c3 2.6 3 14.4 0 17M12 3.5c-3 2.6-3 14.4 0 17"/></svg>',
  shield: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><path d="M12 3.2 19.5 6v5.6c0 4.4-3.1 7.5-7.5 9.2-4.4-1.7-7.5-4.8-7.5-9.2V6z"/><path d="m9 12 2.2 2.2L15.2 10"/></svg>',
  server: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><rect x="3.5" y="4" width="17" height="6" rx="1.5"/><rect x="3.5" y="14" width="17" height="6" rx="1.5"/><path d="M7 7h.01M7 17h.01"/></svg>',
  chart: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><path d="M4 20V11M10 20V4M16 20v-6M21 20H3"/></svg>',
};

function renderChatStream(c) {
  const el = $('#chatStream');
  if (!el) return;
  if (!c || !(c.messages || []).length) {
    el.innerHTML = `<div class="chat-empty">
      <div class="chat-empty-hero"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6"><path d="M12 3v3M12 18v3M3 12h3M18 12h3M5.6 5.6l2.1 2.1M16.3 16.3l2.1 2.1M5.6 18.4l2.1-2.1M16.3 7.7l2.1-2.1"/><circle cx="12" cy="12" r="3"/></svg></div>
      <b>What should your agents do?</b>
      <p>Describe a goal. NeuroSploit designs a workflow of specialist security workers, wires their tools, and runs it live.</p>
      <p class="chat-empty-hint">Set a Target URL above or type <code>@</code> to attach a run, finding or target.</p>
      <div class="chat-suggestions">${CHAT_SUGGESTIONS.map((s) => `
        <button type="button" class="chat-sugg" data-sugg="${esc(s.text)}">
          <span class="chat-sugg-icon">${SUGG_ICONS[s.icon] || ''}</span>
          <span class="chat-sugg-body">
            <span class="chat-sugg-tag">${esc(s.tag)}</span>
            <span class="chat-sugg-text">${esc(s.text)}</span>
          </span>
        </button>`).join('')}
      </div>
    </div>`;
    $$('[data-sugg]', el).forEach((b) => b.addEventListener('click', () => {
      const box = $('#chatBox');
      if (box) {
        box.value = b.dataset.sugg;
        box.focus();
        box.dispatchEvent(new Event('input'));
      }
    }));
    return;
  }
  el.innerHTML = (c.messages || []).map(chatBubble).join('');
  el.scrollTop = el.scrollHeight;
}

function chatBubble(m) {
  const who = m.role === 'assistant' ? 'assistant' : 'user';
  return `<div class="chat-msg ${who}">
    ${chatWorkerPlan(m.plan)}
    ${chatToolCards(m.tools)}
    <div class="chat-msg-body">${mdLite(m.content || '', m.grounding)}</div>
    ${chatGrounding(m.grounding)}
  </div>`;
}

function chatWorkerPlan(plan) {
  if (!plan || !Array.isArray(plan.workers) || !plan.workers.length) return '';
  const total = plan.workers.length;
  const done = plan.workers.filter((w) => w.status === 'done' || w.status === 'error').length;
  const running = plan.workers.filter((w) => w.status === 'running').length;
  const pct = total ? Math.round((done / total) * 100) : 0;
  const statusLabel = running ? `running (${running})` : done === total ? 'completed' : 'queued';
  const targetChip = plan.target ? `<span class="chat-plan-target">${esc(plan.target)}</span>` : '';
  const workerChips = plan.workers.slice(0, 6).map(w => {
    const st = w.status || 'queued';
    return `<span class="chat-plan-worker-chip"><span class="wdot st-${st}"></span>${esc(w.name || w.id)}</span>`;
  }).join('');
  const moreChip = total > 6 ? `<span class="chat-plan-worker-chip" style="color:var(--text-faint)">+${total - 6} more</span>` : '';
  return `<div class="chat-plan chat-plan-compact" data-select-plan="1">
    <div class="chat-plan-head">
      <span class="chat-plan-title">Workflow · ${done}/${total} workers · ${esc(statusLabel)}</span>
      ${targetChip}
    </div>
    <div class="chat-plan-bar"><div class="chat-plan-bar-fill" style="width:${pct}%"></div></div>
    ${plan.reply ? `<div class="chat-plan-reply">${esc(plan.reply)}</div>` : ''}
    <div class="chat-plan-workers">${workerChips}${moreChip}</div>
  </div>`;
}

function computeWorkerWaves(workers) {
  const waves = [];
  const done = new Set();
  let remaining = workers.slice();
  while (remaining.length) {
    const ready = remaining.filter((w) => (w.after || []).every((d) => done.has(d)));
    const wave = ready.length ? ready : [remaining[0]];
    waves.push(wave);
    wave.forEach((w) => done.add(w.id));
    const waveIds = new Set(wave.map((w) => w.id));
    remaining = remaining.filter((w) => !waveIds.has(w.id));
  }
  return waves;
}

function renderChatWorkflow() {
  const body = $('#chatWfBody');
  const badge = $('#wfTargetBadge');
  if (!body) return;
  if (badge) {
    if (chat.activePlan?.target) {
      badge.textContent = chat.activePlan.target;
      badge.hidden = false;
    } else {
      badge.hidden = true;
    }
  }
  if (chat.planningMsg && !chat.activePlan) {
    const designingChips = (chat.planningWorkers || []).slice(0, 5).map((w, i) =>
      `<span class="wf-designing-chip" style="animation-delay:${i * .08}s"><span class="wdc-dot" style="background:var(--accent,#9b87ff);animation:chatPulse 1.2s ${i*.15}s ease infinite"></span>${esc(w)}</span>`
    ).join('');
    body.innerHTML = `<div class="wf-empty">
      <div class="wf-pulse"><svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" style="color:var(--accent,#9b87ff);animation:chatSpin 2s linear infinite"><path d="M12 3v3M12 18v3M3 12h3M18 12h3M5.6 5.6l2.1 2.1M16.3 16.3l2.1 2.1M5.6 18.4l2.1-2.1M16.3 7.7l2.1-2.1"/></svg></div>
      <div class="wf-empty-title">Designing your workflow…</div>
      <div class="wf-empty-sub">${esc(chat.planningMsg)}</div>
      ${designingChips ? `<div class="wf-designing-nodes">${designingChips}</div>` : ''}
    </div>`;
    return;
  }
  const plan = chat.activePlan;
  if (!plan || !Array.isArray(plan.workers) || !plan.workers.length) {
    body.innerHTML = `<div class="wf-empty">
      <div class="wf-empty-ico"><svg width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" style="color:var(--accent,#9b87ff)"><path d="M3 3h7v7H3zM14 3h7v7h-7zM14 14h7v7h-7zM3 14h7v7H3z"/></svg></div>
      <div class="wf-empty-title">Workflow canvas</div>
      <div class="wf-empty-sub">Ask NeuroSploit to run a task in <b>Orchestrate</b> mode — specialist workers wire together, run tools in parallel, and stream their results live.</div>
    </div>`;
    return;
  }

  const workers = plan.workers;
  const sel = workers.find((w) => w.id === chat.selectedWorkerId) || workers[0];
  if (sel) chat.selectedWorkerId = sel.id;

  if (chat.wfTab === 'loop') {
    body.innerHTML = `<div class="wf-loop-list">
      ${workers.map((w) => {
        const st = w.status || 'queued';
        return `<div class="wf-loop-card status-${esc(st)}">
          <div class="wf-loop-head">
            <span class="chat-worker-name">${esc(w.name)}</span>
            <span class="chat-worker-role">${esc(w.role || 'worker')}</span>
            <span class="chat-worker-status status-${esc(st)}">${st === 'running' ? '<i class="spin"></i> ' : ''}${esc(st)}</span>
          </div>
          <div class="wf-loop-inst">${esc(w.instruction || '')}</div>
          ${w.progress ? `<div class="chat-worker-prog"><i class="spin"></i> ${esc(w.progress)}</div>` : ''}
          ${chatToolCards(w.tools)}
          ${w.error ? `<div class="chat-worker-err">${esc(w.error)}</div>` : ''}
          ${w.output ? `<div class="wf-loop-out">${mdLite(w.output)}</div>` : ''}
        </div>`;
      }).join('')}
    </div>`;
    return;
  }

  const waves = computeWorkerWaves(workers);
  const dagHtml = `<div class="wf-dag-waves">
    ${waves.map((wave, wi) => `
      ${wi > 0 ? '<div class="wf-wave-arrow">→</div>' : ''}
      <div class="wf-wave">
        <div class="wf-wave-label">Wave ${wi + 1}</div>
        ${wave.map((w) => {
          const st = w.status || 'queued';
          const active = sel && sel.id === w.id ? ' selected' : '';
          const toolN = w.tools?.length || 0;
          const progLine = w.progress && st === 'running' ? `<div style="font-size:10px;color:var(--text-dim);margin-top:3px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap"><i class="spin" style="font-size:9px"></i> ${esc(w.progress)}</div>` : '';
          return `<button type="button" class="wf-node status-${esc(st)}${active}" data-role="${esc(w.role || 'worker')}" data-wf-worker="${esc(w.id)}" style="animation-delay:${wi * 0.08 + wave.indexOf(w) * 0.04}s">
            <div class="wf-node-top">
              <span class="wf-node-dot status-${esc(st)}"></span>
              <span class="wf-node-name">${esc(w.name)}</span>
            </div>
            <div class="wf-node-meta">
              <span>${esc(w.role || 'worker')}</span>
              <span>${toolN ? toolN + ' tool' + (toolN > 1 ? 's' : '') : 'idle'}</span>
            </div>
            ${progLine}
          </button>`;
        }).join('')}
      </div>
    `).join('')}
  </div>`;

  const selSt = sel?.status || 'queued';
  const availModels = (window._nsModels || ['auto','claude-sonnet-4-20250514','claude-opus-4-20250514','gpt-4o','deepseek-chat','llama-3.1-70b']).map(m => typeof m === 'string' ? m : m.id || m.name);
  const availSkills = (chat.activePlan?.availableSkills || ['recon','exploit','auth_bypass','web_scan','api_audit','fuzzing','port_scan','subdomain_enum','reporting','chain_exploit']).map(s => typeof s === 'string' ? s : s.name || s);
  const selSkills = sel?.skills || sel?.skill_hints || [];

  const inspHtml = sel ? `<div class="wf-inspector">
    <div class="wf-insp-head">
      <div>
        <div class="wf-insp-title">${esc(sel.name)}</div>
        <div class="wf-insp-sub">${esc(sel.role || 'worker')} · ${sel.after?.length ? `depends on ${sel.after.map(esc).join(', ')}` : 'root wave'}${sel.tools ? ` · ${sel.tools.length} tool call${sel.tools.length !== 1 ? 's' : ''}` : ''}</div>
      </div>
      <span class="chat-worker-status status-${esc(selSt)}">${selSt === 'running' ? '<i class="spin"></i> ' : ''}${esc(selSt)}</span>
    </div>

    <div class="wf-insp-config">
      <div class="wkr-field">
        <label class="wkr-label">Model</label>
        <select class="wkr-input wkr-select" id="wkrModel">
          ${availModels.map(m => `<option value="${esc(m)}" ${(sel.model || sel.model_used || 'auto') === m ? 'selected' : ''}>${esc(m)}</option>`).join('')}
        </select>
      </div>
      <div class="wkr-field">
        <label class="wkr-label">Instructions</label>
        <textarea class="wkr-input wkr-textarea" id="wkrInstruction" placeholder="Custom instructions for this worker...">${esc(sel.instruction || '')}</textarea>
      </div>
      <div class="wkr-field">
        <label class="wkr-label">Skills</label>
        <div class="wkr-skills-grid" id="wkrSkills">
          ${availSkills.map(s => `<button type="button" class="wkr-skill-tag${selSkills.includes(s) ? ' selected' : ''}" data-skill="${esc(s)}">${esc(s)}</button>`).join('')}
        </div>
      </div>
      <button class="btn btn-primary btn-sm" id="wkrSaveConfig" style="margin-top:8px;align-self:flex-start">Save config</button>
    </div>

    ${sel.progress ? `<div class="wf-insp-progress"><svg class="spin" width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5"><path d="M12 2v4M12 18v4M4.93 4.93l2.83 2.83M16.24 16.24l2.83 2.83M2 12h4M18 12h4M4.93 19.07l2.83-2.83M16.24 7.76l2.83-2.83"/></svg> ${esc(sel.progress)}</div>` : ''}
    ${chatToolCards(sel.tools)}
    ${sel.error ? `<div class="chat-worker-err">${esc(sel.error)}</div>` : ''}
    ${sel.output ? `<div class="wf-insp-out"><div class="wf-insp-out-lbl">Output</div><div class="wf-insp-out-body">${mdLite(sel.output)}</div></div>` : ''}
  </div>` : '';

  body.innerHTML = dagHtml + inspHtml;
  $$('[data-wf-worker]', body).forEach((btn) => btn.addEventListener('click', () => {
    chat.selectedWorkerId = btn.dataset.wfWorker;
    renderChatWorkflow();
  }));
  $$('.wkr-skill-tag', body).forEach(tag => tag.addEventListener('click', () => tag.classList.toggle('selected')));
  $('#wkrSaveConfig')?.addEventListener('click', () => {
    if (!sel) return;
    sel.model = $('#wkrModel')?.value || 'auto';
    sel.model_used = sel.model;
    sel.instruction = $('#wkrInstruction')?.value || '';
    sel.skills = Array.from($$('.wkr-skill-tag.selected', body)).map(t => t.dataset.skill);
    sel.skill_hints = sel.skills;
    toast(`${sel.name} config saved`, 'ok');
    renderChatWorkflow();
  });
}

$$('[data-wf-tab]').forEach((btn) => btn.addEventListener('click', () => {
  chat.wfTab = btn.dataset.wfTab || 'workflow';
  $$('[data-wf-tab]').forEach((b) => b.classList.toggle('active', b === btn));
  if (chat.wfTab === 'canvas') renderCanvasTab();
  else if (chat.wfTab === 'learning') renderLearningTab();
  else if (chat.wfTab === 'results') renderResultsTab();
  else renderChatWorkflow();
}));

// ── Resizable workflow panel ──────────────────────────────────────────
(function initWfResize() {
  const pane = document.querySelector('.chat-wf-pane');
  if (!pane) return;
  pane.style.position = 'relative';
  const handle = document.createElement('div');
  handle.className = 'wf-resize-handle';
  pane.prepend(handle);
  let startX = 0, startW = 0, active = false;
  handle.addEventListener('pointerdown', (e) => {
    active = true;
    startX = e.clientX;
    startW = pane.offsetWidth;
    handle.classList.add('active');
    handle.setPointerCapture(e.pointerId);
    e.preventDefault();
  });
  handle.addEventListener('pointermove', (e) => {
    if (!active) return;
    const diff = startX - e.clientX;
    const parent = pane.parentElement;
    const maxW = parent ? Math.floor(parent.offsetWidth * 0.6) : 900;
    const newW = Math.max(320, Math.min(maxW, startW + diff));
    pane.style.setProperty('--wf-w', newW + 'px');
    pane.style.width = 'var(--wf-w)';
    pane.style.flex = '0 0 var(--wf-w)';
  });
  handle.addEventListener('pointerup', () => {
    active = false;
    handle.classList.remove('active');
  });
  handle.addEventListener('lostpointercapture', () => {
    active = false;
    handle.classList.remove('active');
  });
})();

// ── Canvas tab (visual DAG workflow editor) ────────────────────────────
var cvState = {
  nodes: [],
  edges: [],
  pan: { x: 60, y: 40 },
  zoom: 1,
  selected: null,
  dragging: null,
  dragOffset: { x: 0, y: 0 },
  connecting: null,
  idCounter: 0,
};

const CV_NODE_W = 220, CV_NODE_H = 70, CV_PORT_R = 5;
const CV_TYPES = [
  { type: 'recon',    label: 'Recon',    color: '#58a6ff', icon: '\u{1F50D}' },
  { type: 'exploit',  label: 'Exploit',  color: '#f97583', icon: '\u26A1'    },
  { type: 'validate', label: 'Validate', color: '#5ce08e', icon: '\u2713'    },
  { type: 'chain',    label: 'Chain',    color: '#d2a8ff', icon: '\u{1F517}' },
  { type: 'fuzz',     label: 'Fuzz',     color: '#e0c95c', icon: '\u{1F300}' },
  { type: 'report',   label: 'Report',   color: '#79c0ff', icon: '\u{1F4CB}' },
];

function cvId() { return `cv-${++cvState.idCounter}`; }

function cvAddNode(type, x, y, name) {
  const meta = CV_TYPES.find(t => t.type === type) || CV_TYPES[0];
  const node = {
    id: cvId(),
    type,
    x: x || 100,
    y: y || 100,
    name: name || meta.label,
    role: type,
    status: 'queued',
    color: meta.color,
    icon: meta.icon,
    instruction: '',
    tools: [],
    output: '',
  };
  cvState.nodes.push(node);
  return node;
}

function cvAddEdge(from, to) {
  if (from === to) return;
  if (cvState.edges.find(e => e.from === from && e.to === to)) return;
  cvState.edges.push({ id: cvId(), from, to });
}

function cvRemoveNode(id) {
  cvState.nodes = cvState.nodes.filter(n => n.id !== id);
  cvState.edges = cvState.edges.filter(e => e.from !== id && e.to !== id);
  if (cvState.selected === id) cvState.selected = null;
}

function cvAutoLayout() {
  const nodes = cvState.nodes;
  const edges = cvState.edges;
  if (!nodes.length) return;
  const inDeg = {};
  const adj = {};
  nodes.forEach(n => { inDeg[n.id] = 0; adj[n.id] = []; });
  edges.forEach(e => { if (inDeg[e.to] !== undefined) inDeg[e.to]++; if (adj[e.from]) adj[e.from].push(e.to); });
  const layers = [];
  const placed = new Set();
  let queue = nodes.filter(n => inDeg[n.id] === 0).map(n => n.id);
  if (!queue.length) queue = [nodes[0].id];
  while (queue.length) {
    layers.push([...queue]);
    queue.forEach(id => placed.add(id));
    const next = [];
    queue.forEach(id => {
      (adj[id] || []).forEach(to => {
        inDeg[to]--;
        if (inDeg[to] <= 0 && !placed.has(to)) { next.push(to); placed.add(to); }
      });
    });
    queue = next;
  }
  nodes.filter(n => !placed.has(n.id)).forEach(n => { layers.push([n.id]); });
  const xGap = 300, yGap = 100;
  layers.forEach((layer, li) => {
    const totalH = layer.length * CV_NODE_H + (layer.length - 1) * (yGap - CV_NODE_H);
    const startY = Math.max(40, 200 - totalH / 2);
    layer.forEach((id, yi) => {
      const n = nodes.find(n => n.id === id);
      if (n) { n.x = 60 + li * xGap; n.y = startY + yi * yGap; }
    });
  });
}

function cvBezierPath(x1, y1, x2, y2) {
  const dx = Math.abs(x2 - x1) * 0.45;
  return `M${x1},${y1} C${x1 + dx},${y1} ${x2 - dx},${y2} ${x2},${y2}`;
}

function renderCanvasTab() {
  const body = $('#chatWfBody');
  if (!body) return;

  if (!cvState.nodes.length && chat.activePlan?.workers?.length) {
    cvState.nodes = [];
    cvState.edges = [];
    cvState.idCounter = 0;
    const idMap = {};
    chat.activePlan.workers.forEach(w => {
      const type = (w.role || 'recon').toLowerCase().replace(/[^a-z]/g, '');
      const matched = CV_TYPES.find(t => type.includes(t.type)) || CV_TYPES[0];
      const n = cvAddNode(matched.type, 0, 0, w.name);
      idMap[w.id || w.name] = n.id;
      n.status = w.status || 'queued';
      n.instruction = w.instruction || '';
    });
    chat.activePlan.workers.forEach(w => {
      (w.after || w.depends_on || []).forEach(dep => {
        const from = idMap[dep];
        const to = idMap[w.id || w.name];
        if (from && to) cvAddEdge(from, to);
      });
    });
    cvAutoLayout();
  }

  const paletteHtml = `<div class="canvas-palette">${CV_TYPES.map(t =>
    `<button class="cv-pal-btn" data-cv-type="${t.type}" draggable="true"><span class="cv-pal-dot" style="background:${t.color}"></span>${t.icon} ${t.label}</button>`
  ).join('')}</div>`;

  const controlsHtml = `<div class="canvas-controls">
    <button class="cv-ctrl-btn" data-cv-action="layout" title="Auto-layout">&#x2B50;</button>
    <button class="cv-ctrl-btn" data-cv-action="fit" title="Fit view">&#x2B1C;</button>
    <button class="cv-ctrl-btn" data-cv-action="zoomin" title="Zoom in">+</button>
    <button class="cv-ctrl-btn" data-cv-action="zoomout" title="Zoom out">&minus;</button>
  </div>`;

  const chatHtml = `<div class="canvas-chat">
    <input class="canvas-chat-input" placeholder="Describe what to test, e.g. 'Full pentest on login + API auth + file uploads'" data-cv-chat />
  </div>`;

  body.innerHTML = `<div class="canvas-wrap">
    <svg class="canvas-svg" id="cvSvg">
      <defs>
        <marker id="cv-arrow" viewBox="0 0 10 8" refX="9" refY="4" markerWidth="8" markerHeight="6" orient="auto-start-reverse">
          <path d="M0 0 L10 4 L0 8 z" class="cv-edge-arrow" />
        </marker>
      </defs>
      <g id="cvWorld"></g>
    </svg>
    ${paletteHtml}
    ${controlsHtml}
    ${chatHtml}
  </div>`;

  const svg = $('#cvSvg');
  const world = $('#cvWorld');
  if (!svg || !world) return;

  function render() {
    let html = '';
    cvState.edges.forEach(e => {
      const from = cvState.nodes.find(n => n.id === e.from);
      const to = cvState.nodes.find(n => n.id === e.to);
      if (!from || !to) return;
      const x1 = from.x + CV_NODE_W, y1 = from.y + CV_NODE_H / 2;
      const x2 = to.x, y2 = to.y + CV_NODE_H / 2;
      const st = from.status === 'done' && to.status !== 'queued' ? 'done' : from.status === 'done' || to.status === 'running' ? 'active' : '';
      html += `<path class="cv-edge ${st}" d="${cvBezierPath(x1, y1, x2, y2)}" marker-end="url(#cv-arrow)" />`;
    });
    cvState.nodes.forEach(n => {
      const sel = cvState.selected === n.id ? ' selected' : '';
      const st = n.status || 'queued';
      html += `<g class="cv-node st-${esc(st)}${sel}" data-cv-node="${esc(n.id)}" transform="translate(${n.x},${n.y})">
        <rect class="cv-node-bg" width="${CV_NODE_W}" height="${CV_NODE_H}" />
        <text class="cv-node-icon" x="14" y="24">${n.icon}</text>
        <text class="cv-node-title" x="34" y="24">${esc(n.name)}</text>
        <text class="cv-node-role" x="34" y="42">${esc(n.role)} ${n.tools.length ? '· ' + n.tools.length + ' tools' : ''}</text>
        <text class="cv-node-status st-${esc(st)}" x="34" y="56">${esc(st.toUpperCase())}</text>
        <circle class="cv-port${cvState.edges.some(e => e.to === n.id) ? ' connected' : ''}" cx="0" cy="${CV_NODE_H / 2}" data-cv-port-in="${esc(n.id)}" />
        <circle class="cv-port${cvState.edges.some(e => e.from === n.id) ? ' connected' : ''}" cx="${CV_NODE_W}" cy="${CV_NODE_H / 2}" data-cv-port-out="${esc(n.id)}" />
      </g>`;
    });
    world.innerHTML = html;
    world.setAttribute('transform', `translate(${cvState.pan.x},${cvState.pan.y}) scale(${cvState.zoom})`);
  }
  render();

  // Node interactions
  svg.addEventListener('pointerdown', (e) => {
    const nodeEl = e.target.closest('[data-cv-node]');
    const portOut = e.target.closest('[data-cv-port-out]');
    if (portOut) {
      cvState.connecting = portOut.dataset.cvPortOut;
      e.preventDefault();
      return;
    }
    if (nodeEl) {
      cvState.selected = nodeEl.dataset.cvNode;
      const n = cvState.nodes.find(n => n.id === cvState.selected);
      if (n) {
        cvState.dragging = n.id;
        svg.setPointerCapture(e.pointerId);
        svg.classList.add('grabbing');
        const ctm = world.getScreenCTM();
        if (ctm) {
          const pt = svg.createSVGPoint();
          pt.x = e.clientX; pt.y = e.clientY;
          const svgPt = pt.matrixTransform(ctm.inverse());
          cvState.dragOffset = { x: svgPt.x - n.x, y: svgPt.y - n.y };
        }
      }
      render();
      e.preventDefault();
      return;
    }
    cvState.selected = null;
    render();
  });

  svg.addEventListener('pointermove', (e) => {
    if (cvState.dragging) {
      const n = cvState.nodes.find(n => n.id === cvState.dragging);
      if (n) {
        const ctm = world.getScreenCTM();
        if (!ctm) return;
        const pt = svg.createSVGPoint();
        pt.x = e.clientX; pt.y = e.clientY;
        const svgPt = pt.matrixTransform(ctm.inverse());
        n.x = svgPt.x - cvState.dragOffset.x;
        n.y = svgPt.y - cvState.dragOffset.y;
        const nodeEl = world.querySelector(`[data-cv-node="${n.id}"]`);
        if (nodeEl) {
          nodeEl.setAttribute('transform', `translate(${n.x},${n.y})`);
          cvState.edges.forEach(edge => {
            const from = cvState.nodes.find(nd => nd.id === edge.from);
            const to = cvState.nodes.find(nd => nd.id === edge.to);
            if (!from || !to) return;
            const x1 = from.x + CV_NODE_W, y1 = from.y + CV_NODE_H / 2;
            const x2 = to.x, y2 = to.y + CV_NODE_H / 2;
            const pathEl = world.querySelectorAll('.cv-edge');
            pathEl.forEach(p => {
              const edgeIdx = cvState.edges.indexOf(edge);
              if (p === pathEl[edgeIdx]) p.setAttribute('d', cvBezierPath(x1, y1, x2, y2));
            });
          });
        } else {
          render();
        }
      }
    }
  });

  svg.addEventListener('pointerup', (e) => {
    if (cvState.connecting) {
      const portIn = e.target.closest('[data-cv-port-in]');
      if (portIn) {
        cvAddEdge(cvState.connecting, portIn.dataset.cvPortIn);
      }
      cvState.connecting = null;
    }
    if (cvState.dragging) {
      cvState.dragging = null;
      try { svg.releasePointerCapture(e.pointerId); } catch {}
    }
    svg.classList.remove('grabbing');
    render();
  });

  // Pan with middle mouse or shift+drag
  let panning = false, panStart = { x: 0, y: 0 };
  svg.addEventListener('mousedown', (e) => {
    if (e.button === 1 || (e.shiftKey && e.button === 0)) {
      panning = true;
      panStart = { x: e.clientX - cvState.pan.x, y: e.clientY - cvState.pan.y };
      svg.classList.add('grabbing');
      e.preventDefault();
    }
  });
  svg.addEventListener('mousemove', (e) => {
    if (panning) {
      cvState.pan.x = e.clientX - panStart.x;
      cvState.pan.y = e.clientY - panStart.y;
      world.setAttribute('transform', `translate(${cvState.pan.x},${cvState.pan.y}) scale(${cvState.zoom})`);
    }
  });
  svg.addEventListener('mouseup', () => { panning = false; svg.classList.remove('grabbing'); });

  // Zoom
  svg.addEventListener('wheel', (e) => {
    e.preventDefault();
    const delta = e.deltaY > 0 ? 0.9 : 1.1;
    cvState.zoom = Math.max(0.2, Math.min(3, cvState.zoom * delta));
    world.setAttribute('transform', `translate(${cvState.pan.x},${cvState.pan.y}) scale(${cvState.zoom})`);
  }, { passive: false });

  // Delete selected node with Backspace/Delete
  document.addEventListener('keydown', function cvKeyHandler(e) {
    if (e.key === 'Backspace' || e.key === 'Delete') {
      if (cvState.selected && document.activeElement?.tagName !== 'INPUT') {
        cvRemoveNode(cvState.selected);
        render();
        e.preventDefault();
      }
    }
  });

  // Palette drag-to-create
  $$('.cv-pal-btn', body).forEach(btn => {
    btn.addEventListener('dragstart', (e) => {
      e.dataTransfer.setData('text/plain', btn.dataset.cvType);
      e.dataTransfer.effectAllowed = 'copy';
    });
  });
  svg.addEventListener('dragover', (e) => { e.preventDefault(); e.dataTransfer.dropEffect = 'copy'; });
  svg.addEventListener('drop', (e) => {
    e.preventDefault();
    const type = e.dataTransfer.getData('text/plain');
    if (!type) return;
    const ctm = world.getScreenCTM();
    const pt = svg.createSVGPoint();
    pt.x = e.clientX; pt.y = e.clientY;
    const svgPt = pt.matrixTransform(ctm.inverse());
    cvAddNode(type, svgPt.x - CV_NODE_W / 2, svgPt.y - CV_NODE_H / 2);
    render();
  });

  // Control buttons
  $$('[data-cv-action]', body).forEach(btn => btn.addEventListener('click', () => {
    const action = btn.dataset.cvAction;
    if (action === 'layout') { cvAutoLayout(); render(); }
    if (action === 'fit') { cvState.pan = { x: 60, y: 40 }; cvState.zoom = 1; render(); }
    if (action === 'zoomin') { cvState.zoom = Math.min(3, cvState.zoom * 1.2); render(); }
    if (action === 'zoomout') { cvState.zoom = Math.max(0.2, cvState.zoom / 1.2); render(); }
  }));

  // EditorChat: generate workflow from text description
  const chatInput = body.querySelector('[data-cv-chat]');
  if (chatInput) chatInput.addEventListener('keydown', async (e) => {
    if (e.key !== 'Enter' || !chatInput.value.trim()) return;
    const desc = chatInput.value.trim();
    chatInput.value = '';
    chatInput.placeholder = 'Generating workflow...';
    chatInput.disabled = true;
    try {
      const resp = await api('/api/chat', { method: 'POST', body: JSON.stringify({
        messages: [{ role: 'user', content: `Generate a pentest workflow DAG for: ${desc}\n\nReturn ONLY a JSON object with this format:\n{"workers": [{"name": "...", "type": "recon|exploit|validate|chain|fuzz|report", "depends_on": ["name of dependency"]}]}\n\nNo explanation, just the JSON.` }],
      })});
      const text = resp.reply || resp.content || '';
      const jsonMatch = text.match(/\{[\s\S]*"workers"[\s\S]*\}/);
      if (jsonMatch) {
        const plan = JSON.parse(jsonMatch[0]);
        if (plan.workers?.length) {
          cvState.nodes = [];
          cvState.edges = [];
          cvState.idCounter = 0;
          const idMap = {};
          plan.workers.forEach(w => {
            const n = cvAddNode(w.type || 'recon', 0, 0, w.name);
            idMap[w.name] = n.id;
          });
          plan.workers.forEach(w => {
            (w.depends_on || []).forEach(dep => {
              if (idMap[dep] && idMap[w.name]) cvAddEdge(idMap[dep], idMap[w.name]);
            });
          });
          cvAutoLayout();
          render();
        }
      }
    } catch (err) {
      console.error('Canvas chat error:', err);
    }
    chatInput.disabled = false;
    chatInput.placeholder = "Describe what to test, e.g. 'Full pentest on login + API auth + file uploads'";
  });
}

// ── Board tab (shared task coordination between parallel workers) ──────
function renderResultsTab() {
  const body = $('#chatWfBody');
  if (!body) return;
  const plan = chat.activePlan;
  if (!plan || !plan.workers?.length) {
    body.innerHTML = `<div class="wf-empty">
      <div class="wf-empty-ico"><svg width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6"><path d="M9 11l3 3L22 4"/><path d="M21 12v7a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h11"/></svg></div>
      <div class="wf-empty-title">Results</div>
      <div class="wf-empty-sub">When workers find vulnerabilities, they appear here grouped by severity.</div>
    </div>`;
    return;
  }
  const workers = plan.workers;
  const doneWorkers = workers.filter(w => w.output);
  const sevColors = { critical: '#ff4757', high: '#ff6b6b', medium: '#ffa502', low: '#5ce08e', info: '#58a6ff' };
  const findings = [];
  doneWorkers.forEach(w => {
    const output = w.output || '';
    const sections = output.split(/(?=\d+\.\s|#{1,3}\s|\*\*[A-Z])/);
    sections.forEach(sec => {
      const sevMatch = sec.match(/\b(CRITICAL|HIGH|MEDIUM|LOW|INFO)\b/i);
      const titleMatch = sec.match(/^(?:\d+\.\s+|#{1,3}\s+|\*\*)(.*?)(?:\*\*)?$/m);
      if (sevMatch || titleMatch) {
        const title = (titleMatch?.[1] || sec.split('\n')[0] || '').replace(/\*\*/g, '').trim().slice(0, 100);
        const detail = sec.trim();
        if (title && title.length > 5) {
          findings.push({ severity: (sevMatch?.[1] || 'info').toLowerCase(), title, detail, worker: w.name, role: w.role });
        }
      }
    });
  });
  const sevOrder = ['critical', 'high', 'medium', 'low', 'info'];
  findings.sort((a, b) => sevOrder.indexOf(a.severity) - sevOrder.indexOf(b.severity));
  const stats = {};
  findings.forEach(f => { stats[f.severity] = (stats[f.severity] || 0) + 1; });
  const allDone = workers.every(w => w.status === 'done');

  body.innerHTML = `
    <div class="results-header">
      <div class="results-stat-row">
        ${Object.entries(sevColors).map(([sev, color]) => `
          <div class="results-stat" style="--rs-c:${color}">
            <span class="results-stat-n">${stats[sev] || 0}</span>
            <span class="results-stat-l">${sev}</span>
          </div>
        `).join('')}
      </div>
    </div>
    <div class="results-list">
      ${findings.length ? findings.map((f, i) => `
        <div class="results-finding" data-idx="${i}">
          <div class="results-finding-head">
            <span class="results-sev" style="background:${sevColors[f.severity] || '#888'}">${esc(f.severity.toUpperCase())}</span>
            <span class="results-finding-title">${esc(f.title)}</span>
            <span class="results-finding-worker">${esc(f.worker)}</span>
            <svg class="results-finding-chevron" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M9 18l6-6-6-6"/></svg>
          </div>
          <div class="results-finding-detail">
            <div class="results-finding-desc">${esc(f.detail)}</div>
            <div class="results-finding-tags">
              <span class="results-finding-tag">${esc(f.role || 'worker')}</span>
              <span class="results-finding-tag">${esc(f.worker)}</span>
            </div>
          </div>
        </div>
      `).join('') : `
        <div class="wf-empty" style="padding:30px 10px">
          <div class="wf-empty-sub">${doneWorkers.length ? 'No findings extracted yet.' : 'Workers haven\'t produced output yet.'}</div>
        </div>
      `}
    </div>
    ${allDone ? `
      <div class="attack-graph-wrap">
        <h3 style="font-size:13px;font-weight:600;color:var(--ink-100);margin:0 0 10px">Attack Graph</h3>
        ${renderAttackGraph(workers, findings)}
      </div>
    ` : ''}
  `;
  body.querySelectorAll('.results-finding').forEach(el => {
    el.querySelector('.results-finding-head')?.addEventListener('click', () => el.classList.toggle('open'));
  });
}

function renderAttackGraph(workers, findings) {
  const sevColors = { critical: '#ff4757', high: '#ff6b6b', medium: '#ffa502', low: '#5ce08e', info: '#58a6ff' };
  const roleColors = { recon: '#58a6ff', exploit: '#f97583', authz: '#d2a8ff', validate: '#5ce08e', reporter: '#79c0ff', fuzz: '#e0c95c', chain: '#bc8cff', worker: '#8b949e' };
  const nodes = [];
  const targetNode = { id: 'target', label: 'Target', x: 40, y: 120, color: '#58a6ff', type: 'target' };
  nodes.push(targetNode);
  const waves = {};
  workers.forEach((w, i) => {
    const wave = w.wave || Math.floor(i / 2);
    if (!waves[wave]) waves[wave] = [];
    waves[wave].push(w);
  });
  const waveKeys = Object.keys(waves).sort((a, b) => a - b);
  waveKeys.forEach((wk, wi) => {
    const ws = waves[wk];
    ws.forEach((w, wi2) => {
      nodes.push({
        id: w.id || w.name, label: w.name, x: (wi + 1) * 200 + 40,
        y: wi2 * 80 + 40 + (ws.length === 1 ? 80 : 0),
        color: roleColors[w.role] || '#8b949e', type: 'worker',
        findings: findings.filter(f => f.worker === w.name).length,
        maxSev: findings.filter(f => f.worker === w.name).sort((a, b) =>
          ['critical','high','medium','low','info'].indexOf(a.severity) -
          ['critical','high','medium','low','info'].indexOf(b.severity)
        )[0]?.severity || null,
      });
    });
  });
  const vw = Math.max(...nodes.map(n => n.x)) + 200;
  const vh = Math.max(...nodes.map(n => n.y)) + 80;

  let svg = `<svg viewBox="0 0 ${vw} ${vh}" class="attack-graph-svg" preserveAspectRatio="xMidYMid meet">`;
  // edges: target → wave0, wave0 → wave1, etc.
  const firstWave = waves[waveKeys[0]] || [];
  firstWave.forEach(w => {
    const to = nodes.find(n => n.id === (w.id || w.name));
    if (to) svg += `<path d="M ${targetNode.x + 100} ${targetNode.y + 20} C ${targetNode.x + 160} ${targetNode.y + 20}, ${to.x - 40} ${to.y + 20}, ${to.x} ${to.y + 20}" stroke="${to.color}" stroke-opacity=".4" stroke-width="2" fill="none"/>`;
  });
  for (let i = 1; i < waveKeys.length; i++) {
    const prev = waves[waveKeys[i - 1]] || [];
    const curr = waves[waveKeys[i]] || [];
    curr.forEach(cw => {
      const toN = nodes.find(n => n.id === (cw.id || cw.name));
      const fromW = prev[0];
      const fromN = nodes.find(n => n.id === (fromW?.id || fromW?.name));
      if (toN && fromN) svg += `<path d="M ${fromN.x + 140} ${fromN.y + 20} C ${fromN.x + 180} ${fromN.y + 20}, ${toN.x - 40} ${toN.y + 20}, ${toN.x} ${toN.y + 20}" stroke="${toN.color}" stroke-opacity=".4" stroke-width="2" fill="none"/>`;
    });
  }
  // nodes
  nodes.forEach(n => {
    const w = 140, h = 44, r = 10;
    if (n.type === 'target') {
      svg += `<rect x="${n.x}" y="${n.y}" width="${w}" height="${h}" rx="${r}" fill="var(--ink-800)" stroke="${n.color}" stroke-width="1.5" stroke-opacity=".5"/>`;
      svg += `<text x="${n.x + w/2}" y="${n.y + h/2 + 4}" text-anchor="middle" font-size="11" font-weight="600" fill="${n.color}">${esc(n.label)}</text>`;
    } else {
      const findCount = n.findings || 0;
      const border = n.maxSev ? sevColors[n.maxSev] : n.color;
      svg += `<rect x="${n.x}" y="${n.y}" width="${w}" height="${h}" rx="${r}" fill="var(--ink-800)" stroke="${border}" stroke-width="${findCount ? 2 : 1}" stroke-opacity="${findCount ? .7 : .3}"/>`;
      svg += `<text x="${n.x + 10}" y="${n.y + 18}" font-size="10.5" font-weight="600" fill="var(--ink-50)">${esc(n.label.slice(0, 16))}</text>`;
      if (findCount) {
        svg += `<text x="${n.x + 10}" y="${n.y + 34}" font-size="9.5" fill="${sevColors[n.maxSev] || '#888'}">${findCount} finding${findCount > 1 ? 's' : ''}</text>`;
      } else {
        svg += `<text x="${n.x + 10}" y="${n.y + 34}" font-size="9.5" fill="var(--ink-400)">clean</text>`;
      }
    }
  });
  svg += '</svg>';
  return svg;
}

// ── Learning tab (self-improving technique library) ──────
var learningCache = null;
async function renderLearningTab() {
  const body = $('#chatWfBody');
  if (!body) return;
  body.innerHTML = `<div class="wf-empty"><div class="wf-pulse"><svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" style="color:var(--accent);animation:chatSpin 2s linear infinite"><path d="M12 3v3M12 18v3M3 12h3M18 12h3M5.6 5.6l2.1 2.1M16.3 16.3l2.1 2.1M5.6 18.4l2.1-2.1M16.3 7.7l2.1-2.1"/></svg></div><div class="wf-empty-title">Loading techniques...</div></div>`;
  try {
    let data = learningCache;
    if (!data) {
      const pgData = await api('/api/learning/techniques');
      const techniques = (pgData.techniques || []).map(t => ({
        id: t.id, category: t.category, technique: t.technique,
        trigger_pattern: t.trigger_pattern, works: t.success_count,
        total: t.success_count + t.fail_count,
        hit: t.confidence, tags: t.tags || [],
        source_run: t.source_run, source_target: t.source_target,
      }));
      data = { techniques };
      if (!techniques.length) {
        const legacy = await api('/api/campaign').catch(() => null);
        if (legacy?.techniques?.length) data = legacy;
      }
    }
    learningCache = data;
    setTimeout(() => { learningCache = null; }, 15000);
    const techniques = data.techniques || [];
    if (!techniques.length) {
      body.innerHTML = `<div class="wf-empty">
        <div class="wf-empty-ico"><svg width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6"><path d="M12 2a7 7 0 0 1 7 7c0 2.4-1.2 4-3 5.5V17a1 1 0 0 1-1 1h-6a1 1 0 0 1-1-1v-2.5C6.2 13 5 11.4 5 9a7 7 0 0 1 7-7z"/><path d="M9 21h6M10 17v1M14 17v1"/></svg></div>
        <div class="wf-empty-title">No techniques learned yet</div>
        <div class="wf-empty-sub">When workers discover new bypasses, exploits, or patterns, they're saved here with confidence scores. Future engagements use high-confidence techniques automatically.</div>
      </div>`;
      return;
    }
    const cards = techniques.map(t => {
      const pct = Math.round((t.hit || 0) * 100);
      const barColor = pct >= 70 ? '#5ce08e' : pct >= 40 ? '#e0c95c' : '#ff7b72';
      const category = t.category || (() => { const m = (t.technique || '').match(/^\[([^\]]+)\]/); return m ? m[1] : 'other'; })();
      const desc = t.category ? (t.technique || '') : (() => { const m = (t.technique || '').match(/^\[([^\]]+)\]/); return m ? t.technique.slice(m[0].length).trim() : (t.technique || ''); })();
      const tagsHtml = (t.tags || []).length ? `<div class="lt-tags">${t.tags.map(tg => `<span class="lt-tag">${esc(tg)}</span>`).join('')}</div>` : '';
      return `<div class="lt-card" data-tech-id="${t.id || ''}">
        <div class="lt-head">
          <span class="lt-category">${esc(category)}</span>
          <span class="lt-confidence" style="color:${barColor}">${pct}%</span>
        </div>
        <div class="lt-technique">${esc(desc)}</div>
        ${t.trigger_pattern ? `<div class="lt-trigger">${esc(t.trigger_pattern)}</div>` : ''}
        ${tagsHtml}
        <div class="lt-stats">
          <div class="lt-bar"><div class="lt-bar-fill" style="width:${pct}%;background:${barColor}"></div></div>
          <span class="lt-stat">${t.works}/${t.total} successful</span>
        </div>
      </div>`;
    }).join('');
    body.innerHTML = `<div class="lt-header">
      <div class="lt-header-title">Learned Techniques</div>
      <div class="lt-header-sub">${techniques.length} technique${techniques.length !== 1 ? 's' : ''} across engagements</div>
    </div>
    <div class="lt-list">${cards}</div>`;
  } catch (e) {
    body.innerHTML = `<div class="wf-empty"><div class="wf-empty-title">Could not load</div><div class="wf-empty-sub">${esc(e.message)}</div></div>`;
  }
}

/// What the assistant actually ran. Collapsed, because the command matters more
/// often than the output, and open on a non-zero exit, because that is when it
/// does not.
function chatToolCards(tools) {
  if (!Array.isArray(tools) || !tools.length) return '';
  return `<div class="chat-tools">${tools.map((t) => `
    <details class="chat-tool${t.code === 0 ? '' : ' failed'}"${t.code === 0 ? '' : ' open'}>
      <summary>
        <span class="chat-tool-id">${esc(t.tool)}</span>
        <code class="chat-tool-cmd">${esc(t.command || '')}</code>
        <span class="chat-tool-code">exit ${Number(t.code)}</span>
      </summary>
      <pre class="chat-tool-out">${esc(t.preview || '(no output)')}</pre>
    </details>`).join('')}</div>`;
}

/// The grounding verdict. A citation the server could not resolve is the model
/// asserting a record the engagement does not hold — the exact shape of the
/// fabricated Critical this console has already produced — so it is shown as a
/// warning on the answer rather than logged somewhere the operator won't look.
function chatGrounding(g) {
  if (!g) return '';
  const bad = g.unresolved || [];
  const ok = g.cited || [];
  if (bad.length) {
    const invented = bad.filter((u) => u.reason === 'no_such_record');
    const recalled = bad.filter((u) => u.reason !== 'no_such_record');
    const part = (list, head, why) => list.length ? `
      <div><b>${head}</b> ${list.map((u) => `<code>${esc(u.reference)}</code>`).join(' ')}</div>
      <em>${why}</em>` : '';
    return `<div class="chat-grounding bad">
      ${part(invented, `${invented.length} citation${invented.length > 1 ? 's match' : ' matches'} no record:`,
        'Nothing on disk corresponds to this. Treat the claim as unsupported.')}
      ${part(recalled, `${recalled.length} citation${recalled.length > 1 ? 's were' : ' was'} not attached:`,
        'The record exists but was not in this turn — the answer is recalled, not read. Attach it with @ and ask again.')}
    </div>`;
  }
  if (ok.length) {
    return `<div class="chat-grounding ok">${ok.length} citation${ok.length > 1 ? 's' : ''} verified against your runs</div>`;
  }
  return '';
}

/// Enough markdown for an answer to read properly, escaped first so a finding's
/// evidence cannot inject markup into the console. Citations become chips: a
/// resolved one opens the record, an unresolved one is marked as unsupported
/// inline, where the claim is, not only in the footer.
function mdLite(text, grounding) {
  let h = esc(text);
  h = h.replace(/```([\s\S]*?)```/g, (_, code) => `<pre class="chat-code">${code.trim()}</pre>`);
  h = h.replace(/`([^`\n]+)`/g, '<code>$1</code>');
  h = h.replace(/\*\*([^*\n]+)\*\*/g, '<b>$1</b>');
  h = h.replace(/^### (.+)$/gm, '<h4>$1</h4>');
  h = h.replace(/^## (.+)$/gm, '<h3>$1</h3>');
  h = chatCiteChips(h, grounding);
  h = h.replace(/\n/g, '<br>');
  return h;
}

function chatCiteChips(html, grounding) {
  const bad = new Map(((grounding && grounding.unresolved) || []).map((u) => [u.reference, u.reason]));
  return html.replace(/\[(run|finding):([\w.-]+)(#\d+)?\]/g, (whole, kind, id, n) => {
    const key = `${kind}:${id}${n || ''}`;
    const reason = bad.get(key);
    const label = kind === 'run' ? id : `${id}${n || ''}`;
    if (reason === 'no_such_record') {
      return `<span class="chat-cite broken" title="No record matches this — unsupported claim">${esc(label)}</span>`;
    }
    if (reason) {
      return `<span class="chat-cite recalled" title="Not attached to this turn — recalled, not read">${esc(label)}</span>`;
    }
    return `<a class="chat-cite" href="#" data-cite-run="${esc(id)}" title="Open ${esc(key)}">${esc(label)}</a>`;
  });
}

// Delegated, so a citation stays clickable through every re-render of the
// stream. A cited record the operator can open in one click is the difference
// between a claim and a claim they can check.
$('#chatStream')?.addEventListener('click', (e) => {
  const a = e.target.closest('[data-cite-run]');
  if (!a) return;
  e.preventDefault();
  const id = a.dataset.citeRun;
  const run = (state.runs || []).find((r) => r.id === id) || { id, state: 'complete' };
  openRun(run);
});

function renderChatRefs() {
  const el = $('#chatRefs');
  if (!el) return;
  el.hidden = !chat.refs.length;
  el.innerHTML = chat.refs.map((r, i) =>
    `<span class="chat-ref">@${esc(r.kind)}:${esc(r.id)}<b data-ref-del="${i}">×</b></span>`).join('');
  $$('[data-ref-del]', el).forEach((b) => b.addEventListener('click', () => {
    chat.refs.splice(Number(b.dataset.refDel), 1);
    renderChatRefs();
  }));
}

$('#btnChatNew')?.addEventListener('click', async () => {
  try {
    const c = await api('/api/chat', { method: 'POST' });
    await loadChat();
    openChat(c.id);
  } catch (e) { toast(e.message, 'error'); }
});

// ── @ reference picker ──────────────────────────────────────────────────────

async function chatPickerOpen(query) {
  const el = $('#chatPicker');
  if (!el) return;
  const q = query.toLowerCase();

  const runs = (state.runs || [])
    .filter((r) => !q || (r.id || '').toLowerCase().includes(q) || (r.target || '').toLowerCase().includes(q))
    .slice(0, 8)
    .map((r) => ({ kind: 'run', id: r.id, label: `${r.target || r.id}`, meta: `${r.findings ?? 0} finding(s)` }));

  const targets = [...new Set((state.runs || []).map((r) => r.target).filter(Boolean))]
    .filter((t) => !q || t.toLowerCase().includes(q))
    .slice(0, 5)
    .map((t) => ({ kind: 'target', id: t, label: t, meta: 'all runs against this target' }));

  const findings = q
    ? [{ kind: 'finding', id: query, label: `findings matching "${query}"`, meta: 'searches every run' }]
    : [];

  const items = [...findings, ...runs, ...targets];
  if (!items.length) { el.hidden = true; return; }

  el.hidden = false;
  el.innerHTML = items.map((it, i) => `
    <button class="chat-pick${i === 0 ? ' active' : ''}" data-pick="${i}">
      <span class="chat-pick-kind">@${esc(it.kind)}</span>
      <span class="chat-pick-label">${esc(it.label)}</span>
      <span class="chat-pick-meta">${esc(it.meta)}</span>
    </button>`).join('');
  chat.picker = items;

  $$('[data-pick]', el).forEach((b) => b.addEventListener('mousedown', (e) => {
    e.preventDefault();
    chatPickerChoose(Number(b.dataset.pick));
  }));
}

function chatPickerChoose(i) {
  const it = chat.picker?.[i];
  if (!it) return;
  chat.refs.push({ kind: it.kind, id: it.id });
  renderChatRefs();
  const box = $('#chatBox');
  if (box) {
    box.value = box.value.replace(/@[^\s@]*$/, '');
    box.focus();
  }
  const el = $('#chatPicker');
  if (el) el.hidden = true;
  chat.picker = null;
}

$('#chatBox')?.addEventListener('input', (e) => {
  const m = e.target.value.match(/@([^\s@]*)$/);
  if (m) chatPickerOpen(m[1]);
  else { const el = $('#chatPicker'); if (el) el.hidden = true; chat.picker = null; }
  e.target.style.height = 'auto';
  e.target.style.height = `${Math.min(e.target.scrollHeight, 200)}px`;
});

$('#chatBox')?.addEventListener('keydown', (e) => {
  if (chat.picker && (e.key === 'Enter' || e.key === 'Tab')) {
    e.preventDefault();
    chatPickerChoose(0);
    return;
  }
  if (e.key === 'Escape') { const el = $('#chatPicker'); if (el) el.hidden = true; chat.picker = null; return; }
  if (e.key === 'Enter' && !e.shiftKey) {
    e.preventDefault();
    $('#chatForm')?.requestSubmit();
  }
});

// ── Mode tabs ──
$$('[data-chat-mode]').forEach(btn => btn.addEventListener('click', () => {
  const mode = btn.dataset.chatMode;
  $$('[data-chat-mode]').forEach(b => b.classList.toggle('active', b === btn));
  const sel = $('#chatMode'); if (sel) sel.value = mode;
  const orch = mode === 'orchestrate';
  const targetEl = $('#chatTarget');
  const toolsWrap = $('#chatToolsWrap');
  const box = $('#chatBox');
  if (targetEl) targetEl.hidden = !orch;
  if (toolsWrap) toolsWrap.hidden = orch;
  if (box) box.placeholder = orch
    ? 'Describe a pentest task — @ to attach runs. Enter to send.'
    : 'Ask a question — @ to reference a run, finding or target. Enter to send.';
}));

// ── Model pill → open hidden select ──
$('#chatModelPill')?.addEventListener('click', () => {
  const sel = $('#chatModel');
  if (sel) { sel.style.cssText = 'position:absolute;opacity:0;pointer-events:auto;width:1px;height:1px;top:0;left:0'; sel.focus(); sel.click(); }
});
$('#chatModel')?.addEventListener('change', () => {
  const sel = $('#chatModel');
  const lbl = $('#chatModelLabel');
  if (lbl && sel) {
    const txt = sel.selectedOptions[0]?.textContent || 'Default';
    lbl.textContent = txt.length > 22 ? txt.slice(0, 20) + '…' : txt;
  }
  sel.style.cssText = '';
  sel.className = 'chat-model-hidden';
});

// ── Stop button ──
$('#chatStopBtn')?.addEventListener('click', async () => {
  if (chat.stopPromise) return;
  const id = chat.id;
  if (chat.abortCtrl) chat.abortCtrl.abort();
  if (!id) return;
  const p = api(`/api/chat/${encodeURIComponent(id)}/stop`, { method: 'POST' })
    .catch(() => {})
    .finally(() => { if (chat.stopPromise === p) chat.stopPromise = null; });
  chat.stopPromise = p;
  await p;
  if (chat.id === id) {
    chatSetStreaming(false);
    if (chat.queue.some((q) => q.chatId === id)) chatProcessQueue();
  }
});

function chatSetStreaming(on) {
  chat.streaming = on;
  const sendBtn = $('#btnChatSend');
  const stopBtn = $('#chatStopBtn');
  if (sendBtn) sendBtn.disabled = on;
  if (stopBtn) stopBtn.classList.toggle('visible', on);
}

// ── Queue badge and placeholders ──
function chatUpdateQueueBadge() {
  const badge = $('#chatQueueBadge');
  const count = $('#chatQueueCount');
  const n = chat.id ? chat.queue.filter((q) => q.chatId === chat.id).length : 0;
  if (badge) badge.classList.toggle('visible', n > 0);
  if (count) count.textContent = n;
}

function chatQueuedBubble(q) {
  return `<div class="chat-msg user" data-queued-id="${q.qid}" style="opacity:.5"><div class="chat-msg-body">${esc(q.message)} <span style="font-size:10px;opacity:.6">(queued)</span></div></div>`;
}

function chatRenderQueued() {
  const stream = $('#chatStream');
  if (!stream) return;
  stream.querySelectorAll('[data-queued-id]').forEach((el) => el.remove());
  let added = false;
  for (const q of chat.queue) {
    if (q.chatId !== chat.id) continue;
    stream.insertAdjacentHTML('beforeend', chatQueuedBubble(q));
    added = true;
  }
  if (added) stream.scrollTop = stream.scrollHeight;
}

function chatReadOptions() {
  return {
    mode: $('#chatMode')?.value || 'orchestrate',
    target: ($('#chatTarget')?.value || '').trim(),
    model: $('#chatModel')?.value || '',
    tools: !!$('#chatTools')?.checked,
  };
}

async function chatProcessQueue() {
  if (chat.queueBusy) return;
  chat.queueBusy = true;
  try {
    for (;;) {
      if (chat.stopPromise) await chat.stopPromise;
      const targetId = chat.id;
      if (!targetId || chat.streaming) break;
      const i = chat.queue.findIndex((q) => q.chatId === targetId);
      if (i < 0) break;
      const [next] = chat.queue.splice(i, 1);
      document.querySelector(`#chatStream [data-queued-id="${next.qid}"]`)?.remove();
      chatUpdateQueueBadge();
      await chatSendMessage(next.message, next.refs, next.options);
      if (chat.id !== targetId) break;
    }
  } finally {
    chat.queueBusy = false;
    chatUpdateQueueBadge();
    if (chat.id && !chat.streaming && !chat.stopPromise && chat.queue.some((q) => q.chatId === chat.id)) {
      void chatProcessQueue();
    }
  }
}

async function chatSendMessage(message, refs, options = chatReadOptions()) {
  if (!chat.id) {
    try {
      const c = await api('/api/chat', { method: 'POST' });
      chat.id = c.id;
    } catch (err) { toast(err.message, 'error'); return; }
  }
  const sendChatId = chat.id;

  const stream = $('#chatStream');
  if (stream) {
    if (stream.querySelector('.chat-empty')) stream.innerHTML = '';
    stream.insertAdjacentHTML('beforeend', chatBubble({ role: 'user', content: message }));
    stream.insertAdjacentHTML('beforeend',
      '<div class="chat-msg assistant pending" id="chatPending"><div class="chat-msg-body"><i class="spin"></i> thinking…</div></div>');
    stream.scrollTop = stream.scrollHeight;
  }

  chatSetStreaming(true);
  const ctrl = new AbortController();
  chat.abortCtrl = ctrl;

  try {
    const opts = options || chatReadOptions();
    const r = await apiFetch(`/api/chat/${encodeURIComponent(sendChatId)}/send`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        message, refs,
        model: opts.model || '',
        tools: !!opts.tools,
        mode: opts.mode || 'orchestrate',
        target: opts.target || '',
      }),
      signal: ctrl.signal,
    });
    if (!r.ok) {
      const out = await r.json().catch(() => ({}));
      throw new Error(out.error || `send failed (${r.status})`);
    }
    await consumeChatSse(r, sendChatId);
    chat.list = await api('/api/chat').catch(() => chat.list);
    renderChatList();
  } catch (err) {
    if (chat.id === sendChatId) {
      const pend = $('#chatPending');
      if (pend) {
        pend.removeAttribute('id');
        pend.classList.remove('pending');
        pend.querySelector('.chat-msg-body').innerHTML = err.name === 'AbortError'
          ? '<span class="chat-err">Stopped by user</span>'
          : `<span class="chat-err">${esc(err.message)}</span>`;
      }
    }
  } finally {
    if (chat.abortCtrl === ctrl) {
      chat.abortCtrl = null;
      if (chat.id === sendChatId) chatSetStreaming(false);
    }
  }
}

$('#chatForm')?.addEventListener('submit', async (e) => {
  e.preventDefault();
  const box = $('#chatBox');
  const message = (box?.value || '').trim();
  if (!message) return;
  const refs = chat.refs.slice();
  const options = chatReadOptions();
  box.value = '';
  box.style.height = 'auto';
  chat.refs = [];
  renderChatRefs();

  if (chat.streaming) {
    const q = { chatId: chat.id, qid: ++chat.queueSeq, message, refs, options };
    chat.queue.push(q);
    chatUpdateQueueBadge();
    const stream = $('#chatStream');
    if (stream) {
      stream.insertAdjacentHTML('beforeend', chatQueuedBubble(q));
      stream.scrollTop = stream.scrollHeight;
    }
    return;
  }

  await chatSendMessage(message, refs, options);
  if (chat.queue.some((q) => q.chatId === chat.id)) await chatProcessQueue();
});

// ---------------------------------------------------------------------------
// Playbooks — plan an engagement in chat, edit it, confirm it, then run it.
//
// The panel is a planning surface, not a second launcher. Everything it does
// ends in one of three places: the planner route (which only ever writes a
// proposal), PUT (the operator's own edit), or POST /api/exploit with a
// playbookId — the same launch the wizard posts. Nothing here runs anything,
// and the Run button is the only control that starts an engagement.
//
// Two rules the UI must not blur, because the harness enforces them whatever
// this file does: target and scope are the operator's to type, never the
// planner's to propose; and a Playbook can only narrow the authorized
// boundary, so a document naming a host the grant does not cover is refused at
// compile time, before a packet is sent.
// ---------------------------------------------------------------------------

async function loadPlaybooks() {
  if (state.activeView !== 'playbooks') return;
  try {
    pb.list = await api('/api/playbooks');
  } catch (e) {
    pb.list = [];
    toast(`Could not load playbooks — ${e.message}`, 'error');
  }
  // The authorization reference lives in Scope & safety and is what the harness
  // actually checks. The panel only reports whether one is set.
  try {
    const cfg = await api('/api/config/guardrails');
    pb.authRef = cfg.authRef || (cfg.authLetter ? 'signed letter on file' : '');
  } catch { pb.authRef = ''; }
  if (pb.id && !pb.list.some((x) => x.id === pb.id)) pb.id = null;
  if (pb.id && !pb.doc) await pbOpen(pb.id);
  renderPlaybooks();
}

async function pbOpen(id) {
  try {
    const got = await api(`/api/playbooks/${encodeURIComponent(id)}`);
    pb.id = id;
    pb.doc = got.playbook || null;
    pb.notes = got.notes || [];
    pb.versions = (got.versions || []).length;
    pb.reply = '';
    pb.preview = null;
    pb.previewError = '';
  } catch (e) {
    toast(e.message, 'error');
    pb.id = null;
    pb.doc = null;
  }
  renderPlaybooks();
}

function pbPhaseIds(doc) {
  return (doc?.phases || []).map((x) => x.id);
}


/// Persist the operator's edit.
///
/// This is the one route that may set target and scope — it is the operator
/// typing, not a model proposing — and every call pushes a version, so Undo
/// steps back through them. A rejected edit (a dependency cycle) leaves the
/// saved document exactly as it was; the panel reloads from the server rather
/// than keeping a local copy the server refused.
async function pbSave(doc) {
  if (!pb.id) return false;
  pb.busy = true;
  renderPlaybooks();
  try {
    const out = await api(`/api/playbooks/${encodeURIComponent(pb.id)}`, {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ playbook: doc }),
    });
    pb.doc = out.playbook;
    pb.notes = out.notes || [];
    pb.versions = out.version || 0;
    // The document changed, so the last preview describes a plan that no longer
    // exists. Drop it rather than let the operator confirm a stale compile.
    pb.preview = null;
    pb.previewError = '';
    return true;
  } catch (e) {
    toast(e.message, 'error', 8000);
    await pbOpen(pb.id);
    return false;
  } finally {
    pb.busy = false;
    renderPlaybooks();
  }
}

/// Edit the document in place and save. `mutate` receives a deep copy, so a
/// refused save cannot leave a half-applied change on screen.
async function pbEdit(mutate) {
  if (!pb.doc) return;
  const next = JSON.parse(JSON.stringify(pb.doc));
  mutate(next);
  await pbSave(next);
}

async function pbUndo() {
  if (!pb.id) return;
  try {
    const out = await api(`/api/playbooks/${encodeURIComponent(pb.id)}/undo`, { method: 'POST' });
    pb.doc = out.playbook;
    pb.versions = out.version || 0;
    pb.preview = null;
    pb.previewError = '';
    toast('Reverted to the previous version', 'info');
  } catch (e) {
    toast(e.message, 'info');
  }
  renderPlaybooks();
}

async function pbDelete(id) {
  if (!confirm('Delete this playbook? Runs already started are not affected.')) return;
  try {
    await api(`/api/playbooks/${encodeURIComponent(id)}`, { method: 'DELETE' });
    if (pb.id === id) { pb.id = null; pb.doc = null; pb.preview = null; }
    await loadPlaybooks();
  } catch (e) { toast(e.message, 'error'); }
}

// --- the planner -----------------------------------------------------------

/// Ask the planner for a plan, or — with a document already open — for a delta
/// that touches only the phases the operator named.
async function pbAsk(message) {
  if (pb.streaming || !message.trim()) return;
  pb.streaming = true;
  pb.reply = '';
  pb.status = 'Sending…';
  renderPlaybooks();
  try {
    const res = await apiFetch('/api/playbook/plan', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ message, id: pb.id || undefined, mcpProfiles: [] }),
    });
    if (!res.ok) {
      const body = await res.json().catch(() => ({}));
      throw new Error(body.error || `planner → ${res.status}`);
    }
    const reader = res.body.getReader();
    const dec = new TextDecoder();
    let buf = '';
    for (;;) {
      const { value, done } = await reader.read();
      if (done) break;
      buf += dec.decode(value, { stream: true });
      let i;
      while ((i = buf.indexOf('\n\n')) >= 0) {
        const frame = buf.slice(0, i);
        buf = buf.slice(i + 2);
        const line = frame.split('\n').find((l) => l.startsWith('data: '));
        if (!line) continue;
        let ev;
        try { ev = JSON.parse(line.slice(6)); } catch { continue; }
        if (ev.type === 'status') {
          pb.status = ev.message || '';
          renderPlaybooks();
        } else if (ev.type === 'result') {
          pb.reply = ev.reply || '';
          pb.notes = ev.notes || [];
          pb.status = '';
          // A question with no plan leaves the document alone — that is the
          // planner answering, not proposing.
          if (ev.playbook) {
            pb.doc = ev.playbook;
            pb.preview = null;
            pb.previewError = '';
          }
          renderPlaybooks();
        } else if (ev.type === 'saved') {
          pb.id = ev.id;
          pb.versions = ev.version || pb.versions;
          renderPlaybooks();
        } else if (ev.type === 'error') {
          toast(ev.message, 'error', 9000);
          pb.status = '';
        }
      }
    }
  } catch (e) {
    toast(e.message, 'error', 9000);
  } finally {
    pb.streaming = false;
    pb.status = '';
    // Pick up the saved copy (and its version count) for a brand-new plan.
    if (pb.id) {
      try {
        pb.list = await api('/api/playbooks');
        const got = await api(`/api/playbooks/${encodeURIComponent(pb.id)}`);
        pb.doc = got.playbook || pb.doc;
        pb.versions = (got.versions || []).length;
      } catch { /* keep what the stream gave us */ }
    }
    renderPlaybooks();
  }
}

// --- preview and run -------------------------------------------------------

/// Compile the saved document against the grant this Run would use, and show
/// the result. The compile happens in the harness; this only displays it.
async function pbPreviewNow() {
  if (!pb.id || !pb.doc) return;
  pb.previewing = true;
  pb.previewError = '';
  renderPlaybooks();
  try {
    // Re-read the authorization reference here, not just on entering the view:
    // this is the moment the operator is checking whether the run would go, and
    // a badge saying "Authorization set" for one cleared in another tab would
    // be the one thing on this screen that is not true.
    try {
      const cfg = await api('/api/config/guardrails');
      pb.authRef = cfg.authRef || (cfg.authLetter ? 'signed letter on file' : '');
    } catch { /* keep what the view loaded with */ }
    const grant = pbGrant();
    const res = await apiFetch(`/api/playbooks/${encodeURIComponent(pb.id)}/preview`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(grant),
    });
    const out = await res.json().catch(() => ({}));
    if (!res.ok) {
      pb.preview = null;
      pb.previewError = out.error || `preview → ${res.status}`;
    } else {
      pb.preview = out;
    }
  } catch (e) {
    pb.preview = null;
    pb.previewError = e.message;
  } finally {
    pb.previewing = false;
    renderPlaybooks();
  }
}

/// The grant a Run from this panel would launch with. The document's own
/// `target` and `scope.in_scope` are the operator's fields — they were typed
/// here, through PUT — so they are what seeds it. Egress, sandbox and C2 are
/// left to Scope & safety, where they belong.
function pbGrant() {
  const doc = pb.doc || {};
  const inScope = Array.isArray(doc.scope?.in_scope) ? doc.scope.in_scope : [];
  return {
    target: String(doc.target || '').trim(),
    inScope,
    capability: state.authz.capability || undefined,
    environment: state.authz.environment || undefined,
    policyProfile: state.authz.policyProfile || undefined,
  };
}

function pbRunBlockers() {
  const doc = pb.doc || {};
  const out = [];
  if (!doc.phases?.length) out.push('the plan has no phases');
  if (!String(doc.target || '').trim()) out.push('set the target');
  if (!(doc.scope?.in_scope || []).length) out.push('set at least one in-scope entry');
  if (!pb.authRef) out.push('set an authorization reference in Scope & safety');
  if (!pb.ack) out.push('confirm you are authorized to test these targets');
  return out;
}

async function pbRun() {
  const blockers = pbRunBlockers();
  if (blockers.length) { toast(blockers[0], 'error'); return; }
  const doc = pb.doc;
  const grant = pbGrant();
  pb.busy = true;
  renderPlaybooks();
  try {
    const res = await apiFetch('/api/exploit', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'Idempotency-Key': crypto.randomUUID() },
      body: JSON.stringify({
        mode: doc.mode === 'whitebox' || doc.mode === 'greybox' ? doc.mode : 'run',
        name: doc.name || 'Playbook run',
        target: grant.target,
        inScope: grant.inScope,
        capability: grant.capability,
        environment: grant.environment,
        policyProfile: grant.policyProfile,
        outOfScope: doc.scope?.out_of_scope || undefined,
        models: Array.isArray(doc.models) ? doc.models : [],
        mcpProfile: doc.mcp_profile || undefined,
        playbookId: pb.id,
      }),
    });
    const out = await res.json().catch(() => ({}));
    if (!res.ok && !(res.status === 409 && out.id)) throw new Error(out.error || `/api/exploit → ${res.status}`);
    attachLiveJob(out.id, grant.target, doc.name || 'Playbook run', []);
  } catch (e) {
    toast(`Failed to start: ${e.message}`, 'error', 9000);
  } finally {
    pb.busy = false;
    renderPlaybooks();
  }
}

// --- rendering -------------------------------------------------------------

function renderPlaybooks() {
  // Every edit saves, and a save re-renders. Without this, filling in the
  // target and tabbing to the next field would drop focus mid-form on every
  // commit — the panel would fight the operator typing into it.
  const active = document.activeElement;
  const keep = active && active.id && $('#pbMain')?.contains(active)
    ? { id: active.id, start: active.selectionStart, end: active.selectionEnd }
    : null;

  const list = $('#pbList');
  if (list) {
    list.innerHTML = pb.list.length
      ? pb.list.map((x) => `
        <div class="pb-item ${x.id === pb.id ? 'active' : ''}" data-pb="${esc(x.id)}">
          <div class="pb-item-name">${esc(x.name || 'Untitled playbook')}</div>
          <div class="pb-item-meta">${x.phases} phase${x.phases === 1 ? '' : 's'}${x.gated ? ` · ${x.gated} gated` : ''} · armed</div>
        </div>`).join('')
      : '<div class="empty-state">No playbooks yet. Describe the engagement below and the planner will draft one.</div>';
    $$('.pb-item', list).forEach((el) => el.addEventListener('click', () => pbOpen(el.dataset.pb)));
  }

  const main = $('#pbMain');
  if (!main) return;
  main.innerHTML = `${pbChatCard()}${pb.doc ? pbPlanCard() + pbOperatorCard() + pbPreviewCard() + pbRunCard() : ''}`;
  pbBind(main);

  if (keep) {
    const el = document.getElementById(keep.id);
    if (el) {
      el.focus();
      try { if (keep.start != null) el.setSelectionRange(keep.start, keep.end); } catch { /* not a text input */ }
    }
  }
}

function pbChatCard() {
  const follow = !!pb.doc;
  return `
  <section class="card pb-chat">
    <div class="card-head">
      <div>
        <div class="card-title">${follow ? 'Revise the plan' : 'Describe the engagement'}</div>
        <div class="card-desc">${follow
          ? 'Ask for a change and only the phases you name are touched — every other phase is kept exactly as it is. Each change saves a version.'
          : 'In your own words: what is being tested and what would count as proving it. The planner proposes phases only — it cannot set a target, a scope or an authorization.'}</div>
      </div>
      ${pb.versions ? `<button class="btn btn-ghost btn-sm" type="button" id="pbUndoBtn">Undo (${pb.versions})</button>` : ''}
    </div>
    ${pb.reply ? `<div class="pb-reply">${esc(pb.reply)}</div>` : ''}
    ${pb.notes?.length ? `<ul class="pb-notes">${pb.notes.map((n) => `<li>${esc(n)}</li>`).join('')}</ul>` : ''}
    <div class="pb-ask">
      <textarea id="pbBox" rows="2" placeholder="${follow ? 'e.g. add a phase for the admin API, gated' : 'e.g. review the checkout flow end to end and try to reach another tenant\u2019s order'}" ${pb.streaming ? 'disabled' : ''}></textarea>
      <button class="btn btn-primary" type="button" id="pbAskBtn" ${pb.streaming ? 'disabled' : ''}>${pb.streaming ? 'Planning…' : (follow ? 'Revise' : 'Draft plan')}</button>
    </div>
    ${pb.status ? `<div class="pb-status">${esc(pb.status)}</div>` : ''}
  </section>`;
}

function pbPlanCard() {
  const doc = pb.doc;
  const ids = pbPhaseIds(doc);
  const gated = new Set(doc.checkpoints || []);
  const rows = (doc.phases || []).map((ph, i) => `
    <div class="pb-phase ${gated.has(ph.id) ? 'gated' : ''}">
      <div class="pb-phase-top">
        <span class="pb-phase-id">${esc(ph.id)}</span>
        <input type="text" class="pb-phase-label" id="pb-label-${esc(ph.id)}" data-phase="${esc(ph.id)}" value="${esc(ph.label || '')}" aria-label="Phase label" />
        <select class="pb-phase-cat" id="pb-cat-${esc(ph.id)}" data-phase="${esc(ph.id)}" aria-label="Goal category">
          ${PB_CATEGORIES.map((c) => `<option value="${c}" ${c === ph.goal_category ? 'selected' : ''}>${c}</option>`).join('')}
        </select>
        <div class="pb-phase-btns">
          <button class="btn btn-ghost btn-sm" type="button" data-move="up" data-phase="${esc(ph.id)}" ${i === 0 ? 'disabled' : ''} title="Move up">↑</button>
          <button class="btn btn-ghost btn-sm" type="button" data-move="down" data-phase="${esc(ph.id)}" ${i === (doc.phases.length - 1) ? 'disabled' : ''} title="Move down">↓</button>
          <button class="btn btn-ghost btn-sm" type="button" data-drop="${esc(ph.id)}" title="Remove phase">✕</button>
        </div>
      </div>
      <div class="pb-phase-row">
        <div class="pb-chips" role="group" aria-label="Recipe surfaces">
          <span class="pb-chips-label">Surfaces</span>
          ${PB_SURFACES.map((sc) => `<label class="pb-chip ${(ph.recipe_scopes || []).includes(sc) ? 'on' : ''}"><input type="checkbox" data-surface="${sc}" data-phase="${esc(ph.id)}" ${(ph.recipe_scopes || []).includes(sc) ? 'checked' : ''}><span>${sc}</span></label>`).join('')}
        </div>
      </div>
      <div class="pb-phase-row">
        <div class="pb-chips" role="group" aria-label="Depends on">
          <span class="pb-chips-label">After</span>
          ${ids.filter((x) => x !== ph.id).map((x) => `<label class="pb-chip ${(ph.after || []).includes(x) ? 'on' : ''}"><input type="checkbox" data-after="${esc(x)}" data-phase="${esc(ph.id)}" ${(ph.after || []).includes(x) ? 'checked' : ''}><span>${esc(x)}</span></label>`).join('')}
          ${ids.length < 2 ? '<span class="pb-chips-label">—</span>' : ''}
        </div>
        <label class="pb-gate"><input type="checkbox" data-gate="${esc(ph.id)}" ${gated.has(ph.id) ? 'checked' : ''}><span>Gate high-impact steps</span></label>
      </div>
    </div>`).join('');

  return `
  <section class="card pb-plan">
    <div class="card-head">
      <div>
        <div class="card-title">Phases</div>
        <div class="card-desc">Order here is the document's order. The order a run actually takes comes from <b>After</b>, which the harness resolves — the preview below shows the result. A gated phase holds its high-impact steps for an explicit allow.</div>
      </div>
      <button class="btn btn-sm" type="button" id="pbAddPhase">+ Phase</button>
    </div>
    ${rows || '<div class="empty-state">No phases.</div>'}
  </section>`;
}

function pbOperatorCard() {
  const doc = pb.doc;
  const inScope = Array.isArray(doc.scope?.in_scope) ? doc.scope.in_scope.join(', ') : '';
  return `
  <section class="card pb-operator">
    <div class="card-head">
      <div>
        <div class="card-title">Target and scope</div>
        <div class="card-desc">Yours to set, never the planner's. These build the grant the run is authorized by; the Playbook is checked <b>against</b> them and can only narrow them. A document naming anything outside this is refused before a packet is sent.</div>
      </div>
      <span class="status-pill ${pb.authRef ? 'ok' : 'off'}">${pb.authRef ? 'Authorization set' : 'No authorization'}</span>
    </div>
    <div class="field-row">
      <div class="form-group"><label for="pbTarget">Target</label>
        <input id="pbTarget" type="text" placeholder="https://app.example.com" value="${esc(doc.target || '')}" /></div>
      <div class="form-group"><label for="pbMode">Mode</label>
        <select id="pbMode">
          ${['run', 'whitebox', 'greybox'].map((m) => `<option value="${m}" ${m === doc.mode ? 'selected' : ''}>${m}</option>`).join('')}
        </select></div>
    </div>
    <div class="field-row">
      <div class="form-group"><label for="pbInScope">In scope</label>
        <input id="pbInScope" type="text" placeholder="app.example.com, api.example.com" value="${esc(inScope)}" />
        <div class="field-help">Hosts, wildcards or CIDRs, comma separated. This is the allowlist.</div></div>
      <div class="form-group"><label for="pbOutScope">Out of scope</label>
        <input id="pbOutScope" type="text" placeholder="payments.example.com" value="${esc(doc.scope?.out_of_scope || '')}" />
        <div class="field-help">Always wins over the allowlist.</div></div>
    </div>
    <div class="field-row">
      <div class="form-group"><label for="pbObjective">Objective</label>
        <input id="pbObjective" type="text" placeholder="prove any path to unauthorized order access" value="${esc(doc.objective || '')}" /></div>
      <div class="form-group"><label for="pbModels">Models <span class="req">optional</span></label>
        <input id="pbModels" type="text" placeholder="anthropic:claude-opus-4-8" value="${esc((doc.models || []).join(', '))}" />
        <div class="field-help">Advisory. The run takes its models from the launcher.</div></div>
    </div>
    ${pb.authRef ? '' : '<div class="fm-caveat">No authorization reference is set. A Playbook run is refused without one — set it in <b>Scope &amp; safety</b>.</div>'}
  </section>`;
}

function pbPreviewCard() {
  const p = pb.preview;
  const doc = pb.doc;
  const docOrder = pbPhaseIds(doc);
  const resolved = p?.phase_order || [];
  const reordered = p && resolved.length === docOrder.length && resolved.join() !== docOrder.join();
  return `
  <section class="card pb-preview">
    <div class="card-head">
      <div>
        <div class="card-title">What this would do</div>
        <div class="card-desc">The harness compiles the document against the grant above and reports the result. Nothing runs: no agent, no request, no model call.</div>
      </div>
      <button class="btn btn-sm" type="button" id="pbPreviewBtn" ${pb.previewing ? 'disabled' : ''}>${pb.previewing ? 'Compiling…' : 'Compile preview'}</button>
    </div>
    ${pb.previewError ? `<div class="fm-caveat"><b>Refused.</b> ${esc(pb.previewError)}</div>` : ''}
    ${!p ? `<div class="empty-state">${pb.previewError ? 'Fix the document or the grant, then compile again.' : 'Compile the preview to see the goals, the boundary and which phases are gated.'}</div>` : `
      <div class="pb-prev-grid">
        <div>
          <div class="pb-prev-h">Goals seeded (${p.goal_count ?? (p.goals || []).length})</div>
          <ul class="pb-prev-list">${(p.goals || []).map((g) => `<li>${esc(g.title)} <span class="pb-dim">${esc(g.category || '')}</span></li>`).join('') || '<li class="pb-dim">none</li>'}</ul>
        </div>
        <div>
          <div class="pb-prev-h">Boundary</div>
          <ul class="pb-prev-list">
            ${(p.scope?.allow || []).map((x) => `<li><span class="badge badge-ok">allow</span> ${esc(x)}</li>`).join('')}
            ${(p.scope?.deny || []).map((x) => `<li><span class="badge badge-muted">deny</span> ${esc(x)}</li>`).join('')}
          </ul>
        </div>
        <div>
          <div class="pb-prev-h">Phase order${reordered ? ' <span class="pb-dim">(resolved from After)</span>' : ''}</div>
          <ol class="pb-prev-list">${(p.phase_lines || resolved).map((l) => `<li>${esc(l)}</li>`).join('')}</ol>
          ${reordered ? '<div class="field-help">The run takes this order, not the order of the list above.</div>' : ''}
        </div>
        <div>
          <div class="pb-prev-h">Gates</div>
          <ul class="pb-prev-list">
            <li>Checkpoints raised to <b>${esc(p.checkpoints_at_least || 'record')}</b></li>
            ${(p.gated_steps || []).length ? `<li>${(p.gated_steps || []).length} high-impact step(s) gated</li>` : '<li class="pb-dim">no high-impact steps in a gated phase</li>'}
            ${(p.unenforceable_steps || []).length ? `<li class="pb-warn">Held by the plan and the first-active checkpoint only, with no command-level rule: ${esc((p.unenforceable_steps || []).join(', '))}</li>` : ''}
          </ul>
        </div>
      </div>
      ${(p.notes || []).length ? `<ul class="pb-notes">${p.notes.map((n) => `<li>${esc(n)}</li>`).join('')}</ul>` : ''}`}
  </section>`;
}

function pbRunCard() {
  const blockers = pbRunBlockers();
  return `
  <section class="card pb-run">
    <label class="pb-ack">
      <input type="checkbox" id="pbAck" ${pb.ack ? 'checked' : ''}>
      <span>I am authorized to test the targets above, and the scope here matches that authorization.</span>
    </label>
    <div class="field-help">This confirmation is a prompt, not the control. The harness refuses the run without an authorization reference, and refuses any target outside the grant, whatever this box says.</div>
    ${blockers.length ? `<ul class="pb-notes">${blockers.map((b) => `<li>${esc(b)}</li>`).join('')}</ul>` : ''}
    <div class="page-actions">
      <button class="btn btn-ghost" type="button" id="pbDeleteBtn">Delete</button>
      <button class="btn btn-primary" type="button" id="pbRunBtn" ${blockers.length || pb.busy ? 'disabled' : ''}>${pb.busy ? 'Starting…' : 'Run engagement →'}</button>
    </div>
  </section>`;
}

// --- bindings --------------------------------------------------------------

function pbBind(root) {
  const box = $('#pbBox', root);
  const ask = () => {
    const message = (box?.value || '').trim();
    if (!message) return;
    box.value = '';
    pbAsk(message);
  };
  $('#pbAskBtn', root)?.addEventListener('click', ask);
  box?.addEventListener('keydown', (e) => {
    if (e.key === 'Enter' && (e.metaKey || e.ctrlKey)) { e.preventDefault(); ask(); }
  });
  $('#pbUndoBtn', root)?.addEventListener('click', pbUndo);
  $('#pbPreviewBtn', root)?.addEventListener('click', pbPreviewNow);
  $('#pbRunBtn', root)?.addEventListener('click', pbRun);
  $('#pbDeleteBtn', root)?.addEventListener('click', () => pbDelete(pb.id));
  $('#pbAck', root)?.addEventListener('change', (e) => {
    pb.ack = e.target.checked;
    // Re-render only the run card's disabled state; a full re-render here would
    // steal focus from the checkbox the operator just ticked.
    const btn = $('#pbRunBtn', root);
    if (btn) btn.disabled = pbRunBlockers().length > 0 || pb.busy;
  });

  // Operator fields commit on change (blur or Enter), not per keystroke: each
  // save pushes a version, and a version per character would bury the real ones.
  const commit = async () => {
    const models = ($('#pbModels', root)?.value || '').split(/[,;\s]+/).filter(Boolean);
    await pbEdit((d) => {
      d.target = ($('#pbTarget', root)?.value || '').trim();
      d.mode = $('#pbMode', root)?.value || 'run';
      d.objective = ($('#pbObjective', root)?.value || '').trim();
      d.models = models;
      d.scope = {
        in_scope: ($('#pbInScope', root)?.value || '').split(/[,;\s]+/).filter(Boolean),
        out_of_scope: ($('#pbOutScope', root)?.value || '').trim(),
      };
    });
  };
  ['#pbTarget', '#pbInScope', '#pbOutScope', '#pbObjective', '#pbModels', '#pbMode'].forEach((sel) => {
    $(sel, root)?.addEventListener('change', commit);
  });

  // Phase edits.
  $$('.pb-phase-label', root).forEach((el) => el.addEventListener('change', () => {
    const id = el.dataset.phase;
    pbEdit((d) => { const ph = d.phases.find((x) => x.id === id); if (ph) ph.label = el.value.trim(); });
  }));
  $$('.pb-phase-cat', root).forEach((el) => el.addEventListener('change', () => {
    const id = el.dataset.phase;
    pbEdit((d) => { const ph = d.phases.find((x) => x.id === id); if (ph) ph.goal_category = el.value; });
  }));
  $$('[data-surface]', root).forEach((el) => el.addEventListener('change', () => {
    const { phase, surface } = el.dataset;
    pbEdit((d) => {
      const ph = d.phases.find((x) => x.id === phase);
      if (!ph) return;
      const set = new Set(ph.recipe_scopes || []);
      if (el.checked) set.add(surface); else set.delete(surface);
      ph.recipe_scopes = [...set];
    });
  }));
  $$('[data-after]', root).forEach((el) => el.addEventListener('change', () => {
    const { phase } = el.dataset;
    const dep = el.dataset.after;
    pbEdit((d) => {
      const ph = d.phases.find((x) => x.id === phase);
      if (!ph) return;
      const set = new Set(ph.after || []);
      if (el.checked) set.add(dep); else set.delete(dep);
      ph.after = [...set];
    });
  }));
  $$('[data-gate]', root).forEach((el) => el.addEventListener('change', () => {
    const id = el.dataset.gate;
    pbEdit((d) => {
      const set = new Set(d.checkpoints || []);
      if (el.checked) set.add(id); else set.delete(id);
      d.checkpoints = [...set];
    });
  }));
  $$('[data-move]', root).forEach((el) => el.addEventListener('click', () => {
    const id = el.dataset.phase;
    const dir = el.dataset.move === 'up' ? -1 : 1;
    pbEdit((d) => {
      const i = d.phases.findIndex((x) => x.id === id);
      const j = i + dir;
      if (i < 0 || j < 0 || j >= d.phases.length) return;
      [d.phases[i], d.phases[j]] = [d.phases[j], d.phases[i]];
    });
  }));
  $$('[data-drop]', root).forEach((el) => el.addEventListener('click', () => {
    const id = el.dataset.drop;
    pbEdit((d) => {
      d.phases = d.phases.filter((x) => x.id !== id);
      // Leave nothing dangling: a dependency on a phase that no longer exists,
      // or a gate on one, would be dropped by validation with a note — doing it
      // here means the operator sees the result rather than a surprise note.
      for (const ph of d.phases) ph.after = (ph.after || []).filter((x) => x !== id);
      d.checkpoints = (d.checkpoints || []).filter((x) => x !== id);
    });
  }));
  $('#pbAddPhase', root)?.addEventListener('click', () => {
    pbEdit((d) => {
      const n = (d.phases || []).length + 1;
      d.phases = [...(d.phases || []), { id: `phase-${n}`, label: `Phase ${n}`, goal_category: 'recon', recipe_scopes: ['web'], after: [] }];
    });
  });
}

$('#pbNew')?.addEventListener('click', () => {
  pb.id = null;
  pb.doc = null;
  pb.notes = [];
  pb.reply = '';
  pb.versions = 0;
  pb.preview = null;
  pb.previewError = '';
  pb.ack = false;
  renderPlaybooks();
  $('#pbBox')?.focus();
});
