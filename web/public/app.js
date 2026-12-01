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
async function api(path, opts) {
  const res = await fetch(path, opts);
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

const ALL_VIEWS = ['homeView','dashView','wizardView','liveView','detailView','pentestsView','prreviewsView','issuesView','reposView','projectsView','domainsView','networksView','vaultView','guardrailsView','integrationsView','settingsView','c2View','phishView','toolboxView'];

function switchView(viewName) {
  state.activeView = viewName;
  ALL_VIEWS.forEach(id => { const el = $(`#${id}`); if (el) el.hidden = true; });
  const target = $(`#${viewName}View`);
  if (target) target.hidden = false;
  $$('.sb-nav-item').forEach(btn => {
    const views = (btn.dataset.views || btn.dataset.view || '').split(' ');
    btn.classList.toggle('active', views.includes(viewName));
  });
  if (['toolbox', 'c2', 'phish'].includes(viewName)) { const adv = $('#sbAdv'); if (adv) adv.open = true; }
  if (typeof closeMenus === 'function') closeMenus();
  const runHist = $('#sbRunHistory');
  if (runHist) runHist.style.display = ['live','detail','pentests','home'].includes(viewName) ? '' : 'none';
  if (viewName === 'wizard') loadProjectOptions();
  if (viewName === 'pentests') loadPentests();
  if (viewName === 'issues') loadIssues();
  if (viewName === 'repos') loadRepos();
  if (viewName === 'projects') loadProjects();
  if (viewName === 'domains') loadDomains();
  if (viewName === 'networks') loadNetworks();
  if (viewName === 'integrations') loadIntegrations();
  if (viewName === 'settings') loadSettings();
  if (viewName === 'prreviews') loadPrReviews();
  if (viewName === 'vault') loadVault();
  if (viewName === 'guardrails') loadGuardrails();
  if (viewName === 'c2') loadC2();
  if (viewName === 'phish') loadPhish();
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
    const res = await fetch(`/api/upload?name=${encodeURIComponent(file.name)}`, { method: 'POST', body: file });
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
    if (cfg.defaultModel) {
      const parts = cfg.defaultModel.split(':');
      if (parts.length >= 2) {
        sel.value = parts[0];
        onProviderChange();
        $('#fieldModelSelect').value = parts.slice(1).join(':');
        return;
      }
    }
  } catch {}
  onProviderChange();
}
function onProviderChange() {
  const p = state.providers.find((x) => x.key === $('#fieldProvider').value) || state.providers[0];
  const modelSel = $('#fieldModelSelect');
  modelSel.innerHTML = (p?.models || []).map((m) => `<option value="${esc(m)}">${esc(m)}</option>`).join('');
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

function collectModels() {
  const provider = $('#fieldProvider').value;
  const model = $('#fieldModelSelect').value;
  const models = [];
  if (provider && model) {
    const suffix = state.authMode === 'subscription' ? ':sub' : '';
    models.push(`${provider}:${model}${suffix}`);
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
  const model = $('#fieldModelSelect').value;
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
    { k: 'Hard scope', v: (() => { const sc = collectScope(); return sc ? `${sc.hard.length} rule(s), ${sc.exclude.length} excluded, ${sc.rateLimit || '∞'}rpm${sc.allowDestructive ? ', destructive ON' : ''}` : 'target + authorized hosts only'; })() },
    { k: 'Intercept', v: $('#fieldIntercept').value === 'off' ? 'direct' : $('#fieldIntercept').value },
    { k: 'Sandbox', v: $('#fieldSandbox').value ? 'Kali container' : 'host' },
    { k: 'PoC re-validation', v: $('#fieldRevalidatePoc').checked ? 'on' : 'off' },
    { k: 'C2 / post-exploitation', v: $('#fieldC2')?.checked ? `on${$('#fieldC2Persistence')?.checked ? ' · persistence' : ''}${$('#fieldC2Lateral')?.checked ? ' · lateral' : ''}` : 'off' },
    { k: 'TypeSafe', v: $('#fieldTypesafe') ? $('#fieldTypesafe').value : 'auto' },
    { k: 'Compliance', v: (['fieldCompPci', 'fieldCompHipaa', 'fieldCompSoc2', 'fieldCompGdpr'].map((id) => $(`#${id}`).checked && $(`#${id}`).value).filter(Boolean).join(', ')) || 'none' },
    { k: 'Autonomy', v: $('#fieldAutonomy')?.value || 'standard' },
    { k: 'MCP Profile', v: $('#fieldMcpProfile')?.value || 'auto' },
    { k: 'Reactive engine', v: $('#fieldReactive')?.checked ? 'on' : 'off' },
    { k: 'Target auth', v: state.auth.header ? 'header set' : (state.auth.roles.length ? `${state.auth.roles.length} role(s)` : 'none') },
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
  const model = $('#fieldModelSelect').value;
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
    sandbox: $('#fieldSandbox').value || undefined,
    revalidatePoc: $('#fieldRevalidatePoc').checked,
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
    const { id } = await api('/api/exploit', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) });
    attachLiveJob(id, body.target || body.repo, name, body.agents);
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
  const phaseEl = $('#livePhase');
  if (phaseEl) phaseEl.textContent = snap.phase;
  // The live view may have been torn down (errored stream, navigated away)
  // between the event being queued and this handler running.
  if (!state.currentJob) return;
  state.currentJob.runId = snap.runId;
  state.currentJob.phase = snap.phase || state.currentJob.phase;
  state.currentJob.done = !!snap.done;
  state.currentJob.interactive = !!snap.interactive;
  show($('#sendPromptRow'), snap.interactive && !snap.done);
  show($('#sendPromptHelp'), snap.interactive && !snap.done);
  if (snap.pinnedAgents?.length && !state.currentJob.pinnedAgents.length) {
    state.currentJob.pinnedAgents = snap.pinnedAgents;
    updatePinnedLine();
  }
  if (state.currentJob) state.currentJob.phase = snap.phase;
  const done = snap.agentsDone ?? 0;
  const total = snap.agents;
  $('#progressLabel').textContent = total != null && total > 0 ? `${done} / ${total} agents` : `${done} agents done`;
  $('#progressBar').classList.toggle('indeterminate', !total);
  if (total > 0) $('#progressFill').style.width = `${Math.min(100, (done / total) * 100)}%`;
  if (snap.reportUrl && snap.runId) {
    $('#btnOpenReport').href = `/api/runs/${snap.runId}/asset/report.html`;
    show($('#btnOpenReport'), true);
  }
  const paused = (snap.phase || '').startsWith('paused');
  $('#btnPauseRun').textContent = paused ? '▶ Continue' : '⏸ Pause';
  $('#btnPauseRun').classList.toggle('btn-warn', paused);
  $('#btnPauseRun').disabled = !!snap.done || !snap.interactive;
  $('#btnReportNow').disabled = !snap.interactive;
  $('#btnDownloadLog').href = `/api/exploit/${snap.id}/log`;
  if (snap.done) $('#phaseDot').classList.add('static');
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
  const metaCells = [
    { label: 'CVSS', value: cvssHtml, raw: true },
    { label: 'CWE', value: f.cwe },
    { label: 'Endpoint', value: endpointHtml, raw: true },
    { label: 'Confidence', value: (f.confidence === null || f.confidence === undefined || f.confidence === '') ? '' : fmtConf(f.confidence) },
    { label: 'Stage', value: f.stage },
    { label: 'Review status', value: f.review_status },
    { label: 'Agent', value: f.agent },
    { label: 'Votes', value: f.votes },
  ];
  $('#fmMeta').innerHTML = metaCells.map(c =>
    `<div class="fm-meta-cell"><div class="fm-meta-label">${esc(c.label)}</div>${c.raw ? c.value : `<span class="fm-meta-value">${esc(c.value || '—')}</span>`}</div>`).join('');

  const actionsEl = $('#fmActions');
  if (actionsEl) {
    actionsEl.innerHTML = `
      <button class="fm-action-btn" data-action="copy-md" title="Copy finding as Markdown">📋 Copy as Markdown</button>
      <button class="fm-action-btn" data-action="retest" title="Re-test this finding">⟳ Retest</button>
    `;
    actionsEl.querySelector('[data-action="copy-md"]')?.addEventListener('click', () => {
      const md = `## ${f.severity} — ${f.title}\n\n**CVSS:** ${cvssScore || '—'} ${cvssVector} | **CWE:** ${f.cwe || '—'}\n**Endpoint:** ${method} ${endpoint}\n\n${f.impact || f.evidence || ''}\n\n### Remediation\n${f.remediation || '—'}`;
      navigator.clipboard.writeText(md).then(() => toast('Finding copied as Markdown')).catch(() => toast('Clipboard unavailable — copy manually', 'error'));
    });
    // /api/runs/:id/poc/:fid does not exist. Per-finding re-validation is the
    // retest route, which the static retest button already wires. Delegate to
    // it instead of shipping a dead button.
    actionsEl.querySelector('[data-action="retest"]')?.addEventListener('click', () => {
      $('#btnFindingRetest')?.click();
    });
  }

  // The report footer ("Identified and validated by NeuroSploit...") gets
  // baked into impact/business_impact by the reporter — strip it from every
  // field so it doesn't repeat per-section, and surface it once at the
  // bottom of the modal instead.
  const ATTRIBUTION_RE = /Identified and validated by NeuroSploit[\s\S]*?Red Team Leaders\.?/i;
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
  $('#fmSection-evidence').innerHTML =
    proseBlock('Where the problem is', locationLine(f)) +
    proseBlock('What it means', impactCombined || clean(f.evidence)) +
    proseBlock('How to fix it', clean(f.remediation));
  $('#fmSection-impact').innerHTML = pocBlock(f, pocs, runId);
  $('#fmSection-remediation').innerHTML = codeBlock('Technical evidence', technicalEvidence(f));
  $('#fmSection-chains').innerHTML =
    ((f.chains_from || []).length ? `<div class="field-help">Chains from: ${esc(f.chains_from.join(', '))}</div>` : '') +
    (attributed ? '<div class="field-help" style="margin-top:6px;">Identified and validated by NeuroSploit (multi-model adversarial validation) — full methodology in the generated report.</div>' : '');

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
  fetch(`/api/runs/${runId}/asset/pocs/${name}`).then((r) => r.text()).then((txt) => {
    pre.textContent = txt.slice(0, 8000);
  }).catch(() => { pre.textContent = 'failed to load'; });
}

function copyScript(btn, runId, name) {
  fetch(`/api/runs/${runId}/asset/pocs/${name}`).then((r) => r.text()).then((txt) => {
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
function curlCommand(f) {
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
  try { state.runs = await api('/api/runs'); } catch { state.runs = []; }
  renderSidebar();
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
    const live = jobs.find((j) => !j.done && (j.runId === run.id || j.id === run.id));
    if (live) return live.id;
    const any = jobs.find((j) => j.runId === run.id || j.id === run.id);
    return any ? any.id : null;
  } catch { return null; }
}

function openRun(run) {
  state.currentDetailId = run.id;
  if (run.state === 'running' && state.currentJob && run.id === state.currentJob.runId) {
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

function openAuthModal() {
  show($('#authModal'), true);
  renderRoleList();
  $('#credsPath').value = state.credsPath;
  $('#collectionPath').value = state.collectionPath;
  refreshKeyStatus();
}

['#btnOpenAuth2', '#btnOpenAuth3'].forEach((sel) => $(sel)?.addEventListener('click', openAuthModal));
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

  const ale = findings.reduce((acc, f) => {
    const [lo, ml, hi] = fairForFinding(f, params);
    return [acc[0] + lo, acc[1] + ml, acc[2] + hi];
  }, [0, 0, 0]);

  // Which findings actually drive the exposure — the reason to quantify at all
  // is to rank remediation, and the ranking is what gets acted on.
  const contributors = findings
    .map((f) => ({ f, ml: fairForFinding(f, params)[1] }))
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
            Loss Event Frequency × Loss Magnitude, summed over ${findings.length} finding(s).
            Frequency comes from each finding's exploitability and validation confidence;
            magnitude comes from the assumptions you set. A range, not a forecast.
            Findings are summed independently, so shared root causes count twice —
            read it as an upper bound on annual exposure, not a portfolio model.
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

async function boot() {
  applyTheme();
  switchView('home');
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
    <div class="panel-toolbar"><div class="chip-row" data-x="chain-filters"></div><div class="topbar-spacer"></div>
      <span class="muted">Chain severity rises above the findings only when every step is evidenced.</span></div>
    <div data-x="moves"></div><div class="chain-list" data-x="chains"></div>
    <div class="empty-state" data-x="chains-empty" hidden>No multi-step path to an impact yet. Findings keep their local severity.</div>
  </div>
  <div class="run-tab-panel" data-tabpanel="todo" hidden>
    <p class="panel-help">Each open chain, step by step in dependency order. <b>ready</b> steps are what the chaining rounds dispatch next; <b>blocked</b> steps wait for the fact an earlier step yields; steps turn <b>done</b> when the graph holds evidence for them.</p>
    <div data-x="todo"></div><div class="empty-state" data-x="todo-empty" hidden>Nothing pending — every chain is confirmed, or there is no multi-step path yet.</div>
  </div>
  <div class="run-tab-panel" data-tabpanel="graph" hidden>
    <div class="graph-split">
      <div class="graph-finding-list" data-x="gflist">
        <div class="gfl-header">Attack Paths</div>
        <button class="gfl-item active" data-gf="overview">Overview</button>
      </div>
      <div class="graph-main">
        <div class="panel-toolbar"><div class="chip-row" data-x="legend"></div><div class="topbar-spacer"></div>
          <label class="toggle"><input type="checkbox" data-x="full" /> full graph</label>
          <label class="toggle"><input type="checkbox" data-x="killchain" /> kill chain</label></div>
        <div class="gm-finding-desc" data-x="fdesc" hidden></div>
        <div class="gm-wrap" data-x="wrap"><div class="gm-stage" data-x="stage"></div>
          <div class="gm-zoom"><button class="btn btn-sm" data-z="in">+</button><button class="btn btn-sm" data-z="out">−</button><button class="btn btn-sm" data-z="fit">⤢</button></div></div>
        <div class="gm-detail" data-x="node" hidden></div>
        <div class="empty-state" data-x="graph-empty" hidden>No attack graph yet — it is written at every graph checkpoint of a run, or press ↻ Graph on a finished run.</div>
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
  x.q('chain-filters').innerHTML = ['all', 'confirmed', 'needs_validation', 'hypothesis']
    .map((k) => `<button class="chip${x.chainFilter === k ? ' chip-active' : ''}" data-cf="${k}">${esc(k === 'all' ? 'all' : STATUS_LABEL[k])} <span>${counts[k] || 0}</span></button>`).join('');
  $$('[data-cf]', x.q('chain-filters')).forEach((b) => b.addEventListener('click', () => { x.chainFilter = b.dataset.cf; renderChains(x, g); }));
  const moveCard = (m) => {
    const s = String(m || '');
    const typeMatch = s.match(/^(VALIDATE|EXPLOIT|ESCALATE|PIVOT|ENUMERATE|LATERAL|RECON|CONFIRM|TEST)\b/i);
    const moveType = typeMatch ? typeMatch[1].toUpperCase() : 'ACTION';
    const desc = typeMatch ? s.slice(typeMatch[0].length).replace(/^[\s:—-]+/, '') : s;
    return `<div class="move-card"><div class="move-type mt-${moveType.toLowerCase()}">${esc(moveType)}</div><div class="move-desc">${chainText(desc)}</div></div>`;
  };
  x.q('moves').innerHTML = moves.length ? `<div class="moves"><div class="moves-h">Next moves · ${moves.length}</div>
    <div class="moves-grid">${moves.slice(0, 3).map(moveCard).join('')}</div>
    ${moves.length > 3 ? `<details><summary>show all ${moves.length}</summary><div class="moves-grid">${moves.slice(3).map(moveCard).join('')}</div></details>` : ''}</div>` : '';
  const list = all.filter((c) => x.chainFilter === 'all' || c.status === x.chainFilter);
  show(x.q('chains-empty'), all.length === 0);
  x.q('chains').innerHTML = list.map((c, i) => `
    <details class="chain-card st-${esc(c.status)}"${i < 3 ? ' open' : ''}>
      <summary>
        <span class="chain-status st-${esc(c.status)}">${esc(STATUS_LABEL[c.status] || c.status)}</span>
        <span class="sev ${sevClass(c.chain_severity)}">${esc(c.chain_severity)}</span>
        ${c.potential_severity ? `<span class="chain-pot" title="Severity once every step is validated">→ ${esc(c.potential_severity)} once validated</span>` : ''}
        <span class="chain-title">${esc(c.title)}</span>
        <span class="chain-meta">conf ${Number(c.confidence || 0).toFixed(2)} · blast ${esc(c.blast_radius)} · ${esc(c.exploitability)}</span>
      </summary>
      <div class="chain-body">
        <div class="chain-impact"><b>Impact:</b> ${chainText(c.impact)}</div>
        <ol class="chain-steps">${(c.step_text || []).map((s, j) => {
          const step = c.steps?.[j] || {};
          const conf = Number(step.confidence || 0);
          const confBar = conf > 0 ? `<span class="chain-conf-bar"><span class="chain-conf-fill" style="width:${Math.round(conf * 100)}%"></span></span>` : '';
          return `<li class="step st-${esc(step.status || '')}">${chainText(s)}${confBar}</li>`;
        }).join('')}</ol>
        ${block('Findings involved', (c.findings || []).map((f) => `${chainText(f.title)} <span class="sev ${sevClass(f.severity)}">${esc(f.severity)}</span> <span class="chain-note">${esc(f.status)}</span>`), null, true)}
        ${block('Evidence references', (c.evidence || []).map(chainText), 'none recorded — this chain is unproven', true)}
        ${block('Required assumptions', (c.assumptions || []).map(chainText), 'none — every step is evidenced', true)}
        ${block('Recommended validation', (c.validation || []).map(chainText), 'none needed — confirmed end to end', true)}
        ${block('Recommended remediation', (c.remediation || []).map(chainText), null, true)}
      </div>
    </details>`).join('');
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
  x.q('todo').innerHTML = [...groups.entries()].map(([chain, steps]) => {
    const head = steps[0];
    const done = steps.filter((s) => s.state === 'done').length;
    return `<section class="todo-chain">
      <header><span class="todo-title">${esc(chain)}</span>
        <span class="sev ${sevClass(head.chain_severity)}">${esc(head.chain_severity)}</span>
        ${head.potential ? `<span class="chain-pot">→ ${esc(head.potential)} once validated</span>` : ''}
        <span class="todo-progress"><span style="width:${Math.round((done / steps.length) * 100)}%"></span></span>
        <span class="muted">${done}/${steps.length}</span></header>
      <ol class="todo-steps">${steps.map((s) => `
        <li class="todo-step ts-${esc(s.state)}">
          <span class="ts-badge">${s.state === 'done' ? '✓ done' : s.state === 'ready' ? '▶ ready' : `⏸ after step ${esc(s.blocked_by)}`}</span>
          <div><div class="ts-step">${esc(s.step)}</div>${s.state !== 'done' ? `<div class="ts-action">${esc(s.action)}</div>` : ''}</div>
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
  const legendItems = [['internet', 'Internet'], ['asset', 'Host / Target'], ['surface', 'Service / Endpoint'], ['weak', 'Finding'], ['step', 'Attack Step'], ['cred', 'Credential / Role'], ['impact', 'Impact']];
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
  x.q('legend').innerHTML = legendItems
    .map(([k, l]) => `<button class="gm-leg gk-${k}${kf.has(k) ? '' : ' gm-leg-active'}" data-kind="${k}"><span class="gm-leg-dot"></span>${esc(l)}</button>`).join('') +
    '<span class="gm-leg-sep"></span><span class="gm-edge-leg es-confirmed">confirmed</span><span class="gm-edge-leg es-needs_validation">needs validation</span><span class="gm-edge-leg es-hypothesis">hypothesis</span>' +
    '<span class="gm-leg-sep"></span>' +
    `<label class="gm-filter-wrap"><span class="gm-filter-label">Severity</span><select class="gm-filter" data-filter="severity"><option value="">All</option>${[...allSevs].sort((a,b)=>sevRank(a)-sevRank(b)).map(s=>`<option value="${esc(s)}"${x.view.filterSev===s?' selected':''}>${esc(s)}</option>`).join('')}</select></label>` +
    `<label class="gm-filter-wrap"><span class="gm-filter-label">Status</span><select class="gm-filter" data-filter="status"><option value="">All</option>${[...allStatuses].sort().map(s=>`<option value="${esc(s)}"${x.view.filterStatus===s?' selected':''}>${esc(s)}</option>`).join('')}</select></label>` +
    `<label class="gm-filter-wrap"><span class="gm-filter-label">Subnet</span><select class="gm-filter" data-filter="subnet"><option value="">All</option>${[...allSubnets].sort().map(s=>`<option value="${esc(s)}"${x.view.filterSubnet===s?' selected':''}>${esc(s)}</option>`).join('')}</select></label>` +
    `<div class="gm-killchain">${KILL_CHAIN_STAGES.map(s => `<div class="kc-stage ${stageCoverage[s] ? 'kc-covered' : ''}" title="${esc(s)}: ${stageCoverage[s] || 0} findings"><div class="kc-bar"></div><div class="kc-label">${esc(s)}</div></div>`).join('')}</div>`;
  $$('[data-kind]', x.q('legend')).forEach(btn => btn.addEventListener('click', () => {
    const k = btn.dataset.kind;
    if (kf.has(k)) kf.delete(k); else kf.add(k);
    x.drawnSig = null;
    renderGraphMemory(x);
  }));
  $$('.gm-filter', x.q('legend')).forEach(sel => sel.addEventListener('change', () => {
    const f = sel.dataset.filter;
    if (f === 'severity') x.view.filterSev = sel.value || null;
    if (f === 'status') x.view.filterStatus = sel.value || null;
    if (f === 'subnet') x.view.filterSubnet = sel.value || null;
    x.drawnSig = null;
    renderGraphMemory(x);
  }));
  if (!has) { stage.innerHTML = ''; return; }
  const filterFid = x.view.filterFinding || null;

  const full = x.q('full').checked;
  const id = (n) => `${n.label}|${n.key}`;
  const eid = (e) => `${e.label}|${e.key}`;
  let nodes = data.nodes.filter((n) => full || !GM_HIDDEN.has(n.label));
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
      nodes = data.nodes.filter((n) => onPath.has(id(n)));
      keep = new Set(nodes.map(id));
      edges = trav.filter((e) => keep.has(eid(e.from)) && keep.has(eid(e.to))).concat(virtual);
    }
  }

  // Per-finding filter: show only the selected finding's attack path
  const descBox = x.q('fdesc');
  if (filterFid) {
    const fNode = data.nodes.find(n => n.label === 'Finding' && n.key === filterFid);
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
        if (fromIn && !toIn) { reachable.add(to); changed = true; }
        if (toIn && !fromIn) { reachable.add(from); changed = true; }
      }
    }
    nodes = nodes.filter(n => reachable.has(id(n)));
    keep = new Set(nodes.map(id));
    edges = edges.filter(e => keep.has(eid(e.from)) && keep.has(eid(e.to)));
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

  // Circular node layout — left-to-right columns by entity kind
  const NW = 180, NH = 110, GX = 90, GY = 42, PER = 7;
  const cols = new Map();
  for (const n of nodes) {
    const c = GM_COL[n.label] ?? 3;
    if (!cols.has(c)) cols.set(c, []);
    cols.get(c).push(n);
  }
  // Barycenter ordering: place connected nodes at the same height across
  // columns so edges read as clean left-to-right chains instead of a crossing
  // grid. Seeded by stage/severity/name, then relaxed toward neighbours.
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
  for (let sweep = 0; sweep < 5; sweep++) {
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
  let maxH = 0;
  let col = 0;
  for (const c of sortedCols) {
    const list = order.get(c);
    const sub = Math.ceil(list.length / PER);
    list.forEach((n, i) => pos.set(id(n), { x: (col + Math.floor(i / PER)) * (NW + GX), y: (i % PER) * (NH + GY) }));
    maxH = Math.max(maxH, Math.min(list.length, PER) * (NH + GY));
    col += sub;
  }
  const width = col * (NW + GX);
  const CX = NW / 2, CY = 32;
  const path = (a, b) => {
    const x1 = a.x + CX + 32, y1 = a.y + CY, x2 = b.x + CX - 32, y2 = b.y + CY;
    const mx = (x1 + x2) / 2;
    return `M${x1},${y1} C${mx},${y1} ${mx},${y2} ${x2},${y2}`;
  };
  const arrow = (st) => ({ confirmed: 'gm-ar-confirmed', needs_validation: 'gm-ar-needs', hypothesis: 'gm-ar-hyp', needs_review: 'gm-ar-review' }[st] || 'gm-ar-needs');
  const defs = `<defs>
    <marker id="gm-ar-confirmed" viewBox="0 0 8 8" refX="6.5" refY="4" markerWidth="7" markerHeight="7" orient="auto-start-reverse"><path d="M0,0 L8,4 L0,8 z" fill="#22c55e"/></marker>
    <marker id="gm-ar-needs" viewBox="0 0 8 8" refX="6.5" refY="4" markerWidth="7" markerHeight="7" orient="auto-start-reverse"><path d="M0,0 L8,4 L0,8 z" fill="#f59e0b"/></marker>
    <marker id="gm-ar-hyp" viewBox="0 0 8 8" refX="6.5" refY="4" markerWidth="7" markerHeight="7" orient="auto-start-reverse"><path d="M0,0 L8,4 L0,8 z" fill="#94a3b8"/></marker>
    <marker id="gm-ar-review" viewBox="0 0 8 8" refX="6.5" refY="4" markerWidth="7" markerHeight="7" orient="auto-start-reverse"><path d="M0,0 L8,4 L0,8 z" fill="#38bdf8"/></marker>
  </defs>`;
  const svg = edges.map((e) => {
    const a = pos.get(eid(e.from)), b = pos.get(eid(e.to));
    if (!a || !b) return '';
    const st = e.status || 'needs_validation';
    const onKC = killChainEdgeSet.has(e);
    return `<path class="gm-e es-${esc(st)}${GM_TRAVERSAL.has(e.type) ? ' gm-trav' : ''}${onKC ? ' gm-e-onpath' : ''}" data-from="${esc(eid(e.from))}" data-to="${esc(eid(e.to))}" marker-end="url(#${arrow(st)})" d="${path(a, b)}"><title>${esc(e.type)} · ${esc(st)} · conf ${Number(e.confidence || 0).toFixed(2)}</title></path>`;
  }).join('');
  const cards = nodes.map((n) => {
    const p = pos.get(id(n));
    const props = n.props || {};
    const kind = GM_KIND[n.label] || 'meta';
    const sev = props.local_severity;
    const sevBadge = sev ? `<span class="gm-sev-badge sev ${sevClass(sev)}">${esc(sev.charAt(0).toUpperCase())}</span>` : '';
    const countBadge = props.endpoint_count ? `<span class="gm-badge" style="background:var(--sev-high-fg);color:#fff">${props.endpoint_count}</span>` : '';
    const sub = gmSub(n);
    const onKC = killChainSet.has(id(n));
    return `<div class="gm-node gk-${kind}${onKC ? ' gm-onpath' : ''}" style="left:${p.x}px;top:${p.y}px;width:${NW}px" data-id="${esc(id(n))}">
      <div class="gm-circle">${gmIcon(n.label)}${sevBadge}${countBadge}</div>
      <div class="gm-node-label" title="${esc(gmName(n))}">${esc(gmName(n))}</div>
      ${sub ? `<div class="gm-node-info" title="${esc(sub)}">${esc(sub)}</div>` : ''}
      <div class="gm-node-sub">${esc(n.label)}${props.stage ? ` · ${esc(props.stage)}` : ''}</div></div>`;
  }).join('');
  stage.innerHTML = `<svg class="gm-svg" width="${width + 80}" height="${maxH + 40}">${defs}${svg}</svg>${cards}`;
  stage.style.width = `${width + 80}px`;
  stage.style.height = `${maxH + 40}px`;
  gmApply(x);

  const byId = new Map(nodes.map((n) => [id(n), n]));
  $$('.gm-node', stage).forEach((el) => el.addEventListener('click', (ev) => {
    ev.stopPropagation();
    const nid = el.dataset.id;
    x.view.sel = x.view.sel === nid ? null : nid;
    $$('.gm-node', stage).forEach((o) => o.classList.toggle('sel', o.dataset.id === x.view.sel));
    $$('.gm-e', stage).forEach((p) => p.classList.toggle('hl', !!x.view.sel && (p.dataset.from === x.view.sel || p.dataset.to === x.view.sel)));
    stage.classList.toggle('focusing', !!x.view.sel);
    const n = byId.get(nid);
    const box = x.q('node');
    if (!x.view.sel || !n) { show(box, false); return; }
    const rel = (dir) => edges.filter((e) => eid(dir === 'out' ? e.from : e.to) === nid)
      .map((e) => { const o = dir === 'out' ? e.to : e.from; const on = byId.get(eid(o)); return `${dir === 'out' ? '→' : '←'} ${e.type} ${o.label} “${on ? gmName(on) : o.key}” (${e.status})`; });
    const finding = n.label === 'Finding' ? gmFinding(x, n.props?.finding_id) : null;
    box.innerHTML = `<header><b>${esc(n.label)}</b> ${esc(gmName(n))}${finding ? '<button class="btn btn-sm" data-open>Open finding</button>' : ''}<button class="btn btn-sm" data-close>×</button></header>
      <table class="kv">${Object.entries(n.props || {}).map(([k, v]) => `<tr><th>${esc(k)}</th><td>${esc(Array.isArray(v) ? v.join(', ') : v)}</td></tr>`).join('')}</table>
      ${block('Relationships', rel('out').concat(rel('in')), 'none')}`;
    show(box, true);
    $('[data-close]', box).addEventListener('click', () => show(box, false));
    $('[data-open]', box)?.addEventListener('click', () => openFindingModal(finding.f, finding.pocs, finding.runId));
  }));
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
  if (st) st.style.transform = `translate(${x.view.tx}px,${x.view.ty}px) scale(${x.view.k})`;
}

function bindGraphInteractions(x) {
  const wrap = x.q('wrap');
  let drag = null;
  wrap.addEventListener('wheel', (e) => {
    e.preventDefault();
    const r = wrap.getBoundingClientRect();
    const mx = e.clientX - r.left, my = e.clientY - r.top;
    const k2 = Math.min(2.5, Math.max(0.2, x.view.k * (e.deltaY < 0 ? 1.12 : 1 / 1.12)));
    x.view.tx = mx - ((mx - x.view.tx) * k2) / x.view.k;
    x.view.ty = my - ((my - x.view.ty) * k2) / x.view.k;
    x.view.k = k2;
    gmApply(x);
  }, { passive: false });
  wrap.addEventListener('pointerdown', (e) => { if (e.target.closest('.gm-node, .gm-zoom')) return; drag = { x: e.clientX - x.view.tx, y: e.clientY - x.view.ty }; wrap.classList.add('dragging'); });
  window.addEventListener('pointermove', (e) => { if (!drag) return; x.view.tx = e.clientX - drag.x; x.view.ty = e.clientY - drag.y; gmApply(x); });
  window.addEventListener('pointerup', () => { drag = null; wrap.classList.remove('dragging'); });
  $$('.gm-zoom [data-z]', wrap).forEach((b) => b.addEventListener('click', () => {
    const z = b.dataset.z;
    if (z === 'fit') {
      const st = x.q('stage');
      const sw = parseFloat(st.style.width) || 1, sh = parseFloat(st.style.height) || 1;
      x.view.k = Math.min(1.2, Math.max(0.2, Math.min(wrap.clientWidth / sw, wrap.clientHeight / sh) * 0.95));
      x.view.tx = 10; x.view.ty = 10;
    } else x.view.k = Math.min(2.5, Math.max(0.2, x.view.k * (z === 'in' ? 1.2 : 1 / 1.2)));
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
    if (!runs.length) { body.innerHTML = '<div class="empty-state">No pentests yet. Click <strong>+ New Pentest</strong> to start.</div>'; return; }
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
        return `<tr class="pentest-row" data-id="${esc(r.id)}">
          <td class="mono">${esc(r.id)}</td>
          <td>${esc(r.target || r.name || '')}</td>
          <td>${esc(proj)}</td>
          <td>${esc(mode)}</td>
          <td>${r.findings ?? 0}</td>
          <td>${esc(r.state || 'done')}</td>
          <td>${when}</td>
        </tr>`;
      }).join('');
      body.innerHTML = rows
        ? `<table class="data-table"><thead><tr><th>ID</th><th>Target</th><th>Project</th><th>Mode</th><th>Findings</th><th>Status</th><th>When</th></tr></thead><tbody>${rows}</tbody></table>`
        : `<div class="empty-state">No pentests matching "${esc(q)}".</div>`;
      $$('.pentest-row', body).forEach(row => {
        row.style.cursor = 'pointer';
        row.addEventListener('click', () => { const run = runs.find(r => r.id === row.dataset.id); if (run) openRun(run); });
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
    sel.innerHTML = '<option value="">No project — save as an ungrouped test</option>' +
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
    defaultModel: $('#settingModel')?.value || '',
    environment: $('#settingEnv')?.value || 'production',
    typesafe: $('#settingTypesafe')?.value || 'auto',
    transport: $('#settingTransport')?.value || '',
    oobDomain: $('#settingOob')?.value || '',
    intercept: $('#settingIntercept')?.value || '',
    autonomy: $('#settingAutonomy')?.value || 'standard',
    mcpProfile: $('#settingMcpProfile')?.value || '',
    reactive: $('#settingReactive')?.value || 'off',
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
function closeModal(id) { $(id).hidden = true; }

$('#btnAddRepo')?.addEventListener('click', () => {
  $('#repoUrl').value = '';
  $('#repoName').value = '';
  $('#repoBranch').value = 'main';
  $('#repoDesc').value = '';
  openModal('#repoModal');
});
$('#btnAddDomain')?.addEventListener('click', () => {
  $('#domainName').value = '';
  $('#domainDesc').value = '';
  if ($('#domainType')) $('#domainType').value = 'web';
  if ($('#domainScope')) $('#domainScope').value = 'in-scope';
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
$('[data-open-authz]')?.addEventListener('click', () => {
  openAuthModal();
  $('.modal-tab[data-mtab="authz"]')?.click();
});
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
    { id: 'keys', done: (keys || []).some((k) => k.set), t: 'Connect a model', d: 'Add an API key for Claude, OpenAI or another provider.', cta: 'Add key' },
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
  try { localStorage.removeItem(ONBOARD_KEY); } catch { /* storage off */ }
  switchView('home');
  renderOnboarding(true);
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
    { g: 'Actions', t: 'Model API keys', run: () => openProviderKeysModal() },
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
