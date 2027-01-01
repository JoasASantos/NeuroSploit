#!/usr/bin/env node
'use strict';
/**
 * NeuroSploit — web console backend.
 *
 * Zero-dependency Node HTTP server that:
 *  - serves the static SPA in ./public
 *  - reads agents_md/ to build the "lead board" (agent/category picker)
 *  - reads runs/ to build run history + structured findings
 *  - spawns the compiled `neurosploit` CLI binary for exploitation runs and
 *    streams its stdout (parsed into structured events) over SSE
 *  - spawns the interactive `neurosploit` REPL (no subcommand) as a child
 *    process and pipes stdin/stdout so the browser gets a REAL REPL
 *    connected to the CLI harness — not a reimplementation.
 */

const http = require('node:http');
const fs = require('node:fs');
const fsp = fs.promises;
const os = require('node:os');
const path = require('node:path');
const { spawn, execFileSync } = require('node:child_process');
const crypto = require('node:crypto');
const { Transform } = require('node:stream');
const { pipeline: streamPipeline } = require('node:stream/promises');
const { EventEmitter } = require('node:events');
const { StringDecoder } = require('node:string_decoder');

// ---------------------------------------------------------------------------
// PostgreSQL (required in production — degrades to file storage for local dev)
// ---------------------------------------------------------------------------
let pgPool = null;
try {
  const pgUser = process.env.NS_PG_USER || process.env.POSTGRES_USER;
  if (pgUser || process.env.DATABASE_URL) {
    const { Pool } = require('pg');
    if (process.env.DATABASE_URL) {
      pgPool = new Pool({ connectionString: process.env.DATABASE_URL, max: 10, idleTimeoutMillis: 30000, connectionTimeoutMillis: 5000 });
    } else {
      pgPool = new Pool({
        user: pgUser,
        password: process.env.NS_PG_PASSWORD || process.env.POSTGRES_PASSWORD,
        host: process.env.NS_PG_HOST || process.env.POSTGRES_HOST || 'localhost',
        port: parseInt(process.env.NS_PG_PORT || process.env.POSTGRES_PORT || '5432'),
        database: process.env.NS_PG_DBNAME || process.env.POSTGRES_DB || 'neurosploit',
        ssl: (process.env.NS_PG_SSLMODE || 'disable') === 'disable' ? false : { rejectUnauthorized: false },
        max: 10, idleTimeoutMillis: 30000, connectionTimeoutMillis: 5000,
      });
    }
    pgPool.on('error', (err) => console.error('pg pool error:', err.message));
    pgPool.query('SELECT 1').then(() => console.log('  pg     : connected')).catch((e) => {
      console.warn('  pg     : connection failed, falling back to file storage —', e.message);
      pgPool = null;
    });
  } else if (process.env.NODE_ENV === 'production') {
    console.error('FATAL: PostgreSQL is required in production. Set NS_PG_USER or DATABASE_URL.');
    process.exit(1);
  }
} catch { /* pg module not installed — file fallback for local dev */ }

async function pgQuery(sql, params = []) {
  if (!pgPool) return null;
  try { return await pgPool.query(sql, params); }
  catch (err) { console.error('pg query error:', err.message); return null; }
}

async function pgInitSchema() {
  if (!pgPool) return;
  const schemaPath = path.resolve(__dirname, '..', 'db', 'schema.sql');
  try {
    const sql = await fsp.readFile(schemaPath, 'utf8');
    await pgPool.query(sql);
    console.log('PostgreSQL schema initialized');
  } catch (err) {
    console.error('pg schema init:', err.message);
  }
}

async function pgSaveRun(runId, target, mode, config, userId) {
  if (!pgPool) return null;
  const res = await pgQuery(
    `INSERT INTO runs (run_id, target_url, mode, config, started_by)
     VALUES ($1, $2, $3, $4, $5)
     ON CONFLICT (run_id) DO UPDATE SET status = 'running', updated_at = now()
     RETURNING id`,
    [runId, target, mode || 'exploit', JSON.stringify(config || {}), userId || null]
  );
  return res?.rows?.[0]?.id || null;
}

async function pgCompleteRun(runId, status, agentsRan, tokensIn, tokensOut, durationMs) {
  await pgQuery(
    `UPDATE runs SET status = $2, agents_ran = $3, tokens_in = $4, tokens_out = $5,
     duration_ms = $6, finished_at = now() WHERE run_id = $1`,
    [runId, status, agentsRan || [], tokensIn || 0, tokensOut || 0, durationMs || 0]
  );
}

async function pgSaveFinding(dbRunId, finding) {
  if (!pgPool || !dbRunId) return;
  await pgQuery(
    `INSERT INTO findings (run_id, agent, title, severity, cwe, endpoint, payload,
     evidence, impact, remediation, confidence, validated, votes, evidence_data)
     VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14)`,
    [
      dbRunId, finding.agent || '', finding.title || '', finding.severity || 'Medium',
      finding.cwe || null, finding.endpoint || '', finding.payload || '',
      finding.evidence || '', finding.impact || '', finding.remediation || '',
      finding.confidence || 0.5, finding.validated || false,
      finding.votes || '', finding.evidence_data ? JSON.stringify(finding.evidence_data) : null,
    ]
  );
}

async function pgSaveCredential(dbRunId, type, username, value, source, agent) {
  if (!pgPool || !dbRunId) return;
  await pgQuery(
    `INSERT INTO credentials (run_id, type, username, value, source, agent)
     VALUES ($1, $2, $3, $4, $5, $6)`,
    [dbRunId, type, username, value, source, agent]
  );
}

async function pgGetRuns(limit = 50, offset = 0) {
  if (!pgPool) return null;
  const res = await pgQuery(
    `SELECT r.*, COUNT(f.id) as finding_count
     FROM runs r LEFT JOIN findings f ON f.run_id = r.id
     GROUP BY r.id ORDER BY r.started_at DESC LIMIT $1 OFFSET $2`, [limit, offset]
  );
  return res?.rows || null;
}

async function pgGetFindings(runId) {
  if (!pgPool) return null;
  const res = await pgQuery(
    `SELECT * FROM findings WHERE run_id = (SELECT id FROM runs WHERE run_id = $1)
     ORDER BY CASE severity WHEN 'Critical' THEN 0 WHEN 'High' THEN 1
     WHEN 'Medium' THEN 2 WHEN 'Low' THEN 3 ELSE 4 END, confidence DESC`,
    [runId]
  );
  return res?.rows || null;
}

async function pgLogActivity(userId, action, entity, entityId, detail, ip) {
  await pgQuery(
    `INSERT INTO activity_log (user_id, action, entity, entity_id, detail, ip)
     VALUES ($1, $2, $3, $4, $5, $6)`,
    [userId || null, action, entity || null, entityId || null,
     detail ? JSON.stringify(detail) : null, ip || null]
  );
}

async function pgGetStats() {
  if (!pgPool) return null;
  const r = await pgQuery(`SELECT
    (SELECT count(*) FROM runs) as total_runs,
    (SELECT count(*) FROM runs WHERE status='running') as active_runs,
    (SELECT count(*) FROM findings) as total_findings,
    (SELECT count(*) FROM findings WHERE severity='Critical') as critical_findings,
    (SELECT count(*) FROM findings WHERE severity='High') as high_findings,
    (SELECT count(*) FROM findings WHERE validated=true) as validated_findings`);
  return r?.rows?.[0] || null;
}

// ---------------------------------------------------------------------------
// Paths
// ---------------------------------------------------------------------------

const WEB_DIR = __dirname;
const ROOT = path.resolve(WEB_DIR, '..'); // repo root — holds agents_md/, runs/
const AGENTS_DIR = path.join(ROOT, 'agents_md');
const RUNS_DIR = path.join(ROOT, 'runs');

// ---------------------------------------------------------------------------
// Chat — conversations about the engagement, answered from its own records.
// ---------------------------------------------------------------------------

const CHAT_DIR = path.join(ROOT, '.neurosploit', 'chats');
const PLAYBOOK_DIR = path.join(ROOT, '.neurosploit', 'playbooks');

async function chatList() {
  try {
    const names = await fsp.readdir(CHAT_DIR);
    const out = [];
    for (const n of names) {
      if (!n.endsWith('.json')) continue;
      const c = await readJsonSafe(path.join(CHAT_DIR, n), null);
      if (!c) continue;
      out.push({
        id: c.id,
        title: c.title || 'New conversation',
        at: c.at || 0,
        turns: (c.messages || []).length,
        model: c.model || '',
      });
    }
    return out.sort((a, b) => b.at - a.at);
  } catch { return []; }
}

async function chatRead(id) {
  if (!/^[\w-]{1,64}$/.test(id)) return null;
  return readJsonSafe(path.join(CHAT_DIR, `${id}.json`), null);
}

async function chatWrite(c) {
  await fsp.mkdir(CHAT_DIR, { recursive: true });
  await fsp.writeFile(path.join(CHAT_DIR, `${c.id}.json`), JSON.stringify(c, null, 2));
}

/// Drive `neurosploit chat`, which streams JSON lines. Resolved separately
/// from runCli because that one buffers to completion, and the point here is
/// that the operator sees the answer as it lands.
const activeChats = new Map();
const chatStarts = new Map();

function stopActiveChat(act, message = 'Stopped by user') {
  if (!act || act.done || act.stopped) return false;
  act.stopped = true;
  act.stopMessage = message;
  const child = act._child;
  if (child) {
    try { child.kill('SIGTERM'); } catch { /* already gone */ }
    const hardKill = setTimeout(() => { try { child.kill('SIGKILL'); } catch { /* already gone */ } }, 2000);
    hardKill.unref?.();
    act._killTimer = hardKill;
  }
  const emit = act._emit || ((ev) => {
    act.events.push(ev);
    for (const fn of act.listeners) { try { fn(ev); } catch { /* disconnected */ } }
  });
  emit({ type: 'error', message });
  emit({ type: 'saved' });
  try { act._endSend?.(); } catch { /* already ended */ }
  return true;
}

async function waitChatFinished(act, ms = 3000) {
  if (!act || act.done || !act._finished) return;
  let timer;
  try {
    await Promise.race([
      act._finished,
      new Promise((resolve) => { timer = setTimeout(resolve, ms); timer.unref?.(); }),
    ]);
  } finally { clearTimeout(timer); }
}

function chatAsk(request, onEvent) {
  let child;
  const p = new Promise((resolve) => {
    if (!BIN) return resolve({ error: 'neurosploit binary not found' });
    child = spawn(BIN, ['chat'], { cwd: ROOT, env: { ...process.env, ...envOverrides() } });
    let buf = '';
    let stderr = '';
    child.stdout.on('data', (d) => {
      buf += d.toString('utf8');
      let i;
      while ((i = buf.indexOf('\n')) >= 0) {
        const line = buf.slice(0, i).trim();
        buf = buf.slice(i + 1);
        if (!line.startsWith('{')) continue;
        try { onEvent(JSON.parse(line)); } catch { /* not ours */ }
      }
    });
    child.stderr.on('data', (d) => { stderr += d.toString('utf8'); });
    child.on('close', (code) => resolve(code === 0 ? {} : { error: stripAnsi(stderr).trim() || `chat exited ${code}` }));
    child.on('error', (e) => resolve({ error: e.message }));
    child.stdin.write(JSON.stringify(request));
    child.stdin.end();
  });
  p._child = child;
  return p;
}


// Atomic state writes: land the bytes in a `.tmp-` sibling, fsync, rotate the
// previous version to `<p>.bak`, then rename into place — a crash mid-save can
// lose the in-flight write but never the file already on disk.
let atomicWriteSeq = 0;

function atomicWriteSync(p, data) {
  const tmp = `${p}.tmp-${process.pid}-${Date.now()}-${++atomicWriteSeq}`;
  try {
    const fd = fs.openSync(tmp, 'w');
    try {
      fs.writeFileSync(fd, data);
      fs.fsyncSync(fd);
    } finally {
      fs.closeSync(fd);
    }
    if (fs.existsSync(p)) fs.renameSync(p, `${p}.bak`);
    fs.renameSync(tmp, p);
  } catch (err) {
    try { fs.unlinkSync(tmp); } catch { /* already gone */ }
    throw err;
  }
}

// Read a JSON state file with two-deep recovery: a corrupt main falls back to
// the `.bak` kept by the last atomic write; unrecoverable bytes are quarantined
// to `<file>.corrupt-<ts>` — moved out of the save path, with a loud warning
// naming the quarantined file — instead of being overwritten by the next save.
// A missing file just gives `fallback`.
function readJson(p, fallback) {
  const corrupt = [];
  for (const cand of [p, `${p}.bak`]) {
    let text;
    try { text = fs.readFileSync(cand, 'utf8'); } catch { continue; }
    try { return JSON.parse(text); } catch { corrupt.push(cand); }
  }
  for (const cand of corrupt) {
    const q = `${cand}.corrupt-${Date.now()}`;
    try {
      fs.copyFileSync(cand, q);
      fs.unlinkSync(cand);
      console.error(`WARNING: corrupt state file quarantined → ${q} (was ${cand})`);
    } catch { /* quarantine is best-effort */ }
  }
  return fallback;
}


const NAMES_FILE = path.join(ROOT, '.neurosploit', 'web-engagement-names.json');

// Engagement names are set by the operator in the wizard before launch (not
// something the CLI/harness knows about) — persisted here as runId -> name so
// the sidebar/run history can label a run by its engagement name across
// restarts, not just by target/run-id.
const engagementNames = new Map();
{
  const raw = readJson(NAMES_FILE, null);
  if (raw && typeof raw === 'object') {
    for (const [k, v] of Object.entries(raw)) engagementNames.set(k, v);
  }
}

function saveEngagementName(runId, name) {
  if (!runId || !name) return;
  engagementNames.set(runId, name);
  fsp.mkdir(path.dirname(NAMES_FILE), { recursive: true })
    .then(() => atomicWriteSync(NAMES_FILE, JSON.stringify(Object.fromEntries(engagementNames), null, 2)))
    .catch(() => {});
}
// Per-job persistence: the web server's job state (phase, findings, feed, and
// the non-secret launch params) is mirrored to disk so a server restart or
// crash doesn't lose the run — the UI can list it again and, for an
// interrupted run/whitebox/greybox job, RESUME it (relaunch the REPL, which
// auto-recovers the harness's own on-disk checkpoint and carries findings
// forward). Secrets (API keys, creds-file contents) are never written here.
const CONFIG_DIR = path.join(ROOT, '.neurosploit');
function configFile(name) { return path.join(CONFIG_DIR, `${name}.json`); }
async function ensureConfigDir() { await fsp.mkdir(CONFIG_DIR, { recursive: true }); }
async function readConfig(name) {
  return readJson(configFile(name), []);
}
async function readConfigObj(name) {
  return readJson(configFile(name), {});
}
async function writeConfig(name, data) {
  await ensureConfigDir();
  atomicWriteSync(configFile(name), JSON.stringify(data, null, 2));
}

// run-id -> project-id. The launch chooses the project, but the run id is only
// known after recon prints it, so the binding is recorded here the moment it
// appears and survives a restart.
const RUN_PROJECTS_FILE = path.join(CONFIG_DIR, 'run-projects.json');
const runProjects = new Map();
try {
  const raw = JSON.parse(fs.readFileSync(RUN_PROJECTS_FILE, 'utf8'));
  for (const [k, v] of Object.entries(raw)) runProjects.set(k, v);
} catch { /* none yet */ }

function assignRunProject(runId, projectId) {
  if (!runId) return;
  if (projectId) runProjects.set(runId, projectId);
  else runProjects.delete(runId);
  withConfigLock('run-projects', async () => {
    await fsp.mkdir(path.dirname(RUN_PROJECTS_FILE), { recursive: true });
    atomicWriteSync(RUN_PROJECTS_FILE, JSON.stringify(Object.fromEntries(runProjects), null, 2));
  }).catch(() => {});
  if (!projectId) return;
  withConfigLock('projects', async () => {
    const projects = await readConfig('projects');
    const i = projects.findIndex((p) => p.id === projectId);
    if (i < 0) return;
    if (!Array.isArray(projects[i].runIds)) projects[i].runIds = [];
    if (projects[i].runIds.includes(runId)) return;
    projects[i].runIds.push(runId);
    projects[i].updatedAt = new Date().toISOString();
    await writeConfig('projects', projects);
  }).catch(() => {});
}

const JOBS_DIR = path.join(ROOT, '.neurosploit', 'web-jobs');
function jobFile(id) { return path.join(JOBS_DIR, `${id}.json`); }
function persistJob(job) {
  if (!job) return;
  try {
    fs.mkdirSync(JOBS_DIR, { recursive: true });
    const snap = job.snapshot();
    const rec = {
      ...snap,
      launch: job.launch || null,          // sanitized relaunch params (no secrets)
      feedTail: job.feed.slice(-300),      // enough to repaint the live log
      savedAt: Date.now(),
    };
    atomicWriteSync(jobFile(job.id), JSON.stringify(rec));
  } catch { /* best-effort — persistence never breaks a run */ }
}
function deleteJobFile(id) {
  try { fs.unlinkSync(jobFile(id)); } catch { /* gone already */ }
  try { fs.unlinkSync(`${jobFile(id)}.bak`); } catch { /* no backup */ }
}

// A project's targets may arrive as a comma/newline separated string or an
// array. Normalize to a trimmed, de-duplicated array so matching a run against
// the project is a simple substring test.
function normalizeTargets(v) {
  const arr = Array.isArray(v) ? v : String(v || '').split(/[\s,;]+/);
  return [...new Set(arr.map(s => String(s).trim()).filter(Boolean))];
}

const PUBLIC_DIR = path.join(WEB_DIR, 'public');

function findBinary() {
  // Repo checkout (cargo build) first, then an installer layout where web/ sits
  // next to the binary, then an explicit override, then PATH.
  const exe = process.platform === 'win32' ? 'neurosploit.exe' : 'neurosploit';
  const candidates = [
    process.env.NEUROSPLOIT_BIN,
    path.join(ROOT, 'neurosploit-rs', 'target', 'release', exe),
    path.join(ROOT, 'neurosploit-rs', 'target', 'debug', exe),
    path.join(ROOT, exe),
    ...String(process.env.PATH || '').split(path.delimiter).filter(Boolean).map((d) => path.join(d, exe)),
  ].filter(Boolean);
  for (const c of candidates) {
    try { if (fs.statSync(c).isFile()) return c; } catch { /* next */ }
  }
  return null;
}
const BIN = findBinary();

// The console version is whatever the compiled CLI reports — never a hardcoded
// string. This keeps the web UI and the CLI binary in lockstep: bump the crate,
// rebuild, and the title/badge/UA all move together with no web edit. Falls back
// to the package string only when the binary is missing.
const FALLBACK_VERSION = '4.6.0';
function binaryVersion() {
  if (!BIN) return FALLBACK_VERSION;
  try {
    const out = execFileSync(BIN, ['--version'], { encoding: 'utf8', timeout: 5000 });
    const m = out.match(/\b(\d+\.\d+\.\d+(?:[-+][\w.]+)?)\b/);
    return (m && m[1]) || FALLBACK_VERSION;
  } catch { return FALLBACK_VERSION; }
}
const VERSION = binaryVersion();

const PORT = Number(process.env.NEUROSPLOIT_WEB_PORT || process.env.PORT || 4173);



// ---------------------------------------------------------------------------
// Toolbox / MCP tool servers — thin proxy over `neurosploit tools`.
// The tool catalog and runner live in the harness; the console only drives it.
// Nothing is executed unless the operator clicks Run (and target scope is
// enforced by the CLI).
// ---------------------------------------------------------------------------

async function toolsCall(args) {
  const out = await runCli(['tools', ...args, '--json']);
  const text = (out.buf || '').trim();
  if (out.code !== 0) {
    let msg = text || out.stderr || 'tool command failed';
    try { const v = JSON.parse(text); msg = v.error || msg; } catch { /* keep text */ }
    throw new Error(msg);
  }
  try { return JSON.parse(text); }
  catch {
    const arrMatch = text.match(/\[[\s\S]*\]\s*$/);
    if (arrMatch) { try { return JSON.parse(arrMatch[0]); } catch { /* fall through */ } }
    const objMatch = text.match(/\{[\s\S]*\}\s*$/);
    if (objMatch) { try { return JSON.parse(objMatch[0]); } catch { /* fall through */ } }
    throw new Error((text || '').slice(0, 200) || 'tool command returned no JSON');
  }
}

async function toolsText(args) {
  const out = await runCli(['tools', ...args]);
  if (out.code !== 0) throw new Error(stripAnsi(out.buf || '').trim() || 'tool command failed');
  return stripAnsi(out.buf || '').trim();
}

// ---------------------------------------------------------------------------
// Operator tools — generic MCP connection points + C2 reuse (c2x).
// `c2x` is a thin CLI proxy; the probe performs a real MCP handshake so the
// console can test ANY stdio/HTTP server (C2s and advanced tools) before a run.
// ---------------------------------------------------------------------------

const MCP_FILE = path.join(ROOT, 'mcp.servers.json');
const C2_PROFILE_KEYS = ['sliver', 'havoc', 'mythic', 'adaptix', 'cobaltstrike'];

async function c2xCall(args) {
  const out = await runCli(['c2x', ...args, '--json']);
  const text = (out.buf || '').trim();
  if (out.code !== 0) {
    let msg = text || out.stderr || 'c2x command failed';
    try { const v = JSON.parse(text); msg = v.error || msg; } catch { /* keep */ }
    throw new Error(msg);
  }
  try { return JSON.parse(text); }
  catch {
    const m = text.match(/\{[\s\S]*\}\s*$/);
    if (m) { try { return JSON.parse(m[0]); } catch { /* fall through */ } }
    throw new Error(text || 'c2x returned no JSON');
  }
}

function c2xTransportArgs(cfg, mode) {
  const a = [];
  if (cfg.url || cfg.transport === 'http') {
    a.push('--http', String(cfg.url || ''));
    for (const [k, v] of Object.entries(cfg.headers || {})) a.push('--header', `${k}: ${v}`);
  } else {
    if (!cfg.command) return a;
    const cmdFlag = mode === 'task' ? '--mcp' : '--command';
    const argFlag = mode === 'task' ? '--mcp-arg' : '--arg';
    const envFlag = mode === 'task' ? '--mcp-env' : '--env';
    a.push(cmdFlag, String(cfg.command));
    for (const x of (cfg.args || [])) a.push(argFlag, String(x));
    for (const [k, v] of Object.entries(cfg.env || {})) a.push(envFlag, `${k}=${v}`);
  }
  return a;
}

function readMcpFile() {
  try {
    const v = JSON.parse(fs.readFileSync(MCP_FILE, 'utf8'));
    const servers = (v && v.mcpServers && typeof v.mcpServers === 'object')
      ? v.mcpServers
      : (v && typeof v === 'object' ? v : {});
    return { root: v, servers };
  } catch { return { root: {}, servers: {} }; }
}

function writeMcpFile(root, servers) {
  const out = (root && root.mcpServers) ? { ...root, mcpServers: servers } : { mcpServers: servers };
  fs.writeFileSync(MCP_FILE, JSON.stringify(out, null, 2));
}

function expandEnv(s) {
  return String(s).replace(/\$\{([A-Za-z_][A-Za-z0-9_]*)(?::-([^}]*))?\}/g, (_, name, def) => process.env[name] || def || '');
}

function sanitizePairs(obj) {
  const out = {};
  if (!obj || typeof obj !== 'object') return out;
  for (const [k, v] of Object.entries(obj)) {
    const key = String(k).trim();
    if (/^[A-Za-z0-9_.-]{1,64}$/.test(key) && v !== undefined && v !== null) out[key] = String(v);
  }
  return out;
}

function mcpProbeStdio(cfg, timeoutMs) {
  return new Promise((resolve) => {
    let child;
    try {
      const cmd = expandEnv(cfg.command || '');
      const argv = (Array.isArray(cfg.args) ? cfg.args : []).map(expandEnv);
      const env = { ...process.env };
      for (const [k, v] of Object.entries(cfg.env || {})) env[k] = expandEnv(v);
      child = spawn(cmd, argv, { env, stdio: ['pipe', 'pipe', 'pipe'] });
    } catch (e) {
      return resolve({ ok: false, transport: 'stdio', detail: e.message, tools: [] });
    }
    let buf = '', done = false, tools = [];
    const finish = (ok, detail) => {
      if (done) return;
      done = true;
      clearTimeout(timer);
      try { child.kill('SIGKILL'); } catch { /* ignore */ }
      resolve({ ok, transport: 'stdio', detail, tools });
    };
    const timer = setTimeout(() => finish(false, `timed out after ${timeoutMs}ms`), timeoutMs);
    const send = (o) => { try { child.stdin.write(JSON.stringify(o) + '\n'); } catch { /* ignore */ } };
    child.stdout.on('data', (d) => {
      buf += d.toString('utf8');
      let i;
      while ((i = buf.indexOf('\n')) >= 0) {
        const line = buf.slice(0, i).trim();
        buf = buf.slice(i + 1);
        if (!line) continue;
        let msg;
        try { msg = JSON.parse(line); } catch { continue; }
        if (msg.id === 1 && msg.result) {
          send({ jsonrpc: '2.0', method: 'notifications/initialized' });
          send({ jsonrpc: '2.0', id: 2, method: 'tools/list', params: {} });
        } else if (msg.id === 2) {
          tools = (msg.result?.tools || []).map((t) => t.name).filter(Boolean);
          finish(true, `${tools.length} tool(s)`);
        } else if (msg.error) {
          finish(false, msg.error.message || 'MCP error');
        }
      }
    });
    child.stderr.on('data', () => { /* drain, a chatty server must not block */ });
    child.on('error', (e) => finish(false, e.message));
    child.on('exit', (code) => { if (!done) finish(false, `server exited (${code})`); });
    send({
      jsonrpc: '2.0', id: 1, method: 'initialize',
      params: { protocolVersion: '2024-11-05', capabilities: {}, clientInfo: { name: 'neurosploit-web', version: VERSION } },
    });
  });
}

async function mcpProbeHttp(cfg, timeoutMs) {
  try {
    const url = expandEnv(cfg.url || '');
    const baseHeaders = {
      'content-type': 'application/json',
      accept: 'application/json, text/event-stream',
    };
    for (const [k, v] of Object.entries(cfg.headers || {})) baseHeaders[k] = expandEnv(v);
    const call = async (body, extra = {}) => {
      const r = await fetch(url, {
        method: 'POST',
        headers: { ...baseHeaders, ...extra },
        body: JSON.stringify(body),
        signal: AbortSignal.timeout(timeoutMs),
      });
      const sid = r.headers.get('mcp-session-id');
      const text = await r.text();
      let v;
      const ctype = r.headers.get('content-type') || '';
      if (ctype.includes('text/event-stream')) {
        for (const line of text.split('\n')) {
          const t = line.trim();
          if (!t.startsWith('data:')) continue;
          const p = t.slice(5).trim();
          if (!p || p === '[DONE]') continue;
          try { v = JSON.parse(p); } catch { /* keep scanning */ }
        }
      } else {
        v = JSON.parse(text);
      }
      return { v, sid, status: r.status };
    };
    const init = await call({
      jsonrpc: '2.0', id: 1, method: 'initialize',
      params: { protocolVersion: '2024-11-05', capabilities: {}, clientInfo: { name: 'neurosploit-web', version: VERSION } },
    });
    const extra = init.sid ? { 'mcp-session-id': init.sid } : {};
    const list = await call({ jsonrpc: '2.0', id: 2, method: 'tools/list', params: {} }, extra);
    const tools = (list.v?.result?.tools || []).map((t) => t.name).filter(Boolean);
    return { ok: list.status < 400, transport: 'http', detail: `${tools.length} tool(s) (HTTP ${list.status})`, tools };
  } catch (e) {
    return { ok: false, transport: 'http', detail: e.message, tools: [] };
  }
}

async function probeMcp(cfg) {
  if (cfg.url || cfg.transport === 'http') return mcpProbeHttp(cfg, 8000);
  return mcpProbeStdio(cfg, 8000);
}

/// Resolve a server/profile config via `tools mcp json <name>` (no --json flag).
async function mcpJsonConfig(name) {
  const out = await runCli(['tools', 'mcp', 'json', name]);
  if (out.code !== 0) return null;
  try {
    const j = JSON.parse(stripAnsi(out.buf || '').trim());
    return j?.mcpServers?.[name] || null;
  } catch { return null; }
}

// ---------------------------------------------------------------------------
// C2 / WebShell — thin proxy over the local C2 daemon (spawned by the CLI).
// The daemon owns listener sockets, sessions, tasks and the audit trail; the
// console never re-implements them. Disabled by default: every mutating call
// fails closed until the operator enables it with an authorization reference.
// ---------------------------------------------------------------------------

async function c2Call(args) {
  const prefix = args[0] === 'webshell' ? [] : ['c2'];
  const out = await runCli([...prefix, ...args, '--json']);
  const text = stripAnsi(out.buf || '').trim();
  if (out.code !== 0) {
    let msg = text || 'C2 command failed';
    try { const v = JSON.parse(text); msg = v.error || msg; } catch { /* keep text */ }
    throw new Error(msg);
  }
  try { return JSON.parse(text); }
  catch {
    const m = text.match(/\{[\s\S]*\}\s*$/);
    if (m) { try { return JSON.parse(m[0]); } catch { /* fall through */ } }
    throw new Error(text || 'C2 returned no JSON');
  }
}

/// Values that become argv entries; the daemon re-validates everything.
function c2PushStr(args, flag, value) {
  if (value !== undefined && value !== null && String(value).length) args.push(flag, String(value));
}
function c2PushBool(args, flag, on) { if (on) args.push(flag); }

// ---------------------------------------------------------------------------
// Phishing (Evilginx) — thin proxy over `neurosploit phish`. The manager owns
// phishlet generation, the Evilginx lifecycle and capture ingestion; the
// console never re-implements them. Disabled by default: mutating calls fail
// closed until the operator enables it with an authorization reference.
// ---------------------------------------------------------------------------

async function phishCall(args) {
  const out = await runCli(['phish', ...args, '--json']);
  const text = stripAnsi(out.buf || '').trim();
  if (out.code !== 0) {
    let msg = text || 'phish command failed';
    try { const v = JSON.parse(text); msg = v.error || msg; } catch { /* keep text */ }
    throw new Error(msg);
  }
  try { return JSON.parse(text); }
  catch {
    const m = text.match(/\{[\s\S]*\}\s*$/);
    if (m) { try { return JSON.parse(m[0]); } catch { /* fall through */ } }
    throw new Error(text || 'phish returned no JSON');
  }
}

// ---------------------------------------------------------------------------
// Providers — mirrors crates/harness/src/models.rs `providers()`. Kept as a
// literal table (not parsed from CLI output) so `kind` ("cli" = usable via a
// locally-installed agentic CLI subscription login, "api" = key-only) and
// `envKey` (the environment variable the harness reads for that provider)
// are available without shelling out. Keep this in sync when models.rs adds
// a provider.
// ---------------------------------------------------------------------------

const PROVIDERS = [
  { key: 'anthropic', label: 'Anthropic Claude', kind: 'cli', envKey: 'ANTHROPIC_API_KEY',
    models: ['claude-opus-5-5', 'claude-opus-5', 'claude-sonnet-5', 'claude-fable-5-1', 'claude-opus-4-8', 'claude-opus-4-6', 'claude-sonnet-4-6', 'claude-haiku-4-5'] },
  { key: 'openai', label: 'OpenAI (ChatGPT)', kind: 'cli', envKey: 'OPENAI_API_KEY',
    models: ['gpt-6-astra', 'gpt-6-sol', 'gpt-6-luna', 'gpt-5.6-sol', 'gpt-5.6-terra', 'gpt-5.6-luna', 'gpt-5.5', 'gpt-5.4', 'gpt-5.4-mini', 'gpt-5.3-codex', 'gpt-5.2', 'gpt-5.1', 'gpt-5.1-codex', 'o4'] },
  { key: 'xai', label: 'xAI Grok', kind: 'cli', envKey: 'XAI_API_KEY',
    models: ['grok-4.7', 'grok-4.5', 'grok-4', 'grok-4-fast'] },
  { key: 'gemini', label: 'Google Gemini', kind: 'cli', envKey: 'GEMINI_API_KEY',
    models: ['gemini-3-pro', 'gemini-3.8-flash', 'gemini-2.5-pro', 'gemini-2.5-flash'] },
  { key: 'opencode', label: 'OpenCode Zen', kind: 'cli', envKey: 'OPENCODE_API_KEY',
    models: ['claude-opus-5-5', 'claude-opus-5', 'claude-sonnet-5', 'gpt-6-sol', 'gpt-5.6-sol', 'gpt-5.5', 'gemini-3-pro', 'gemini-3.8-flash', 'grok-4.7', 'grok-4.5', 'glm-5.3', 'deepseek-v4.1', 'deepseek-v4-pro', 'qwen3.8-max', 'kimi-k3'] },
  { key: 'nous', label: 'Nous Research (Hermes)', kind: 'cli', envKey: 'NOUS_API_KEY',
    models: ['Hermes-4-405B', 'Hermes-4-70B', 'DeepHermes-3-Mistral-24B-Preview'] },
  { key: 'nvidia_nim', label: 'NVIDIA NIM', kind: 'api', envKey: 'NVIDIA_NIM_API_KEY',
    models: ['nvidia/llama-3.3-nemotron-super-49b-v1', 'deepseek-ai/deepseek-r1', 'qwen/qwen2.5-coder-32b-instruct'] },
  { key: 'deepseek', label: 'DeepSeek', kind: 'api', envKey: 'DEEPSEEK_API_KEY',
    models: ['deepseek-v4-pro', 'deepseek-flash', 'deepseek-reasoner', 'deepseek-chat'] },
  { key: 'mistral', label: 'Mistral', kind: 'api', envKey: 'MISTRAL_API_KEY',
    models: ['mistral-large-latest', 'codestral-latest'] },
  { key: 'qwen', label: 'Qwen (DashScope)', kind: 'api', envKey: 'DASHSCOPE_API_KEY',
    models: ['qwen3.8-max', 'qwen3.8-omni-flash', 'qwen-max', 'qwen2.5-coder-32b-instruct', 'qwq-plus'] },
  // Z.ai GLM: always needs a ZAI_API_KEY (so kind:'api' keeps the key field),
  // but with the subscription toggle on it runs agentically through the Claude
  // Code CLI pointed at Z.ai's Anthropic-compatible endpoint (devpack/cline).
  { key: 'zai', label: 'Z.ai (GLM)', kind: 'api', envKey: 'ZAI_API_KEY',
    models: ['glm-5.3', 'glm-5.2', 'glm-5.1', 'glm-5.3-flashx', 'glm-4.6'] },
  { key: 'groq', label: 'Groq', kind: 'api', envKey: 'GROQ_API_KEY',
    models: ['llama-3.3-70b-versatile', 'qwen-2.5-coder-32b'] },
  { key: 'together', label: 'Together AI', kind: 'api', envKey: 'TOGETHER_API_KEY',
    models: ['Qwen/Qwen2.5-Coder-32B-Instruct', 'deepseek-ai/DeepSeek-R1', 'meta-llama/Llama-3.3-70B-Instruct-Turbo'] },
  { key: 'moonshot', label: 'Moonshot AI (Kimi)', kind: 'api', envKey: 'MOONSHOT_API_KEY',
    models: ['kimi-k3', 'kimi-k2', 'moonshot-v1-128k', 'moonshot-v1-32k'] },
  { key: 'litellm', label: 'LiteLLM (proxy)', kind: 'api', envKey: 'LITELLM_API_KEY',
    models: ['gpt-4o', 'claude-3-7-sonnet', 'gemini/gemini-2.5-pro'] },
  { key: 'openrouter', label: 'OpenRouter', kind: 'api', envKey: 'OPENROUTER_API_KEY',
    models: ['anthropic/claude-opus-5-5', 'anthropic/claude-opus-4-8', 'z-ai/glm-5.3', 'qwen/qwen3.8-max', 'deepseek/deepseek-v4.1-flash-1017', 'deepseek/deepseek-v4.1-flash', 'deepseek/deepseek-v4-pro', 'meta-llama/llama-3.3-70b-instruct'] },
  { key: 'orcarouter', label: 'OrcaRouter', kind: 'api', envKey: 'ORCAROUTER_API_KEY',
    models: ['orcarouter/auto', 'orcarouter/free', 'orcarouter/fusion', 'deepseek/deepseek-v4.1-flash', 'deepseek/deepseek-v4-pro', 'deepseek/deepseek-chat'] },
  { key: 'aimlapi', label: 'AI/ML API', kind: 'api', envKey: 'AIMLAPI_API_KEY',
    models: ['anthropic/claude-opus-5-5', 'anthropic/claude-sonnet-5-5', 'openai/gpt-5.6-sol', 'google/gemini-3.8-flash', 'x-ai/grok-4-7', 'zhipu/glm-5.3', 'alibaba/qwen3.8-max', 'moonshot/kimi-k3-1-pro', 'deepseek/deepseek-v4-pro', 'deepseek/deepseek-v4.1-flash'] },
  { key: 'bf16', label: 'bf16.ai', kind: 'api', envKey: 'BF16_API_KEY',
    models: ['bf16/auto', 'bf16/auto:coding', 'deepseek/deepseek-v4.1-flash-uncensored', 'deepseek/deepseek-v4.1-flash-uncensored-fast', 'zai-org/glm-5.3-uncensored', 'zai-org/glm-5.3-flash-uncensored', 'moonshotai/kimi-k3.1-pro-uncensored', 'qwen/qwen4-35b-a3b-uncensored'] },
  { key: 'morse', label: 'Morse', kind: 'api', envKey: 'MORSE_API_KEY',
    models: ['z-ai/glm-5.3-uncensored', 'deepseek-ai/deepseek-v4.1-flash-uncensored', 'moonshotai/kimi-k3.1-pro-uncensored', 'qwen/qwen3.8-27b-uncensored', 'z-ai/glm-5.3-flash-uncensored', 'deepseek/deepseek-v4-pro'] },
  { key: 'nodecode', label: 'Nodecode', kind: 'api', envKey: 'NODECODE_API_KEY',
    models: ['nodecode-cyber-v1'] },
  { key: 'scrokroad', label: 'Scrokroad', kind: 'api', envKey: 'SCROKROAD_API_KEY',
    models: ['deepseek-v4.1-flash-uncensored', 'deepseek-v4.1-flash-uncensored-turbo', 'glm-5.3-flash-uncensored', 'glm-5.4-uncensored', 'kimi-k3.1-pro-uncensored', 'qwen4-35b-uncensored'] },
  { key: 'azure', label: 'Azure OpenAI', kind: 'api', envKey: 'AZURE_OPENAI_API_KEY',
    models: ['gpt-4o', 'gpt-4o-mini', 'gpt-5.1', 'o4-mini'] },
  { key: 'bedrock', label: 'AWS Bedrock', kind: 'api', envKey: 'AWS_ACCESS_KEY_ID',
    models: ['anthropic.claude-3-5-sonnet-20241022-v2:0', 'anthropic.claude-3-5-haiku-20241022-v1:0', 'amazon.nova-pro-v1:0', 'amazon.nova-lite-v1:0', 'meta.llama3-3-70b-instruct-v1:0'] },
  { key: 'ollama', label: 'Ollama (local)', kind: 'api', envKey: 'OLLAMA_API_KEY',
    models: ['qwen2.5-coder:32b', 'qwq:32b', 'deepseek-r1:32b', 'llama3.3:70b'] },
  { key: 'llamacpp', label: 'llama.cpp (local)', kind: 'api', envKey: 'LLAMACPP_API_KEY',
    models: ['qwen2.5-coder-32b-instruct', 'dolphin-2.9-llama3-70b', 'deepseek-r1-distill-qwen-32b', 'llama-3.3-70b-instruct'] },
];

const apiKeys = new Map(); // provider key -> secret
// Keys in the file for providers this console does not list (the CLI knows
// more of them). Kept verbatim so saving one key never drops another.
const extraKeys = new Map();
const baseUrls = new Map(); // provider key -> custom OpenAI-compatible base URL
const KEYS_FILE = path.join(CONFIG_DIR, 'keys.json');
const BASE_URLS_FILE = path.join(CONFIG_DIR, 'base_urls.json');

async function loadKeys() {
  try {
    const raw = await fsp.readFile(KEYS_FILE, 'utf8');
    const obj = JSON.parse(raw);
    for (const [k, v] of Object.entries(obj)) {
      if (!v) continue;
      if (PROVIDERS.some(p => p.key === k)) apiKeys.set(k, v);
      else extraKeys.set(k, v);
    }
  } catch { /* first run or corrupted — start empty */ }
  try {
    const obj = JSON.parse(await fsp.readFile(BASE_URLS_FILE, 'utf8'));
    for (const [k, v] of Object.entries(obj)) if (v) baseUrls.set(k, String(v));
  } catch { /* none saved */ }
}

async function persistKeys() {
  await ensureConfigDir();
  const obj = {};
  for (const [k, v] of extraKeys) obj[k] = v;
  for (const [k, v] of apiKeys) obj[k] = v;
  await fsp.writeFile(KEYS_FILE, JSON.stringify(obj, null, 2), { mode: 0o600 });
  const urls = {};
  for (const [k, v] of baseUrls) urls[k] = v;
  await fsp.writeFile(BASE_URLS_FILE, JSON.stringify(urls, null, 2), { mode: 0o600 });
}

// A cheap authenticated endpoint per provider, to confirm a key works. GET a
// models/account list — a 200 means the key authenticates, 401/403 means it does
// not. Providers without a reachable check (local/proxy, or no public endpoint)
// return ok:null — the key is saved, just not auto-verified.
function keyProbe(provider, key) {
  const bearer = { Authorization: `Bearer ${key}` };
  switch (provider) {
    case 'anthropic': return { url: 'https://api.anthropic.com/v1/models', headers: { 'x-api-key': key, 'anthropic-version': '2023-06-01' } };
    case 'openai': return { url: 'https://api.openai.com/v1/models', headers: bearer };
    case 'xai': return { url: 'https://api.x.ai/v1/models', headers: bearer };
    case 'gemini': return { url: `https://generativelanguage.googleapis.com/v1beta/models?key=${encodeURIComponent(key)}`, headers: {} };
    case 'deepseek': return { url: 'https://api.deepseek.com/models', headers: bearer };
    case 'mistral': return { url: 'https://api.mistral.ai/v1/models', headers: bearer };
    case 'groq': return { url: 'https://api.groq.com/openai/v1/models', headers: bearer };
    case 'together': return { url: 'https://api.together.xyz/v1/models', headers: bearer };
    case 'openrouter': return { url: 'https://openrouter.ai/api/v1/key', headers: bearer };
    case 'orcarouter': return { url: 'https://api.orcarouter.ai/v1/models', headers: bearer };
    // AI/ML API serves /models without auth, so only /key says whether the key is valid.
    case 'aimlapi': return { url: 'https://api.aimlapi.com/v1/key', headers: bearer };
    case 'bf16': return { url: 'https://api.bf16.ai/v1/me', headers: bearer };
    case 'nodecode': return { url: 'https://api.nodecode.ai/v1/models', headers: bearer };
    case 'scrokroad': return { url: 'https://api.scrokroad.com/v1/models', headers: bearer };
    case 'moonshot': return { url: 'https://api.moonshot.ai/v1/models', headers: bearer };
    case 'qwen': return { url: 'https://dashscope-intl.aliyuncs.com/compatible-mode/v1/models', headers: bearer };
    case 'nvidia_nim': return { url: 'https://integrate.api.nvidia.com/v1/models', headers: bearer };
    case 'zai': return { url: 'https://api.z.ai/api/paas/v4/models', headers: bearer };
    default: return null; // opencode, nous, litellm, azure, ollama, llamacpp — not auto-verifiable here
  }
}

// Full model catalogs for *every* provider, not just OpenRouter: fetch the
// provider's own /models endpoint when a key (or public endpoint) is available,
// cache for 6h, and fall back to the seed list. A typed custom id always works.
const MODELS_BASE = {
  anthropic: 'https://api.anthropic.com/v1',
  openai: 'https://api.openai.com/v1',
  xai: 'https://api.x.ai/v1',
  gemini: 'https://generativelanguage.googleapis.com/v1beta/openai',
  opencode: 'https://opencode.ai/zen/v1',
  nous: 'https://inference-api.nousresearch.com/v1',
  nvidia_nim: 'https://integrate.api.nvidia.com/v1',
  deepseek: 'https://api.deepseek.com/v1',
  mistral: 'https://api.mistral.ai/v1',
  qwen: 'https://dashscope-intl.aliyuncs.com/compatible-mode/v1',
  zai: 'https://api.z.ai/api/paas/v4',
  groq: 'https://api.groq.com/openai/v1',
  together: 'https://api.together.xyz/v1',
  moonshot: 'https://api.moonshot.ai/v1',
  orcarouter: 'https://api.orcarouter.ai/v1',
  bf16: 'https://api.bf16.ai/v1',
  nodecode: 'https://api.nodecode.ai/v1',
  scrokroad: 'https://api.scrokroad.com/v1',
  litellm: 'http://localhost:4000/v1',
  ollama: 'http://localhost:11434/v1',
  llamacpp: 'http://localhost:8080/v1',
};
const LOCAL_PROVIDERS = new Set(['ollama', 'llamacpp', 'vllm', 'lmstudio', 'litellm']);

function catalogEndpoint(provider, key) {
  if (provider === 'anthropic') {
    return { url: 'https://api.anthropic.com/v1/models', headers: key ? { 'x-api-key': key, 'anthropic-version': '2023-06-01' } : {} };
  }
  if (provider === 'openrouter') {
    return { url: 'https://openrouter.ai/api/v1/models', headers: key ? { Authorization: `Bearer ${key}` } : {} };
  }
  if (provider === 'aimlapi') {
    // Public catalog: no key sent. It lists every modality, so keep chat models only.
    return { url: 'https://api.aimlapi.com/v1/models', headers: {}, chatType: 'openai/chat-completions' };
  }
  const base = (baseUrls.get(provider) || MODELS_BASE[provider] || '').replace(/\/$/, '');
  if (!base) return null;
  return { url: `${base}/models`, headers: key ? { Authorization: `Bearer ${key}` } : {} };
}

function parseModelCatalog(j) {
  const rows = Array.isArray(j?.data) ? j.data
    : Array.isArray(j?.models) ? j.models
    : Array.isArray(j) ? j : [];
  const out = rows.map((m) => {
    const v = typeof m === 'string' ? m : (m?.id || m?.name || m?.model || '');
    return String(v).replace(/^models\//, '').trim();
  }).filter(Boolean);
  return [...new Set(out)].sort();
}

async function providerModels(provider) {
  const prov = PROVIDERS.find((p) => p.key === provider);
  if (!prov) return { models: [], source: 'unknown' };
  const cacheFile = path.join(CONFIG_DIR, `models-${provider}.json`);
  try {
    const c = JSON.parse(fs.readFileSync(cacheFile, 'utf8'));
    if (Array.isArray(c?.models) && c.models.length && Date.now() - (c.ts || 0) < 6 * 3600 * 1000) {
      return { models: c.models, source: 'cache' };
    }
  } catch { /* miss */ }
  const publicCatalog = provider === 'openrouter' || provider === 'aimlapi';
  const key = publicCatalog ? '' : (apiKeys.get(provider) || process.env[prov.envKey] || '');
  if (!key && !LOCAL_PROVIDERS.has(provider) && !publicCatalog) {
    return { models: prov.models, source: 'catalog' };
  }
  const ep = catalogEndpoint(provider, key);
  if (!ep) return { models: prov.models, source: 'catalog' };
  try {
    const r = await fetch(ep.url, { headers: { accept: 'application/json', ...ep.headers }, signal: AbortSignal.timeout(15000) });
    if (!r.ok) throw new Error(`HTTP ${r.status}`);
    const body = await r.json();
    const models = parseModelCatalog(ep.chatType && Array.isArray(body?.data)
      ? { data: body.data.filter((m) => m?.type === ep.chatType) }
      : body);
    if (!models.length) throw new Error('empty catalog');
    try { fs.mkdirSync(CONFIG_DIR, { recursive: true }); fs.writeFileSync(cacheFile, JSON.stringify({ ts: Date.now(), models }, null, 2)); } catch { /* best effort */ }
    return { models, source: provider };
  } catch {
    return { models: prov.models, source: 'catalog' };
  }
}

async function verifyKey(provider, key) {
  const probe = keyProbe(provider, key);
  if (!probe) return { ok: null, message: 'saved — this provider is not auto-verifiable here' };
  try {
    const ctrl = new AbortController();
    const timer = setTimeout(() => ctrl.abort(), 10000);
    const r = await fetch(probe.url, { headers: probe.headers, signal: ctrl.signal }).finally(() => clearTimeout(timer));
    if (r.ok) return { ok: true, message: 'key is valid' };
    if (r.status === 401 || r.status === 403) return { ok: false, message: `key rejected (HTTP ${r.status})` };
    if (r.status === 429) return { ok: true, message: 'key valid (rate-limited)' };
    return { ok: null, message: `saved — provider returned HTTP ${r.status}` };
  } catch (e) {
    return { ok: null, message: `saved — could not reach provider (${e.name === 'AbortError' ? 'timeout' : e.message})` };
  }
}

function envOverrides() {
  const env = {};
  for (const [key, secret] of apiKeys) {
    const p = PROVIDERS.find((x) => x.key === key);
    if (p && secret) env[p.envKey] = secret;
  }
  // Custom OpenAI-compatible endpoint (generic `litellm` provider) and local servers.
  const urlEnv = { litellm: 'LITELLM_BASE_URL', ollama: 'OLLAMA_BASE_URL', llamacpp: 'LLAMACPP_BASE_URL' };
  for (const [prov, url] of baseUrls) if (urlEnv[prov] && url) env[urlEnv[prov]] = url;
  // TypeSafe agent pruning is too aggressive — disable by default.
  // Re-enable per-run via the UI's typesafe toggle.
  if (!env.NEUROSPLOIT_TYPESAFE) env.NEUROSPLOIT_TYPESAFE = 'off';
  // Engagement authorization (Scope & safety): framing for the models, never scope.
  const authz = engagementAuthorization();
  if (authz) env.NEUROSPLOIT_AUTHORIZATION = authz;
  return env;
}

// The backend auto-enables revalidation / evasion / an already-present sandbox.
// When the operator explicitly turns one off in the wizard, translate that into
// the matching NEUROSPLOIT_NO_* opt-out for the child run.
function autoOptOutEnv(body) {
  const env = {};
  if (body.revalidatePoc === false) env.NEUROSPLOIT_NO_REVALIDATE = '1';
  if (body.evasion === false) env.NEUROSPLOIT_NO_EVASION = '1';
  if (body.sandbox === 'host') env.NEUROSPLOIT_NO_SANDBOX = '1';
  if (body.reactive === false) env.NEUROSPLOIT_NO_REACTIVE = '1';
  return env;
}

async function cloudEnvOverrides(cloudProvider) {
  if (!cloudProvider) return {};
  const integs = await readConfig('integrations');
  const cfg = (integs.find(i => i.id === cloudProvider) || {}).config || {};
  const env = {};
  if (cloudProvider === 'aws') {
    if (cfg.accesskey) env.AWS_ACCESS_KEY_ID = cfg.accesskey;
    if (cfg.secretkey) env.AWS_SECRET_ACCESS_KEY = cfg.secretkey;
    if (cfg.region) env.AWS_DEFAULT_REGION = cfg.region;
    if (cfg.profile) env.AWS_PROFILE = cfg.profile;
    if (cfg.rolearn) env.AWS_ROLE_ARN = cfg.rolearn;
  } else if (cloudProvider === 'gcp') {
    if (cfg.serviceaccount) env.GOOGLE_APPLICATION_CREDENTIALS = cfg.serviceaccount;
    if (cfg.project) env.GCP_PROJECT = cfg.project;
    if (cfg.region) env.CLOUDSDK_COMPUTE_REGION = cfg.region;
  } else if (cloudProvider === 'azure') {
    if (cfg.tenantid) env.AZURE_TENANT_ID = cfg.tenantid;
    if (cfg.clientid) env.AZURE_CLIENT_ID = cfg.clientid;
    if (cfg.clientsecret) env.AZURE_CLIENT_SECRET = cfg.clientsecret;
    if (cfg.subscriptionid) env.AZURE_SUBSCRIPTION_ID = cfg.subscriptionid;
  }
  return env;
}

async function validateIntegration(id, cfg) {
  const https = require('https');
  const http = require('http');
  const fetch = (url, opts = {}) => new Promise((resolve, reject) => {
    const mod = url.startsWith('https') ? https : http;
    const req = mod.request(url, { method: 'GET', timeout: 8000, ...opts }, (res) => {
      let body = '';
      res.on('data', c => body += c);
      res.on('end', () => resolve({ status: res.statusCode, body }));
    });
    req.on('error', e => reject(e));
    req.on('timeout', () => { req.destroy(); reject(new Error('timeout')); });
    req.end(opts.body || undefined);
  });
  try {
    if (id === 'github') {
      const token = cfg.token || cfg.pat || '';
      if (!token) return { ok: false, message: 'Token is required' };
      const r = await fetch('https://api.github.com/user', { headers: { Authorization: `token ${token}`, 'User-Agent': 'NeuroSploit', Accept: 'application/json' } });
      if (r.status === 200) { const u = JSON.parse(r.body); return { ok: true, message: `Authenticated as ${u.login}` }; }
      if (r.status === 401) return { ok: false, message: 'Invalid token — 401 Unauthorized' };
      return { ok: false, message: `GitHub returned ${r.status}` };
    }
    if (id === 'gitlab') {
      const token = cfg.token || cfg.pat || '';
      const url = cfg.url || 'https://gitlab.com';
      if (!token) return { ok: false, message: 'Token is required' };
      const r = await fetch(`${url.replace(/\/$/, '')}/api/v4/user`, { headers: { 'PRIVATE-TOKEN': token, Accept: 'application/json' } });
      if (r.status === 200) { const u = JSON.parse(r.body); return { ok: true, message: `Authenticated as ${u.username}` }; }
      if (r.status === 401) return { ok: false, message: 'Invalid token — 401 Unauthorized' };
      return { ok: false, message: `GitLab returned ${r.status}` };
    }
    if (id === 'jira') {
      const domain = cfg.domain || cfg.url || '';
      const email = cfg.email || '';
      const token = cfg.token || cfg.apitoken || '';
      if (!domain || !email || !token) return { ok: false, message: 'Domain, email and API token are required' };
      const base = domain.startsWith('http') ? domain.replace(/\/$/, '') : `https://${domain}`;
      const auth = Buffer.from(`${email}:${token}`).toString('base64');
      const r = await fetch(`${base}/rest/api/3/myself`, { headers: { Authorization: `Basic ${auth}`, Accept: 'application/json' } });
      if (r.status === 200) { const u = JSON.parse(r.body); return { ok: true, message: `Authenticated as ${u.displayName || u.emailAddress}` }; }
      if (r.status === 401) return { ok: false, message: 'Invalid credentials — 401 Unauthorized' };
      return { ok: false, message: `Jira returned ${r.status}` };
    }
    if (id === 'slack') {
      const token = cfg.token || cfg.bottoken || '';
      if (!token) return { ok: false, message: 'Bot token is required' };
      const r = await fetch('https://slack.com/api/auth.test', { method: 'POST', headers: { Authorization: `Bearer ${token}`, 'Content-Type': 'application/x-www-form-urlencoded' } });
      if (r.status === 200) {
        const j = JSON.parse(r.body);
        if (j.ok) return { ok: true, message: `Connected to ${j.team} as ${j.user}` };
        return { ok: false, message: `Slack: ${j.error}` };
      }
      return { ok: false, message: `Slack returned ${r.status}` };
    }
    if (id === 'aws') {
      const key = cfg.accesskey || '';
      const secret = cfg.secretkey || '';
      if (!key && !cfg.profile) return { ok: false, message: 'Access Key or Profile is required' };
      if (key && !secret) return { ok: false, message: 'Secret Access Key is required when Access Key is set' };
      const { execSync } = require('child_process');
      const env = { ...process.env };
      if (key) { env.AWS_ACCESS_KEY_ID = key; env.AWS_SECRET_ACCESS_KEY = secret; }
      if (cfg.region) env.AWS_DEFAULT_REGION = cfg.region;
      if (cfg.profile) env.AWS_PROFILE = cfg.profile;
      try {
        const out = execSync('aws sts get-caller-identity --output json 2>&1', { env, timeout: 10000, encoding: 'utf8' });
        const j = JSON.parse(out);
        return { ok: true, message: `Account ${j.Account} — ${j.Arn}` };
      } catch (e) {
        const raw = (e.stdout || e.stderr || e.message || '').trim();
        const msg = raw.split('\n').pop();
        return { ok: false, message: msg || 'AWS CLI validation failed' };
      }
    }
    if (id === 'gcp') {
      const sa = cfg.serviceaccount || '';
      const project = cfg.project || '';
      if (!sa && !project) return { ok: false, message: 'Service Account key path or Project ID is required' };
      if (sa) {
        const fs = require('fs');
        if (!fs.existsSync(sa)) return { ok: false, message: `Service Account key file not found: ${sa}` };
        try { const j = JSON.parse(fs.readFileSync(sa, 'utf8')); return { ok: true, message: `SA: ${j.client_email || 'valid JSON key'}` }; }
        catch { return { ok: false, message: 'Service Account key file is not valid JSON' }; }
      }
      return { ok: true, message: `Project: ${project} (credentials not verified)` };
    }
    if (id === 'azure') {
      const tenant = cfg.tenantid || '';
      const client = cfg.clientid || '';
      const secret = cfg.clientsecret || '';
      if (!tenant || !client || !secret) return { ok: false, message: 'Tenant ID, Client ID and Client Secret are all required' };
      const body = `grant_type=client_credentials&client_id=${encodeURIComponent(client)}&client_secret=${encodeURIComponent(secret)}&scope=https%3A%2F%2Fmanagement.azure.com%2F.default`;
      const r = await fetch(`https://login.microsoftonline.com/${encodeURIComponent(tenant)}/oauth2/v2.0/token`, { method: 'POST', headers: { 'Content-Type': 'application/x-www-form-urlencoded' }, body });
      if (r.status === 200) { return { ok: true, message: 'Token acquired — credentials valid' }; }
      try { const j = JSON.parse(r.body); return { ok: false, message: j.error_description?.split('\r\n')[0] || j.error || `Azure returned ${r.status}` }; }
      catch { return { ok: false, message: `Azure returned ${r.status}` }; }
    }
    if (id === 'mcp') {
      return { ok: true, message: 'MCP config saved' };
    }
    return { ok: true, message: 'Saved (no validation available)' };
  } catch (e) {
    return { ok: false, message: e.message || 'Validation failed' };
  }
}

/// Build a minimal creds.yaml-compatible file (see neurosploit-rs/creds.example.yaml)
/// from a raw auth header and/or named roles, so the CLI's --creds flag can be
/// used to carry web-entered auth material without a real file on disk.
function buildCredsYaml({ auth, roles }) {
  const lines = ['# generated by the NeuroSploit web console — ephemeral, not committed'];
  if (auth) lines.push(`header: ${JSON.stringify(auth)}`);
  for (const r of roles || []) {
    if (!r?.name || !r?.header) continue;
    const safe = String(r.name).replace(/[^a-zA-Z0-9_-]/g, '_');
    lines.push(`${safe}:`, `  header: ${JSON.stringify(r.header)}`);
  }
  return lines.join('\n') + '\n';
}

// Turn the web form's Scoping/Guardrails object into the scope YAML the CLI
// loads with --scope-file. The hard list is the boundary; everything else is a
// guardrail inside it. Written to a temp file per job.
function buildScopeYaml(scope) {
  const lines = [];
  const list = (v) => (Array.isArray(v) ? v : String(v || '').split(/[\n,;]+/)).map((x) => String(x).trim()).filter(Boolean);
  const block = (key, items) => {
    if (!items.length) return;
    lines.push(`${key}:`);
    for (const it of items) lines.push(`  - ${JSON.stringify(it)}`);
  };
  block('hard', list(scope.hard));
  block('exclude', list(scope.exclude));
  const soft = [];
  const obs = list(scope.observeOnly);
  if (obs.length) { soft.push('  observe_only:'); for (const o of obs) soft.push(`    - ${JSON.stringify(o)}`); }
  soft.push(`  allow_destructive_methods: ${scope.allowDestructive ? 'true' : 'false'}`);
  soft.push(`  allow_account_creation: ${scope.allowAccountCreation === false ? 'false' : 'true'}`);
  if (scope.maxAccounts !== undefined && scope.maxAccounts !== '') soft.push(`  max_accounts: ${Number(scope.maxAccounts) || 0}`);
  if (scope.rateLimit !== undefined && scope.rateLimit !== '') soft.push(`  max_requests_per_minute: ${Number(scope.rateLimit) || 0}`);
  const forb = list(scope.forbidden);
  if (forb.length) { soft.push('  forbidden_payloads:'); for (const fp of forb) soft.push(`    - ${JSON.stringify(fp)}`); }
  const notes = list(scope.notes);
  if (notes.length) { soft.push('  notes:'); for (const n of notes) soft.push(`    - ${JSON.stringify(n)}`); }
  lines.push('soft:');
  lines.push(...soft);
  return lines.join('\n') + '\n';
}

// Only materialize a scope file when the operator actually set a hard boundary
// through the form — otherwise the run keeps its normal target+flags behaviour.
async function materializeScope(body, jobId) {
  const scope = body.scope;
  if (!scope) return undefined;
  const hard = (Array.isArray(scope.hard) ? scope.hard : String(scope.hard || '').split(/[\n,;]+/)).map((x) => String(x).trim()).filter(Boolean);
  if (!hard.length) return undefined; // no boundary set — nothing to enforce beyond flags
  const dir = path.join(os.tmpdir(), 'neurosploit-web');
  await fsp.mkdir(dir, { recursive: true });
  const file = path.join(dir, `${jobId}.scope.yaml`);
  await fsp.writeFile(file, buildScopeYaml(scope));
  return file;
}

async function materializeCreds(body, jobId) {
  if (body.creds) return body.creds; // explicit file path on disk wins
  if (!body.auth && !(body.roles || []).length) return undefined;
  const dir = path.join(os.tmpdir(), 'neurosploit-web');
  await fsp.mkdir(dir, { recursive: true });
  const file = path.join(dir, `${jobId}.creds.yaml`);
  await fsp.writeFile(file, buildCredsYaml(body));
  return file;
}

// An imported API collection (Postman/OpenAPI/HAR). The UI either uploads the
// file content (collectionData) or points at a path already on disk
// (collectionPath). Uploaded content is written to a temp file so the CLI's
// --collection flag can read it.
/// The operator-confirmed Playbook, written where the CLI's --playbook can read
/// it. The document is whatever POST /api/exploit resolved from `playbookId`:
/// the saved file, owned by this operator, already normalized. The launch body
/// cannot carry a Playbook inline — one source of truth, and one that was
/// reviewed.
///
/// Note what is NOT taken from it: target, scope, capability. Those reach the
/// harness only through authArgs(), from the fields the operator filled in on
/// the launch form. The Playbook names phases; the operator names the boundary.
function playbookFile(jobId) {
  return path.join(os.tmpdir(), 'neurosploit-web', `${jobId}.playbook.json`);
}

async function materializePlaybook(body, jobId) {
  const doc = body.playbook;
  if (!doc || typeof doc !== 'object') return undefined;
  const dir = path.join(os.tmpdir(), 'neurosploit-web');
  await fsp.mkdir(dir, { recursive: true });
  const file = playbookFile(jobId);
  await fsp.writeFile(file, JSON.stringify(doc, null, 2));
  return file;
}

async function materializeCollection(body, jobId) {
  if (body.collectionPath) return body.collectionPath; // path on disk wins
  if (!body.collectionData) return undefined;
  const dir = path.join(os.tmpdir(), 'neurosploit-web');
  await fsp.mkdir(dir, { recursive: true });
  const file = path.join(dir, `${jobId}.collection.json`);
  await fsp.writeFile(file, body.collectionData);
  return file;
}


// ---------------------------------------------------------------------------
// Engagement Playbooks — the chat planner's output, validated here as well as
// in the harness.
//
// The harness compiles a Playbook and enforces the boundary; this layer is the
// second check, and it is not redundant. The planner's answer arrives here
// first, so this is where a malformed or over-reaching document is stopped
// before it is ever written to disk or shown to the operator as a plan. The
// rules below mirror `crates/harness/src/playbook.rs` deliberately: if the two
// ever disagree, the operator sees the stricter of the two, which is the
// direction a disagreement should fail in.
//
// Two properties this file is responsible for:
//
//  * Nothing a model wrote can carry authorization. The output is rebuilt from
//    an explicit key allowlist, so `authorization`, `capability`, a top-level
//    `in_scope` or any other invented field cannot survive — not because they
//    are deleted one by one, but because they are never copied.
//  * Target and scope are the operator's. They are blanked here even though the
//    harness blanks them too, because a planner proposal that showed a target
//    would read to an operator as a target that had been authorized.
// ---------------------------------------------------------------------------

const PB_CATEGORIES = [
  'recon', 'initial-access', 'credential-access', 'privesc',
  'lateral', 'data-access', 'persistence', 'impact', 'custom',
];
const PB_SCOPES = ['web', 'cloud', 'container', 'network', 'ad', 'host'];
const PB_MODES = ['run', 'whitebox', 'greybox'];

function pbCleanId(raw) {
  return String(raw ?? '')
    .trim().toLowerCase()
    .replace(/[^a-z0-9_-]/g, '-')
    .replace(/^-+|-+$/g, '');
}

function pbNum(v, max) {
  const n = Number(v);
  if (!Number.isFinite(n) || n < 0) return 0;
  return Math.min(Math.floor(n * 1000) / 1000, max);
}

/**
 * Validate and normalize a Playbook document.
 *
 * Returns { playbook, notes }. Throws an Error with `.cycle` set when the
 * phase dependencies form a cycle — the one problem with no safe reading,
 * since guessing an order would quietly reorder the engagement.
 */
function normalizePlaybook(raw) {
  const notes = [];
  const src = raw && typeof raw === 'object' ? raw : {};

  const phases = [];
  const seen = new Set();
  const incoming = Array.isArray(src.phases) ? src.phases : [];
  for (let i = 0; i < incoming.length; i += 1) {
    const ph = incoming[i] && typeof incoming[i] === 'object' ? incoming[i] : {};
    const label = String(ph.label ?? '').trim();
    const category = String(ph.goal_category ?? '').trim().toLowerCase();
    if (!PB_CATEGORIES.includes(category)) {
      notes.push(`phase '${label || `#${i + 1}`}' dropped — unknown goal category '${category}' (known: ${PB_CATEGORIES.join(', ')})`);
      continue;
    }
    const proposed = pbCleanId(ph.id);
    let id = proposed;
    if (!id || seen.has(id)) {
      id = `p${phases.length + 1}`;
      if (proposed) notes.push(`phase id '${proposed}' replaced with '${id}' (empty or duplicate)`);
    }
    seen.add(id);
    const scopes = [];
    for (const s of Array.isArray(ph.recipe_scopes) ? ph.recipe_scopes : []) {
      const v = String(s ?? '').trim().toLowerCase();
      if (!v) continue;
      if (!PB_SCOPES.includes(v)) { notes.push(`phase '${id}': unknown recipe scope '${v}' dropped`); continue; }
      if (!scopes.includes(v)) scopes.push(v);
    }
    phases.push({
      id,
      label: label || `Phase ${phases.length + 1}`,
      goal_category: category,
      recipe_scopes: scopes,
      after: Array.isArray(ph.after) ? ph.after : [],
    });
  }
  if (!phases.length) throw new Error('a Playbook needs at least one phase');

  // Dependencies: a typo is dropped, a cycle is refused.
  const valid = new Set(phases.map((x) => x.id));
  for (const ph of phases) {
    const deps = [];
    for (const d of ph.after) {
      const dep = pbCleanId(d);
      if (dep === ph.id) { notes.push(`phase '${ph.id}': dependency on itself dropped`); continue; }
      if (!valid.has(dep)) { notes.push(`phase '${ph.id}': dependency on unknown phase '${dep}' dropped`); continue; }
      if (!deps.includes(dep)) deps.push(dep);
    }
    ph.after = deps;
  }

  // Kahn, keeping document order among phases ready at the same time, so a
  // valid Playbook always normalizes to the same sequence.
  const ordered = [];
  const done = new Set();
  let rest = phases.slice();
  while (rest.length) {
    const ready = rest.filter((x) => x.after.every((d) => done.has(d)));
    if (!ready.length) {
      const err = new Error(`phase dependencies form a cycle: ${rest.map((x) => x.id).join(' \u2192 ')}`);
      err.cycle = rest.map((x) => x.id);
      throw err;
    }
    for (const x of ready) { ordered.push(x); done.add(x.id); }
    rest = rest.filter((x) => !done.has(x.id));
  }

  const checkpoints = [];
  for (const c of Array.isArray(src.checkpoints) ? src.checkpoints : []) {
    const id = pbCleanId(c);
    if (!valid.has(id)) { notes.push(`checkpoint on unknown phase '${id}' dropped`); continue; }
    if (!checkpoints.includes(id)) checkpoints.push(id);
  }

  let mode = String(src.mode ?? '').trim().toLowerCase();
  if (!mode) mode = 'run';
  else if (!PB_MODES.includes(mode)) { notes.push(`unknown mode '${mode}' — using 'run'`); mode = 'run'; }

  // Rebuilt from an allowlist: an invented key cannot survive because it is
  // never copied. `target` and `scope` stay blank — they are the operator's.
  const playbook = {
    name: String(src.name ?? '').trim(),
    target: '',
    scope: { in_scope: [], out_of_scope: '' },
    objective: String(src.objective ?? '').trim(),
    mode,
    models: (Array.isArray(src.models) ? src.models : []).map((x) => String(x ?? '').trim()).filter(Boolean),
    mcp_profile: String(src.mcp_profile ?? '').trim(),
    phases: ordered,
    checkpoints,
    limits: {
      max_minutes: pbNum(src.limits?.max_minutes, 10080),
      max_tokens: pbNum(src.limits?.max_tokens, 100_000_000),
      budget_usd: pbNum(src.limits?.budget_usd, 1_000_000),
    },
    notify: src.notify && typeof src.notify === 'object' && !Array.isArray(src.notify) ? src.notify : {},
  };
  return { playbook, notes };
}


/**
 * Apply a planner delta to a Playbook, leaving everything it did not name alone.
 *
 * An omitted key means "leave it alone" and an empty array means "make it
 * empty" — collapsing the two would make it impossible to clear a list, and
 * impossible to leave one be.
 *
 * Phases are matched by id: an id that exists is REPLACED in full, a new id is
 * appended, and `remove` deletes by id. Every phase the delta did not name is
 * carried across as the very object it already was, so a follow-up that asked
 * about two phases cannot reword the other four.
 */
function applyPlaybookEdit(current, edit) {
  const notes = [];
  const next = { ...current };
  const e = edit && typeof edit === 'object' ? edit : {};

  for (const key of ['name', 'objective', 'mode', 'mcp_profile']) {
    if (typeof e[key] === 'string') next[key] = e[key];
  }
  if (Array.isArray(e.models)) next.models = e.models.map(String);
  if (Array.isArray(e.checkpoints)) next.checkpoints = e.checkpoints.map(String);
  if (e.limits && typeof e.limits === 'object') next.limits = { ...current.limits, ...e.limits };
  if (e.notify && typeof e.notify === 'object' && !Array.isArray(e.notify)) next.notify = e.notify;

  // Target and scope are never part of a revision. They are the operator's,
  // and the harness strips them too — this is the second place, because a
  // delta is merged by key and would otherwise reach the document directly.
  next.target = current.target ?? '';
  next.scope = current.scope ?? { in_scope: [], out_of_scope: '' };

  const removed = new Set((Array.isArray(e.remove) ? e.remove : []).map((x) => pbCleanId(x)));
  const replacements = new Map();
  const appended = [];
  for (const ph of Array.isArray(e.phases) ? e.phases : []) {
    if (!ph || typeof ph !== 'object') continue;
    const id = pbCleanId(ph.id);
    if (!id) { notes.push('a revised phase had no usable id and was ignored'); continue; }
    if (removed.has(id)) { notes.push(`phase '${id}' was both revised and removed — the removal wins`); continue; }
    if ((current.phases || []).some((x) => x.id === id)) replacements.set(id, { ...ph, id });
    else appended.push({ ...ph, id });
  }

  const phases = [];
  for (const ph of current.phases || []) {
    if (removed.has(ph.id)) { notes.push(`phase '${ph.id}' removed`); continue; }
    if (replacements.has(ph.id)) { notes.push(`phase '${ph.id}' replaced`); phases.push(replacements.get(ph.id)); continue; }
    phases.push(ph); // untouched: the same object, not a re-derivation of it
  }
  for (const ph of appended) { notes.push(`phase '${ph.id}' added`); phases.push(ph); }
  next.phases = phases;

  for (const id of removed) {
    if (!(current.phases || []).some((x) => x.id === id)) notes.push(`removal of unknown phase '${id}' ignored`);
  }
  return { merged: next, notes };
}

/**
 * Push the current state onto the version stack. The newest is last.
 *
 * A version holds the document as it was BEFORE a change, so it is labelled
 * with the change that replaced it — `superseded_by` — and not with the reply
 * that produced it. Labelling it the other way round reads, in a history list,
 * as though each entry were the result of the change named beside it.
 */
function pbPushVersion(saved, supersededBy) {
  const versions = Array.isArray(saved.versions) ? saved.versions : [];
  versions.push({ at: Date.now(), superseded_by: supersededBy || '', playbook: saved.playbook });
  // Bounded: a long revision session should not grow a file without limit.
  saved.versions = versions.slice(-50);
}

async function playbookWrite(pb) {
  await fsp.mkdir(PLAYBOOK_DIR, { recursive: true });
  atomicWriteSync(path.join(PLAYBOOK_DIR, `${pb.id}.json`), JSON.stringify(pb, null, 2));
}

async function playbookRead(id) {
  if (!/^[\w-]{1,64}$/.test(id)) return null;
  return readJsonSafe(path.join(PLAYBOOK_DIR, `${id}.json`), null);
}

/// Compile a Playbook against the grant the operator is about to launch with,
/// and report what it would do — without running it.
///
/// The compile lives in the harness, so this spawns the same binary the run
/// does and reads back one JSON line. It deliberately does NOT reimplement the
/// decision here: the console's job is to show the operator the harness's
/// answer, not a second opinion that could disagree with it.
///
/// The grant flags mirror what a web run actually gets: --session-in-scope and
/// the launcher's own `lab`/`web` defaults become --in-scope/--environment/
/// --policy on the `run` subcommand, which feed the same apply_authorization.
/// Egress, sandbox and C2 are left out on purpose — none of them is part of the
/// boundary the compile checks, and the preview returns before they are read.
async function previewPlaybook(doc, grant) {
  if (!BIN) throw new Error('neurosploit binary not found — run `cargo build --release` in neurosploit-rs/');
  const target = String((grant && grant.target) || doc.target || '').trim();
  if (!target) throw new Error('set the target first — a Playbook compiles against the grant, and the grant is seeded from it');

  const dir = path.join(os.tmpdir(), 'neurosploit-web');
  await fsp.mkdir(dir, { recursive: true });
  const file = path.join(dir, `preview-${crypto.randomUUID()}.json`);
  await fsp.writeFile(file, JSON.stringify(doc, null, 2));

  const args = [
    'run', target,
    '--playbook', file,
    '--playbook-preview',
    '--environment', String((grant && grant.environment) || 'lab'),
    '--policy', String((grant && grant.policyProfile) || 'web'),
  ];
  for (const entry of (grant && grant.inScope) || []) args.push('--in-scope', String(entry));
  if (grant && grant.capability) args.push('--capability-token', String(grant.capability));

  // The authorization reference, and nothing else. It is the one value in the
  // run's environment the compile actually reads (apply_authorization), and a
  // preview that returns before any model call has no use for API keys.
  const env = {};
  const authz = engagementAuthorization();
  if (authz) env.NEUROSPLOIT_AUTHORIZATION = authz;

  try {
    const { stdout, stderr, code } = await runBinary(args, 60000, env);
    const line = stdout.split('\n').reverse().find((l) => l.startsWith('playbook-preview '));
    if (!line) {
      const why = (stderr || stdout).trim().split('\n').filter(Boolean).pop() || `exited ${code}`;
      throw new Error(why.replace(/^Error:\s*/, ''));
    }
    return JSON.parse(line.slice('playbook-preview '.length));
  } finally {
    fsp.rm(file, { force: true }).catch(() => {});
  }
}

/// Run the harness binary to completion and collect its output. Used by the
/// Playbook preview, which is a pure compile — no engagement, no streaming.
function runBinary(args, timeoutMs, env) {
  return new Promise((resolve, reject) => {
    const child = spawn(BIN, args, { cwd: ROOT, env: { ...process.env, ...(env || {}) } });
    let stdout = '';
    let stderr = '';
    const timer = setTimeout(() => { try { child.kill('SIGKILL'); } catch { /* gone */ } reject(new Error('the preview timed out')); }, timeoutMs);
    child.stdout.on('data', (c) => { stdout += c.toString('utf8'); });
    child.stderr.on('data', (c) => { stderr += c.toString('utf8'); });
    child.on('error', (err) => { clearTimeout(timer); reject(err); });
    child.on('close', (code) => { clearTimeout(timer); resolve({ stdout, stderr, code }); });
  });
}

/** Saved playbooks belonging to `owner`, newest first. */
async function playbookList(owner) {
  let names = [];
  try { names = await fsp.readdir(PLAYBOOK_DIR); } catch { return []; }
  const out = [];
  for (const n of names) {
    if (!n.endsWith('.json')) continue;
    const pb = await readJsonSafe(path.join(PLAYBOOK_DIR, n), null);
    if (!pb || pb.owner !== owner) continue;
    out.push({
      id: pb.id,
      name: pb.playbook?.name || 'Untitled playbook',
      at: pb.at || 0,
      phases: (pb.playbook?.phases || []).length,
      gated: (pb.playbook?.checkpoints || []).length,
      // A saved Playbook is ARMED, never running. There is no state here that
      // a run could be started from without the operator pressing Run.
      armed: true,
    });
  }
  return out.sort((a, b) => b.at - a.at);
}

function playbookOwner(req) {
  return (req.authUser && req.authUser.username) || 'dev';
}

// ---------------------------------------------------------------------------
// Agent library — read agents_md/{vulns,ai,infra,code,chains,recon,meta}/*.md
// and classify each into a lead category the UI can group + toggle.
// ---------------------------------------------------------------------------

const KIND_DIRS = {
  vulns: 'vuln',
  ai: 'ai',
  infra: 'infra',
  code: 'code',
  chains: 'chain',
  recon: 'recon',
  meta: 'meta',
};

// Ordered classifier: first matching rule wins. Mirrors the vocabulary used
// throughout agents_md/ so every agent lands in a sensible bucket for the
// lead board (screenshot-style category groups).
const CATEGORY_RULES = [
  [/^(llm_|mcp_|n8n_|redteam_|skill_|prompt_injection|ml_model_inversion|vector_db_injection)/, 'LLM Application'],
  [/^(xss_|dom_xss|blind_xss|mutation_xss|dom_clobbering|postmessage_vulnerability)/, 'Cross-Site Scripting'],
  [/^(jwt_|oauth_|oidc_|saml_|session_fixation|mfa_bypass|two_factor|twofa_|captcha_bypass|brute_force|default_credentials|weak_password|weak_jwt_secret|login_sqli_bypass|timing_side_channel_auth|timing_attack|refresh_token_abuse|auth_bypass|password_reset_poisoning)/, 'Auth & Session'],
  [/^(idor|bola|bfla|access_control_bypass|privilege_escalation|forced_browsing|authenticated_surface_exploit|exposed_admin_panel|spa_hidden_admin|mass_assignment|register_privilege_mass_assign|api_excessive_data|excessive_data_exposure|account_takeover_chain)/, 'Broken Access Control'],
  [/^(business_logic|spa_business_logic|coupon_logic_abuse|price_manipulation|workflow_step_skip|race_condition|idempotency_key_abuse|account_registration_and_forms)/, 'Business Logic'],
  [/^(sqli_|nosql_injection|ldap_injection|xpath_injection|xslt_injection|ssti|command_injection|log_injection|crlf_injection|header_injection|email_injection|smtp_injection|soap_injection|orm_injection|expression_language_injection|graphql_injection|css_injection|html_injection|csv_injection|formula_injection_excel|dangling_markup_injection|client_side_template_injection|server_side_prototype_pollution|prototype_pollution|xxe|path_traversal|^lfi$|^rfi$|zip_slip|log4shell_jndi|pickle_deserialization|insecure_deserialization|yaml_deserialization|type_juggling)/, 'Injection'],
  [/^(ssrf|gcp_metadata_ssrf|azure_imds_exposure|aws_imds_v2_bypass|host_header_injection|http_smuggling|http_desync|http2_request_smuggling|h2c_smuggling|reverse_proxy_path_confusion|websocket_)/, 'SSRF & Network'],
  [/^(graphql_|api_rate_limiting|rest_api_versioning|api_key_exposure|exposed_api_docs|spa_api_discovery|param_miner|parameter_pollution|grpc_reflection_exposure|api_bola)/, 'API & GraphQL'],
  [/^(aws_|azure_|gcp_|s3_bucket|gcs_bucket_misconfig|k8s_|docker_socket_exposure|container_escape|cloud_|terraform_state_exposure|helm_secret_exposure|ecr_public_exposure|serverless_|ci_cd_secret_leak|ad_)/, 'Cloud & Infra'],
  [/^(clickjacking|tabnabbing|cors_misconfig|insecure_cookie_flags|security_headers|subdomain_takeover|open_redirect|second_order_redirect|oauth_open_redirect_chain|csrf)/, 'Client-Side'],
  [/^(weak_encryption|weak_hashing|weak_random|padding_oracle|ecb_pattern_leak|ssl_issues|cleartext_transmission)/, 'Cryptography'],
  [/^(rate_limit|graphql_dos|regex_dos|range_header_dos|web_cache_poisoning_dos|llm_model_dos)/, 'Rate Limiting & DoS'],
  [/^(cache_poisoning|cdn_cache_key_poisoning|web_cache_deception|insecure_cdn|byte_range_cache|edge_side_includes)/, 'Cache & CDN'],
  [/^(cve_|eol_|version_disclosure|wordpress_audit|joomla_audit|drupal_audit|cms_|outdated_|dependency_confusion|typosquatting_package|vulnerable_dependency|git_exposed_repo|git_svn_exposure_app|source_code_disclosure|backup_file_exposure|env_file_exposure|debug_mode|aspnet_|appserver_exposure|misconfig_|iis_|information_disclosure|sensitive_data_exposure|directory_listing)/, 'Recon & Fingerprint'],
  [/^linux_/, 'Linux Host'],
  [/^windows_/, 'Windows Host'],
];

function classify(name, kind) {
  if (name.startsWith('custom_')) return 'Custom Leads'; // generated via /api/leads/generate
  if (kind === 'chain') return 'Attack Chains';
  if (kind === 'recon') return 'Recon';
  if (kind === 'code') return 'Code Review';
  if (kind === 'meta') return 'Meta & Reporting';
  if (kind === 'ai') return 'LLM Application';
  for (const [re, cat] of CATEGORY_RULES) {
    if (re.test(name)) return cat;
  }
  return 'Other';
}

function extractTitle(text, fallback) {
  const m = text.match(/^#\s+(.+?)\s*$/m);
  return m ? m[1].trim() : fallback;
}
function extractCwe(text) {
  const m = text.match(/CWE-\d+/);
  return m ? m[0] : '';
}

let agentCache = null;
let agentCacheAt = 0;

async function loadAgents() {
  const now = Date.now();
  if (agentCache && now - agentCacheAt < 5000) return agentCache;

  const agents = [];
  for (const [dir, kind] of Object.entries(KIND_DIRS)) {
    const full = path.join(AGENTS_DIR, dir);
    let entries = [];
    try {
      entries = await fsp.readdir(full);
    } catch {
      continue;
    }
    for (const file of entries) {
      if (!file.endsWith('.md')) continue;
      const name = file.slice(0, -3);
      const text = await fsp.readFile(path.join(full, file), 'utf8').catch(() => '');
      agents.push({
        id: name,
        name,
        title: extractTitle(text, name),
        cwe: extractCwe(text),
        kind,
        category: classify(name, kind),
      });
    }
  }
  agents.sort((a, b) => a.name.localeCompare(b.name));

  const byCategory = new Map();
  for (const a of agents) {
    if (!byCategory.has(a.category)) byCategory.set(a.category, []);
    byCategory.get(a.category).push(a);
  }
  // Selectable leads only (exclude meta/orchestration from the pentest board —
  // they're internal doctrine agents, not testable "leads").
  const LEAD_ORDER = [
    'Custom Leads',
    'Business Logic', 'Broken Access Control', 'Injection', 'Cross-Site Scripting',
    'LLM Application', 'Auth & Session', 'SSRF & Network', 'API & GraphQL',
    'Cloud & Infra', 'Client-Side', 'Cryptography', 'Rate Limiting & DoS',
    'Cache & CDN', 'Recon & Fingerprint', 'Linux Host', 'Windows Host',
    'Attack Chains', 'Code Review', 'Recon', 'Other',
  ];
  const categories = LEAD_ORDER
    .filter((c) => byCategory.has(c) && c !== 'Meta & Reporting')
    .map((c) => ({ category: c, agents: byCategory.get(c) }));

  agentCache = { total: agents.length, agents, categories };
  agentCacheAt = now;
  return agentCache;
}

// ---------------------------------------------------------------------------
// Custom leads — "+ Custom lead" generates a REAL specialist-agent markdown
// file (same format agents_md/vulns/*.md uses) via the `claude` CLI on the
// operator's Anthropic subscription, so a custom lead is an actual pinnable
// agent, not just free text folded into --focus. Mirrors the exact one-shot
// invocation harness::models::cli_login_status() uses for the same CLI.
// ---------------------------------------------------------------------------

const GEN_MODEL = 'claude-opus-4-8'; // matches Session::default() in app/src/repl.rs
const GEN_TIMEOUT_MS = 90_000;

function slugify(s) {
  return (s || '').toLowerCase().replace(/[^a-z0-9]+/g, '_').replace(/^_+|_+$/g, '').slice(0, 40) || 'lead';
}

function buildSkillGenPrompt(description) {
  return `Write ONE new security-testing specialist-agent file for this custom lead, in EXACTLY this markdown shape and nothing else — no code fences around the whole thing, no preamble, no explanation, just the file content starting at the first line:

# <Short Title> Agent
## User Prompt
You are testing **{target}** for <the specific vulnerability class this lead targets>.
**Recon Context:**
{recon_json}
**METHODOLOGY:**
### 1. <step name>
- <concrete technique>
### 2. <step name>
- <concrete technique>
(as many numbered steps as the vuln class actually needs — terse, technical, no filler)
### Report
\`\`\`
FINDING:
- Title: ...
- Severity: ...
- CWE: CWE-<pick the single most fitting CWE number>
- Endpoint: [URL]
- Evidence: ...
- Impact: ...
- Remediation: ...
\`\`\`
## System Prompt
<one paragraph: the agent's persona plus the ONE calibration rule that stops it from reporting a finding without real proof>

The operator's custom lead request, verbatim: "${description}"

Match the doctrine style of NeuroSploit's other agents_md/vulns/*.md files: terse, technical, no marketing language, one CWE, a real report template.

Do not use any tools (no file writes, no bash, no search) — this is a pure text-completion task. Respond with ONLY the markdown file content above, nothing before it and nothing after it.`;
}

function generateCustomLead(description) {
  return new Promise((resolve, reject) => {
    if (!binaryOnPath('claude')) {
      return reject(new Error("claude CLI not found on PATH — install Claude Code and run `claude` to log in first"));
    }
    // No --dangerously-skip-permissions here: this is a pure text-completion
    // call (no bash/file tools needed), and granting tool access made claude
    // try to write the file itself and narrate doing so instead of just
    // returning text — see buildSkillGenPrompt()'s explicit "no tools" line.
    const child = spawn('claude', ['-p', '--model', GEN_MODEL, '--output-format', 'text'], { env: process.env });
    let out = '', err = '';
    const timer = setTimeout(() => { child.kill('SIGKILL'); reject(new Error('generation timed out')); }, GEN_TIMEOUT_MS);
    child.stdout.on('data', (c) => { out += c; });
    child.stderr.on('data', (c) => { err += c; });
    child.on('error', (e) => { clearTimeout(timer); reject(new Error(`claude CLI failed to start: ${e.message}`)); });
    child.on('close', (code) => {
      clearTimeout(timer);
      if (!out.trim()) return reject(new Error(err.trim() || `claude exited ${code} with no output — is it logged in? run \`claude\` once to check.`));
      resolve(out);
    });
    child.stdin.write(buildSkillGenPrompt(description));
    child.stdin.end();
  });
}

function binaryOnPath(bin) {
  const dirs = (process.env.PATH || '').split(path.delimiter);
  return dirs.some((d) => { try { return fs.existsSync(path.join(d, bin)); } catch { return false; } });
}




// ---------------------------------------------------------------------------
// Engagement authorization — reference + optional signed letter. Sent to every
// run as NEUROSPLOIT_AUTHORIZATION: recorded in the audit trail and given to
// the models as rules-of-engagement context. It never widens scope.
// ---------------------------------------------------------------------------
const AUTH_DIR = path.join(CONFIG_DIR, 'authorization');
const AUTH_EXT = new Set(['.pdf', '.png', '.jpg', '.jpeg', '.docx', '.doc', '.txt', '.md', '.odt']);
let authzCfg = {};
function engagementAuthorization() {
  const a = authzCfg || {};
  if (!a.authRef && !a.authLetter) return '';
  if (a.authExpires && Date.parse(a.authExpires) && Date.parse(a.authExpires) + 86400000 < Date.now()) return '';
  const parts = [];
  if (a.authRef) parts.push(String(a.authRef).trim());
  if (a.authLetter?.name) parts.push(`engagement letter "${a.authLetter.name}" (sha256 ${String(a.authLetter.sha256 || '').slice(0, 16)}…)`);
  if (a.authSigner) parts.push(`signed by ${String(a.authSigner).trim()}`);
  if (a.authExpires) parts.push(`valid until ${a.authExpires}`);
  return parts.join(' · ').slice(0, 800);
}
async function loadAuthzCfg() { try { authzCfg = await readConfigObj('guardrails'); } catch { authzCfg = {}; } }
loadAuthzCfg();


// ---------------------------------------------------------------------------
// Continuous testing — watch each enabled repository's open PRs and new
// commits, triage every change by security relevance, and test only the ones
// above the repository's threshold. Uses the GitHub integration's token.
// ---------------------------------------------------------------------------
const CONT_SENSITIVE_PATHS = [
  [/auth|login|logout|session|token|jwt|oauth|saml|sso|password|passwd|credential|mfa|otp/i, 25, 'authentication / session code'],
  [/permission|authoriz|acl|rbac|role|policy|guard|middleware|interceptor/i, 22, 'access-control code'],
  [/route|router|controller|handler|endpoint|views?\.|api\/|graphql|resolver/i, 14, 'request handlers / routes'],
  [/sql|query|repository|dao|orm|model|migration|db\//i, 12, 'database access'],
  [/upload|file|storage|s3|blob|path/i, 10, 'file handling'],
  [/crypt|cipher|hash|random|secret|key|cert|tls|ssl/i, 16, 'cryptography / secrets'],
  [/serializ|deserializ|pickle|marshal|yaml|xml|parser/i, 14, 'parsing / deserialization'],
  [/exec|shell|command|process|subprocess|spawn|template|render/i, 16, 'command execution / templating'],
  [/(^|\/)\.env|config|settings|\.ya?ml$|\.toml$|\.ini$|Dockerfile|docker-compose|\.tf$|helm|k8s/i, 10, 'configuration / infrastructure'],
  [/(^|\/)\.github\/workflows|\.gitlab-ci|Jenkinsfile|\.circleci/i, 14, 'CI pipeline'],
  [/(^|\/)(package\.json|requirements[^/]*\.txt|pyproject\.toml|go\.mod|Cargo\.toml|pom\.xml|build\.gradle|Gemfile|composer\.json)$/i, 10, 'dependency manifest'],
];
const CONT_DIFF_PATTERNS = [
  [/\b(eval|exec)\s*\(|new Function\(|os\.system|subprocess\.|child_process|Runtime\.getRuntime|ProcessBuilder|shell=True/, 22, 'code/command execution call'],
  [/(SELECT|INSERT|UPDATE|DELETE)\s.+(\+\s*\w|\$\{|%s|f"|format\()/i, 20, 'SQL built from input'],
  [/innerHTML|dangerouslySetInnerHTML|v-html|\|\s*safe\b|mark_safe|html_safe|document\.write/, 16, 'raw HTML sink'],
  [/pickle\.loads?|yaml\.load\((?!.*SafeLoader)|ObjectInputStream|unserialize\(|Marshal\.load|BinaryFormatter/, 20, 'unsafe deserialization'],
  [/verify\s*=\s*False|rejectUnauthorized\s*:\s*false|InsecureSkipVerify|CERT_NONE/, 18, 'TLS verification disabled'],
  [/csrf_exempt|@csrf\.exempt|csrf\s*:\s*false|disable\(\)\.csrf|permitAll\(\)|AllowAnonymous|@PermitAll|skip_before_action\s*:authenticate/, 20, 'protection explicitly disabled'],
  [/Access-Control-Allow-Origin['"]?\s*[:,]\s*['"]\*|cors\(\{?\s*origin\s*:\s*(true|['"]\*)/i, 12, 'permissive CORS'],
  [/\b(md5|sha1)\s*\(|Math\.random\(\)|random\.random\(/i, 10, 'weak crypto / randomness'],
  [/(api[_-]?key|secret|password|token)\s*[:=]\s*['"][^'"]{8,}/i, 18, 'hard-coded secret'],
  [/redirect\(|res\.redirect|sendRedirect|Location:/i, 8, 'redirect handling'],
  [/open\(|readFile|sendFile|send_file|Path\.Combine|path\.join\(.*req/i, 8, 'file access from input'],
];
const CONT_SKIP = /\.(md|rst|txt|adoc|png|jpe?g|gif|svg|ico|lock)$|(^|\/)(docs?|tests?|__tests__|spec|fixtures|examples?)\//i;

function contTriage(files) {
  const reasons = new Map();
  let score = 0; let changed = 0; let relevant = 0;
  for (const f of files || []) {
    const name = String(f.filename || '');
    changed += (f.additions || 0) + (f.deletions || 0);
    if (CONT_SKIP.test(name) || /(^|\/)(package-lock\.json|yarn\.lock|pnpm-lock\.yaml|Cargo\.lock|go\.sum|poetry\.lock)$/.test(name)) continue;
    relevant += 1;
    for (const [re, w, why] of CONT_SENSITIVE_PATHS) if (re.test(name) && !reasons.has(why)) { reasons.set(why, name); score += w; }
    const added = String(f.patch || '').split('\n').filter((l) => l.startsWith('+') && !l.startsWith('+++')).join('\n');
    for (const [re, w, why] of CONT_DIFF_PATTERNS) if (re.test(added) && !reasons.has(why)) { reasons.set(why, name); score += w; }
  }
  if (!relevant) return { score: 0, level: 'none', reasons: ['only docs, tests or lockfiles changed'], files: (files || []).length, changed };
  if (changed > 400) score += 8; else if (changed > 100) score += 4;
  score = Math.min(100, score);
  const level = score >= 60 ? 'high' : score >= 30 ? 'medium' : score > 0 ? 'low' : 'none';
  return { score, level, reasons: [...reasons.entries()].map(([why, file]) => `${why} — ${file}`), files: (files || []).length, changed };
}

let contState = { repos: {}, seen: {}, events: [] };
let contRunning = 0;
const contQueue = [];
async function contLoad() { try { const c = await readConfigObj('continuous'); contState = { repos: c.repos || {}, seen: c.seen || {}, events: c.events || [] }; } catch { /* first run */ } }
async function contSave() { contState.events = contState.events.slice(0, 200); await withConfigLock('continuous', () => writeConfig('continuous', contState)); }
contLoad();

async function contToken() {
  try { const list = await readConfig('integrations'); return (list.find((i) => i.id === 'github')?.config?.token || process.env.GITHUB_TOKEN || '').trim(); } catch { return (process.env.GITHUB_TOKEN || '').trim(); }
}
function contOwnerRepo(url) {
  const m = String(url || '').trim().replace(/\.git$/, '').match(/(?:github\.com[/:])?([\w.-]+)\/([\w.-]+)\/?$/);
  return m ? `${m[1]}/${m[2]}` : null;
}
async function contGh(pathname) {
  const token = await contToken();
  const r = await fetch(`https://api.github.com${pathname}`, { headers: { Accept: 'application/vnd.github+json', 'User-Agent': 'neurosploit-console', ...(token ? { Authorization: `Bearer ${token}` } : {}) } });
  if (!r.ok) throw new Error(`GitHub ${r.status} on ${pathname.split('?')[0]}`);
  return r.json();
}

function contEvent(ev) {
  const e = { id: crypto.randomUUID(), at: Date.now(), ...ev };
  contState.events.unshift(e);
  return e;
}

async function contLaunch(e) {
  if (contRunning >= 1) { e.status = 'queued'; contQueue.push(e); return; }
  contRunning += 1;
  e.status = 'testing';
  const cfg = contState.repos[e.repoId] || {};
  try {
    let job;
    if (e.type === 'pr') {
      const args = ['pr', e.repo, String(e.number)];
      if (cfg.comment) args.push('--comment');
      if (cfg.failOn) args.push('--fail-on', cfg.failOn);
      job = await startJob({ rawArgs: args, target: e.repo, name: `${e.repo} PR #${e.number}`, mode: 'pr' });
    } else {
      job = await startJobViaRepl({
        mode: 'whitebox', target: e.repo, repo: e.repo, name: `${e.repo}@${e.sha.slice(0, 7)}`,
        objective: `Continuous test of commit ${e.sha.slice(0, 7)} (${e.title}). Focus on the changed code: ${e.triage.reasons.slice(0, 6).join('; ')}.`,
      });
    }
    e.jobId = job.id;
    // Free the slot (and start the next queued change) when the job finishes.
    const poll = setInterval(() => {
      if (job.runId) e.runId = job.runId;
      if (job.done) {
        clearInterval(poll);
        e.status = job.exitCode === 2 ? 'blocked' : job.exitCode && job.exitCode !== 0 ? 'error' : 'done';
        e.findings = (job.findings || []).length;
        contRunning = Math.max(0, contRunning - 1);
        contSave();
        const next = contQueue.shift();
        if (next) contLaunch(next);
      }
    }, 5000);
  } catch (err) {
    e.status = 'error'; e.error = err.message;
    contRunning = Math.max(0, contRunning - 1);
  }
  await contSave();
}

// One pass over a repository. `baseline` marks what exists as seen without testing.
async function contScan(repo, { baseline = false, force = false } = {}) {
  const cfg = contState.repos[repo.id];
  const or = contOwnerRepo(repo.url);
  if (!cfg || !or) return { error: or ? 'not enabled' : 'only GitHub repositories can be monitored' };
  cfg.lastScan = Date.now();
  const found = [];
  try {
    if (cfg.prs !== false) {
      const prs = await contGh(`/repos/${or}/pulls?state=open&sort=updated&direction=desc&per_page=10`);
      for (const pr of prs) {
        const key = `${repo.id}|pr|${pr.number}|${pr.head?.sha}`;
        if (contState.seen[key] && !force) continue;
        contState.seen[key] = Date.now();
        if (baseline) continue;
        const files = await contGh(`/repos/${or}/pulls/${pr.number}/files?per_page=100`);
        found.push({ type: 'pr', number: pr.number, sha: pr.head?.sha || '', title: pr.title, author: pr.user?.login, url: pr.html_url, files });
      }
    }
    if (cfg.commits !== false) {
      const branch = cfg.branch || repo.branch || 'main';
      const commits = await contGh(`/repos/${or}/commits?sha=${encodeURIComponent(branch)}&per_page=5`);
      for (const c of commits) {
        const key = `${repo.id}|commit|${c.sha}`;
        if (contState.seen[key] && !force) continue;
        contState.seen[key] = Date.now();
        if (baseline) continue;
        const full = await contGh(`/repos/${or}/commits/${c.sha}`);
        found.push({ type: 'commit', sha: c.sha, title: String(c.commit?.message || '').split('\n')[0], author: c.author?.login || c.commit?.author?.name, url: c.html_url, files: full.files || [] });
      }
    }
    cfg.lastError = '';
  } catch (err) {
    cfg.lastError = err.message;
    await contSave();
    return { error: err.message };
  }
  const threshold = Number(cfg.threshold ?? 30);
  for (const it of found) {
    const triage = contTriage(it.files);
    const e = contEvent({ repoId: repo.id, repo: or, type: it.type, number: it.number, sha: it.sha, title: it.title, author: it.author, url: it.url, triage, status: 'skipped' });
    delete e.files;
    if (triage.score >= threshold && cfg.autoTest !== false) await contLaunch(e);
  }
  await contSave();
  return { found: found.length };
}

// Scheduler: each enabled repository at its own interval (minimum 2 minutes).
async function contPoll() {
  if (!Object.values(contState.repos).some((c) => c.enabled)) return;
  let repos = [];
  try { repos = await readConfig('repos'); } catch { return; }
  for (const r of repos) {
    const c = contState.repos[r.id];
    if (!c?.enabled) continue;
    const every = Math.max(120, Number(c.interval) || 600) * 1000;
    if (Date.now() - (c.lastScan || 0) >= every) await contScan(r).catch(() => {});
  }
}

// ---------------------------------------------------------------------------
// Source excerpts for white-box findings — the real file around the line the
// finding points at. Read-only, confined to the run's repository root.
// ---------------------------------------------------------------------------
async function sourceRootFor(id) {
  const tries = [];
  const dir = safeRunDir(id);
  if (dir) {
    for (const f of ['launch.json', 'meta.json']) {
      const j = await readJsonSafe(path.join(dir, f), null);
      for (const v of [j?.repo, j?.target, j?.workdir]) if (typeof v === 'string' && v.startsWith('/')) tries.push(v);
    }
  }
  // Another run of the same target may have recorded its absolute path.
  const slug = id.replace(/^ns-\d+-/, '');
  try {
    const runs = await listRuns();
    for (const r of runs) if (String(r.id).endsWith(slug) && String(r.target || '').startsWith('/')) tries.push(r.target);
  } catch { /* best effort */ }
  // Last resort: rebuild "/srv/my-app" from the slug "srv_my_app".
  const parts = slug.split('_').filter(Boolean);
  if (parts.length > 1) {
    const head = `/${parts[0]}/`;
    tries.push(head + parts.slice(1).join('-'), head + parts.slice(1).join('_'), `/${parts.join('/')}`);
  }
  for (const t of tries) { try { if (fs.statSync(t).isDirectory()) return fs.realpathSync(t); } catch { /* next */ } }
  return null;
}

async function sourceExcerpt(id, file, line, context, hints = []) {
  const root = await sourceRootFor(id);
  if (!root) return { error: 'source repository not found on this machine' };
  const rel = String(file || '').replace(/^\.\/+/, '');
  if (!rel || rel.includes('\0')) return { error: 'no file' };
  let full;
  try { full = fs.realpathSync(path.resolve(root, rel)); } catch { return { error: 'file not found in the repository', root }; }
  if (full !== root && !full.startsWith(root + path.sep)) return { error: 'outside the repository' };
  const st = fs.statSync(full);
  if (!st.isFile() || st.size > 2_000_000) return { error: 'not a readable source file' };
  const text = await fsp.readFile(full, 'utf8');
  if (text.includes('\0')) return { error: 'binary file' };
  const lines = text.split(/\r?\n/);
  let ln = Math.max(1, Math.min(lines.length, Number(line) || 1));
  // The agent's line number can drift from the file; its evidence snippet does
  // not. Anchor on the evidence lines nearest the reported line.
  const hot = [];
  const norm = (t) => String(t || '').trim().replace(/\s+/g, ' ');
  for (const h of (hints || []).map(norm).filter((h) => h.length >= 8).slice(0, 6)) {
    let best = -1;
    lines.forEach((l, i) => { if (norm(l) === h && (best < 0 || Math.abs(i + 1 - ln) < Math.abs(best + 1 - ln))) best = i; });
    if (best >= 0 && Math.abs(best + 1 - ln) <= 200) hot.push(best + 1);
  }
  if (hot.length) { hot.sort((a, b) => a - b); ln = hot[hot.length - 1]; }
  const ctx = Math.max(3, Math.min(40, Number(context) || 12));
  const start = Math.max(1, ln - ctx);
  const end = Math.min(lines.length, ln + ctx);
  return { file: rel, line: ln, hot: hot.length ? hot : [ln], anchored: hot.length > 0, start, total: lines.length, lines: lines.slice(start - 1, end) };
}

// ---------------------------------------------------------------------------
// Subscription CLIs — is the local agentic CLI installed and logged in?
// Mirrors harness::models::cli_login_status so the console reports exactly
// what a run will see: same binary, same arguments, same auth-error words.
// ---------------------------------------------------------------------------
const SUB_CLIS = [
  { provider: 'anthropic', label: 'Claude Code', bin: 'claude', args: ['-p', '--output-format', 'text', '--dangerously-skip-permissions'], stdin: true, login: 'claude  →  /login' },
  { provider: 'openai', label: 'Codex', bin: 'codex', args: ['exec', '--dangerously-bypass-approvals-and-sandbox', '-'], stdin: true, login: 'codex login' },
  { provider: 'xai', label: 'Grok CLI', bin: 'grok', args: ['-p'], stdin: true, login: 'grok  →  log in' },
  { provider: 'gemini', label: 'Gemini CLI', bin: 'gemini', args: ['-p'], stdin: true, login: 'gemini  →  sign in with Google' },
  { provider: 'opencode', label: 'OpenCode', bin: 'opencode', args: ['run', '--auto', 'Reply with exactly: OK'], stdin: false, login: 'opencode auth login' },
  { provider: 'nous', label: 'Hermes (Nous)', bin: 'hermes', args: ['chat', '--provider', 'nous', '-Q', '--yolo', '-q', 'Reply with exactly: OK'], stdin: false, login: 'hermes  →  log in' },
];
const SUB_AUTH_ERRORS = ['not logged in', 'please log in', 'please login', 'run /login', 'authenticate', 'authentication', 'unauthorized',
  'not authenticated', 'no credit', 'credit balance', 'invalid api key', 'no api key', 'sign in', 'session expired', 'logged out'];
const subChecks = new Map(); // provider → last result, so the page shows it after a reload

function checkSubscription(cli) {
  return new Promise((resolve) => {
    if (!binaryOnPath(cli.bin)) return resolve({ status: 'not_installed', detail: `\`${cli.bin}\` is not on PATH` });
    const started = Date.now();
    let out = '';
    let child;
    try {
      child = spawn(cli.bin, cli.args, { env: process.env, stdio: ['pipe', 'pipe', 'pipe'] });
    } catch (e) { return resolve({ status: 'unknown', detail: e.message }); }
    const timer = setTimeout(() => { child.kill('SIGKILL'); resolve({ status: 'unknown', detail: 'no answer within 45 s' }); }, 45000);
    child.stdout.on('data', (c) => { if (out.length < 200000) out += c; });
    child.stderr.on('data', (c) => { if (out.length < 200000) out += c; });
    child.on('error', (e) => { clearTimeout(timer); resolve({ status: 'unknown', detail: e.message }); });
    child.on('close', (code) => {
      clearTimeout(timer);
      const text = out.toLowerCase();
      const ms = Date.now() - started;
      const hit = SUB_AUTH_ERRORS.find((k) => text.includes(k));
      if (hit) return resolve({ status: 'not_logged_in', detail: `the CLI answered "${hit}"`, ms });
      if (code === 0 && text.trim()) return resolve({ status: 'logged_in', detail: text.includes('ok') ? 'answered the test prompt' : 'answered', ms });
      resolve({ status: 'unknown', detail: code === 0 ? 'empty answer' : `exited with code ${code}`, ms });
    });
    child.stdin.on('error', () => {});
    if (cli.stdin) child.stdin.end('Reply with exactly: OK'); else child.stdin.end();
  });
}

// ---------------------------------------------------------------------------
// Runs — read runs/<id>/{meta,status,findings}.json
// ---------------------------------------------------------------------------

async function readJsonSafe(p, fallback) {
  try {
    return JSON.parse(await fsp.readFile(p, 'utf8'));
  } catch {
    return fallback;
  }
}

// runId -> launch mode, from the persisted web-job records. The CLI does not
// write the mode into the run dir, so without this a whitebox run shows up as
// blackbox in the Pentests list.
function runModes() {
  const map = new Map();
  try {
    for (const f of fs.readdirSync(JOBS_DIR)) {
      if (!f.endsWith('.json')) continue;
      try {
        const j = JSON.parse(fs.readFileSync(path.join(JOBS_DIR, f), 'utf8'));
        if (j.runId && j.launch && j.launch.mode) map.set(j.runId, j.launch.mode);
      } catch { /* skip a corrupt record */ }
    }
  } catch { /* no persisted jobs */ }
  return map;
}

// A target that is really a filesystem path means a source/whitebox run. The
// target may be stored either absolute ("/opt/app") or as the id slug
// ("opt_app"), so both shapes are recognised.
function looksLikeSourcePath(t) {
  const s = String(t || '').trim();
  if (!s) return false;
  if (s.startsWith('/')) return true;
  return /^(opt|home|var|usr|srv|root|tmp|mnt|app|sites|workspace|projects|code|src|repos?)[_/]/i.test(s);
}

const RUN_HEARTBEAT_MS = 90_000;
// A persisted job that was interrupted by a restart deliberately keeps done=false
// so POST /api/exploit/:id/resume can reuse the same job object. It is NOT live.
// Every state surface (sidebar, detail, stats, SSE snapshot) must use the same
// liveness test or the UI says "running" in one place and "interrupted" in
// another.
function jobIsLive(job) {
  return !!job && !job.done && !job.interrupted;
}
function runHasFreshHeartbeat(dir) {
  try {
    if ((Date.now() - fs.statSync(path.join(dir, 'audit.jsonl')).mtimeMs) < RUN_HEARTBEAT_MS) return true;
  } catch { /* fall through to dir mtime */ }
  try {
    return (Date.now() - fs.statSync(dir).mtimeMs) < RUN_HEARTBEAT_MS;
  } catch { return false; }
}
function jobLiveness() {
  const live = new Set();
  const interrupted = new Set();
  const tracked = new Map();
  for (const j of jobs.values()) {
    if (!j.runId) continue;
    tracked.set(j.runId, j);
    if (jobIsLive(j)) live.add(j.runId);
    else if (j.interrupted) interrupted.add(j.runId);
  }
  return { live, interrupted, tracked };
}
function effectiveRunState(id, dir, rawState, liveness) {
  const state = rawState || 'unknown';
  if (liveness.live.has(id)) return 'running';
  if (liveness.interrupted.has(id)) return 'interrupted';
  if (state === 'running') {
    // A job this server already knows to be finished/interrupted is never
    // resurrected by a fresh file mtime. A CLI-launched run (not owned by a
    // console job) stays live while its run directory has a recent heartbeat.
    const owner = liveness.tracked.get(id);
    if (owner) return owner.done ? owner.lifecycleState() : 'interrupted';
    return runHasFreshHeartbeat(dir) ? 'running' : 'interrupted';
  }
  return state;
}

async function listRuns() {
  const modes = runModes();
  let ids = [];
  try {
    ids = (await fsp.readdir(RUNS_DIR)).filter((d) => d.startsWith('ns-'));
  } catch {
    return [];
  }
  const liveness = jobLiveness();
  const liveJobs = new Map();
  for (const j of jobs.values()) {
    if (j.runId && jobIsLive(j)) liveJobs.set(j.runId, j);
  }
  const runs = await Promise.all(ids.map(async (id) => {
    const dir = path.join(RUNS_DIR, id);
    const [meta, status, findings] = await Promise.all([
      readJsonSafe(path.join(dir, 'meta.json'), {}),
      readJsonSafe(path.join(dir, 'status.json'), {}),
      readJsonSafe(path.join(dir, 'findings.json'), []),
    ]);
    const tsMatch = id.match(/^ns-(\d+)-/);
    const ts = tsMatch ? Number(tsMatch[1]) : 0;
    const sevCount = {};
    for (const f of findings) sevCount[f.severity] = (sevCount[f.severity] || 0) + 1;
    const state = effectiveRunState(id, dir, status.state, liveness);
    const owner = liveJobs.get(id);
    // The target is often absent from status/meta for CLI runs; fall back to
    // the id slug, and use that same effective target for the mode heuristic.
    const target = status.target || meta.target || id.replace(/^ns-\d+-/, '');
    return {
      id,
      ...(owner ? { jobId: owner.id } : {}),
      ts,
      name: engagementNames.get(id) || owner?.name || '',
      target,
      projectId: runProjects.get(id) || null,
      state,
      // Persisted launch mode when known; otherwise a source-path target ("/opt/app")
      // is a whitebox run, anything else is treated as blackbox.
      mode: modes.get(id) || (looksLikeSourcePath(target) ? 'whitebox' : 'run'),
      findings: Math.max(findings.length, owner && jobIsLive(owner) ? (owner.findings || []).length : 0),
      severities: sevCount,
      hasReport: fs.existsSync(path.join(dir, 'report.html')) || fs.existsSync(path.join(dir, 'report.pdf')),
      engagement: status.engagement || null,
    };
  }));
  // A brand-new live job hasn't written its run dir yet (the run id is only
  // known after recon prints it). Surface those in-memory running jobs so the
  // engagement shows in the sidebar the moment it starts, not minutes later.
  const onDisk = new Set(ids);
  for (const j of jobs.values()) {
    if (!jobIsLive(j)) continue;
    if (j.runId && onDisk.has(j.runId)) continue; // already covered above
    const sevCount = {};
    for (const f of j.findings || []) sevCount[f.severity] = (sevCount[f.severity] || 0) + 1;
    runs.push({
      id: j.runId || j.id,
      jobId: j.id,
      ts: Math.floor((j.startedAt || Date.now()) / 1000),
      name: j.name || '',
      target: j.target || '',
      projectId: j.projectId || null,
      state: 'running',
      mode: modes.get(j.runId) || j.launch?.mode || 'run',
      findings: (j.findings || []).length,
      severities: sevCount,
      hasReport: false,
    });
  }
  // Merge workflow runs from PostgreSQL into the pentests list
  if (pgPool) {
    try {
      const wfRes = await pgQuery(`SELECT w.id, w.workflow_id, w.target_url, w.title, w.status, w.source, w.created_at, w.started_at, w.finished_at,
        (SELECT count(*) FROM workflow_workers ww WHERE ww.workflow_id = w.id) as worker_count,
        w.tokens_in, w.tokens_out, w.cost_usd
        FROM workflows w ORDER BY w.created_at DESC LIMIT 200`);
      const onDiskWf = new Set(runs.map(r => r.id));
      for (const wf of (wfRes?.rows || [])) {
        const fakeId = `wf-${wf.workflow_id}`;
        if (onDiskWf.has(fakeId)) continue;
        const stMap = { planning: 'running', running: 'running', completed: 'complete', failed: 'interrupted', idle: 'complete' };
        runs.push({
          id: fakeId,
          ts: Math.floor(new Date(wf.created_at).getTime() / 1000),
          name: wf.title || wf.target_url || fakeId,
          target: wf.target_url || '',
          projectId: null,
          state: stMap[wf.status] || wf.status || 'complete',
          mode: 'workflow',
          findings: 0,
          severities: {},
          hasReport: false,
          source: wf.source || 'workflow',
          workflowId: wf.id,
          workerCount: parseInt(wf.worker_count) || 0,
        });
      }
    } catch {}
  }
  runs.sort((a, b) => b.ts - a.ts);
  return runs;
}

/// Flat aggregate over every run for the dashboard.
///
/// Returns per-finding tuples rather than a computed risk number: the FAIR
/// estimate depends on assumptions (contact frequency, loss magnitude per
/// severity) that belong to the operator, not to this server, so the browser
/// computes it from parameters the operator can see and change.
async function stats() {
  let ids = [];
  try {
    ids = (await fsp.readdir(RUNS_DIR)).filter((d) => d.startsWith('ns-'));
  } catch {
    return { runs: [], findings: [], generated: Date.now() };
  }
  const runs = [];
  const findings = [];
  const liveness = jobLiveness();
  await Promise.all(ids.map(async (id) => {
    const dir = path.join(RUNS_DIR, id);
    const [status, fs_] = await Promise.all([
      readJsonSafe(path.join(dir, 'status.json'), {}),
      readJsonSafe(path.join(dir, 'findings.json'), []),
    ]);
    const meta = await readJsonSafe(path.join(dir, 'meta.json'), {});
    const tsMatch = id.match(/^ns-(\d+)-/);
    const ts = status.ts || (tsMatch ? Number(tsMatch[1]) : 0);
    const target = status.target || meta.target || id.replace(/^ns-\d+-/, '');
    runs.push({
      id,
      ts,
      name: engagementNames.get(id) || '',
      target,
      state: effectiveRunState(id, dir, status.state, liveness),
      agentsRan: status.agents_ran || 0,
      findings: fs_.length,
    });
    for (const f of fs_) {
      findings.push({
        runId: id,
        target,
        ts,
        severity: f.severity || 'Info',
        cwe: f.cwe || '',
        owasp: f.owasp || '',
        stage: f.stage || '',
        agent: f.agent || '',
        title: f.title || '',
        exploitability: f.exploitability || '',
        confidence: typeof f.confidence === 'number' ? f.confidence : 0,
        reviewStatus: f.review_status || '',
      });
    }
  }));
  runs.sort((a, b) => b.ts - a.ts);
  return { runs, findings, generated: Date.now() };
}

async function runDetail(id) {
  const dir = safeRunDir(id);
  if (!dir) return null;
  const [meta, status, findings] = await Promise.all([
    readJsonSafe(path.join(dir, 'meta.json'), {}),
    readJsonSafe(path.join(dir, 'status.json'), {}),
    readJsonSafe(path.join(dir, 'findings.json'), []),
  ]);
  const assets = ['report.html', 'report.pdf', 'report.md', 'recon.md', 'exploitation.md', 'audit.jsonl', 'graph.json']
    .filter((f) => fs.existsSync(path.join(dir, f)));
  const pocs = await fsp.readdir(path.join(dir, 'pocs')).catch(() => []);
  // What the harness produced beyond the report: the attack graph, the shared
  // traces, the recorded traffic, the deliverables. Presence only — the tabs
  // fetch the content on demand.
  const exists = (f) => fs.existsSync(path.join(dir, f));
  const traces = await fsp.readdir(path.join(dir, 'traces')).catch(() => []);
  const extras = {
    graph: exists('graph/chains.json') || exists('graph/live-chains.json') || exists('graph/graph.json') || exists('graph/live.json'),
    todo: exists('graph/todo.json'),
    traces: traces.filter((f) => f.endsWith('.md')).length,
    flows: exists('flows.jsonl'),
    deliverables: await listTree(path.join(dir, 'deliverables'), 'deliverables'),
  };
  status.state = effectiveRunState(id, dir, status.state, jobLiveness());
  let launch = null;
  const liveJob = [...jobs.values()].find((j) => j.runId === id);
  if (liveJob?.launch) launch = liveJob.launch;
  else {
    try {
      const jfiles = await fsp.readdir(JOBS_DIR);
      for (const jf of jfiles) {
        if (!jf.endsWith('.json')) continue;
        const rec = JSON.parse(await fsp.readFile(path.join(JOBS_DIR, jf), 'utf8'));
        if (rec.runId === id && rec.launch) { launch = rec.launch; break; }
      }
    } catch { /* no job files */ }
  }
  return { id, name: engagementNames.get(id) || '', meta, status, findings, assets, pocs, extras, launch, engagement: status.engagement || null };
}

/// Relative file list under a directory (one level of nesting is enough for
/// `deliverables/`: tests/, nuclei/, detection/).
async function listTree(abs, rel, depth = 0) {
  const out = [];
  const ents = await fsp.readdir(abs, { withFileTypes: true }).catch(() => []);
  for (const e of ents) {
    if (e.isDirectory() && depth < 2) out.push(...await listTree(path.join(abs, e.name), `${rel}/${e.name}`, depth + 1));
    else if (e.isFile()) out.push(`${rel}/${e.name}`);
  }
  return out.sort();
}

/// Run the real CLI against a run directory and capture its output. The web
/// console never re-implements harness logic — it shells out, like `rebuild`.
/// `timeoutMs` bounds commands that reach the network — verifying a key against
/// an operator-supplied gateway can hang on a host that never answers, and an
/// HTTP request of ours must not hang with it. 0 means wait indefinitely, which
/// stays the default so existing callers are unchanged.
function runCli(args, timeoutMs = 0) {
  return new Promise((resolve) => {
    if (!BIN) return resolve({ code: -1, buf: 'neurosploit binary not found — run `cargo build --release` in neurosploit-rs/' });
    const child = spawn(BIN, args, { cwd: ROOT, env: { ...process.env, ...envOverrides() } });
    let stdout = '';
    let stderr = '';
    let timer = null;
    let timedOut = false;
    const done = (r) => { if (timer) clearTimeout(timer); resolve(r); };
    if (timeoutMs > 0) {
      timer = setTimeout(() => { timedOut = true; child.kill('SIGKILL'); }, timeoutMs);
    }
    child.stdout.on('data', (c) => { stdout += c.toString('utf8'); });
    child.stderr.on('data', (c) => { stderr += c.toString('utf8'); });
    child.on('close', (code) => done({
      code: timedOut ? -1 : code,
      buf: stripAnsi(stdout),
      stderr: timedOut ? `timed out after ${timeoutMs}ms` : stripAnsi(stderr),
    }));
    child.on('error', (e) => done({ code: -1, buf: e.message, stderr: '' }));
  });
}

/// The reason a CLI call failed, fit to show a person. The binary prints an
/// `[auto] …` configuration banner before anything else, and pasting that into
/// a toast buries the one line that says what went wrong.
function cliError(r, fallback) {
  const lines = `${r.stderr || ''}\n${r.buf || ''}`
    .split('\n')
    .map((l) => l.trim())
    .filter((l) => l && !l.startsWith('[auto]') && !l.startsWith('[*]'));
  const named = lines.find((l) => l.startsWith('Error:') || l.startsWith('error:'));
  return (named ? named.replace(/^[Ee]rror:\s*/, '') : lines[0]) || fallback;
}

/// The attack graph a run produced: chains, the dependency todolist and the
/// graph itself. Live files (written during the run) win while it runs.
async function runGraph(dir) {
  const pick = async (...names) => {
    for (const n of names) {
      const v = await readJsonSafe(path.join(dir, n), null);
      if (v) return v;
    }
    return null;
  };
  return {
    chains: await pick('graph/live-chains.json', 'graph/chains.json'),
    todo: await pick('graph/todo.json'),
    graph: await pick('graph/live.json', 'graph/graph.json'),
  };
}

/// The recording interceptor's log, filtered and paged.
async function runTraffic(dir, q) {
  const text = await fsp.readFile(path.join(dir, 'flows.jsonl'), 'utf8').catch(() => '');
  let rows = text.split('\n').filter(Boolean).map((l) => { try { return JSON.parse(l); } catch { return null; } }).filter(Boolean);
  // Browser/CDP captures and HAR imports live in the traffic store (JSONL).
  const storeText = await fsp.readFile(path.join(dir, 'traffic', 'exchanges.jsonl'), 'utf8').catch(() => '');
  const storeRows = storeText.split('\n').filter(Boolean).map((l) => {
    try {
      const e = JSON.parse(l);
      return { at: e.at, method: e.method, url: e.url, status: e.status, content_type: e.content_type, req_bytes: e.req_bytes, resp_bytes: e.resp_bytes, source: e.source, id: e.id };
    } catch { return null; }
  }).filter(Boolean);
  rows = rows.concat(storeRows);
  const hostOf = (u) => { try { return new URL(u).host; } catch { return String(u || '').split('/')[0]; } };
  const hosts = [...new Set(rows.map((r) => hostOf(r.url)))].sort();
  const host = (q.get('host') || '').trim().toLowerCase();
  const method = (q.get('method') || '').trim().toUpperCase();
  const needle = (q.get('q') || '').trim().toLowerCase();
  if (host) rows = rows.filter((r) => hostOf(r.url).toLowerCase().includes(host));
  if (method) rows = rows.filter((r) => (r.method || '').toUpperCase() === method);
  if (needle) rows = rows.filter((r) => `${r.method} ${r.url} ${r.status} ${r.content_type}`.toLowerCase().includes(needle));
  rows.sort((a, b) => (b.at || 0) - (a.at || 0)); // newest first
  const offset = Math.max(0, parseInt(q.get('offset') || '0', 10) || 0);
  const limit = Math.min(500, Math.max(1, parseInt(q.get('limit') || '100', 10) || 100));
  return { total: rows.length, hosts, rows: rows.slice(offset, offset + limit), offset, limit };
}

/// Search every agent's trace (the shared-trace store) for a keyword.
async function searchTraces(dir, needle) {
  const tdir = path.join(dir, 'traces');
  const files = (await fsp.readdir(tdir).catch(() => [])).filter((f) => f.endsWith('.md')).sort();
  const list = [];
  const hits = [];
  const n = (needle || '').trim().toLowerCase();
  for (const f of files) {
    const text = await fsp.readFile(path.join(tdir, f), 'utf8').catch(() => '');
    list.push({ agent: f.replace(/\.md$/, ''), file: `traces/${f}`, bytes: Buffer.byteLength(text) });
    if (!n || hits.length >= 200) continue;
    const lines = text.split('\n');
    lines.forEach((line, i) => {
      if (hits.length < 200 && line.toLowerCase().includes(n)) {
        hits.push({ agent: f.replace(/\.md$/, ''), file: `traces/${f}`, line: i + 1, snippet: stripAnsi(line).slice(0, 300) });
      }
    });
  }
  return { traces: list, hits, query: needle || '' };
}

/// Step-level worker activity written by the reactive engine (<run>/activity/activity.jsonl).
async function readActivity(dir, needle, limit) {
  const file = path.join(dir, 'activity', 'activity.jsonl');
  const text = await fsp.readFile(file, 'utf8').catch(() => '');
  const n = (needle || '').trim().toLowerCase();
  const lim = Math.max(1, Math.min(Number(limit) || 300, 2000));
  const steps = [];
  const intents = new Map();
  let total = 0;
  for (const line of text.split('\n')) {
    const l = line.trim();
    if (!l) continue;
    let s;
    try { s = JSON.parse(l); } catch { continue; }
    total += 1;
    const cur = intents.get(s.intent_id) || { intent_id: s.intent_id, workers: new Set(), steps: 0, tools: new Set(), last_ts: 0 };
    cur.steps += 1;
    cur.workers.add(s.worker);
    cur.tools.add(s.tool);
    cur.last_ts = Math.max(cur.last_ts, s.ts || 0);
    intents.set(s.intent_id, cur);
    if (n) {
      const hay = `${s.tool}\n${s.args}\n${s.output}`.toLowerCase();
      if (!hay.includes(n)) continue;
    }
    steps.push({
      step_id: s.step_id, intent_id: s.intent_id, worker: s.worker, ts: s.ts, tool: s.tool,
      args: String(s.args || '').slice(0, 2000), output: String(s.output || '').slice(0, 4000),
      exit: s.exit, ok: s.ok,
    });
  }
  steps.sort((a, b) => (b.ts || 0) - (a.ts || 0));
  return {
    query: needle || '',
    total_steps: total,
    intents: [...intents.values()]
      .map((i) => ({ intent_id: i.intent_id, workers: [...i.workers], steps: i.steps, tools: [...i.tools], last_ts: i.last_ts }))
      .sort((a, b) => b.last_ts - a.last_ts),
    steps: steps.slice(0, lim),
  };
}

/// The reactive planner's persisted todolist (<run>/graphs/reactive-state.json).
async function readTodolist(dir) {
  const raw = await readJsonSafe(path.join(dir, 'graphs', 'reactive-state.json'), null);
  const entries = raw?.queue?.entries || [];
  const rows = entries.map((e) => ({
    id: e.intent?.id, action: e.intent?.action, target: e.intent?.target,
    priority: e.intent?.priority, depends_on: e.intent?.depends_on || [],
    state: e.state, claimed_by: e.claimed_by, attempts: e.attempts,
    result: String(e.result || '').slice(0, 300),
  }));
  const counts = {};
  for (const r of rows) counts[r.state] = (counts[r.state] || 0) + 1;
  return { entries: rows, counts };
}

/// The CLI prints progress before the `--json` payload; take the last line that
/// parses as JSON so a banner or a warning never breaks the parse.
function lastJsonLine(buf) {
  const lines = stripAnsi(buf || '').split('\n').map((l) => l.trim()).filter(Boolean);
  for (let i = lines.length - 1; i >= 0; i--) {
    if (lines[i].startsWith('[') || lines[i].startsWith('{')) return lines[i];
  }
  return '[]';
}

/// A finding-id is used as a file name; keep it to the safe charset.
function safeId(id) { return /^[a-zA-Z0-9_.:-]+$/.test(id) ? id : null; }

async function readRetests(dir, findingId) {
  const id = safeId(findingId);
  if (!id) return [];
  return await readJsonSafe(path.join(dir, 'retests', `${id}.json`), []);
}

/// Append one re-test outcome to the finding's dated history (newest last).
async function appendRetest(dir, findingId, entry) {
  const id = safeId(findingId);
  if (!id) return [];
  const rdir = path.join(dir, 'retests');
  await fsp.mkdir(rdir, { recursive: true }).catch(() => {});
  const file = path.join(rdir, `${id}.json`);
  const history = await readJsonSafe(file, []);
  history.push(entry);
  await fsp.writeFile(file, JSON.stringify(history, null, 2)).catch(() => {});
  return history;
}

/// The real HTTP exchanges that back one finding: first the ones the harness
/// measured itself (the finding's own evidence_data — baseline/attack, the
/// identity pair, matrix probes, the oracle), each with its wire provenance;
/// then, when the recording interceptor ran, the recorded flows on the same
/// endpoint. This is the finding's proof as bytes, not as the agent's prose.
async function findingTraffic(dir, findingId) {
  const findings = await readJsonSafe(path.join(dir, 'findings.json'), []);
  const f = findings.find((x) => x.id === findingId);
  if (!f) return { error: 'finding not found', exchanges: [], flows: [] };
  const ev = f.evidence_data || {};
  const exchanges = [];
  const push = (role, ex) => { if (ex && (ex.url || ex.body)) exchanges.push({ role, ...ex }); };
  push('baseline', ev.baseline);
  push('attack', ev.attack);
  (ev.repeats || []).forEach((ex, i) => push(`repeat ${i + 1}`, ex));
  push('as owner', ev.identity_a);
  push('as other identity', ev.identity_b);
  (ev.matrix || []).forEach((p) => push(`matrix · ${p.identity || '?'} (expect ${p.expect || '?'})`, p.exchange));
  if (ev.oracle) { push('oracle · should-be-denied', ev.oracle.denied); push('oracle · control', ev.oracle.control); }
  // Recorded flows whose path matches the finding's endpoint, newest first.
  let ep = '';
  try { ep = new URL(f.endpoint).pathname; } catch { ep = String(f.endpoint || '').replace(/^https?:\/\/[^/]+/, '') || f.endpoint; }
  const text = await fsp.readFile(path.join(dir, 'flows.jsonl'), 'utf8').catch(() => '');
  const flows = text.split('\n').filter(Boolean)
    .map((l) => { try { return JSON.parse(l); } catch { return null; } })
    .filter((r) => r && ep && String(r.url || '').includes(ep))
    .reverse().slice(0, 50);
  return { finding: { id: f.id, title: f.title, endpoint: f.endpoint }, wire: ev.wire || null, exchanges, flows };
}

/// A stable identity for a finding across runs of the same target: its CWE (or,
/// lacking one, a slug of its title) plus the endpoint's path. Query strings and
/// object ids vary run to run, so they are dropped — the point is "the same bug",
/// not "the same request".
function findingKey(f) {
  const cwe = String(f.cwe || '').trim().toUpperCase();
  const base = cwe || String(f.title || '').toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '').slice(0, 48);
  let p = '';
  try { p = new URL(f.endpoint).pathname; } catch { p = String(f.endpoint || '').replace(/^https?:\/\/[^/]+/, '').split('?')[0]; }
  p = p.replace(/\/\d+(?=\/|$)/g, '/{id}').replace(/\/+$/, '') || '/';
  return `${base}|${p}`;
}

const isReview = (f) => f.review_status === 'needs-review' || f.review_status === 'rejected';

/// Compare one finished run to the most recent EARLIER run of the same target:
/// which findings are new, which recur, and which were confirmed before and are
/// now gone. Runs over whatever is already on disk — no model, no network.
async function runRegression(dir, id) {
  const norm = (t) => String(t || '').replace(/\/+$/, '').toLowerCase();
  const [meta, status, findings] = await Promise.all([
    readJsonSafe(path.join(dir, 'meta.json'), {}),
    readJsonSafe(path.join(dir, 'status.json'), {}),
    readJsonSafe(path.join(dir, 'findings.json'), []),
  ]);
  const target = norm(status.target || meta.target);
  const ts = (id.match(/^ns-(\d+)-/) || [])[1] | 0;
  if (!target) return { prev: null, status: {}, fixed: [] };
  // The newest earlier run of the same target.
  let ids = [];
  try { ids = (await fsp.readdir(RUNS_DIR)).filter((d) => d.startsWith('ns-') && d !== id); } catch { /* none */ }
  let prev = null;
  for (const other of ids) {
    const ots = (other.match(/^ns-(\d+)-/) || [])[1] | 0;
    if (!ots || ots >= ts) continue;
    const [om, os] = await Promise.all([
      readJsonSafe(path.join(RUNS_DIR, other, 'meta.json'), {}),
      readJsonSafe(path.join(RUNS_DIR, other, 'status.json'), {}),
    ]);
    if (norm(os.target || om.target) !== target) continue;
    if (!prev || ots > prev.ts) prev = { id: other, ts: ots };
  }
  if (!prev) return { prev: null, status: {}, fixed: [] };
  const prevFindings = await readJsonSafe(path.join(RUNS_DIR, prev.id, 'findings.json'), []);
  const prevByKey = new Map();
  for (const pf of prevFindings) {
    const k = findingKey(pf);
    if (!prevByKey.has(k)) prevByKey.set(k, pf);
  }
  const nowKeys = new Set(findings.map(findingKey));
  // Per-finding verdict for the current run: recurring if the prior run had it.
  const perFinding = {};
  for (const f of findings) perFinding[f.id] = prevByKey.has(findingKey(f)) ? 'recurring' : 'new';
  // Fixed: confirmed in the prior run, absent now.
  const fixed = prevFindings
    .filter((pf) => !isReview(pf) && !nowKeys.has(findingKey(pf)))
    .map((pf) => ({ title: pf.title, severity: pf.severity, cwe: pf.cwe, endpoint: pf.endpoint }));
  return { prev: { id: prev.id, ts: prev.ts, when: new Date(prev.ts * 1000).toISOString() }, status: perFinding, fixed };
}

function safeRunDir(id) {
  if (!/^[a-zA-Z0-9_.-]+$/.test(id)) return null;
  const dir = path.join(RUNS_DIR, id);
  // Contain the delete to RUNS_DIR: reject anything that resolves out of it
  // (defence in depth on top of the charset check, which already forbids `/`).
  if (dir !== RUNS_DIR && !dir.startsWith(RUNS_DIR + path.sep)) return null;
  return dir;
}

/// Permanently delete one run: its whole directory (findings, evidence, PoCs,
/// every report artifact) and its remembered engagement name. Returns false if
/// the id is unsafe or the directory does not exist.
async function deleteRun(id) {
  const dir = safeRunDir(id);
  if (!dir || dir === RUNS_DIR || !fs.existsSync(dir)) return false;
  await fsp.rm(dir, { recursive: true, force: true });
  if (engagementNames.delete(id)) {
    await fsp.mkdir(path.dirname(NAMES_FILE), { recursive: true })
      .then(() => fsp.writeFile(NAMES_FILE, JSON.stringify(Object.fromEntries(engagementNames), null, 2)))
      .catch(() => {});
  }
  return true;
}

/// Delete every run under RUNS_DIR (ns-* directories only). Returns the count.
async function deleteAllRuns() {
  let ids = [];
  try { ids = (await fsp.readdir(RUNS_DIR)).filter((d) => d.startsWith('ns-')); } catch { return 0; }
  let n = 0;
  for (const id of ids) { if (await deleteRun(id)) n += 1; }
  return n;
}

// ---------------------------------------------------------------------------
// Exploitation jobs — spawn `neurosploit <mode> <target> --only ... -v`
// and parse its stdout into structured live state (mirrors app/src/repl.rs
// RunLive::ingest so the web UI gets the same phases/findings the TUI does).
// ---------------------------------------------------------------------------

const jobs = new Map(); // id -> Job

class Job extends EventEmitter {
  constructor(id, cmd, args, target, name) {
    super();
    this.id = id;
    this.cmd = cmd;
    this.args = args;
    this.target = target || '';
    this.name = name || '';
    this.projectId = null;
    this.pinnedAgents = [];
    this.runId = null; // ns-<ts>-<target> workdir basename, once known
    this.phase = 'starting';
    this.findings = [];
    this.feed = [];
    this.agents = 0;
    this.agentsDone = 0;
    this.done = false;
    this.doneAt = null;
    this.dupKey = ''; // mode + target — duplicate-launch detection
    this.exitCode = null;
    this.reportUrl = null;
    this.startedAt = Date.now();
    this.child = null;
    this.interrupted = false;
    this.resumable = false;
    this._syncKey = null;
  }
  lifecycleState() {
    if (this.interrupted) return 'interrupted';
    if (!this.done) return 'running';
    if (this.phase === 'stopped' || this.phase === 'stopping') return 'stopped';
    if (this.phase === 'paused (quota)' || this.phase === 'paused (auth)') return this.phase;
    if (this.exitCode != null && this.exitCode !== 0) return 'failed';
    return 'complete';
  }
  push(evt) {
    this.feed.push(evt);
    if (this.feed.length > 2000) this.feed.shift();
    this.emit('event', evt);
    if (evt.type === 'done') this.doneAt = this.doneAt || Date.now();
    // Persist on state-moving events (a finding, a phase marker, completion),
    // throttled so a chatty log stream doesn't hammer the disk.
    if (evt.type === 'finding' || evt.type === 'done') this._persistSoon(0);
    else this._persistSoon(1500);
  }
  _persistSoon(delay) {
    if (this._persistTimer) return;
    this._persistTimer = setTimeout(() => { this._persistTimer = null; persistJob(this); }, delay);
    if (this._persistTimer.unref) this._persistTimer.unref();
  }
  snapshot() {
    return {
      id: this.id,
      target: this.target,
      name: this.name,
      projectId: this.projectId,
      pinnedAgents: this.pinnedAgents,
      interactive: !!this.repl,
      runId: this.runId,
      phase: this.phase,
      findings: this.findings,
      agents: this.agents,
      agentsDone: this.agentsDone,
      done: this.done,
      exitCode: this.exitCode,
      state: this.lifecycleState(),
      reportUrl: this.reportUrl,
      startedAt: this.startedAt,
      interrupted: !!this.interrupted,
      resumable: !!this.resumable,
      agentStatus: this.agentStatus || {},
      playbook: this.playbook || null,
    };
  }
}

// The live feed shows agent candidates while a run is in progress. The run's
// findings.json is the validated list (leads live in leads.json); reload it at
// completion so the final table/report never shows unverified candidates.
async function reloadFinalFindings(job) {
  if (!job.runId) return;
  try {
    const raw = await fsp.readFile(path.join(ROOT, 'runs', job.runId, 'findings.json'), 'utf8');
    const arr = JSON.parse(raw);
    if (Array.isArray(arr)) job.findings = arr;
  } catch { /* run not finished / no findings file */ }
}

const ANSI_RE = /\x1b\[[0-9;]*[A-Za-z]/g;
function stripAnsi(s) { return s.replace(ANSI_RE, ''); }

function ingestLine(job, rawLine) {
  const line = stripAnsi(rawLine);
  const low = line.toLowerCase();
  job.push({ type: 'log', line });

  // The REPL/CLI decorates every streamed line with a leading glyph + spaces
  // ("  · ", "  ✗ ", "  🧪 testing ", …). Machine markers (finding_json:,
  // "exploit <name> via … → N candidate(s)") therefore don't start at column 0,
  // so strip the decoration before matching — otherwise live findings and the
  // per-agent progress never reach the UI even though the run is producing them.
  const norm = line.replace(/^\s*[^\w/{(]*\s*/u, '').replace(/^testing\s+/i, '');
  const lown = norm.toLowerCase();

  if (low.includes('paused by operator') || low.includes('⏸ pausing')) job.phase = 'paused (operator)';
  else if (low.includes('resumed by operator') || low.includes('▶ resumed') || low.includes('▶ resuming') || low.includes('run is not paused')) job.phase = 'running';
  else if (low.includes('token/quota exhausted') || low.includes('run is paused')) job.phase = 'paused (quota)';
  else if (low.includes('authentication failed') || low.includes('circuit breaker')) job.phase = 'paused (auth)';
  else if (lown.startsWith('recon') || lown.startsWith('ai-recon') || low.includes('recon round') || lown.startsWith('probe:')) job.phase = 'recon';
  else if (low.includes('selected') && low.includes('agent')) {
    job.phase = 'planning';
    const n = line.split(/\s+/).map(Number).find((x) => Number.isFinite(x));
    if (n) job.agents = n;
  } else if (lown.startsWith('exploit') || lown.startsWith('test ') || low.includes('launching agent')) job.phase = 'exploiting';
  else if (lown.startsWith('vote') || low.includes('validating')) job.phase = 'validating';
  else if (lown.startsWith('chain')) job.phase = 'chaining';
  else if (low.includes('phase complete') || low.includes('validated finding(s)')) {
    job.phase = 'complete';
    // A REPL-backed job's child process doesn't exit when the engagement
    // finishes (the session stays open for /report, /continue, another
    // /run, ...) — so 'done' has to come from content, not process exit.
    if (job.repl && !job.done) {
      job.done = true;
      job.exitCode = job.exitCode ?? 0;
      job.push({ type: 'done', ...job.snapshot() });
    }
  }

  if (/candidate\(s\)/.test(lown) && /^(exploit|test|analyze|review)\b/.test(lown)) job.agentsDone += 1;

  // Exploration loop events — skill-based chaining rounds
  if (low.includes('exploration round')) {
    job.phase = 'exploring';
    const roundMatch = norm.match(/exploration round (\d+)/);
    const countMatch = norm.match(/(\d+) skill\(s\) triggered/);
    const findingsMatch = norm.match(/(\d+) new finding/);
    if (!job.exploration) job.exploration = { round: 0, totalExtra: 0, skills: [] };
    if (roundMatch) job.exploration.round = parseInt(roundMatch[1]);
    if (countMatch) job.exploration.skillsThisRound = parseInt(countMatch[1]);
    if (findingsMatch) job.exploration.totalExtra += parseInt(findingsMatch[1]);
    job.push({ type: 'exploration', data: { ...job.exploration } });
  }
  if (low.includes('exploration complete')) {
    const extraMatch = norm.match(/(\d+) extra finding/);
    if (job.exploration && extraMatch) job.exploration.totalExtra = parseInt(extraMatch[1]);
    job.push({ type: 'exploration', data: { ...job.exploration, complete: true } });
  }

  const fj = norm.match(/^finding_json:\s*(.+)$/);
  if (fj) {
    try {
      const finding = JSON.parse(fj[1]);
      job.findings.push(finding);
      job.push({ type: 'finding', finding });
      if (job.dbRunId) pgSaveFinding(job.dbRunId, finding).catch(() => {});
    } catch { /* ignore malformed line */ }
  }

  // Adaptive engine events
  const adaptJson = norm.match(/^adaptive_json:\s*(.+)$/);
  if (adaptJson) {
    try {
      const data = JSON.parse(adaptJson[1]);
      if (!job.adaptive) job.adaptive = { waf: null, stack: null, payloads: 0, blocked: 0, triggered: 0 };
      if (data.waf) job.adaptive.waf = data.waf;
      if (data.stack) job.adaptive.stack = data.stack;
      if (data.payloads !== undefined) job.adaptive.payloads = data.payloads;
      if (data.blocked !== undefined) job.adaptive.blocked = data.blocked;
      if (data.triggered !== undefined) job.adaptive.triggered = data.triggered;
      job.push({ type: 'adaptive', data });
    } catch { /* ignore malformed */ }
  }
  // Exploration graph events
  const graphJson = norm.match(/^graph_json:\s*(.+)$/);
  if (graphJson) {
    try {
      const data = JSON.parse(graphJson[1]);
      if (!job.graph) job.graph = { assets: 0, explored: 0, findings: 0, coverage: 0, hints: 0 };
      Object.assign(job.graph, data);
      job.push({ type: 'graph', data });
    } catch { /* ignore */ }
  }
  // Planner events
  const planJson = norm.match(/^planner_json:\s*(.+)$/);
  if (planJson) {
    try {
      const data = JSON.parse(planJson[1]);
      if (!job.planner) job.planner = { queued: 0, running: 0, done: 0, failed: 0 };
      Object.assign(job.planner, data);
      job.push({ type: 'planner', data });
    } catch { /* ignore */ }
  }
  // Noise governor events
  const noiseJson = norm.match(/^noise_json:\s*(.+)$/);
  if (noiseJson) {
    try {
      const data = JSON.parse(noiseJson[1]);
      if (!job.noise) job.noise = { requests: 0, cached: 0, throttled: 0, blocked: 0 };
      Object.assign(job.noise, data);
      job.push({ type: 'noise', data });
    } catch { /* ignore */ }
  }
  // Wire-fact leads — new attack surface the harness fed back into the planner.
  const leadJson = norm.match(/^lead_json:\s*(.+)$/);
  if (leadJson) {
    try {
      const data = JSON.parse(leadJson[1]);
      if (!job.leads) job.leads = [];
      for (const l of data.leads || []) if (!job.leads.includes(l)) job.leads.push(l);
      job.push({ type: 'lead', data });
    } catch { /* ignore */ }
  }

  const rep = line.match(/report:\s*(file:\/\/\S+)/);
  if (rep) job.reportUrl = rep[1];

  const rid = line.match(/run id\s*:\s*(\S+)/);
  if (rid) {
    job.runId = rid[1];
    saveEngagementName(job.runId, job.name);
    assignRunProject(job.runId, job.projectId);
    pgSaveRun(job.runId, job.target, job.mode, job.config, null)
      .then((dbId) => { if (dbId) job.dbRunId = dbId; })
      .catch(() => {});
  }

  // --- live per-agent status, for the "what's being tested" panel ---
  if (!job.agentStatus) job.agentStatus = {};
  // Roster: "selected N ... agent(s): a, b, c"
  const roster = line.match(/selected\s+\d+[^:]*agent\(s\):\s*(.+)$/i);
  if (roster) {
    for (const nm of roster[1].split(/[,\s]+/).map((s) => s.trim()).filter(Boolean)) {
      if (!job.agentStatus[nm]) job.agentStatus[nm] = { status: 'pending', found: 0 };
    }
  }
  // Start: "▶ launching agent: <name> (<title>)"
  const launch = line.match(/launching agent:\s*([^\s(]+)/);
  if (launch) {
    const nm = launch[1];
    job.agentStatus[nm] = { ...(job.agentStatus[nm] || {}), status: 'running', found: job.agentStatus[nm]?.found || 0, title: (line.match(/\(([^)]+)\)\s*$/) || [])[1] || '' };
    job.push({ type: 'agent', name: nm, status: 'running' });
  }
  // Done: "exploit|analyze|test <name> via <model> → N candidate(s)"
  const done = norm.match(/^(?:exploit|analyze|test|review)\s+(\S+)\s+via\s+.+?(?:→|->)\s*(\d+)\s+candidate/i);
  if (done) {
    const nm = done[1]; const n = Number(done[2]) || 0;
    job.agentStatus[nm] = { ...(job.agentStatus[nm] || {}), status: 'done', found: n };
    job.push({ type: 'agent', name: nm, status: 'done', found: n });
  }
  // Failed: "<verb> <name> failed: ..."
  const failed = norm.match(/^(?:exploit|analyze|test|chain|review)\s+(\S+)\s+failed/i);
  if (failed) {
    const nm = failed[1];
    job.agentStatus[nm] = { ...(job.agentStatus[nm] || {}), status: 'failed' };
    job.push({ type: 'agent', name: nm, status: 'failed' });
  }

  // Keep SSE clients in step with the lifecycle, not only the log stream. The
  // phase, agent counters and runId are rendered from snapshot/done events; if
  // we wait for the child to exit, a live view stays frozen at "starting" and
  // the sidebar/live-extras never learn the runId.
  if (!job.done) {
    const syncKey = [job.phase, job.agents, job.agentsDone, job.runId || '', job.reportUrl || ''].join('|');
    if (job._syncKey !== syncKey) {
      job._syncKey = syncKey;
      job.push({ type: 'snapshot', ...job.snapshot() });
    }
  }
}

const CLOUD_PROVIDERS = ['aws', 'azure', 'gcp'];
function normCloudProvider(v) {
  const s = String(v || 'aws').trim().toLowerCase();
  const alias = { google: 'gcp', 'google-cloud': 'gcp', gcloud: 'gcp', entra: 'azure', amazon: 'aws' };
  const c = alias[s] || s;
  if (!CLOUD_PROVIDERS.includes(c)) {
    throw Object.assign(new Error(`unsupported cloud provider '${v}' — use aws, azure or gcp`), { status: 400 });
  }
  return c;
}
// Modes whose CLI subcommand takes the same flag set as `host` (session-scoped
// engagements: they reject several run-only flags).
const HOST_LIKE_MODES = ['host', 'network', 'ad', 'cloud', 'aitest', 'internal'];


// ---------------------------------------------------------------------------
// Optional run flags from the console's "More options". Allow-listed by name,
// type-checked by value, and limited to the subcommands that accept them —
// nothing the operator types can become an arbitrary argv entry.
// ---------------------------------------------------------------------------
const ALL_MODES = ['run', 'whitebox', 'greybox', 'host', 'network', 'ad', 'mobile', 'aitest', 'cloud'];
//
// `repl` says how the option reaches an interactive REPL session, which is
// launched as `neurosploit <global flags>` with no subcommand:
//   'global' — a clap global flag; it goes straight into that argv.
//   'env'    — carried by an environment variable instead.
//   'cmd'    — no global flag, but the REPL has an equivalent `/command`.
//   absent   — only the one-shot subcommand accepts it, so choosing it costs
//              the live session.
//
// A session is launched with no subcommand and is handed only its SessionAuth,
// so a global flag reaches it through the environment bridge main.rs sets
// before dispatch, or not at all. Mark an option 'global' ONLY when that
// bridge exists: carrying a flag the session then ignores is worse than
// telling the operator it costs the live keyboard.
const EXTRA_FLAGS = {
  tools: { flag: '--tools', type: 'bool', repl: 'global' },
  agentTools: { flag: '--agent-tools', type: 'bool', repl: 'global' },
  workerTools: { flag: '--worker-tools', type: 'bool', repl: 'global' },
  evasion: { flag: '--evasion', type: 'bool', repl: 'global' },
  provision: { flag: '--provision', type: 'bool', repl: 'global' },
  economy: { flag: '--economy', type: 'bool', repl: 'global' },
  validation: { flag: '--validation', type: 'enum', values: ['strict', 'normal', 'off'], repl: 'global' },
  // Kept for runs saved before the three-way dial existed; `--no-validate` is
  // an alias for `--validation off`.
  noValidate: { flag: '--no-validate', type: 'bool', repl: 'global' },
  offline: { flag: '--offline', type: 'bool', repl: 'cmd', cmd: '/offline on' },
  allAgents: { flag: '--all-agents', type: 'bool', modes: ['run'], repl: 'env', env: 'NEUROSPLOIT_ALL_AGENTS' },
  jira: { flag: '--jira', type: 'bool', modes: ['run', 'whitebox'] },
  deepTestLimit: { flag: '--deep-test-limit', type: 'int', min: 1, max: 500, modes: ['run'] },
  temperature: { flag: '--temperature', type: 'float', min: 0, max: 2 },
  checkpoints: { flag: '--checkpoints', type: 'enum', values: ['off', 'record', 'enforce'], repl: 'global' },
  authzMatrix: { flag: '--authz-matrix', type: 'enum', values: ['auto', 'on', 'off'] },
  decisionBackend: { flag: '--decision-backend', type: 'enum', values: ['typesafe', 'laya'] },
  plannerModel: { flag: '--planner-model', type: 're', re: /^[a-z0-9_]+:[\w.:/-]{1,80}$/i },
  neo4j: { flag: '--neo4j', type: 're', re: /^(bolt|neo4j|https?):\/\/[\w.-]+(:\d+)?\/?$/i },
  engagement: { flag: '--engagement', type: 're', re: /^[\w .:-]{1,64}$/ },
  mcpServers: { flag: '--mcp-server', type: 'multi', values: ['nmap', 'kali', 'playwright', 'burp', 'rea', 'neurosploit'], repl: 'global' },
};

/// The flag pair(s) one option contributes, after type and range checking.
/// Nothing the operator types can become an arbitrary argv entry.
function extraFlagArgs(spec, v) {
  if (spec.type === 'bool') return v === true ? [spec.flag] : [];
  if (spec.type === 'int') { const n = Number(v); return Number.isInteger(n) && n >= spec.min && n <= spec.max ? [spec.flag, String(n)] : []; }
  if (spec.type === 'float') { const n = Number(v); return Number.isFinite(n) && n >= spec.min && n <= spec.max ? [spec.flag, String(n)] : []; }
  if (spec.type === 'enum') return spec.values.includes(String(v)) ? [spec.flag, String(v)] : [];
  if (spec.type === 're') return spec.re.test(String(v)) ? [spec.flag, String(v)] : [];
  if (spec.type === 'multi') return (Array.isArray(v) ? v : []).flatMap((x) => (spec.values.includes(x) ? [spec.flag, x] : []));
  return [];
}

/// Walk the options the operator actually set, in declaration order.
function* setExtras(extra, mode) {
  if (!extra || typeof extra !== 'object') return;
  for (const [key, spec] of Object.entries(EXTRA_FLAGS)) {
    const v = extra[key];
    if (v === undefined || v === null || v === '' || v === false) continue;
    if (!(spec.modes || ALL_MODES).includes(mode)) continue;
    yield [key, spec, v];
  }
}

function extraRunArgs(extra, mode) {
  const out = [];
  for (const [key, spec, v] of setExtras(extra, mode)) {
    // buildArgs() always appends --agent-tools; adding it again is a clap error.
    if (key === 'agentTools') continue;
    out.push(...extraFlagArgs(spec, v));
  }
  return out;
}

/// The same options as global flags for an interactive session, skipping any
/// flag the authorization argv already carries — clap rejects a repeated flag,
/// and the launcher-level copy is the one that must win.
function extraReplArgs(extra, mode, already = []) {
  const out = [];
  for (const [, spec, v] of setExtras(extra, mode)) {
    if (spec.repl !== 'global') continue;
    const args = extraFlagArgs(spec, v);
    if (args.length && !already.includes(args[0]) && !out.includes(args[0])) out.push(...args);
  }
  return out;
}

/// Environment carried into an interactive session for options that have no
/// global flag.
function extraReplEnv(extra, mode) {
  const env = {};
  for (const [, spec, v] of setExtras(extra, mode)) {
    if (spec.repl === 'env' && v === true) env[spec.env] = '1';
  }
  return env;
}

/// REPL commands for options with no global flag, scripted before `/run`.
function extraReplCommands(extra, mode) {
  const out = [];
  for (const [, spec, v] of setExtras(extra, mode)) {
    if (spec.repl === 'cmd' && v === true) out.push(spec.cmd);
  }
  return out;
}

/// Options that only the one-shot subcommand accepts. Choosing one of these —
/// and ONLY one of these — costs the live session. Everything else now rides
/// along into the REPL, so turning on a toolbox option or naming an engagement
/// no longer silently takes the operator's keyboard away mid-run.
function replBlockers(extra, mode) {
  return [...setExtras(extra, mode)]
    .filter(([, spec, v]) => !spec.repl && extraFlagArgs(spec, v).length)
    .map(([key]) => key);
}

function buildArgs(body) {
  const mode = body.mode || 'run';
  const args = [mode];
  if (mode === 'cloud') {
    args.push(normCloudProvider(body.cloudProvider || body.target));
    for (const [flag, key] of [['--label', 'cloudLabel'], ['--aws-profile', 'cloudProfile'], ['--region', 'cloudRegion'],
      ['--subscription-id', 'cloudSubscription'], ['--tenant', 'cloudTenant'], ['--project', 'cloudProject']]) {
      if (body[key]) args.push(flag, String(body[key]));
    }
  } else if (mode === 'mobile') {
    args.push(body.artifactPath);
  } else if (mode === 'run' || mode === 'host' || mode === 'network' || mode === 'ad' || mode === 'aitest') {
    args.push(body.target);
  } else if (mode === 'whitebox' || mode === 'skills') {
    args.push(body.repo || body.target);
  } else if (mode === 'greybox') {
    args.push(body.repo);
    args.push('--url', body.target);
  }
  // Mobile/binary analysis takes a small flag set of its own.
  if (mode === 'mobile') {
    if (body.platform) args.push('--platform', String(body.platform));
    for (const m of body.models || []) args.push('--model', m);
    if (body.votes) args.push('--vote-n', String(body.votes));
    if (body.maxAgents) args.push('--max-agents', String(body.maxAgents));
    if (body.offline) args.push('--offline');
    if (body.subscription) args.push('--subscription');
    if (body.focus) args.push('--focus', body.focus);
    args.push('--agent-tools', '--verbose');
    return args;
  }
  // host/network/ad/cloud/aitest/internal are session-style engagements and
  // reject several run-only flags; gate those so a console-launched run
  // doesn't crash.
  const runOnly = !HOST_LIKE_MODES.includes(mode);
  for (const m of body.models || []) args.push('--model', m);
  if (body.votes) args.push('--vote-n', String(body.votes));
  if (body.chainDepth !== undefined) args.push('--chain-depth', String(body.chainDepth));
  if (body.recon) args.push('--recon', String(body.recon));
  if (body.maxAgents) args.push('--max-agents', String(body.maxAgents));
  const hasQuick = ['run', 'whitebox', 'greybox'].includes(mode);
  if (body.quick && hasQuick) args.push('--quick');
  if (body.research && (mode === 'whitebox' || mode === 'greybox')) args.push('--research');
  if (body.offline) args.push('--offline');
  if (body.subscription) args.push('--subscription');
  if (mode === 'run' && body.allAgents) args.push('--all-agents');
  if (runOnly && body.mcp) args.push('--mcp');
  if (body.creds) args.push('--creds', body.creds);
  if (body.collectionPath) args.push('--collection', body.collectionPath);
  if (body.focus) args.push('--focus', body.focus);
  if (runOnly && body.objective) args.push('--objective', body.objective);
  if (runOnly && body.outOfScope) args.push('--out-of-scope', body.outOfScope);
  // Budget: omitted entirely means the full run, exactly as before budgets
  // existed — the web console never caps a run the operator didn't cap.
  if (runOnly && body.budget && body.budget !== 'unlimited') args.push('--budget', body.budget);
  if (runOnly && body.tokenLimit) args.push('--token-limit', String(body.tokenLimit));
  if (runOnly && body.deepTestLimit) args.push('--deep-test-limit', String(body.deepTestLimit));
  if (runOnly && body.order === 'depth-first') args.push('--depth-first');
  else if (runOnly && body.order === 'coverage-first') args.push('--coverage-first');
  if (runOnly && body.samplePerRoute) args.push('--sample-per-route', String(body.samplePerRoute));
  if (body.transport && body.transport !== 'direct') args.push('--transport', body.transport);
  if (body.oobDomain) args.push('--oob-domain', body.oobDomain);
  if (body.oobHttp) args.push('--oob-http', body.oobHttp);
  if (body.oobDns) args.push('--oob-dns', body.oobDns);
  if (body.sms) args.push('--sms', body.sms);
  if (body.typesafe) args.push('--typesafe', body.typesafe);
  if (body.intercept && body.intercept !== 'off') args.push('--intercept', body.intercept);
  if (body.sandbox === 'default') args.push('--sandbox', '');
  else if (body.sandbox && !['auto', 'host'].includes(body.sandbox)) args.push('--sandbox', body.sandbox);
  if (runOnly && body.revalidatePoc) args.push('--revalidate-poc');
  if (body.evasion) args.push('--evasion');
  if (runOnly) for (const fw of body.compliance || []) args.push('--compliance', fw);
  // Authorization: the signed grant caps the scope, the extra in-scope entries
  // can only narrow within it, and the environment scales every risk score.
  // host/aitest/internal expose these as --session-* (set before the first
  // command of an interactive/one-shot session); run/cloud use the plain flags.
  const sessionScoped = HOST_LIKE_MODES.includes(mode);
  for (const entry of body.inScope || []) args.push(sessionScoped ? '--session-in-scope' : '--in-scope', entry);
  if (body.scopePath && !sessionScoped) args.push('--scope-file', body.scopePath);
  if (body.capability) args.push('--capability-token', body.capability);
  if (body.environment) args.push(sessionScoped ? '--session-environment' : '--environment', body.environment);
  if (body.policyProfile) args.push(sessionScoped ? '--session-policy' : '--policy', body.policyProfile);
  for (const a of body.agents || []) args.push('--only', a);
  if (mode === 'run' && body.reactive !== false) args.push('--reactive');
  if (mode === 'run' && body.workerTools !== false) args.push('--worker-tools');
  if (body.checkpoints) args.push('--checkpoints', String(body.checkpoints));
  else args.push('--checkpoints', 'record');
  if (runOnly && body.mcpProfile) args.push('--mcp-profile', body.mcpProfile);
  args.push('--agent-tools');
  if (runOnly && body.autonomy && body.autonomy !== 'standard') args.push('--autonomy', body.autonomy);
  // C2 is opt-in: without an authorization reference the CLI refuses to run it.
  if (body.c2) {
    if (body.c2Authorization) args.push('--c2-authorization', body.c2Authorization);
    if (body.c2Persistence) args.push('--c2-persistence');
    if (body.c2Lateral) args.push('--c2-lateral');
    args.push('--c2');
  }
  args.push(...extraRunArgs(body.extraArgs, mode));
  args.push('--verbose');
  return args;
}

async function startJob(body) {
  if (!BIN) throw new Error('neurosploit binary not found — run `cargo build --release` in neurosploit-rs/');
  const id = crypto.randomUUID();
  const credsPath = await materializeCreds(body, id);
  const scopePath = await materializeScope(body, id);
  const collectionPath = await materializeCollection(body, id);
  // Mobile/binary: only a file this console received is analysed, never an
  // arbitrary path on the server.
  const artifactPath = body.mode === 'mobile' ? await resolveUploadedArtifact(body.artifactPath) : undefined;
  const cloudProv = body.mode === 'cloud' ? normCloudProvider(body.cloudProvider || body.target) : body.cloudProvider;
  const args = Array.isArray(body.rawArgs) ? body.rawArgs.map(String) : buildArgs({ ...body, creds: credsPath, scopePath, collectionPath, artifactPath, cloudProvider: cloudProv });
  const jobTarget = body.mode === 'mobile' ? path.basename(artifactPath)
    : body.mode === 'cloud' ? `cloud:${cloudProv}`
    : (body.repo || body.target || '');
  const job = new Job(id, BIN, args, jobTarget, body.name || '');
  job.pinnedAgents = body.agents || [];
  job.projectId = body.projectId || null;
  job.dupKey = `${body.mode || 'run'} ${body.target || body.repo || body.artifactPath || ''}`;
  jobs.set(id, job);

  const cloudEnv = cloudProv ? await cloudEnvOverrides(cloudProv) : {};
  const child = spawn(BIN, args, { cwd: ROOT, env: { ...process.env, ...envOverrides(), ...cloudEnv, ...autoOptOutEnv(body) } });
  job.child = child;
  let buf = '';
  const onData = (chunk) => {
    buf += chunk.toString('utf8');
    let idx;
    while ((idx = buf.indexOf('\n')) !== -1) {
      const line = buf.slice(0, idx);
      buf = buf.slice(idx + 1);
      if (line.length) ingestLine(job, line);
    }
  };
  child.stdout.on('data', onData);
  child.stderr.on('data', onData);
  child.on('close', async (code) => {
    if (buf.trim()) ingestLine(job, buf);
    await reloadFinalFindings(job);
    job.done = true;
    job.exitCode = code;
    job.phase = job.phase === 'paused (quota)' || job.phase === 'paused (auth)' ? job.phase : 'complete';
    job.push({ type: 'snapshot', ...job.snapshot() });
    job.push({ type: 'done', ...job.snapshot(), exitCode: code });
    if (job.runId) {
      const status = code === 0 ? 'completed' : 'failed';
      const agents = job.agentStatus ? Object.keys(job.agentStatus) : [];
      pgCompleteRun(job.runId, status, agents, 0, 0, Date.now() - (job.startedAt || Date.now())).catch(() => {});
      pgLogActivity(null, 'run_complete', 'run', job.dbRunId, { status, findings: (job.findings || []).length }, null).catch(() => {});
    }
  });
  child.on('error', (err) => {
    if (job.done) return;
    job.done = true;
    job.exitCode = -1;
    job.phase = 'failed';
    job.push({ type: 'log', line: `[web] failed to start neurosploit: ${err.message}` });
    job.push({ type: 'snapshot', ...job.snapshot() });
    job.push({ type: 'done', ...job.snapshot(), exitCode: -1 });
  });
  return job;
}

/// Turn the wizard's config into the REPL commands that produce the same
/// engagement (`/target`/`/repo` → `/model` → toggles → `/only` → `/run`).
/// `/only` is what makes this equivalent to the CLI's `--only` — REPL had no
/// such command before this feature (added to app/src/repl.rs alongside it).
/// Flags that apply to every mode, including the REPL-backed one. The REPL
/// takes them as argv because a `/`-command for an authorization ceiling would
/// let the session widen its own grant mid-run.
// The REPL is spawned as `neurosploit` with NO subcommand, so ONLY global
// flags are valid here — passing a `run`-subcommand flag (e.g. --environment,
// --budget, --compliance) at this position makes clap abort before the REPL
// even starts, which silently kills the engagement. The run-only knobs are
// delivered through the REPL script (buildReplScript) instead, or applied at
// their defaults. Keep this list to the `global = true` args in app/src/main.rs.
function authArgs(body) {
  const args = [];
  if (body.capability) args.push('--capability-token', body.capability);
  // The scope config the operator built in the console. It is the BASE of the
  // grant — the in-scope entries below add to it — and it carries the
  // exclusions and the rate guardrails, which have no other way in. Launcher
  // level, like the rest of this function: a session must not be able to
  // reimport its own boundary once it is running.
  if (body.scopePath) args.push('--session-scope-file', body.scopePath);
  for (const entry of body.inScope || []) args.push('--session-in-scope', entry);
  if (body.environment) args.push('--session-environment', body.environment);
  if (body.policyProfile) args.push('--session-policy', body.policyProfile);
  // Egress and the OOB channel are launcher-level, like the grant: a session
  // must not be able to re-route its own traffic once it is running.
  if (body.transport && body.transport !== 'direct') args.push('--transport', body.transport);
  if (body.oobDomain) args.push('--oob-domain', body.oobDomain);
  if (body.oobHttp) args.push('--oob-http', body.oobHttp);
  if (body.oobDns) args.push('--oob-dns', body.oobDns);
  if (body.sms) args.push('--sms', body.sms);
  if (body.typesafe) args.push('--typesafe', body.typesafe);
  if (body.decisionBackend) args.push('--decision-backend', body.decisionBackend);
  if (body.intercept && body.intercept !== 'off') args.push('--intercept', body.intercept);
  if (body.sandbox === 'default') args.push('--sandbox', '');
  else if (body.sandbox && !['auto', 'host'].includes(body.sandbox)) args.push('--sandbox', body.sandbox);
  if (body.evasion) args.push('--evasion');
  // C2 is global (launcher-level), like the authorization ceiling.
  if (body.c2) {
    if (body.c2Authorization) args.push('--c2-authorization', body.c2Authorization);
    if (body.c2Persistence) args.push('--c2-persistence');
    if (body.c2Lateral) args.push('--c2-lateral');
    args.push('--c2');
  }
  return args;
}

/// The non-secret subset of a launch body, kept so a job can be relaunched
/// after a server restart. API keys live only in memory (apiKeys) and creds
/// files on disk; neither is copied here.
function sanitizeLaunch(body) {
  return {
    mode: body.mode || 'run',
    target: body.target || '',
    repo: body.repo || '',
    projectId: body.projectId || null,
    models: body.models || [],
    subscription: !!body.subscription,
    mcp: !!body.mcp,
    votes: body.votes,
    chainDepth: body.chainDepth,
    recon: body.recon,
    focus: body.focus,
    objective: body.objective,
    outOfScope: body.outOfScope,
    agents: body.agents || [],
    name: body.name || '',
    sandbox: body.sandbox || undefined,
    revalidatePoc: body.revalidatePoc,
    evasion: body.evasion,
    reactive: body.reactive,
    typesafe: body.typesafe,
    quick: !!body.quick,
    research: !!body.research,
    allAgents: !!body.allAgents,
    // The operator's "More options". Allow-listed scalars, no secrets — kept
    // so a resumed session runs with the settings it was launched with
    // instead of silently reverting to the defaults.
    extraArgs: body.extraArgs && typeof body.extraArgs === 'object' ? body.extraArgs : undefined,
    maxAgents: body.maxAgents || undefined,
    c2: !!body.c2,
    c2Authorization: body.c2Authorization || undefined,
    c2Persistence: !!body.c2Persistence,
    c2Lateral: !!body.c2Lateral,
    // The Playbook this run was launched with, by value. Not by id: the saved
    // document can be edited or deleted after launch, and a resumed run must
    // continue the engagement it started, not a later draft of it.
    playbookId: body.playbookId || undefined,
    playbook: body.playbook && typeof body.playbook === 'object' ? body.playbook : undefined,
    // The scope config, by value: a resumed run must come back inside the same
    // boundary it started in, and the temp file it was written to may not have
    // survived the restart.
    scope: body.scope && typeof body.scope === 'object' ? body.scope : undefined,
  };
}

function buildReplScript(body) {
  const lines = [];
  if (body.mode === 'whitebox') lines.push(`/repo ${body.repo || body.target}`);
  else {
    if (body.target) lines.push(`/target ${body.target}`);
    if (body.mode === 'greybox' && body.repo) lines.push(`/repo ${body.repo}`);
  }
  if ((body.models || []).length) lines.push(`/model ${body.models.join(',')}`);
  lines.push(`/sub ${body.subscription ? 'on' : 'off'}`);
  lines.push(`/mcp ${body.mcp ? 'on' : 'off'}`);
  if (body.votes) lines.push(`/votes ${body.votes}`);
  if (body.chainDepth !== undefined) lines.push(`/chain ${body.chainDepth}`);
  if (body.recon) lines.push(`/recon ${body.recon}`);
  if (body.maxAgents) lines.push(`/agents ${body.maxAgents}`);
  if (body.focus) lines.push(`/focus ${body.focus}`);
  if (body.objective) lines.push(`/objective ${body.objective}`);
  if (body.outOfScope) lines.push(`/scope-out ${body.outOfScope}`);
  if (body.creds) lines.push(`/creds ${body.creds}`);
  if (body.collectionPath) lines.push(`/collection ${body.collectionPath}`);
  if (body.research) lines.push(`/research on`);
  // Settings the wizard collects that are NOT already applied as launch flags
  // (authArgs). Emitted via the REPL's own commands so a web run enforces
  // exactly what a typed session would. Capability, in-scope, intercept,
  // sandbox, OOB, environment, policy and the scope file are handled at launch
  // in authArgs() — do not re-emit them here.
  if (body.classes) lines.push(`/class ${Array.isArray(body.classes) ? body.classes.join(',') : body.classes}`);
  if (body.revalidatePoc) lines.push('/revalidate on');
  if (body.budget && body.budget !== 'unlimited') lines.push(`/budget ${body.budget}`);
  if (body.tokenLimit) lines.push(`/budget token ${body.tokenLimit}`);
  for (const fw of body.compliance || []) lines.push(`/compliance ${fw}`);
  lines.push((body.agents || []).length ? `/only ${body.agents.join(',')}` : '/only clear');
  // The reviewed Playbook. `clear` matters as much as the arm: a REPL session
  // persists its settings to .neurosploit/session.json, which every web run in
  // this project shares, so a run launched without a Playbook must say so
  // rather than silently inherit the last one armed. Same reason as
  // `/only clear` below.
  lines.push(body.playbookPath ? `/playbook ${body.playbookPath}` : '/playbook clear');
  // Economy preset last, so it wins over the per-knob settings above.
  if (body.quick) lines.push('/quick');
  // Options with no global flag, set through the session's own commands.
  for (const cmd of extraReplCommands(body.extraArgs, body.mode || 'run')) lines.push(cmd);
  lines.push('/run');
  return lines;
}

/// Same job abstraction as startJob(), but driven through a REAL interactive
/// REPL session instead of a one-shot `neurosploit run ...` subprocess — the
/// engagement streams identically (same underlying pipeline, same tagged
/// lines), but the session KEEPS reading stdin while it runs, so the web UI
/// can send more input mid-run (natural language, /status, /stop, /continue)
/// via POST /api/exploit/:id/input. Only run/whitebox/greybox support this —
/// host/aitest/skills need onboarding's scope picker, which is an interactive
/// arrow-key menu that skips itself entirely over a piped stdin.
async function startJobViaRepl(body) {
  if (!BIN) throw new Error('neurosploit binary not found — run `cargo build --release` in neurosploit-rs/');
  const id = crypto.randomUUID();
  const credsPath = await materializeCreds(body, id);
  const collectionPath = await materializeCollection(body, id);
  const playbookPath = await materializePlaybook(body, id);
  const script = buildReplScript({ ...body, creds: credsPath, collectionPath, playbookPath });
  const scopePath = await materializeScope(body, id);
  const auth = authArgs({ ...body, scopePath });
  const job = new Job(id, BIN, auth, body.repo || body.target || '', body.name || '');
  job.pinnedAgents = body.agents || [];
  job.projectId = body.projectId || null;
  job.dupKey = `${body.mode || 'run'} ${body.target || body.repo || ''}`;
  job.repl = true;
  job.playbook = body.playbook ? { id: body.playbookId || '', name: String(body.playbook.name || '') } : null;
  // Non-secret params needed to relaunch this job after a restart. No API keys,
  // no creds-file contents — only what rebuilds the engagement shape so a
  // resumed REPL can `/continue` the harness checkpoint.
  job.launch = sanitizeLaunch(body);
  jobs.set(id, job);
  persistJob(job);

  // The REPL session inherits the engagement's authorization from argv, so the
  // ceiling is set before the first command is scripted into it.
  // The operator's "More options" ride into the session as global flags, so
  // choosing one no longer costs the live keyboard. replBlockers() already
  // sent anything that cannot be carried down the one-shot path.
  const replMode = body.mode || 'run';
  const argv = [...auth, ...extraReplArgs(body.extraArgs, replMode, auth)];
  job.args = argv;
  const child = spawn(BIN, argv, { cwd: ROOT, env: { ...process.env, ...envOverrides(), ...(body.allAgents ? { NEUROSPLOIT_ALL_AGENTS: '1' } : {}), ...extraReplEnv(body.extraArgs, replMode), ...autoOptOutEnv(body) } });
  job.child = child;
  let buf = '';
  const onData = (chunk) => {
    buf += chunk.toString('utf8');
    let idx;
    while ((idx = buf.indexOf('\n')) !== -1) {
      const line = buf.slice(0, idx);
      buf = buf.slice(idx + 1);
      if (line.length) ingestLine(job, line);
    }
  };
  child.stdout.on('data', onData);
  child.stderr.on('data', onData);
  // The REPL process itself exiting (e.g. after /quit) is ALSO a valid done
  // signal, in addition to the content-based one in ingestLine().
  child.on('close', async (code) => {
    if (buf.trim()) ingestLine(job, buf);
    await reloadFinalFindings(job);
    const alreadyDone = job.done;
    job.exitCode = code;
    if (!alreadyDone) {
      job.done = true;
      if (!job.phase || job.phase === 'starting') job.phase = code === 0 ? 'complete' : 'failed';
    }
    job.push({ type: 'snapshot', ...job.snapshot() });
    if (!alreadyDone) job.push({ type: 'done', ...job.snapshot(), exitCode: code });
  });
  child.on('error', (err) => {
    if (job.done) return;
    job.done = true;
    job.exitCode = -1;
    job.phase = 'failed';
    job.push({ type: 'log', line: `[web] failed to start neurosploit: ${err.message}` });
    job.push({ type: 'snapshot', ...job.snapshot() });
    job.push({ type: 'done', ...job.snapshot(), exitCode: -1 });
  });
  for (const line of script) child.stdin.write(line + '\n');
  return job;
}

/// Relaunch an interrupted REPL-backed job in place: spawn a fresh REPL over a
/// pipe, which (a) restores the project session (model/subscription) and (b)
/// auto-recovers the harness's on-disk checkpoint and `/continue`s it, carrying
/// the prior findings forward. We reuse the SAME job object (id, feed,
/// findings) so the browser's live view simply resumes streaming.
function relaunchJobViaRepl(job) {
  const launch = job.launch || {};
  // Rewrite the scope config before rebuilding the argv: the resumed session
  // has to come back inside the same boundary, and the temp file from the
  // original launch may be gone. Written synchronously because this function is.
  let scopePath;
  if (launch.scope && typeof launch.scope === 'object') {
    try {
      const hard = (Array.isArray(launch.scope.hard) ? launch.scope.hard : String(launch.scope.hard || '').split(/[\n,;]+/))
        .map((x) => String(x).trim()).filter(Boolean);
      if (hard.length) {
        scopePath = path.join(os.tmpdir(), 'neurosploit-web', `${job.id}.scope.yaml`);
        fs.mkdirSync(path.dirname(scopePath), { recursive: true });
        atomicWriteSync(scopePath, buildScopeYaml(launch.scope));
      }
    } catch (err) {
      scopePath = undefined;
      job.push({ type: 'log', line: `[web] could not rewrite the scope config: ${err.message} — resuming on the in-scope entries alone` });
    }
  }
  const auth = authArgs({ ...launch, scopePath });
  job.repl = true;
  job.done = false;
  job.exitCode = null;
  job.interrupted = false;
  job.phase = 'resuming';
  job.push({ type: 'log', line: '[web] resuming — recovering the on-disk checkpoint and continuing…' });

  const resumeMode = launch.mode || 'run';
  const resumeArgv = [...auth, ...extraReplArgs(launch.extraArgs, resumeMode, auth)];
  job.args = resumeArgv;
  const child = spawn(BIN, resumeArgv, { cwd: ROOT, env: { ...process.env, ...envOverrides(), ...(launch.allAgents ? { NEUROSPLOIT_ALL_AGENTS: '1' } : {}), ...extraReplEnv(launch.extraArgs, resumeMode), NEUROSPLOIT_AUTO_RESUME: '1', ...autoOptOutEnv(launch) } });
  job.child = child;
  let buf = '';
  const onData = (chunk) => {
    buf += chunk.toString('utf8');
    let idx;
    while ((idx = buf.indexOf('\n')) !== -1) {
      const line = buf.slice(0, idx);
      buf = buf.slice(idx + 1);
      if (line.length) ingestLine(job, line);
    }
  };
  child.stdout.on('data', onData);
  child.stderr.on('data', onData);
  child.on('close', async (code) => {
    if (buf.trim()) ingestLine(job, buf);
    await reloadFinalFindings(job);
    const alreadyDone = job.done;
    job.exitCode = code;
    if (!alreadyDone) {
      job.done = true;
      if (!job.phase || job.phase === 'starting' || job.phase === 'resuming') job.phase = code === 0 ? 'complete' : 'failed';
    }
    job.push({ type: 'snapshot', ...job.snapshot() });
    if (!alreadyDone) job.push({ type: 'done', ...job.snapshot(), exitCode: code });
  });
  child.on('error', (err) => {
    if (job.done) return;
    job.done = true;
    job.exitCode = -1;
    job.phase = 'failed';
    job.push({ type: 'log', line: `[web] failed to resume neurosploit: ${err.message}` });
    job.push({ type: 'snapshot', ...job.snapshot() });
    job.push({ type: 'done', ...job.snapshot(), exitCode: -1 });
  });
  // Re-apply the engagement shape, then continue. Over a pipe the REPL also
  // auto-continues on its own; a second /continue while working is a harmless
  // no-op. Sending the settings first makes the resumed run deterministic even
  // if the saved session was stale.
  const script = [];
  if (launch.subscription !== undefined) script.push(`/sub ${launch.subscription ? 'on' : 'off'}`);
  if ((launch.models || []).length) script.push(`/model ${launch.models.join(',')}`);
  // Re-arm the Playbook this job launched with: /continue on an interrupted run
  // rebuilds the engagement from the session, so the plan has to be back in it
  // before the harness compiles the continuation. Written again rather than
  // assumed present, since the temp file may not have survived the restart.
  if (launch.playbook && typeof launch.playbook === 'object') {
    try {
      const file = playbookFile(job.id);
      fs.mkdirSync(path.dirname(file), { recursive: true });
      atomicWriteSync(file, JSON.stringify(launch.playbook, null, 2));
      script.push(`/playbook ${file}`);
    } catch (err) {
      job.push({ type: 'log', line: `[web] could not re-arm the playbook: ${err.message} — resuming without it` });
      script.push('/playbook clear');
    }
  } else {
    script.push('/playbook clear');
  }
  script.push('/continue');
  for (const line of script) child.stdin.write(line + '\n');
  persistJob(job);
  return job;
}

/// Rebuild the in-memory job list from disk on startup. A job that was still
/// running when the server stopped is marked interrupted (and resumable when it
/// was a REPL-backed run/whitebox/greybox job, since only those have the
/// harness checkpoint + /continue path).
function loadPersistedJobs() {
  let files = [];
  try { files = fs.readdirSync(JOBS_DIR).filter((f) => f.endsWith('.json')); } catch { return; }
  for (const f of files) {
    let rec;
    try { rec = JSON.parse(fs.readFileSync(path.join(JOBS_DIR, f), 'utf8')); } catch { continue; }
    if (!rec || !rec.id) continue;
    const job = new Job(rec.id, BIN, [], rec.target || '', rec.name || '');
    job.runId = rec.runId || null;
    job.projectId = rec.projectId || (rec.launch && rec.launch.projectId) || null;
    job.findings = rec.findings || [];
    job.agents = rec.agents || 0;
    job.agentsDone = rec.agentsDone || 0;
    job.reportUrl = rec.reportUrl || null;
    job.exitCode = rec.exitCode ?? null;
    job.startedAt = rec.startedAt || Date.now();
    job.repl = !!rec.interactive;
    job.launch = rec.launch || null;
    job.playbook = rec.playbook || (rec.launch && rec.launch.playbook
      ? { id: rec.launch.playbookId || '', name: String(rec.launch.playbook.name || '') }
      : null);
    if (rec.launch) job.dupKey = `${rec.launch.mode || 'run'} ${rec.launch.target || rec.launch.repo || ''}`;
    job.feed = rec.feedTail || [];
    job.child = null;
    if (rec.done) {
      job.done = true;
      job.doneAt = rec.savedAt || rec.startedAt || Date.now();
      job.phase = rec.phase || 'complete';
    } else {
      // The server died while this was live. It can't still be running.
      job.done = false;
      job.interrupted = true;
      job.phase = 'interrupted';
      const m = (rec.launch && rec.launch.mode) || 'run';
      job.resumable = job.repl && ['run', 'whitebox', 'greybox'].includes(m);
    }
    jobs.set(job.id, job);
  }
}

// ---------------------------------------------------------------------------
// REPL sessions — spawn `neurosploit` with no subcommand (Reader::Plain kicks
// in over a piped stdin) and forward stdin/stdout verbatim: a real REPL.
//
// The stream is NOT ANSI-stripped: the browser renders it in xterm.js, which
// is the same terminal emulator a local shell would drive, so colour, cursor
// moves and the harness's own spinners arrive intact. Stripping here would
// hand the emulator a degraded copy of what the CLI actually printed.
// ---------------------------------------------------------------------------

const replSessions = new Map();

class ReplSession extends EventEmitter {
  constructor(id, child) {
    super();
    this.id = id;
    this.child = child;
    this.done = false;
    this.lastActive = Date.now();
    this.buffer = [];
    this.bytes = 0;
  }
  push(chunk) {
    this.lastActive = Date.now();
    this.buffer.push(chunk);
    this.bytes += chunk.length;
    // Bound the replay buffer by size, not chunk count: one chunk can be a
    // single keystroke echo or a whole recon dump, so counting chunks caps
    // memory nowhere near where it's meant to.
    while (this.bytes > 512_000 && this.buffer.length > 1) {
      this.bytes -= this.buffer.shift().length;
    }
    this.emit('data', chunk);
  }
}

function startRepl() {
  if (!BIN) throw new Error('neurosploit binary not found — run `cargo build --release` in neurosploit-rs/');
  const id = crypto.randomUUID();
  const child = spawn(BIN, [], {
    cwd: ROOT,
    // Without TERM the harness assumes a dumb terminal and drops colour; the
    // browser side is a full xterm, so say so.
    env: { ...process.env, ...envOverrides(), TERM: 'xterm-256color' },
  });
  const session = new ReplSession(id, child);
  replSessions.set(id, session);
  // One decoder per stream: a chunk boundary can land mid-UTF-8-sequence, and
  // decoding each chunk independently would emit replacement characters.
  const decOut = new StringDecoder('utf8');
  const decErr = new StringDecoder('utf8');
  child.stdout.on('data', (c) => session.push(decOut.write(c)));
  child.stderr.on('data', (c) => session.push(decErr.write(c)));
  child.on('close', (code) => {
    session.done = true;
    session.push(`\r\n\x1b[2m[repl session ended, exit code ${code}]\x1b[0m\r\n`);
    session.emit('close');
  });
  child.on('error', (err) => {
    session.done = true;
    session.push(`\r\n\x1b[31m[failed to start neurosploit: ${err.message}]\x1b[0m\r\n`);
    session.emit('close');
  });
  return session;
}

// ---------------------------------------------------------------------------
// Tiny HTTP plumbing (no framework)
// ---------------------------------------------------------------------------

function sendJson(res, code, obj) {
  const body = JSON.stringify(obj);
  res.writeHead(code, {
    'Content-Type': 'application/json; charset=utf-8',
    'Content-Length': Buffer.byteLength(body),
    'Cache-Control': 'no-store',
  });
  res.end(body);
}

// ---------------------------------------------------------------------------
// Artifact uploads (APK/IPA/binaries) for mobile/binary analysis
// ---------------------------------------------------------------------------

const UPLOADS_DIR = path.join(ROOT, 'uploads');
const UPLOAD_KINDS = {
  apk: 'Android APK', aab: 'Android App Bundle', xapk: 'Android XAPK', apks: 'Android APK set', ipa: 'iOS IPA',
  jar: 'Java archive', war: 'Java web archive', dex: 'Dalvik executable', so: 'Shared object (ELF)',
  elf: 'ELF binary', exe: 'Windows executable (PE)', dll: 'Windows library (PE)', bin: 'Raw binary',
  zip: 'ZIP archive', macho: 'Mach-O binary', dylib: 'macOS library (Mach-O)',
};
const ZIP_LIKE = new Set(['apk', 'aab', 'xapk', 'apks', 'ipa', 'jar', 'war', 'zip']);

function safeUploadName(raw) {
  let n = String(raw || '').split(/[\\/]/).pop();
  n = n.replace(/[\u0000-\u001f\u007f]/g, '').replace(/\.{2,}/g, '.').replace(/[^\w.\-+@ ()]/g, '_').trim().replace(/^\.+/, '');
  if (n.length > 120) {
    const ext = path.extname(n);
    n = n.slice(0, 120 - ext.length) + ext;
  }
  return n;
}

function uploadMagicWarning(ext, head) {
  const hex = head.toString('hex');
  const ok = ZIP_LIKE.has(ext) ? hex.startsWith('504b0304') || hex.startsWith('504b0506')
    : ext === 'dex' ? head.toString('latin1').startsWith('dex\n')
    : (ext === 'so' || ext === 'elf') ? hex.startsWith('7f454c46')
    : (ext === 'exe' || ext === 'dll') ? hex.startsWith('4d5a')
    : (ext === 'macho' || ext === 'dylib') ? ['feedface', 'feedfacf', 'cefaedfe', 'cffaedfe', 'cafebabe'].some((m) => hex.startsWith(m))
    : true;
  return ok ? undefined : `the content does not look like a ${UPLOAD_KINDS[ext]} — analysing it anyway`;
}

/// A browser always sends Origin on a cross-site POST; refuse when it names another host.
function sameOrigin(req) {
  const origin = req.headers.origin;
  if (!origin) return true; // curl / CLI clients send none
  try { return new URL(origin).host === req.headers.host; } catch { return false; }
}

async function handleUpload(req, res, u) {
  if (!sameOrigin(req)) return sendJson(res, 403, { error: 'cross-origin upload refused' });
  const name = safeUploadName(u.searchParams.get('name'));
  const ext = path.extname(name).slice(1).toLowerCase();
  if (!name || !UPLOAD_KINDS[ext]) {
    return sendJson(res, 400, { error: `unsupported file type — allowed: ${Object.keys(UPLOAD_KINDS).map((e) => '.' + e).join(' ')}` });
  }
  const capMb = Number(process.env.NEUROSPLOIT_MAX_UPLOAD_MB) || 1024;
  const cap = capMb * 1024 * 1024;
  const tooLarge = () => {
    res.once('finish', () => req.destroy());
    sendJson(res, 413, { error: `file exceeds the ${capMb} MB upload limit (NEUROSPLOIT_MAX_UPLOAD_MB)` });
  };
  if (Number(req.headers['content-length'] || 0) > cap) return tooLarge();

  const id = crypto.randomBytes(8).toString('hex');
  const dir = path.join(UPLOADS_DIR, id);
  const file = path.join(dir, name);
  await fsp.mkdir(dir, { recursive: true, mode: 0o700 });
  const hash = crypto.createHash('sha256');
  let size = 0;
  const meter = new Transform({
    transform(chunk, _enc, cb) {
      size += chunk.length;
      if (size > cap) return cb(Object.assign(new Error('too large'), { code: 'E2BIG' }));
      hash.update(chunk);
      cb(null, chunk);
    },
  });
  try {
    await streamPipeline(req, meter, fs.createWriteStream(file, { flags: 'wx', mode: 0o600 }));
  } catch (e) {
    await fsp.rm(dir, { recursive: true, force: true }).catch(() => {});
    if (e.code === 'E2BIG') return tooLarge();
    return sendJson(res, 400, { error: 'upload interrupted' });
  }
  if (size === 0) {
    await fsp.rm(dir, { recursive: true, force: true }).catch(() => {});
    return sendJson(res, 400, { error: 'empty file' });
  }
  const fh = await fsp.open(file, 'r');
  const head = Buffer.alloc(8);
  await fh.read(head, 0, 8, 0).catch(() => {});
  await fh.close();
  const warning = uploadMagicWarning(ext, head);
  return sendJson(res, 200, { path: file, name, size, sha256: hash.digest('hex'), kind: UPLOAD_KINDS[ext], ext, ...(warning ? { warning } : {}) });
}

/// Mobile/binary runs analyse only a file this console received.
async function resolveUploadedArtifact(p) {
  const bad = (m) => Object.assign(new Error(m), { status: 400 });
  if (!p || typeof p !== 'string') throw bad('upload the artifact first — no file path was given');
  let real; let root;
  try {
    real = await fsp.realpath(path.resolve(p));
    root = await fsp.realpath(UPLOADS_DIR);
  } catch { throw bad('artifact not found in the uploads directory'); }
  if (!real.startsWith(root + path.sep)) throw bad('the artifact must be a file uploaded through the console');
  const st = await fsp.stat(real);
  if (!st.isFile()) throw bad('the artifact path is not a file');
  return real;
}

/// Run `neurosploit key detect` with the key on STDIN — never in argv or logs.
function detectKeyViaCli({ key, provider, baseUrl, probeAll }) {
  return new Promise((resolve, reject) => {
    const args = ['key', 'detect'];
    if (provider) args.push('--provider', provider);
    if (baseUrl) args.push('--base-url', baseUrl);
    if (probeAll) args.push('--probe-all');
    const child = spawn(BIN, args, { cwd: ROOT, env: { ...process.env } });
    let out = '';
    const timer = setTimeout(() => { child.kill('SIGKILL'); reject(new Error('key detection timed out')); }, 45000);
    child.stdout.on('data', (c) => { if (out.length < 2_000_000) out += c; });
    child.stderr.on('data', () => {}); // discarded: never surfaced, never logged
    child.on('error', (e) => { clearTimeout(timer); reject(e); });
    child.on('close', () => {
      clearTimeout(timer);
      const line = out.trim().split('\n').filter(Boolean).pop() || '';
      try { resolve(JSON.parse(line)); } catch { reject(new Error('the neurosploit binary returned no detection result')); }
    });
    child.stdin.on('error', () => {});
    child.stdin.end(key + '\n');
  });
}

function readBody(req, max = 5_000_000) {
  return new Promise((resolve, reject) => {
    let data = '';
    req.on('data', (c) => {
      data += c;
      if (data.length > max) {
        reject(Object.assign(new Error('request body too large'), { status: 413 }));
        req.destroy();
      }
    });
    req.on('end', () => {
      if (!data) return resolve({});
      try { resolve(JSON.parse(data)); } catch (e) { reject(e); }
    });
    req.on('error', reject);
  });
}

function sseInit(req, res) {
  const open = () => {
    if (res.destroyed) return false;
    res.writeHead(200, {
      'Content-Type': 'text/event-stream; charset=utf-8',
      'Cache-Control': 'no-store',
      Connection: 'keep-alive',
      'X-Accel-Buffering': 'no',
    });
    res.write(':ok\n\n');
    return true;
  };
  const auth = req.authUser;
  if (!auth) return open(); // Only the local dev opt-out reaches here without a session.
  return withAuthUsers((users) => {
    // Open and track the stream under the same lock as rotation/revocation.
    if (res.destroyed) return false;
    if (!findSessionUser(users, auth)) { denyAuth(res); return false; }
    trackAuthStream(auth, res);
    return open();
  });
}
function sseSend(res, event, data) {
  if (!res.writableEnded && !res.destroyed) res.write(`event: ${event}\ndata: ${JSON.stringify(data)}\n\n`);
}

const MIME = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
  '.pdf': 'application/pdf',
  '.md': 'text/plain; charset=utf-8',
};

// ---------------------------------------------------------------------------
// Authentication layer — JWT + scrypt, zero external deps.
// A missing signing key disables login, not the API gate.
// ---------------------------------------------------------------------------
const JWT_SECRET = process.env.NS_JWT_SECRET?.trim() ? process.env.NS_JWT_SECRET : null;
const JWT_MAX_AGE = 24 * 3600;
const JWT_HEADER = Buffer.from(JSON.stringify({ alg: 'HS256', typ: 'JWT' })).toString('base64url');
const AUTH_FILE = path.join(CONFIG_DIR, 'auth-users.json');
const PASSWORD_HASH = /^[a-f0-9]{32}:[a-f0-9]{128}$/;
const AUTH_USERNAME = /^[a-zA-Z0-9_.-]{3,64}$/;
const DUMMY_PASSWORD_HASH = `${crypto.randomBytes(16).toString('hex')}:${crypto.randomBytes(64).toString('hex')}`;
const AUTH_RATE = new Map();
const AUTH_RATE_MAX = 10;
const AUTH_RATE_WINDOW = 60_000;
let authRateReset = 0;
let authWrites = Promise.resolve();
const authStreams = new Map();

const scrypt = require('node:util').promisify(crypto.scrypt);
async function hashPassword(plain) {
  const salt = crypto.randomBytes(16);
  const dk = await scrypt(plain, salt, 64);
  return `${salt.toString('hex')}:${dk.toString('hex')}`;
}
async function verifyPassword(plain, stored) {
  const [saltHex, dkHex] = stored.split(':');
  const dk = await scrypt(plain, Buffer.from(saltHex, 'hex'), 64);
  return crypto.timingSafeEqual(dk, Buffer.from(dkHex, 'hex'));
}
function jwtSign(user) {
  const iat = Math.floor(Date.now() / 1000);
  const { username, role, sessionVersion } = user;
  const claims = { username, role, sessionVersion, jti: crypto.randomUUID(), iat, exp: iat + JWT_MAX_AGE };
  const body = Buffer.from(JSON.stringify(claims)).toString('base64url');
  const sig = crypto.createHmac('sha256', JWT_SECRET).update(`${JWT_HEADER}.${body}`).digest('base64url');
  return `${JWT_HEADER}.${body}.${sig}`;
}
function jwtVerify(token) {
  if (!token || !JWT_SECRET) return null;
  const parts = token.split('.');
  if (parts.length !== 3 || parts[0] !== JWT_HEADER) return null;
  const sig = crypto.createHmac('sha256', JWT_SECRET).update(`${parts[0]}.${parts[1]}`).digest('base64url');
  const supplied = Buffer.from(parts[2]);
  if (supplied.length !== sig.length || !crypto.timingSafeEqual(Buffer.from(sig), supplied)) return null;
  try {
    const payload = JSON.parse(Buffer.from(parts[1], 'base64url').toString());
    if (!Number.isSafeInteger(payload.exp) || payload.exp <= Math.floor(Date.now() / 1000) ||
        typeof payload.username !== 'string' || typeof payload.sessionVersion !== 'string' || !payload.sessionVersion) return null;
    return payload;
  } catch { return null; }
}
function authStoreError() {
  return Object.assign(new Error('console account store is unavailable'), { status: 503 });
}
async function loadAuthUsers() {
  try {
    const users = JSON.parse(await fsp.readFile(AUTH_FILE, 'utf8'));
    if (!Array.isArray(users) || users.some(u => !u || typeof u.username !== 'string' ||
        typeof u.password !== 'string' || !PASSWORD_HASH.test(u.password) || !['admin', 'operator', 'viewer'].includes(u.role) ||
        (u.sessionVersion !== undefined && (typeof u.sessionVersion !== 'string' || !u.sessionVersion)))) throw authStoreError();
    return users;
  } catch (err) {
    if (err.code === 'ENOENT') return [];
    throw authStoreError();
  }
}
async function saveAuthUsers(users) {
  const tmp = `${AUTH_FILE}.${crypto.randomUUID()}.tmp`;
  try {
    await fsp.mkdir(CONFIG_DIR, { recursive: true, mode: 0o700 });
    await fsp.writeFile(tmp, JSON.stringify(users, null, 2), { mode: 0o600, flag: 'wx' });
    await fsp.rename(tmp, AUTH_FILE);
  } catch {
    await fsp.rm(tmp, { force: true }).catch(() => {});
    throw authStoreError();
  }
}
function withAuthUsers(fn) {
  // Serialize account writes so a concurrent login cannot undo revocation.
  const result = authWrites.then(async () => fn(await loadAuthUsers()));
  authWrites = result.catch(() => {});
  return result;
}
function validPassword(password, minimum = 1) {
  return typeof password === 'string' && password.length >= minimum && password.length <= 1024;
}
function ensureDefaultUser() {
  // Bootstrap the same account store that login uses, even when PG is enabled.
  return withAuthUsers(async (users) => {
    if (users.length) return;
    const username = process.env.NS_DEFAULT_USER || 'neurosploit';
    const password = process.env.NS_DEFAULT_PASSWORD;
    if (!AUTH_USERNAME.test(username) || !validPassword(password, 8)) {
      console.log('  WARNING: no console administrator; configure NS_DEFAULT_PASSWORD and optionally NS_DEFAULT_USER before starting');
      return;
    }
    users.push({ username, password: await hashPassword(password), role: 'admin', firstLogin: true,
      sessionVersion: crypto.randomUUID(), createdAt: new Date().toISOString() });
    await saveAuthUsers(users);
  });
}
function reserveLoginAttempt(ip) {
  const now = Date.now();
  if (now >= authRateReset) {
    AUTH_RATE.clear();
    authRateReset = now + AUTH_RATE_WINDOW;
  }
  let entry = AUTH_RATE.get(ip);
  if (!entry) {
    if (AUTH_RATE.size >= 4096) return null;
    entry = { attempts: 0, failures: 0 };
    AUTH_RATE.set(ip, entry);
  }
  return ++entry.attempts <= AUTH_RATE_MAX ? entry : null;
}
function extractToken(req) {
  const auth = req.headers.authorization || '';
  if (/^Bearer /i.test(auth)) return auth.slice(7);
  const cookie = req.headers.cookie || '';
  const m = cookie.match(/(?:^|;\s*)ns_token=([^;]+)/);
  return m ? m[1] : null;
}
function findSessionUser(users, auth) {
  if (auth.exp <= Math.floor(Date.now() / 1000)) return null;
  return users.find(u => u.username === auth.username && u.sessionVersion === auth.sessionVersion);
}
async function getSession(req) {
  const payload = jwtVerify(extractToken(req));
  if (!payload) return null;
  const user = findSessionUser(await loadAuthUsers(), payload);
  if (!user) return null;
  return { username: user.username, role: user.role, sessionVersion: user.sessionVersion, exp: payload.exp };
}
function denyAuth(res) {
  return sendJson(res, 401, { error: 'valid console session required' });
}
function devAuthBypass(req, webAuth) {
  return webAuth.dev && isLoopback(req.socket.remoteAddress) &&
    !['forwarded', 'x-forwarded-for', 'x-forwarded-host', 'x-forwarded-proto'].some(h => h in req.headers);
}
function setAuthCookie(req, res, token, maxAge) {
  const secure = req.socket.encrypted || (process.env.NEUROSPLOIT_WEB_TRUST_LOOPBACK_PROXY === '1' &&
    isLoopback(req.socket.remoteAddress) && req.headers['x-forwarded-proto'] === 'https');
  res.setHeader('Set-Cookie', `ns_token=${token}; HttpOnly; Path=/; SameSite=Strict; Max-Age=${maxAge}${secure ? '; Secure' : ''}`);
}
function trackAuthStream(auth, res) {
  let streams = authStreams.get(auth.username);
  if (!streams) authStreams.set(auth.username, streams = new Set());
  streams.add(res);
  const expiry = setTimeout(() => res.end(), Math.max(0, auth.exp * 1000 - Date.now()));
  expiry.unref();
  res.once('close', () => {
    clearTimeout(expiry);
    streams.delete(res);
    if (!streams.size) authStreams.delete(auth.username);
  });
}
async function invalidateSessions(user, users) {
  user.sessionVersion = crypto.randomUUID();
  await saveAuthUsers(users);
  for (const res of authStreams.get(user.username) || []) res.end();
}
async function readAuthBody(req) {
  if (!/^application\/json\s*(?:;|$)/i.test(req.headers['content-type'] || '')) {
    throw Object.assign(new Error('application/json is required'), { status: 415 });
  }
  const body = await readBody(req).catch(() => null);
  if (!body || typeof body !== 'object' || Array.isArray(body)) {
    throw Object.assign(new Error('invalid JSON object'), { status: 400 });
  }
  return body;
}

async function handleAuthRoute(req, res, p, webAuth) {
  if (req.method === 'GET' && p === '/api/auth/status') {
    await webAuth.ready;
    const users = await loadAuthUsers();
    return sendJson(res, 200, { version: VERSION, enabled: !devAuthBypass(req, webAuth), configured: !!JWT_SECRET,
      first_login: users[0]?.firstLogin === true, no_users: users.length === 0, hasUsers: users.length > 0 });
  }
  const ip = req.socket.remoteAddress || '';
  if (req.method === 'POST' && p === '/api/auth/login') {
    if (!sameOrigin(req)) return sendJson(res, 403, { error: 'cross-origin request refused' });
    if (!JWT_SECRET) return sendJson(res, 503, { error: 'console sign-in is not configured' });
    await webAuth.ready;
    const { username, password } = await readAuthBody(req);
    if (typeof username !== 'string' || !username || username.length > 256 || !validPassword(password)) {
      return sendJson(res, 400, { error: 'valid username and password required' });
    }
    const attempt = reserveLoginAttempt(ip);
    if (!attempt) {
      res.setHeader('Retry-After', Math.max(1, Math.ceil((authRateReset - Date.now()) / 1000)));
      return sendJson(res, 429, { error: 'too many attempts, try again later' });
    }
    const user = (await loadAuthUsers()).find(u => u.username === username);
    const ok = await verifyPassword(password, user?.password || DUMMY_PASSWORD_HASH);
    if (user && ok) {
      const current = await withAuthUsers(async (users) => {
        const match = users.find(u => u.username === username && u.password === user.password && u.sessionVersion === user.sessionVersion);
        if (!match) return null; // Password or session version changed while scrypt ran.
        match.sessionVersion ||= crypto.randomUUID(); // Upgrade existing password accounts on login.
        match.lastLogin = new Date().toISOString();
        await saveAuthUsers(users);
        return match;
      });
      if (current) {
        const token = jwtSign(current);
        setAuthCookie(req, res, token, JWT_MAX_AGE);
        return sendJson(res, 200, { token, username: current.username, role: current.role, firstLogin: !!current.firstLogin });
      }
    }
    if (++attempt.failures > 5) await new Promise(resolve => setTimeout(resolve, 250 + crypto.randomInt(50)));
    return sendJson(res, 401, { error: 'invalid credentials' });
  }
  // The dev opt-out never grants an identity or access to account management.
  const auth = await getSession(req);
  if (!auth) return denyAuth(res);
  if (req.method !== 'POST') return sendJson(res, 404, { error: 'not found' });
  if (!sameOrigin(req)) return sendJson(res, 403, { error: 'cross-origin request refused' });

  if (p === '/api/auth/register') {
    if (auth.role !== 'admin') return sendJson(res, 403, { error: 'console administrator required' });
    const { username, password } = await readAuthBody(req);
    if (typeof username !== 'string' || !AUTH_USERNAME.test(username) || !validPassword(password, 8)) {
      return sendJson(res, 400, { error: 'use a 3–64 character username (letters, digits, _, . or -) and an 8–1024 character password' });
    }
    const role = 'operator';
    const hashed = await hashPassword(password);
    const status = await withAuthUsers(async (users) => {
      const admin = findSessionUser(users, auth);
      if (!admin) return 401;
      if (admin.role !== 'admin') return 403;
      if (users.some(u => u.username === username)) return 409;
      users.push({ username, password: hashed, role, firstLogin: false, sessionVersion: crypto.randomUUID(),
        createdAt: new Date().toISOString() });
      await saveAuthUsers(users);
      return 201;
    });
    if (status === 401) return denyAuth(res);
    if (status === 403) return sendJson(res, 403, { error: 'console administrator required' });
    if (status === 409) return sendJson(res, 409, { error: 'username already taken' });
    await pgLogActivity(null, 'user_registered', 'user', null, { username, role }, ip);
    return sendJson(res, 201, { ok: true, username, role });
  }
  if (p === '/api/auth/change-password') {
    const { currentPassword, newPassword } = await readAuthBody(req);
    if (!validPassword(currentPassword) || !validPassword(newPassword, 8)) {
      return sendJson(res, 400, { error: 'current password and a new password of 8–1024 characters are required' });
    }
    return withAuthUsers(async (users) => {
      const user = findSessionUser(users, auth);
      if (!user) return denyAuth(res);
      if (!await verifyPassword(currentPassword, user.password)) return sendJson(res, 401, { error: 'invalid credentials' });
      user.password = await hashPassword(newPassword);
      user.firstLogin = false;
      await invalidateSessions(user, users);
      const token = jwtSign(user);
      setAuthCookie(req, res, token, JWT_MAX_AGE);
      return sendJson(res, 200, { ok: true, token });
    });
  }
  if (p === '/api/auth/verify') {
    return sendJson(res, 200, { valid: true, username: auth.username, role: auth.role });
  }
  if (p === '/api/auth/logout') {
    return withAuthUsers(async (users) => {
      const user = findSessionUser(users, auth);
      if (!user) return denyAuth(res);
      await invalidateSessions(user, users);
      setAuthCookie(req, res, '', 0);
      return sendJson(res, 200, { ok: true });
    });
  }
  return sendJson(res, 404, { error: 'not found' });
}

async function serveStatic(req, res, urlPath, devBypass) {
  let rel = urlPath === '/' ? '/index.html' : urlPath;
  // Every SPA view can resolve to the app shell, including deep links.
  const isAppShell = rel === '/index.html' || !path.extname(rel);
  if (isAppShell && !devBypass && !await getSession(req)) rel = '/login.html';
  if (isAppShell || rel === '/login.html') res.setHeader('Cache-Control', 'no-store');
  const full = path.join(PUBLIC_DIR, rel);
  if (!full.startsWith(PUBLIC_DIR)) { res.writeHead(403); res.end(); return; }
  try {
    const data = await fsp.readFile(full);
    const ext = path.extname(full);
    res.writeHead(200, { 'Content-Type': MIME[ext] || 'application/octet-stream' });
    res.end(data);
  } catch {
    // The console's views have real addresses (/chat, /findings, /assets/…),
    // so a reload or a shared link asks the server for a path that is not a
    // file. Hand those to the app, which reads the path and opens that view.
    // A request for a missing *file* still 404s: an extension means an asset.
    if (!path.extname(rel)) {
      try {
        const shell = await fsp.readFile(path.join(PUBLIC_DIR, 'index.html'));
        res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
        res.end(shell);
        return;
      } catch { /* fall through to 404 */ }
    }
    res.writeHead(404);
    res.end('not found');
  }
}

async function serveRunAsset(req, res, id, rest) {
  const dir = safeRunDir(id);
  if (!dir) { res.writeHead(400); res.end(); return; }
  const full = path.join(dir, rest);
  // Separator-aware: `ns-1` must not reach into `ns-10`.
  if (full !== dir && !full.startsWith(dir + path.sep)) { res.writeHead(403); res.end(); return; }
  try {
    const data = await fsp.readFile(full);
    const ext = path.extname(full);
    res.writeHead(200, { 'Content-Type': MIME[ext] || 'application/octet-stream' });
    res.end(data);
  } catch {
    res.writeHead(404);
    res.end('not found');
  }
}

function isLoopback(address) {
  return address === '::1' || /^(?:::ffff:)?127\./.test(address);
}

function getMeta(req) {
  const meta = { version: VERSION };
  return isLoopback(req.socket.remoteAddress) ? { ...meta, binary: BIN, root: ROOT } : meta;
}

// ---------------------------------------------------------------------------
// Console hardening (SEC-007): security headers, Host/Origin allowlists, rate
// limits, tier classification, secret redaction, idempotent launches,
// serialized config writes and pruning of finished jobs / idle REPLs.
// ---------------------------------------------------------------------------

const SECURITY_HEADERS = {
  'X-Content-Type-Options': 'nosniff',
  'X-Frame-Options': 'DENY',
  'Referrer-Policy': 'no-referrer',
  // The static shell still ships inline scripts/styles and onclick handlers;
  // replacing them with nonces/hashes is the SPA's own work, not this pass.
  'Content-Security-Policy': "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; font-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'; form-action 'self'",
};
function applySecurityHeaders(res, isApi) {
  for (const [name, value] of Object.entries(SECURITY_HEADERS)) res.setHeader(name, value);
  if (isApi) res.setHeader('Cache-Control', 'no-store');
}

// NEUROSPLOIT_WEB_TRUSTED_HOSTS is a comma-separated list of hostnames
// (optionally host:port). A rebound DNS name (evil.com resolving to the
// console) matches neither the loopback defaults nor the address the client
// actually dialled, and is refused.
function parseTrustedHosts() {
  const entries = String(process.env.NEUROSPLOIT_WEB_TRUSTED_HOSTS || '').split(',').map((s) => s.trim()).filter(Boolean);
  if (entries.includes('*')) {
    console.error('WARNING: NEUROSPLOIT_WEB_TRUSTED_HOSTS ignores "*" — it would allow every host');
  }
  return entries.filter((e) => e !== '*');
}
const TRUSTED_HOSTS = parseTrustedHosts();
const LOOPBACK_HOSTS = new Set(['127.0.0.1', 'localhost', '::1']);
function hostPart(host) {
  const m = String(host || '').trim().match(/^(\[[^\]]+\]|[^:]+)(?::\d+)?$/);
  return (m ? m[1] : String(host || '')).replace(/^\[|\]$/g, '').toLowerCase();
}
function trustedHostMatch(entry, host, hostname) {
  const e = entry.toLowerCase();
  if (e.includes(':') && !e.startsWith('[')) return e === String(host || '').toLowerCase();
  return hostPart(e) === hostname;
}
function hostAllowed(req) {
  const host = req.headers.host;
  if (!host) return true; // nothing to rebound — in-process / CLI callers
  const hostname = hostPart(host);
  if (TRUSTED_HOSTS.some((e) => trustedHostMatch(e, host, hostname))) return true;
  // "127.anything" is not enough: 127.0.0.1.evil.example would pass a bare
  // prefix check, so loopback means an actual 127/8 literal.
  if (LOOPBACK_HOSTS.has(hostname) || /^127\.\d{1,3}\.\d{1,3}\.\d{1,3}$/.test(hostname)) return true;
  // Direct-IP access to a wildcard bind keeps working (Host is what the
  // client dialled); a forged DNS name matches nothing above.
  return hostname === hostPart(req.socket && req.socket.localAddress);
}
function originAllowed(req) {
  const origin = req.headers.origin;
  if (!origin) return true; // curl / CLI send none; browsers always send one cross-site
  let host;
  try { host = new URL(origin).host; } catch { return false; }
  if (String(host).toLowerCase() === String(req.headers.host || '').toLowerCase()) return true;
  return TRUSTED_HOSTS.some((e) => trustedHostMatch(e, host, hostPart(host)));
}

// Rate limits: token bucket per session (or peer when unauthenticated), keyed
// per route class. Login keeps its pre-existing 10/min per-peer limiter.
const RATE_WINDOW_MS = 60_000;
const RATE_LIMITS = [
  { name: 'launch', max: 6, match: (m, p) => m === 'POST' && (p === '/api/exploit' || p === '/api/repl') },
  { name: 'stdin', max: 120, match: (m, p) => m === 'POST' && (/^\/api\/exploit\/[^/]+\/input$/.test(p) || /^\/api\/repl\/[^/]+\/input$/.test(p)) },
  { name: 'heavy', max: 10, match: (m, p) => m !== 'GET' && m !== 'HEAD' && (p === '/api/keys' || /^\/api\/keys\/(verify|detect)$/.test(p) || p.startsWith('/api/leads/') || p === '/api/playbook/plan' || /^\/api\/playbooks\/[\w-]{1,64}\/preview$/.test(p) || /\/retests?(?:\/|$)/.test(p)) },
];
const rateBuckets = new Map();
function rateLimit(req, p) {
  if (p === '/api/auth/login') return null; // reserveLoginAttempt owns login
  const rule = RATE_LIMITS.find((r) => r.match(req.method, p)) || { name: 'default', max: 300 };
  const identity = (jwtVerify(extractToken(req)) || {}).username || req.socket.remoteAddress || '';
  const key = `${identity} ${rule.name}`;
  const now = Date.now();
  let bucket = rateBuckets.get(key);
  if (!bucket || now >= bucket.reset) {
    if (rateBuckets.size > 4096) for (const [k, b] of rateBuckets) if (now >= b.reset) rateBuckets.delete(k);
    bucket = { count: 0, reset: now + RATE_WINDOW_MS };
    rateBuckets.set(key, bucket);
  }
  if (++bucket.count > rule.max) return Math.max(1, Math.ceil((bucket.reset - now) / 1000));
  return null;
}

// Tier classification: R read, W launch/drive, D destructive/secret-write.
// viewer = R, operator = R+W, admin = R+W+D.
const TIER_TABLE = [
  // stdin stays W — its content allowlist is a spec of its own.
  { method: 'POST', pattern: /^\/api\/exploit\/[^/]+\/input$/, tier: 'W' },
  { method: 'POST', pattern: /^\/api\/repl\/[^/]+\/input$/, tier: 'W' },
  // D: bulk delete.
  { method: 'DELETE', pattern: /^\/api\/runs$/, tier: 'D' },
];
const ROLE_TIERS = { viewer: ['R'], operator: ['R', 'W'], admin: ['R', 'W', 'D'] };
function routeTier(method, p) {
  for (const entry of TIER_TABLE) if (entry.method === method && entry.pattern.test(p)) return entry.tier;
  return method === 'GET' || method === 'HEAD' ? 'R' : 'W';
}
function tierRefusal(role) {
  return role === 'viewer' ? 'this console account is read-only' : 'this action requires an administrator account';
}
function hasTierD(req) {
  return !req.authUser || (ROLE_TIERS[req.authUser.role] || []).includes('D');
}

// JSON body policy: unsafe methods carry JSON except on the upload routes,
// which run their own raw-body policy.
function wantsJsonBody(method, p) {
  return ['POST', 'PUT', 'DELETE', 'PATCH'].includes(method) && p !== '/api/upload' && p !== '/api/authorization/letter';
}
function bodyPresent(req) {
  return Number(req.headers['content-length'] || 0) > 0 || !!req.headers['transfer-encoding'];
}
function jsonContentType(req) {
  return /^application\/json\s*(?:;|$)/i.test(req.headers['content-type'] || '');
}

// Serialize each config file's read-modify-writes so concurrent requests stop
// dropping each other's entries (M10).
const configLocks = new Map();
function withConfigLock(name, fn) {
  const prev = configLocks.get(name) || Promise.resolve();
  const run = prev.catch(() => {}).then(fn);
  const tail = run.then(() => {}, () => {});
  configLocks.set(name, tail);
  tail.then(() => { if (configLocks.get(name) === tail) configLocks.delete(name); });
  return run;
}

// Redaction: integration GETs mask secret-named leaves; the vault IS a secret
// store, so every string value in it is masked. `?reveal=1` needs tier D, and
// a PUT carrying sentinels back keeps the stored value (round-trip).
const SECRET_KEY_RE = /(token|secret|pat|password|passwd|credential|api[-_]?key|private[-_]?key|access[-_]?key)/i;
function maskSentinel(value) {
  return { __masked__: true, preview: `…${String(value).slice(-4)}` };
}
function isMaskedSentinel(v) {
  return !!v && typeof v === 'object' && v.__masked__ === true;
}
function maskSecrets(value, maskAllStrings) {
  if (typeof value === 'string') return maskAllStrings && value ? maskSentinel(value) : value;
  if (Array.isArray(value)) return value.map((v) => maskSecrets(v, maskAllStrings));
  if (value && typeof value === 'object') {
    const out = {};
    for (const [k, v] of Object.entries(value)) out[k] = maskSecrets(v, maskAllStrings || SECRET_KEY_RE.test(k));
    return out;
  }
  return value;
}
const DROP_SENTINEL = Symbol('sentinel-without-stored-value');
function restoreSentinels(incoming, previous) {
  if (isMaskedSentinel(incoming)) return isMaskedSentinel(previous) ? DROP_SENTINEL : previous;
  if (Array.isArray(incoming)) {
    return incoming
      .map((v, i) => restoreSentinels(v, Array.isArray(previous) ? previous[i] : undefined))
      .filter((v) => v !== DROP_SENTINEL);
  }
  if (incoming && typeof incoming === 'object') {
    const out = {};
    for (const [k, v] of Object.entries(incoming)) {
      const restored = restoreSentinels(v, previous && typeof previous === 'object' ? previous[k] : undefined);
      if (restored !== DROP_SENTINEL) out[k] = restored;
    }
    return out;
  }
  return incoming;
}

// Idempotent launches (M9): an Idempotency-Key replays its stored response for
// 24 h, 422s on a different body, and a key-less duplicate (mode, target)
// attaches via 409 {error:'already running', id}.
const IDEMPOTENCY_TTL_MS = 24 * 3600 * 1000;
const idempotencyStore = new Map();
function pruneIdempotency() {
  const now = Date.now();
  for (const [key, entry] of idempotencyStore) if (now - entry.at > IDEMPOTENCY_TTL_MS) idempotencyStore.delete(key);
}

// Pruning (M12): finished jobs are evicted after JOB_TTL and their web-jobs/
// file deleted; idle REPL sessions get their child killed.
const JOB_TTL_MS = (Number(process.env.NEUROSPLOIT_WEB_JOB_TTL_MIN) || 30) * 60_000;
const REPL_IDLE_MS = (Number(process.env.NEUROSPLOIT_WEB_REPL_IDLE_MIN) || 30) * 60_000;
function sweepPrunable() {
  const now = Date.now();
  for (const [id, job] of jobs) {
    if (job.done && now - (job.doneAt || job.startedAt) >= JOB_TTL_MS) {
      deleteJobFile(id);
      jobs.delete(id);
    }
  }
  for (const session of replSessions.values()) {
    if (!session.done && now - session.lastActive >= REPL_IDLE_MS) {
      try { session.child.kill('SIGTERM'); } catch { /* already gone */ }
    }
  }
  pruneIdempotency();
}

async function handleRequest(req, res, webAuth) {
  try {
    const u = new URL(req.url, 'http://localhost');
    const p = u.pathname;
    const devBypass = devAuthBypass(req, webAuth);
    const isApi = p === '/api' || p.startsWith('/api/');

    // 1. security headers, 2. Host allowlist, 3. static, 4. rate limit,
    // 5. Origin allowlist, then the JSON body policy and the auth gate.
    applySecurityHeaders(res, isApi);
    if (!hostAllowed(req)) {
      return sendJson(res, 403, { error: 'request Host is not in NEUROSPLOIT_WEB_TRUSTED_HOSTS' });
    }
    if (req.method === 'GET' && !isApi) return await serveStatic(req, res, p, devBypass);

    if (isApi) {
      const retryAfter = rateLimit(req, p);
      if (retryAfter) {
        res.setHeader('Retry-After', String(retryAfter));
        return sendJson(res, 429, { error: 'too many requests, try again later' });
      }
      if (['POST', 'PUT', 'DELETE'].includes(req.method) && !originAllowed(req)) {
        return sendJson(res, 403, { error: 'cross-origin request refused' });
      }
      // Checked before the auth gate so a mis-typed body is refused as 415
      // before anything runs; upload routes keep their raw-body policy and
      // auth routes keep readAuthBody's own 415.
      if (!p.startsWith('/api/auth/') && wantsJsonBody(req.method, p) && bodyPresent(req) && !jsonContentType(req)) {
        return sendJson(res, 415, { error: 'application/json is required' });
      }
    }
    if (p.startsWith('/api/auth/')) return await handleAuthRoute(req, res, p, webAuth);

    // Gate every other API route, including metadata and event streams.
    if (isApi && !devBypass) {
      req.authUser = await getSession(req);
      if (!req.authUser) return denyAuth(res);
      // R read, W launch/drive, D destructive. viewer = R only (SEC-005),
      // operator = R+W, admin = R+W+D.
      const tier = routeTier(req.method, p);
      if (!(ROLE_TIERS[req.authUser.role] || []).includes(tier)) {
        return sendJson(res, 403, { error: tierRefusal(req.authUser.role) });
      }
    }
    if (req.method === 'GET' && p === '/api/meta') return sendJson(res, 200, getMeta(req));

    // ---- cross-run campaign memory (read-only, secrets redacted) ----
    if (req.method === 'GET' && p === '/api/campaign') {
      const pgTech = await pgQuery(
        'SELECT technique AS key, success_count AS works, (success_count + fail_count) AS total, confidence AS hit FROM learned_techniques WHERE success_count > 0 ORDER BY confidence DESC LIMIT 50'
      );
      if (pgTech?.rows?.length) {
        const pgCreds = await pgQuery('SELECT COUNT(*) AS cnt FROM credentials');
        const pgAssets = await pgQuery('SELECT COUNT(*) AS cnt FROM assets');
        return sendJson(res, 200, {
          techniques: pgTech.rows.map(r => ({ technique: r.key, works: parseInt(r.works), total: parseInt(r.total), hit: parseFloat(r.hit) })),
          credentialCount: parseInt(pgCreds?.rows?.[0]?.cnt || 0),
          assetCount: parseInt(pgAssets?.rows?.[0]?.cnt || 0),
        });
      }
      const base = process.env.NEUROSPLOIT_CAMPAIGN_DIR || path.join(process.cwd(), '.neurosploit', 'campaign');
      let store = { techniques: {}, credentials: [], assets: [] };
      try { store = JSON.parse(await fsp.readFile(path.join(base, 'state.json'), 'utf8')); } catch { /* no store yet */ }
      const techniques = Object.entries(store.techniques || {})
        .map(([k, v]) => ({ technique: k, works: v.works || 0, total: v.total || 0, hit: v.total ? (v.works / v.total) : 0 }))
        .filter((t) => t.works > 0)
        .sort((a, b) => b.hit - a.hit);
      return sendJson(res, 200, {
        techniques: techniques.slice(0, 50),
        credentialCount: (store.credentials || []).length,
        assetCount: (store.assets || []).length,
      });
    }

    // ---- fleet job queue (read-only) ----
    if (req.method === 'GET' && p === '/api/queue') {
      const base = process.env.NEUROSPLOIT_QUEUE_DIR || path.join(process.cwd(), '.neurosploit', 'queue');
      const counts = { pending: 0, running: 0, done: 0, failed: 0 };
      const jobs = [];
      for (const st of Object.keys(counts)) {
        try {
          const dir = path.join(base, st);
          const files = await fsp.readdir(dir).catch(() => []);
          counts[st] = files.filter((f) => f.endsWith('.json')).length;
          for (const f of files.slice(0, 10)) {
            if (!f.endsWith('.json')) continue;
            try {
              const j = JSON.parse(await fsp.readFile(path.join(dir, f), 'utf8'));
              delete j.payload;
              jobs.push({ ...j, status: st });
            } catch { /* skip */ }
          }
        } catch { /* missing dir */ }
      }
      return sendJson(res, 200, { counts, jobs });
    }

    // ---- agents / lead board ----
    if (req.method === 'GET' && p === '/api/agents') {
      return sendJson(res, 200, await loadAgents());
    }
    if (req.method === 'POST' && p === '/api/leads/generate') {
      const body = await readBody(req);
      const description = (body.description || '').trim();
      if (!description) return sendJson(res, 400, { error: 'description is required' });
      let raw;
      try {
        raw = await generateCustomLead(description);
      } catch (e) {
        return sendJson(res, 502, { error: e.message });
      }
      // Defensive: discard any wrapper text before the first '# ' heading —
      // a model with tool access sometimes narrates ("I'll write the file
      // now...") before the actual content despite being told not to.
      const titleIdx = raw.search(/^#\s+/m);
      if (titleIdx === -1) {
        return sendJson(res, 502, { error: 'generation did not return a well-formed agent file', raw: raw.slice(0, 800) });
      }
      const clean = raw.slice(titleIdx).trim();
      const titleMatch = clean.match(/^#\s+(.+?)\s*$/m);
      if (!titleMatch || !/##\s*User Prompt/i.test(clean) || !/##\s*System Prompt/i.test(clean)) {
        return sendJson(res, 502, { error: 'generation did not return a well-formed agent file', raw: raw.slice(0, 800) });
      }
      const slug = `custom_${slugify(titleMatch[1])}`;
      await fsp.writeFile(path.join(AGENTS_DIR, 'vulns', `${slug}.md`), clean + '\n');
      agentCache = null; // force a fresh read so the new lead shows up immediately
      const { agents } = await loadAgents();
      const created = agents.find((a) => a.id === slug);
      return sendJson(res, 200, { agent: created, raw: clean });
    }

    // ---- custom lead from the operator's OWN agent markdown (verbatim) ----
    if (req.method === 'POST' && p === '/api/leads/custom') {
      const body = await readBody(req);
      const title = (body.title || '').trim();
      let md = (body.markdown || '').trim();
      if (!md) return sendJson(res, 400, { error: 'paste the agent markdown (or a system prompt)' });
      // Accept a bare system prompt too: wrap it into the minimal agent shape so
      // it is a real, pinnable agent like every other lead.
      if (!/^#\s+/m.test(md) || !/##\s*User Prompt/i.test(md) || !/##\s*System Prompt/i.test(md)) {
        const name = title || 'Custom Lead';
        md = `# ${name} Agent\n## User Prompt\nYou are testing **{target}**.\n**Recon Context:**\n{recon_json}\n\n${md}\n\n### Report\n\`\`\`\nFINDING:\n- Title: ...\n- Severity: ...\n- CWE: CWE-...\n- Endpoint: [URL]\n- Evidence: ...\n- Impact: ...\n- Remediation: ...\n\`\`\`\n## System Prompt\n${md}\n`;
      }
      const titleMatch = md.match(/^#\s+(.+?)\s*$/m);
      const slug = `custom_${slugify(title || (titleMatch && titleMatch[1]) || 'lead')}`;
      await fsp.writeFile(path.join(AGENTS_DIR, 'vulns', `${slug}.md`), md.trim() + '\n');
      agentCache = null;
      const { agents } = await loadAgents();
      return sendJson(res, 200, { agent: agents.find((a) => a.id === slug), raw: md });
    }

    // ---- delete a custom lead (only the operator's own custom_* agents) ----
    const delLead = p.match(/^\/api\/leads\/([^/]+)$/);
    if (req.method === 'DELETE' && delLead) {
      const id = decodeURIComponent(delLead[1]);
      if (!/^custom_[a-z0-9_]+$/.test(id)) return sendJson(res, 400, { error: 'only custom leads can be removed' });
      const file = path.join(AGENTS_DIR, 'vulns', `${id}.md`);
      if (!file.startsWith(path.join(AGENTS_DIR, 'vulns') + path.sep) || !fs.existsSync(file)) {
        return sendJson(res, 404, { error: 'custom lead not found' });
      }
      await fsp.rm(file, { force: true });
      agentCache = null;
      return sendJson(res, 200, { ok: true, removed: id });
    }

    // ---- runs ----
    if (req.method === 'GET' && p === '/api/runs') {
      return sendJson(res, 200, await listRuns());
    }
    let m = p.match(/^\/api\/runs\/([^/]+)$/);
    if (req.method === 'GET' && m) {
      const detail = await runDetail(decodeURIComponent(m[1]));
      if (!detail) return sendJson(res, 404, { error: 'run not found' });
      return sendJson(res, 200, detail);
    }
    m = p.match(/^\/api\/runs\/([^/]+)\/asset\/(.+)$/);
    if (req.method === 'GET' && m) {
      return serveRunAsset(req, res, decodeURIComponent(m[1]), decodeURIComponent(m[2]));
    }
    // Delete ALL runs (must come before the single-run matcher below).
    if (req.method === 'DELETE' && p === '/api/runs') {
      const body = await readBody(req);
      if (body.confirm !== 'DELETE ALL') {
        return sendJson(res, 400, { error: 'bulk delete requires the body {"confirm":"DELETE ALL"}' });
      }
      const n = await deleteAllRuns();
      return sendJson(res, 200, { ok: true, deleted: n });
    }
    m = p.match(/^\/api\/runs\/([^/]+)$/);
    if (req.method === 'DELETE' && m) {
      const id = decodeURIComponent(m[1]);
      const ok = await deleteRun(id);
      if (!ok) return sendJson(res, 404, { error: 'run not found' });
      return sendJson(res, 200, { ok: true, deleted: 1, id });
    }

    // ---- exploitation jobs ----
    if (req.method === 'GET' && p === '/api/exploit') {
      return sendJson(res, 200, [...jobs.values()].map((j) => j.snapshot()));
    }
    if (req.method === 'POST' && p === '/api/exploit') {
      const body = await readBody(req);
      const idemKey = String(req.headers['idempotency-key'] || '').slice(0, 200);
      const idemScope = `${(req.authUser && req.authUser.username) || 'dev'} ${idemKey}`;
      let idemHash = null;
      if (idemKey) {
        pruneIdempotency();
        idemHash = crypto.createHash('sha256').update(JSON.stringify(body)).digest('hex');
        const prev = idempotencyStore.get(idemScope);
        if (prev) {
          if (prev.bodyHash !== idemHash) {
            return sendJson(res, 422, { error: 'this Idempotency-Key was already used with a different request body' });
          }
          return sendJson(res, prev.status, prev.body); // replay — one key, one job
        }
      } else {
        const dupTarget = body.target || body.repo || body.artifactPath || '';
        const dup = dupTarget && [...jobs.values()].find((j) => !j.done && j.dupKey === `${body.mode || 'run'} ${dupTarget}`);
        if (dup) return sendJson(res, 409, { error: 'already running', id: dup.id });
      }
      // run/whitebox/greybox go through a real REPL session so the operator
      // can keep sending it input while it streams; host/aitest/skills need
      // the onboarding scope picker (an interactive menu that only works on
      // a real TTY), so they stay on the plain one-shot CLI subprocess.
      const replMode = body.mode || 'run';
      const replCapable = ['run', 'whitebox', 'greybox'].includes(replMode)
        && !replBlockers(body.extraArgs, replMode).length;
      // A Playbook comes from the operator's saved, reviewed document — never
      // inline in the launch body, and never from another operator. Only the
      // phases travel: target, scope and capability stay with the form fields
      // below, which is what authArgs() turns into the grant.
      if (body.playbookId) {
        if (!replCapable) {
          return sendJson(res, 422, { error: 'a Playbook needs the interactive path — run/whitebox/greybox with no option that forces the one-shot CLI' });
        }
        const saved = await playbookRead(String(body.playbookId));
        if (!saved || saved.owner !== playbookOwner(req)) return sendJson(res, 404, { error: 'no such playbook' });
        body.playbook = saved.playbook;
      } else {
        delete body.playbook;
      }
      const job = replCapable ? await startJobViaRepl(body) : await startJob(body);
      const response = { id: job.id, interactive: !!job.repl };
      if (idemKey) {
        idempotencyStore.set(idemScope, { bodyHash: idemHash, at: Date.now(), status: 200, body: response });
      }
      return sendJson(res, 200, response);
    }
    m = p.match(/^\/api\/exploit\/([^/]+)$/);
    if (req.method === 'GET' && m) {
      const job = jobs.get(m[1]);
      if (!job) return sendJson(res, 404, { error: 'job not found' });
      return sendJson(res, 200, job.snapshot());
    }
    m = p.match(/^\/api\/exploit\/([^/]+)\/resume$/);
    if (req.method === 'POST' && m) {
      const job = jobs.get(m[1]);
      if (!job) return sendJson(res, 404, { error: 'job not found' });
      if (!job.interrupted) return sendJson(res, 409, { error: 'this job is not interrupted — nothing to resume' });
      if (!job.resumable) return sendJson(res, 409, { error: 'this job cannot be resumed (only run/whitebox/greybox engagements checkpoint)' });
      if (!BIN) return sendJson(res, 500, { error: 'neurosploit binary not found' });
      // API-key jobs need their provider key back after a server restart; it
      // lived only in memory. Subscription jobs need no key.
      const launch = job.launch || {};
      if (!launch.subscription) {
        const provs = (launch.models || []).map((m2) => String(m2).split(':')[0]);
        const missing = provs.filter((pr) => PROVIDERS.some((P) => P.key === pr) && !apiKeys.get(pr) && !process.env[(PROVIDERS.find((P) => P.key === pr) || {}).envKey]);
        if (missing.length) {
          return sendJson(res, 409, { error: `set the API key for ${[...new Set(missing)].join(', ')} again (it is kept only in memory), then resume` });
        }
      }
      relaunchJobViaRepl(job);
      return sendJson(res, 200, { ok: true, id: job.id, interactive: true });
    }
    m = p.match(/^\/api\/exploit\/([^/]+)\/stop$/);
    if (req.method === 'POST' && m) {
      const job = jobs.get(m[1]);
      if (!job) return sendJson(res, 404, { error: 'job not found' });
      const child = job.child;
      const alive = !!child && child.exitCode === null && !child.killed;
      if (!alive) {
        // Nothing left to stop (the run already exited — e.g. it failed to
        // launch). Mark it done so the UI stops showing it as running.
        if (!job.done) {
          job.done = true;
          job.phase = 'stopped';
          job.push({ type: 'snapshot', ...job.snapshot() });
          job.push({ type: 'done', ...job.snapshot(), exitCode: job.exitCode ?? 0 });
        }
        return sendJson(res, 200, { ok: true, note: 'already stopped' });
      }
      if (job.repl && child.stdin && child.stdin.writable) {
        // Graceful: /stop then "1" — validate what's found so far, then report.
        // A second press (or the fallback below) escalates to a signal.
        if (job._stopping) { child.kill('SIGTERM'); }
        else {
          job._stopping = true;
          job.phase = 'stopping';
          job.push({ type: 'log', line: '[web] stopping — validating findings so far, then reporting…' });
          try { child.stdin.write('/stop\n1\n'); } catch { child.kill('SIGTERM'); }
          // If the REPL hasn't exited in time, don't leave it hanging.
          setTimeout(() => { if (child.exitCode === null && !child.killed) child.kill('SIGTERM'); }, 45000).unref?.();
          setTimeout(() => { if (child.exitCode === null && !child.killed) child.kill('SIGKILL'); }, 60000).unref?.();
        }
      } else {
        child.kill('SIGINT');
        setTimeout(() => { if (child.exitCode === null && !child.killed) child.kill('SIGTERM'); }, 5000).unref?.();
        setTimeout(() => { if (child.exitCode === null && !child.killed) child.kill('SIGKILL'); }, 10000).unref?.();
      }
      return sendJson(res, 200, { ok: true });
    }
    // Pause / resume / report-where-it-stopped. All three are REPL commands,
    // so they only exist on a REPL-backed job — a one-shot CLI subprocess has
    // no stdin listener to take them.
    m = p.match(/^\/api\/exploit\/([^/]+)\/(pause|continue|report)$/);
    if (req.method === 'POST' && m) {
      const job = jobs.get(m[1]);
      if (!job) return sendJson(res, 404, { error: 'job not found' });
      if (!job.repl || !job.child?.stdin?.writable) {
        return sendJson(res, 409, { error: 'this job is not an interactive session — pause/continue/report need a REPL-backed run (run, whitebox or greybox)' });
      }
      const cmd = { pause: '/pause', continue: '/continue', report: '/report' }[m[2]];
      job.child.stdin.write(cmd + '\n');
      if (m[2] === 'pause') job.phase = 'paused (operator)';
      else if (m[2] === 'continue') job.phase = 'running';
      job.push({ type: 'snapshot', ...job.snapshot() });
      return sendJson(res, 200, { ok: true, sent: cmd });
    }

    // The whole log, as text — for downloading or pasting into a ticket.
    m = p.match(/^\/api\/exploit\/([^/]+)\/log$/);
    if (req.method === 'GET' && m) {
      const job = jobs.get(m[1]);
      if (!job) return sendJson(res, 404, { error: 'job not found' });
      const body = job.feed.filter((e) => e.type === 'log').map((e) => e.line).join('\n') + '\n';
      res.writeHead(200, {
        'content-type': 'text/plain; charset=utf-8',
        'content-disposition': `attachment; filename="neurosploit-${job.runId || job.id}.log"`,
      });
      return res.end(body);
    }

    m = p.match(/^\/api\/exploit\/([^/]+)\/input$/);
    if (req.method === 'POST' && m) {
      const job = jobs.get(m[1]);
      if (!job) return sendJson(res, 404, { error: 'job not found' });
      if (!job.repl || !job.child?.stdin?.writable) {
        return sendJson(res, 409, { error: 'this job is not an interactive session (host/aitest/skills engagements run non-interactively)' });
      }
      const body = await readBody(req, 65_536);
      job.child.stdin.write(String(body.line ?? '') + '\n');
      return sendJson(res, 200, { ok: true });
    }
    m = p.match(/^\/api\/exploit\/([^/]+)\/events$/);
    if (req.method === 'GET' && m) {
      const job = jobs.get(m[1]);
      if (!job) { res.writeHead(404); return res.end(); }
      if (!await sseInit(req, res)) return;
      // replay what already happened
      for (const evt of job.feed) sseSend(res, evt.type, evt);
      sseSend(res, 'snapshot', job.snapshot());
      if (job.done) { sseSend(res, 'done', job.snapshot()); res.end(); return; }
      const onEvt = (evt) => sseSend(res, evt.type, evt);
      job.on('event', onEvt);
      const ping = setInterval(() => res.write(':ping\n\n'), 20000);
      res.once('close', () => { job.off('event', onEvt); clearInterval(ping); });
      return;
    }

    // ---- REPL (real CLI harness session) ----
    // ── Chat ──────────────────────────────────────────────────────────────
    if (req.method === 'GET' && p === '/api/chat') {
      return sendJson(res, 200, await chatList());
    }
    if (req.method === 'POST' && p === '/api/chat') {
      if (!sameOrigin(req)) return sendJson(res, 403, { error: 'cross-origin request refused' });
      const c = { id: crypto.randomUUID(), title: 'New conversation', at: Date.now(), messages: [], model: '' };
      await chatWrite(c);
      return sendJson(res, 201, c);
    }
    {
      const cm = p.match(/^\/api\/chat\/([\w-]{1,64})$/);
      if (cm && req.method === 'GET') {
        const c = await chatRead(cm[1]);
        if (!c) return sendJson(res, 404, { error: 'no such conversation' });
        const act = activeChats.get(cm[1]);
        return sendJson(res, 200, {
          ...c,
          running: !!act && !act.done && !act.stopped,
          activePlan: act ? act.plan : null,
          planningMsg: act ? act.planningMsg : '',
          pendingAnswer: act ? act.answer : '',
        });
      }
      if (cm && req.method === 'DELETE') {
        if (!sameOrigin(req)) return sendJson(res, 403, { error: 'cross-origin request refused' });
        const starting = chatStarts.get(cm[1]);
        if (starting) await starting;
        const act = activeChats.get(cm[1]);
        if (act) {
          act.deleted = true;
          if (!act.done) {
            stopActiveChat(act, 'Conversation deleted');
            await waitChatFinished(act);
          }
          activeChats.delete(cm[1]);
        }
        await fsp.rm(path.join(CHAT_DIR, `${cm[1]}.json`), { force: true });
        return sendJson(res, 200, { ok: true });
      }
    }
    {
      const stm = p.match(/^\/api\/chat\/([\w-]{1,64})\/stream$/);
      if (stm && req.method === 'GET') {
        const act = activeChats.get(stm[1]);
        if (!act) return sendJson(res, 404, { error: 'no active stream' });
        if (!await sseInit(req, res)) return;
        for (const ev of act.events) sseSend(res, 'data', ev);
        if (act.done || act.stopped) { sseSend(res, 'data', { type: 'saved' }); return res.end(); }
        const onEv = (ev) => {
          sseSend(res, 'data', ev);
          if (ev.type === 'saved') res.end();
        };
        act.listeners.add(onEv);
        res.once('close', () => act.listeners.delete(onEv));
        return;
      }
    }
    {
      const sm = p.match(/^\/api\/chat\/([\w-]{1,64})\/send$/);
      if (sm && req.method === 'POST') {
        if (!sameOrigin(req)) return sendJson(res, 403, { error: 'cross-origin request refused' });
        const chatId = sm[1];
        if (chatStarts.has(chatId) || (activeChats.get(chatId) && !activeChats.get(chatId).done)) {
          return sendJson(res, 409, { error: 'a response is already running for this conversation' });
        }
        let releaseStart;
        const startGate = new Promise((resolve) => { releaseStart = resolve; });
        chatStarts.set(chatId, startGate);
        try {
          const c = await chatRead(chatId);
          if (!c) return sendJson(res, 404, { error: 'no such conversation' });
          const body = await readBody(req);
          const message = String(body.message || '').trim();
          if (!message) return sendJson(res, 400, { error: 'empty message' });

          c.messages.push({ role: 'user', content: message, at: Date.now() });
          // The first message names the conversation: a list of "New
          // conversation" is unusable once there are more than two.
          if (c.title === 'New conversation') c.title = message.slice(0, 60);
          if (body.model) c.model = String(body.model);
          await chatWrite(c);

          if (!await sseInit(req, res)) return;
          let finishChat;
          const act = {
            events: [],
            listeners: new Set(),
            answer: '',
            tools: [],
            grounding: null,
            plan: null,
            planningMsg: '',
            done: false,
            stopped: false,
            deleted: false,
            _finished: new Promise((resolve) => { finishChat = resolve; }),
            _resolveFinished: () => finishChat?.(),
          };
          activeChats.set(c.id, act);
          releaseStart();
          chatStarts.delete(chatId);
          const broadcast = (ev) => {
            act.events.push(ev);
            sseSend(res, 'data', ev);
            for (const fn of act.listeners) {
              try { fn(ev); } catch { /* disconnected */ }
            }
          };
          act._emit = broadcast;
          act._endSend = () => { if (!res.writableEnded) res.end(); };
          res.once('close', () => {});

          const chatPromise = chatAsk({
            message,
            history: c.messages.slice(0, -1).map(({ role, content }) => ({ role, content })),
            refs: Array.isArray(body.refs) ? body.refs : [],
            model: c.model || '',
            tools: body.tools === true,
            mode: body.mode === 'orchestrate' ? 'orchestrate' : 'ask',
            target: typeof body.target === 'string' ? body.target.trim() : '',
            workers_max: Number(body.workersMax) > 0 ? Number(body.workersMax) : 0,
            subscription: body.subscription === true,
          }, (ev) => {
            if (act.stopped) return;
            if (ev.type === 'text') act.answer += ev.text;
            else if (ev.type === 'tool') act.tools.push(ev);
            else if (ev.type === 'grounding') act.grounding = ev;
            else if (ev.type === 'plan_status') act.planningMsg = ev.message || '';
            else if (ev.type === 'plan') {
              act.planningMsg = '';
              act.plan = {
                reply: ev.reply || '',
                target: ev.target || null,
                workers: (ev.workers || []).map((w) => ({ ...w, status: 'queued', tools: [], output: '', progress: '', error: null })),
              };
            } else if (ev.type === 'worker_start' && act.plan) {
              const w = act.plan.workers.find((x) => x.id === ev.id);
              if (w) { w.status = 'running'; w.progress = 'starting…'; }
            } else if (ev.type === 'worker_progress' && act.plan) {
              const w = act.plan.workers.find((x) => x.id === ev.id);
              if (w) w.progress = ev.line || '';
            } else if (ev.type === 'worker_tool' && act.plan) {
              const w = act.plan.workers.find((x) => x.id === ev.id);
              if (w) { w.tools.push(ev); w.progress = ''; }
            } else if (ev.type === 'worker_done' && act.plan) {
              const w = act.plan.workers.find((x) => x.id === ev.id);
              if (w) {
                w.status = ev.status || 'done';
                w.output = ev.output || '';
                w.error = ev.error || null;
                w.progress = '';
              }
            }
            broadcast(ev);
          });
          act._child = chatPromise._child;
          try {
            const r = await chatPromise;
            if (r.error && !act.stopped) broadcast({ type: 'error', message: r.error });

            if (!act.deleted && (act.answer || act.plan || act.stopped)) {
              let content = act.answer;
              if (act.stopped) content = `${content ? `${content}\n\n` : ''}**${act.stopMessage || 'Stopped by user'}**`;
              const turn = { role: 'assistant', content, at: Date.now() };
              if (act.tools.length) turn.tools = act.tools;
              if (act.grounding) turn.grounding = { cited: act.grounding.cited || [], unresolved: act.grounding.unresolved || [] };
              if (act.plan) turn.plan = act.plan;
              c.messages.push(turn);
              c.at = Date.now();
              await chatWrite(c);
            }
          } catch (err) {
            if (!act.stopped) broadcast({ type: 'error', message: err?.message || String(err) });
          } finally {
            act.done = true;
            if (act._killTimer) clearTimeout(act._killTimer);
            if (!act.stopped) broadcast({ type: 'saved' });
            setTimeout(() => { if (activeChats.get(c.id) === act) activeChats.delete(c.id); }, 30000).unref?.();
            act._resolveFinished();
            act._endSend();
          }
        } finally {
          releaseStart();
          if (chatStarts.get(chatId) === startGate) chatStarts.delete(chatId);
        }
      }
    }

    {
      const stopMatch = p.match(/^\/api\/chat\/([\w-]{1,64})\/stop$/);
      if (stopMatch && req.method === 'POST') {
        if (!sameOrigin(req)) return sendJson(res, 403, { error: 'cross-origin request refused' });
        const act = activeChats.get(stopMatch[1]);
        stopActiveChat(act, 'Stopped by user');
        await waitChatFinished(act);
        return sendJson(res, 200, { ok: true });
      }
    }

    // ── Engagement Playbooks ──────────────────────────────────────────────
    // The planner produces a PROPOSAL. Saving one arms it; nothing here runs
    // anything, and the document it writes carries no target, no scope and no
    // authorization — those are collected from the operator at Run.
    if (req.method === 'POST' && p === '/api/playbook/plan') {
      if (!sameOrigin(req)) return sendJson(res, 403, { error: 'cross-origin request refused' });
      if (!BIN) return sendJson(res, 500, { error: 'neurosploit binary not found' });
      const body = await readBody(req, 1_000_000);
      const message = String(body.message || '').trim();
      if (!message) return sendJson(res, 400, { error: 'empty message' });
      const owner = playbookOwner(req);

      // With an id, this is a FOLLOW-UP on a plan the operator already has:
      // the planner is asked for a delta and the phases it does not name are
      // kept as they are, rather than coming back reworded.
      let base = null;
      if (body.id != null) {
        const id = String(body.id);
        base = await playbookRead(id);
        if (!base || base.owner !== owner) return sendJson(res, 404, { error: 'no such playbook' });
      }

      if (!await sseInit(req, res)) return;
      const send = (ev) => sseSend(res, 'data', ev);
      let settled = false;
      // The save starts inside the (synchronous) event callback but finishes
      // after it, so the stream has to wait for it — otherwise the operator is
      // told the plan is ready and the `saved` id never arrives.
      let pendingSave = null;

      const result = await chatAsk({
        message,
        history: Array.isArray(body.history) ? body.history.slice(-20) : [],
        model: String(body.model || ''),
        mode: 'playbook',
        subscription: !!body.subscription,
        // Only what this install can actually reach, so the planner does not
        // propose a model there is no key or login for.
        models_available: [...apiKeys.keys()].flatMap((prov) => {
          const pr = PROVIDERS.find((P) => P.key === prov);
          return pr && pr.models ? pr.models.map((mo) => `${prov}:${mo}`) : [];
        }).slice(0, 60),
        mcp_profiles: Array.isArray(body.mcpProfiles) ? body.mcpProfiles.map(String) : [],
        playbook_base: base ? base.playbook : undefined,
      }, (ev) => {
        // The planner's own progress, forwarded as it arrives: drafting, a
        // repair attempt, revising. Without it the panel shows a spinner with
        // nothing behind it while a model call runs for twenty seconds.
        if (ev.type === 'plan_status') {
          send({ type: 'status', phase: ev.phase || '', message: ev.message || '' });
          return;
        }
        if (ev.type === 'playbook_edit') {
          settled = true;
          if (!ev.edit) { send({ type: 'result', reply: ev.reply || '', playbook: base.playbook, notes: ev.notes || [] }); return; }
          const applied = applyPlaybookEdit(base.playbook, ev.edit);
          let normalized;
          let notes = (Array.isArray(ev.notes) ? ev.notes : []).concat(applied.notes);
          try {
            const n = normalizePlaybook(applied.merged);
            normalized = n.playbook;
            // normalizePlaybook blanks target and scope because a PLANNER must
            // not set them. A revision is of a document the operator may have
            // already filled in, so theirs are carried across — from the saved
            // document and never from the revision.
            normalized.target = base.playbook.target ?? '';
            normalized.scope = base.playbook.scope ?? { in_scope: [], out_of_scope: '' };
            notes = notes.concat(n.notes);
          } catch (err) {
            // A revision that would make the plan unrunnable is refused and the
            // saved document is left exactly as it was.
            send({ type: 'error', message: `the revision was rejected: ${err.message}` });
            return;
          }
          send({ type: 'result', reply: ev.reply || '', playbook: normalized, notes });
          pbPushVersion(base, ev.reply || '');
          base.playbook = normalized;
          base.notes = notes;
          base.at = Date.now();
          base.history = (Array.isArray(base.history) ? base.history : []).concat([
            { role: 'user', content: message, at: Date.now() },
            { role: 'assistant', content: ev.reply || '', at: Date.now() },
          ]).slice(-40);
          pendingSave = playbookWrite(base).then(
            () => send({ type: 'saved', id: base.id, version: base.versions.length }),
            (err) => send({ type: 'error', message: `could not save the playbook: ${err.message}` }),
          );
          return;
        }
        if (ev.type === 'playbook') {
          settled = true;
          // Second validation, in this process. The harness validated it too;
          // if the two ever disagree the operator sees the stricter result.
          let normalized = null;
          let notes = Array.isArray(ev.notes) ? ev.notes.slice() : [];
          if (ev.playbook) {
            try {
              const n = normalizePlaybook(ev.playbook);
              normalized = n.playbook;
              notes = notes.concat(n.notes);
            } catch (err) {
              send({ type: 'error', message: `the planner's Playbook was rejected: ${err.message}` });
              return;
            }
          }
          send({ type: 'result', reply: ev.reply || '', playbook: normalized, notes });
          if (normalized) {
            const saved = {
              id: crypto.randomUUID(),
              owner,
              at: Date.now(),
              playbook: normalized,
              notes,
              // What the operator typed, kept so a follow-up has the thread.
              history: [{ role: 'user', content: message, at: Date.now() },
                        { role: 'assistant', content: ev.reply || '', at: Date.now() }],
            };
            pendingSave = playbookWrite(saved).then(
              () => send({ type: 'saved', id: saved.id }),
              (err) => send({ type: 'error', message: `could not save the playbook: ${err.message}` }),
            );
          }
          return;
        }
        send(ev);
      });

      if (result && result.error) send({ type: 'error', message: result.error });
      else if (!settled) send({ type: 'error', message: 'the planner returned nothing' });
      if (pendingSave) await pendingSave;
      if (!res.writableEnded) res.end();
      return;
    }
    if (req.method === 'GET' && p === '/api/playbooks') {
      return sendJson(res, 200, await playbookList(playbookOwner(req)));
    }
    {
      const pm = p.match(/^\/api\/playbooks\/([\w-]{1,64})$/);
      if (pm && req.method === 'GET') {
        const pb = await playbookRead(pm[1]);
        if (!pb || pb.owner !== playbookOwner(req)) return sendJson(res, 404, { error: 'no such playbook' });
        return sendJson(res, 200, pb);
      }
      // The operator's own edit: reorder, relabel, retarget surfaces, toggle a
      // gate, or fill in the target and scope. Unlike a planner revision this
      // one MAY set target and scope — that is the whole point of it, and it is
      // the operator typing, not a model.
      if (pm && req.method === 'PUT') {
        if (!sameOrigin(req)) return sendJson(res, 403, { error: 'cross-origin request refused' });
        const saved = await playbookRead(pm[1]);
        if (!saved || saved.owner !== playbookOwner(req)) return sendJson(res, 404, { error: 'no such playbook' });
        const body = await readBody(req, 1_000_000);
        if (!body.playbook || typeof body.playbook !== 'object') {
          return sendJson(res, 400, { error: 'send the whole playbook under `playbook`' });
        }
        let normalized;
        let notes;
        try {
          const n = normalizePlaybook(body.playbook);
          normalized = n.playbook;
          notes = n.notes;
        } catch (err) {
          return sendJson(res, 422, { error: err.message, cycle: err.cycle });
        }
        // normalizePlaybook blanks target and scope, because a PLANNER must not
        // set them. The operator may, so theirs are put back here, from the
        // request body and nowhere else.
        const sc = body.playbook.scope && typeof body.playbook.scope === 'object' ? body.playbook.scope : {};
        normalized.target = String(body.playbook.target ?? '').trim();
        normalized.scope = {
          in_scope: (Array.isArray(sc.in_scope) ? sc.in_scope : String(sc.in_scope || '').split(/[\n,;]+/))
            .map((x) => String(x).trim()).filter(Boolean),
          out_of_scope: String(sc.out_of_scope ?? '').trim(),
        };
        pbPushVersion(saved, 'operator edit');
        saved.playbook = normalized;
        saved.notes = notes;
        saved.at = Date.now();
        await playbookWrite(saved);
        return sendJson(res, 200, { ok: true, playbook: normalized, notes, version: saved.versions.length });
      }
      if (pm && req.method === 'DELETE') {

        if (!sameOrigin(req)) return sendJson(res, 403, { error: 'cross-origin request refused' });
        const pb = await playbookRead(pm[1]);
        if (!pb || pb.owner !== playbookOwner(req)) return sendJson(res, 404, { error: 'no such playbook' });
        await fsp.rm(path.join(PLAYBOOK_DIR, `${pm[1]}.json`), { force: true });
        return sendJson(res, 200, { ok: true });
      }
    }
    {
      const vm = p.match(/^\/api\/playbooks\/([\w-]{1,64})\/versions$/);
      if (vm && req.method === 'GET') {
        const saved = await playbookRead(vm[1]);
        if (!saved || saved.owner !== playbookOwner(req)) return sendJson(res, 404, { error: 'no such playbook' });
        return sendJson(res, 200, (saved.versions || []).map((v, i) => ({
          index: i, at: v.at, superseded_by: v.superseded_by || '', phases: (v.playbook?.phases || []).length,
        })));
      }
      const um = p.match(/^\/api\/playbooks\/([\w-]{1,64})\/undo$/);
      if (um && req.method === 'POST') {
        if (!sameOrigin(req)) return sendJson(res, 403, { error: 'cross-origin request refused' });
        const saved = await playbookRead(um[1]);
        if (!saved || saved.owner !== playbookOwner(req)) return sendJson(res, 404, { error: 'no such playbook' });
        const versions = Array.isArray(saved.versions) ? saved.versions : [];
        if (!versions.length) return sendJson(res, 409, { error: 'nothing to undo — this is the first version' });
        // Pop, don't rewrite: undo restores the previous document exactly, and
        // the version it came from is consumed so a second undo steps back
        // again rather than oscillating between two states.
        const prev = versions.pop();
        saved.playbook = prev.playbook;
        saved.versions = versions;
        saved.at = Date.now();
        await playbookWrite(saved);
        return sendJson(res, 200, { ok: true, playbook: prev.playbook, version: versions.length });
      }

      // The confirmation screen. Compiles the saved document against the grant
      // the operator is about to launch with, and reports what it would do —
      // the goal seed, the boundary, which phases are gated, which gated steps
      // no command-level rule recognizes. Nothing runs: the harness returns as
      // soon as the grant exists, before budget, egress or credentials.
      const cm = p.match(/^\/api\/playbooks\/([\w-]{1,64})\/preview$/);
      if (cm && req.method === 'POST') {
        if (!sameOrigin(req)) return sendJson(res, 403, { error: 'cross-origin request refused' });
        const saved = await playbookRead(cm[1]);
        if (!saved || saved.owner !== playbookOwner(req)) return sendJson(res, 404, { error: 'no such playbook' });
        const body = await readBody(req);
        try {
          const out = await previewPlaybook(saved.playbook, body);
          return sendJson(res, 200, out);
        } catch (err) {
          // A refusal is an answer, not a server fault: it is exactly the
          // refusal Run would give, and the operator wants to read it here.
          return sendJson(res, 422, { error: err.message, refused: true });
        }
      }
    }

    if (req.method === 'POST' && p === '/api/repl') {
      const session = startRepl();
      return sendJson(res, 200, { id: session.id });
    }
    m = p.match(/^\/api\/repl\/([^/]+)\/input$/);
    if (req.method === 'POST' && m) {
      const session = replSessions.get(m[1]);
      if (!session) return sendJson(res, 404, { error: 'session not found' });
      session.lastActive = Date.now();
      const body = await readBody(req, 65_536);
      // `data` is raw (whatever the terminal captured); `line` is the older
      // line-oriented form and still gets its newline appended here.
      const raw = body.data != null ? String(body.data) : String(body.line ?? '') + '\n';
      // Ctrl-C over a pipe is not a signal — nothing turns byte 0x03 into
      // SIGINT when there is no tty in between, so the interrupt has to be
      // delivered explicitly or it would silently do nothing.
      if (raw.includes('\x03')) {
        session.child.kill('SIGINT');
        return sendJson(res, 200, { ok: true, signalled: 'SIGINT' });
      }
      if (!session.child.stdin.writable) return sendJson(res, 409, { error: 'session has ended' });
      session.child.stdin.write(raw);
      return sendJson(res, 200, { ok: true });
    }
    m = p.match(/^\/api\/repl\/([^/]+)\/stop$/);
    if (req.method === 'POST' && m) {
      const session = replSessions.get(m[1]);
      if (!session) return sendJson(res, 404, { error: 'session not found' });
      session.child.kill('SIGTERM');
      return sendJson(res, 200, { ok: true });
    }
    m = p.match(/^\/api\/repl\/([^/]+)\/events$/);
    if (req.method === 'GET' && m) {
      const session = replSessions.get(m[1]);
      if (!session) { res.writeHead(404); return res.end(); }
      if (!await sseInit(req, res)) return;
      for (const chunk of session.buffer) sseSend(res, 'data', { chunk });
      if (session.done) { sseSend(res, 'close', {}); res.end(); return; }
      const onData = (chunk) => sseSend(res, 'data', { chunk });
      const onClose = () => { sseSend(res, 'close', {}); res.end(); };
      session.on('data', onData);
      session.on('close', onClose);
      const ping = setInterval(() => res.write(':ping\n\n'), 20000);
      res.once('close', () => { session.off('data', onData); session.off('close', onClose); clearInterval(ping); });
      return;
    }

    // ---- Neo4j (managed local instance; the CLI does the Docker work) ----
    if (p === '/api/neo4j/status' && req.method === 'GET') {
      const out = await runCli(['neo4j', 'status', '--json']);
      let st = null;
      try { st = JSON.parse(lastJsonLine(out.buf)); } catch { /* fall through */ }
      if (!st || Array.isArray(st) || typeof st.state !== 'string') return sendJson(res, 502, { error: out.buf.trim() || 'neo4j status failed' });
      return sendJson(res, 200, st);
    }
    if (p === '/api/neo4j/up' && req.method === 'POST') {
      const body = await readBody(req).catch(() => ({}));
      const args = ['neo4j', 'up'];
      if (body.noAuto) args.push('--no-auto');
      // Image is passed as an argument vector (no shell), but keep it to a
      // plain image reference anyway.
      if (typeof body.image === 'string' && /^[a-z0-9][a-z0-9._/:@-]{0,200}$/i.test(body.image)) args.push('--image', body.image);
      const out = await runCli(args);
      if (out.code !== 0) return sendJson(res, 502, { error: out.buf.trim() || 'neo4j up failed' });
      return sendJson(res, 200, { ok: true, output: out.buf.trim() });
    }
    if (p === '/api/neo4j/down' && req.method === 'POST') {
      const body = await readBody(req).catch(() => ({}));
      const args = ['neo4j', 'down'];
      if (body.purge === true) args.push('--purge');
      const out = await runCli(args);
      if (out.code !== 0) return sendJson(res, 502, { error: out.buf.trim() || 'neo4j down failed' });
      return sendJson(res, 200, { ok: true, output: out.buf.trim() });
    }
    m = p.match(/^\/api\/runs\/([^/]+)\/neo4j-sync$/);
    if (req.method === 'POST' && m) {
      const dir = safeRunDir(decodeURIComponent(m[1]));
      if (!dir || !fs.existsSync(dir)) return sendJson(res, 404, { error: 'run not found' });
      const out = await runCli(['neo4j', 'sync', dir]);
      if (out.code !== 0) return sendJson(res, 502, { error: out.buf.trim() || 'neo4j sync failed' });
      return sendJson(res, 200, { ok: true, output: out.buf.trim() });
    }

    // ---- attack graph / traffic / traces (files the CLI wrote) ----
    m = p.match(/^\/api\/runs\/([^/]+)\/graph$/);
    if (m) {
      const dir = safeRunDir(decodeURIComponent(m[1]));
      if (!dir || !fs.existsSync(dir)) return sendJson(res, 404, { error: 'run not found' });
      if (req.method === 'GET') return sendJson(res, 200, await runGraph(dir));
      if (req.method === 'POST') {
        // Recompute (and optionally push to Neo4j) through the CLI itself.
        const body = await readBody(req);
        const args = ['graph', dir, '--top', '0'];
        if (body.push) args.push('--push');
        const out = await runCli(args);
        if (out.code !== 0) return sendJson(res, 502, { error: out.buf.trim() || 'graph failed' });
        return sendJson(res, 200, { ok: true, output: out.buf.trim(), ...(await runGraph(dir)) });
      }
    }
    m = p.match(/^\/api\/runs\/([^/]+)\/traffic$/);
    if (req.method === 'GET' && m) {
      const dir = safeRunDir(decodeURIComponent(m[1]));
      if (!dir || !fs.existsSync(dir)) return sendJson(res, 404, { error: 'run not found' });
      return sendJson(res, 200, await runTraffic(dir, u.searchParams));
    }
    m = p.match(/^\/api\/runs\/([^/]+)\/traces$/);
    if (req.method === 'GET' && m) {
      const dir = safeRunDir(decodeURIComponent(m[1]));
      if (!dir || !fs.existsSync(dir)) return sendJson(res, 404, { error: 'run not found' });
      return sendJson(res, 200, await searchTraces(dir, u.searchParams.get('q')));
    }
    m = p.match(/^\/api\/runs\/([^/]+)\/activity$/);
    if (req.method === 'GET' && m) {
      const dir = safeRunDir(decodeURIComponent(m[1]));
      if (!dir || !fs.existsSync(dir)) return sendJson(res, 404, { error: 'run not found' });
      return sendJson(res, 200, await readActivity(dir, u.searchParams.get('q'), u.searchParams.get('limit')));
    }
    m = p.match(/^\/api\/runs\/([^/]+)\/todolist$/);
    if (req.method === 'GET' && m) {
      const dir = safeRunDir(decodeURIComponent(m[1]));
      if (!dir || !fs.existsSync(dir)) return sendJson(res, 404, { error: 'run not found' });
      return sendJson(res, 200, await readTodolist(dir));
    }
    // ---- PoC re-test (the CLI re-runs each finding's recorded proof) ----
    m = p.match(/^\/api\/runs\/([^/]+)\/retest$/);
    if (req.method === 'POST' && m) {
      const dir = safeRunDir(decodeURIComponent(m[1]));
      if (!dir || !fs.existsSync(dir)) return sendJson(res, 404, { error: 'run not found' });
      const body = await readBody(req).catch(() => ({}));
      const only = typeof body.finding === 'string' && body.finding ? body.finding : null;
      // Per-finding re-test asks the CLI for JSON and keeps a dated history so
      // the operator can see a finding drift from reproduced to gone over time.
      if (only) {
        const out = await runCli(['poc', dir, '--only', only, '--json']);
        if (out.code !== 0) return sendJson(res, 502, { error: out.buf.trim() || 're-test failed' });
        let result = null;
        try { result = (JSON.parse(lastJsonLine(out.buf)) || [])[0] || null; } catch { /* keep raw */ }
        const entry = { at: Math.floor(Date.now() / 1000), ...(result || {}), raw: result ? undefined : out.buf.trim() };
        const history = await appendRetest(dir, only, entry);
        return sendJson(res, 200, { ok: true, result: entry, history });
      }
      const out = await runCli(['poc', dir]);
      if (out.code !== 0) return sendJson(res, 502, { error: out.buf.trim() || 're-test failed' });
      return sendJson(res, 200, { ok: true, output: out.buf.trim() });
    }
    // ---- per-finding re-test history ----
    m = p.match(/^\/api\/runs\/([^/]+)\/retests\/([^/]+)$/);
    if (req.method === 'GET' && m) {
      const dir = safeRunDir(decodeURIComponent(m[1]));
      if (!dir || !fs.existsSync(dir)) return sendJson(res, 404, { error: 'run not found' });
      return sendJson(res, 200, { history: await readRetests(dir, decodeURIComponent(m[2])) });
    }
    // ---- regression vs the previous run of the same target ----
    m = p.match(/^\/api\/runs\/([^/]+)\/regression$/);
    if (req.method === 'GET' && m) {
      const id = decodeURIComponent(m[1]);
      const dir = safeRunDir(id);
      if (!dir || !fs.existsSync(dir)) return sendJson(res, 404, { error: 'run not found' });
      return sendJson(res, 200, await runRegression(dir, id));
    }
    // ---- recorded traffic that backs one finding ----
    m = p.match(/^\/api\/runs\/([^/]+)\/findings\/([^/]+)\/traffic$/);
    if (req.method === 'GET' && m) {
      const dir = safeRunDir(decodeURIComponent(m[1]));
      if (!dir || !fs.existsSync(dir)) return sendJson(res, 404, { error: 'run not found' });
      return sendJson(res, 200, await findingTraffic(dir, decodeURIComponent(m[2])));
    }

    // ---- kill chain / OWASP / MITRE coverage for a run ----
    m = p.match(/^\/api\/runs\/([^/]+)\/source$/);
    if (req.method === 'GET' && m) {
      const id = decodeURIComponent(m[1]);
      if (!safeRunDir(id)) return sendJson(res, 404, { error: 'run not found' });
      const r = await sourceExcerpt(id, u.searchParams.get('file'), u.searchParams.get('line'), u.searchParams.get('context'), u.searchParams.getAll('hint'));
      return sendJson(res, r.error ? 404 : 200, r);
    }
    m = p.match(/^\/api\/runs\/([^/]+)\/coverage$/);
    if (req.method === 'GET' && m) {
      const dir = safeRunDir(decodeURIComponent(m[1]));
      if (!dir || !fs.existsSync(dir)) return sendJson(res, 404, { error: 'run not found' });
      const findings = await readJsonSafe(path.join(dir, 'findings.json'), []);
      const killchain = {};
      const owaspMap = {};
      const mitreMap = {};
      for (const f of findings) {
        if (f.stage) {
          if (!killchain[f.stage]) killchain[f.stage] = [];
          killchain[f.stage].push({ id: f.id, title: f.title, severity: f.severity });
        }
        if (f.owasp) {
          const cat = f.owasp.split('-')[0]?.trim() || f.owasp;
          if (!owaspMap[cat]) owaspMap[cat] = [];
          owaspMap[cat].push({ id: f.id, title: f.title, severity: f.severity });
        }
        if (f.mitre) {
          if (!mitreMap[f.mitre]) mitreMap[f.mitre] = [];
          mitreMap[f.mitre].push({ id: f.id, title: f.title, severity: f.severity });
        }
      }
      return sendJson(res, 200, { killchain, owasp: owaspMap, mitre: mitreMap, total: findings.length });
    }

    // ---- report rebuild (generate/refresh the PDF for a finished run) ----
    m = p.match(/^\/api\/runs\/([^/]+)\/report$/);
    if (req.method === 'POST' && m) {
      const id = decodeURIComponent(m[1]);
      const dir = safeRunDir(id);
      if (!dir || !fs.existsSync(dir)) return sendJson(res, 404, { error: 'run not found' });
      if (!BIN) return sendJson(res, 500, { error: 'neurosploit binary not found — run `cargo build --release` in neurosploit-rs/' });
      // The harness owns report generation (Typst template, severity ordering,
      // the evidence sections); shelling out to it keeps one implementation
      // instead of a second, drifting one in JavaScript.
      const out = await new Promise((resolve) => {
        const child = spawn(BIN, ['rebuild', dir], { cwd: ROOT, env: { ...process.env, ...envOverrides() } });
        let buf = '';
        child.stdout.on('data', (c) => { buf += c.toString('utf8'); });
        child.stderr.on('data', (c) => { buf += c.toString('utf8'); });
        child.on('close', (code) => resolve({ code, buf }));
        child.on('error', (e) => resolve({ code: -1, buf: e.message }));
      });
      const built = ['report.pdf', 'report.html', 'report.md', 'report.json'].filter((f) => fs.existsSync(path.join(dir, f)));
      if (out.code !== 0 && !built.includes('report.pdf')) {
        return sendJson(res, 502, { error: stripAnsi(out.buf).trim() || 'rebuild failed', built });
      }
      return sendJson(res, 200, {
        ok: true,
        built,
        // Typst is optional; saying so beats handing back a link to a file that
        // was never produced.
        pdf: built.includes('report.pdf'),
        note: built.includes('report.pdf') ? '' : 'PDF needs the `typst` binary on PATH — the HTML and Markdown reports were rebuilt.',
      });
    }



    // ---- Operator tools: generic MCP connection points + C2 reuse ---------
    if (p.startsWith('/api/operator')) {
      try {
        if (req.method === 'GET' && p === '/api/operator/mcp') {
          const { servers } = readMcpFile();
          let curated = [];
          let c2Profiles = [];
          try { curated = (await toolsCall(['mcp', 'list'])).servers || []; } catch { /* optional */ }
          try { c2Profiles = (await toolsCall(['mcp', 'profiles'])).profiles || []; } catch { /* optional */ }
          return sendJson(res, 200, {
            config_path: MCP_FILE,
            configured: servers,
            curated,
            c2_profiles: c2Profiles.filter((p) => C2_PROFILE_KEYS.includes(p.key)),
          });
        }
        if (req.method === 'POST' && p === '/api/operator/mcp/custom') {
          const b = await readBody(req);
          const name = String(b.name || '').trim();
          if (!/^[A-Za-z0-9_.-]{1,48}$/.test(name)) {
            return sendJson(res, 400, { error: 'name must match [A-Za-z0-9_.-] (1-48 chars)' });
          }
          const transport = b.transport === 'http' ? 'http' : 'stdio';
          let cfg;
          if (transport === 'http') {
            const url = String(b.url || '').trim();
            if (!/^https?:\/\//i.test(url)) return sendJson(res, 400, { error: 'url must start with http(s)://' });
            cfg = { transport: 'http', url };
            const headers = sanitizePairs(b.headers);
            if (Object.keys(headers).length) cfg.headers = headers;
          } else {
            const command = String(b.command || '').trim();
            if (!command) return sendJson(res, 400, { error: 'command is required for a stdio MCP server' });
            cfg = { command };
            const args = Array.isArray(b.args)
              ? b.args.map(String)
              : (typeof b.args === 'string' && b.args.trim() ? b.args.trim().split(/\s+/) : []);
            if (args.length) cfg.args = args;
            const env = sanitizePairs(b.env);
            if (Object.keys(env).length) cfg.env = env;
          }
          const { root, servers } = readMcpFile();
          servers[name] = cfg;
          writeMcpFile(root, servers);
          return sendJson(res, 200, { ok: true, name, config: cfg });
        }
        let om = p.match(/^\/api\/operator\/mcp\/custom\/([A-Za-z0-9_.-]+)$/);
        if (req.method === 'DELETE' && om) {
          const { root, servers } = readMcpFile();
          const existed = Object.prototype.hasOwnProperty.call(servers, om[1]);
          delete servers[om[1]];
          writeMcpFile(root, servers);
          return sendJson(res, 200, { ok: true, removed: existed });
        }
        if (req.method === 'POST' && p === '/api/operator/mcp/probe') {
          const b = await readBody(req);
          const name = String(b.name || '').trim();
          let cfg = readMcpFile().servers[name];
          if (!cfg) cfg = await mcpJsonConfig(name); // curated catalog or built-in C2 profile
          if (!cfg) return sendJson(res, 404, { error: `unknown MCP server '${name}'` });
          const r = await probeMcp(cfg);
          return sendJson(res, 200, { server: name, ...r });
        }
        if (req.method === 'GET' && p === '/api/operator/c2/sessions') {
          return sendJson(res, 200, await c2xCall(['list']));
        }
        if (req.method === 'POST' && p === '/api/operator/c2/connect') {
          const b = await readBody(req);
          const args = ['sync'];
          const server = String(b.server || '').trim();
          const http = String(b.http || '').trim();
          const profile = String(b.profile || '').trim();
          if (server) {
            const cfg = readMcpFile().servers[server];
            if (!cfg) return sendJson(res, 404, { error: `unknown MCP server '${server}'` });
            args.push(...c2xTransportArgs(cfg, 'sync'));
          } else if (http) args.push('--http', http);
          else if (profile) args.push('--profile', profile);
          else return sendJson(res, 400, { error: 'server, profile or http is required' });
          const kind = String(b.kind || server || '').trim();
          if (kind) args.push('--kind', kind);
          if (b.tool) args.push('--tool', String(b.tool));
          return sendJson(res, 200, await c2xCall(args));
        }
        if (req.method === 'POST' && p === '/api/operator/c2/task') {
          const b = await readBody(req);
          const target = String(b.target || '').trim();
          const cmd = String(b.cmd || '');
          if (!target || !cmd) return sendJson(res, 400, { error: 'target and cmd are required' });
          const args = ['task', '--target', target, '--cmd', cmd];
          const server = String(b.server || '').trim();
          const http = String(b.http || '').trim();
          const profile = String(b.profile || '').trim();
          if (server) {
            const cfg = readMcpFile().servers[server];
            if (!cfg) return sendJson(res, 404, { error: `unknown MCP server '${server}'` });
            args.push(...c2xTransportArgs(cfg, 'task'));
          } else if (http) args.push('--http', http);
          else if (profile) args.push('--profile', profile);
          else return sendJson(res, 400, { error: 'server, profile or http is required' });
          const kind = String(b.kind || server || '').trim();
          if (kind) args.push('--kind', kind);
          if (b.tool) args.push('--tool', String(b.tool));
          return sendJson(res, 200, await c2xCall(args));
        }
        return sendJson(res, 404, { error: 'not found' });
      } catch (e) {
        return sendJson(res, 400, { error: e.message });
      }
    }

    // ---- Toolbox / MCP tool servers ---------------------------------------
    if (p.startsWith('/api/tools') || p.startsWith('/api/mcp')) {
      try {
        if (req.method === 'GET' && p === '/api/tools') {
          const q = u.searchParams.get('q');
          const cat = u.searchParams.get('category');
          const args = q ? ['search', q] : ['list'];
          if (cat) args.push('--category', cat);
          return sendJson(res, 200, await toolsCall(args));
        }
        if (req.method === 'GET' && p === '/api/tools/profiles') {
          return sendJson(res, 200, await toolsCall(['profiles']));
        }
        let tm = p.match(/^\/api\/tools\/([\w.-]+)\/check$/);
        if ((req.method === 'GET' || req.method === 'POST') && tm) {
          const args = ['check', tm[1]];
          const body = req.method === 'POST' ? await readBody(req).catch(() => ({})) : {};
          if (body.sandbox || u.searchParams.get('sandbox') === '1') args.push('--sandbox');
          return sendJson(res, 200, await toolsCall(args));
        }
        tm = p.match(/^\/api\/tools\/([\w.-]+)$/);
        if (req.method === 'GET' && tm) {
          return sendJson(res, 200, await toolsCall(['info', tm[1]]));
        }
        if (req.method === 'POST' && p === '/api/tools/run') {
          const b = await readBody(req);
          const args = ['run', String(b.tool || '')];
          c2PushStr(args, '--target', b.target);
          c2PushStr(args, '--args', b.args);
          if (b.sandbox) args.push('--sandbox');
          if (b.provision) args.push('--provision');
          if (b.timeout) args.push('--timeout', String(Number(b.timeout) || 300));
          return sendJson(res, 200, await toolsCall(args));
        }
        if (req.method === 'POST' && p === '/api/tools/install') {
          const b = await readBody(req);
          const args = ['install', String(b.tool || '')];
          if (b.sandbox) args.push('--sandbox');
          return sendJson(res, 200, await toolsCall(args));
        }

        if (req.method === 'GET' && p === '/api/mcp/servers') {
          return sendJson(res, 200, await toolsCall(['mcp', 'list']));
        }
        if (req.method === 'POST' && p === '/api/mcp/servers') {
          const b = await readBody(req);
          const action = String(b.action || 'add');
          if (!['add', 'remove'].includes(action)) return sendJson(res, 400, { error: 'action must be add or remove' });
          const out = await toolsText(['mcp', action, String(b.server || '')]);
          return sendJson(res, 200, { ok: true, output: out, ...(await toolsCall(['mcp', 'list'])) });
        }
        if (req.method === 'POST' && p === '/api/mcp/servers/test') {
          const b = await readBody(req);
          return sendJson(res, 200, await toolsCall(['mcp', 'test', String(b.server || '')]));
        }
        tm = p.match(/^\/api\/mcp\/servers\/([\w.-]+)$/);
        if (req.method === 'GET' && tm) {
          return sendJson(res, 200, { mcpServers: { [tm[1]]: await mcpJsonConfig(tm[1]) } });
        }
        return sendJson(res, 404, { error: 'not found' });
      } catch (e) {
        return sendJson(res, 400, { error: e.message });
      }
    }

    // ---- Phishing (Evilginx) -----------------------------------------------
    if (p.startsWith('/api/phish')) {
      try {
        if (req.method === 'GET' && p === '/api/phish/status') {
          return sendJson(res, 200, await phishCall(['status']));
        }
        if (req.method === 'POST' && p === '/api/phish/enable') {
          const b = await readBody(req);
          if (!b.authorization || !String(b.authorization).trim()) {
            return sendJson(res, 400, { error: 'authorization reference is required to enable phishing' });
          }
          const args = ['enable', '--authorization', String(b.authorization).trim()];
          for (const d of String(b.domains || '').split(/[,;\s]+/).filter(Boolean)) args.push('--domain', d);
          for (const d of String(b.phishingDomains || b.phishing_domains || '').split(/[,;\s]+/).filter(Boolean)) args.push('--phishing-domain', d);
          c2PushBool(args, '--allow-public', b.allowPublic || b.allow_public);
          c2PushBool(args, '--allow-capture', b.allowCapture || b.allow_capture);
          c2PushStr(args, '--server-ip', b.serverIp || b.server_ip);
          return sendJson(res, 200, await phishCall(args));
        }
        if (req.method === 'POST' && p === '/api/phish/disable') {
          return sendJson(res, 200, await phishCall(['disable']));
        }
        if ((req.method === 'PUT' || req.method === 'POST') && p === '/api/phish/policy') {
          const b = await readBody(req);
          const args = ['policy'];
          c2PushStr(args, '--authorized-by', b.authorized_by);
          if (typeof b.allow_public === 'boolean') args.push('--allow-public', String(b.allow_public));
          if (typeof b.allow_capture === 'boolean') args.push('--allow-capture', String(b.allow_capture));
          if (Array.isArray(b.allowed_domains)) for (const d of b.allowed_domains) args.push('--domain', String(d));
          if (Array.isArray(b.phishing_domains)) for (const d of b.phishing_domains) args.push('--phishing-domain', String(d));
          c2PushStr(args, '--server-ip', b.server_ip);
          return sendJson(res, 200, await phishCall(args));
        }
        if (req.method === 'GET' && p === '/api/phish/evilginx') {
          return sendJson(res, 200, await phishCall(['evilginx-status']));
        }
        if (req.method === 'POST' && p === '/api/phish/install') {
          return sendJson(res, 200, await phishCall(['install']));
        }
        if (req.method === 'POST' && p === '/api/phish/setup') {
          const b = await readBody(req);
          const args = ['setup', '--server-ip', String(b.server_ip || b.serverIp || '')];
          args.push('--domain', String(b.domain || ''));
          for (const d of String(b.phishing_domains || b.phishingDomains || '').split(/[,;\s]+/).filter(Boolean)) args.push('--phishing-domain', d);
          return sendJson(res, 200, await phishCall(args));
        }
        if (req.method === 'POST' && p === '/api/phish/start') {
          return sendJson(res, 200, await phishCall(['start']));
        }
        if (req.method === 'POST' && p === '/api/phish/stop') {
          return sendJson(res, 200, await phishCall(['stop']));
        }
        if (req.method === 'GET' && p === '/api/phish/phishlets') {
          return sendJson(res, 200, await phishCall(['phishlet', 'list']));
        }
        if (req.method === 'POST' && p === '/api/phish/phishlets') {
          const b = await readBody(req);
          const args = ['phishlet', 'create', '--name', String(b.name || 'phishlet'), '--target-domain', String(b.target_domain || b.targetDomain || '')];
          c2PushStr(args, '--template', b.template);
          c2PushStr(args, '--note', b.note);
          return sendJson(res, 200, await phishCall(args));
        }
        let pm = p.match(/^\/api\/phish\/phishlets\/([\w.-]+)\/deploy$/);
        if (req.method === 'POST' && pm) {
          return sendJson(res, 200, await phishCall(['phishlet', 'deploy', pm[1]]));
        }
        pm = p.match(/^\/api\/phish\/phishlets\/([\w.-]+)$/);
        if (req.method === 'GET' && pm) {
          return sendJson(res, 200, await phishCall(['phishlet', 'get', pm[1]]));
        }
        if (req.method === 'DELETE' && pm) {
          return sendJson(res, 200, await phishCall(['phishlet', 'delete', pm[1]]));
        }
        if (req.method === 'GET' && p === '/api/phish/campaigns') {
          return sendJson(res, 200, await phishCall(['campaign', 'list']));
        }
        if (req.method === 'POST' && p === '/api/phish/campaigns') {
          const b = await readBody(req);
          const args = ['campaign', 'create', '--name', String(b.name || 'campaign'), '--phishlet', String(b.phishlet || ''), '--hostname', String(b.hostname || '')];
          c2PushStr(args, '--redirect-url', b.redirect_url || b.redirectUrl);
          c2PushStr(args, '--note', b.note);
          return sendJson(res, 200, await phishCall(args));
        }
        let cm = p.match(/^\/api\/phish\/campaigns\/([\w.-]+)\/(start|stop)$/);
        if (req.method === 'POST' && cm) {
          return sendJson(res, 200, await phishCall(['campaign', cm[2], cm[1]]));
        }
        cm = p.match(/^\/api\/phish\/campaigns\/([\w.-]+)$/);
        if (req.method === 'DELETE' && cm) {
          return sendJson(res, 200, await phishCall(['campaign', 'delete', cm[1]]));
        }
        if (req.method === 'GET' && p === '/api/phish/captures') {
          const n = Number(u.searchParams.get('limit') || 200);
          return sendJson(res, 200, await phishCall(['capture', 'list', '--limit', String(n)]));
        }
        if (req.method === 'POST' && p === '/api/phish/captures/sync') {
          const b = await readBody(req);
          const args = ['capture', 'sync'];
          c2PushStr(args, '--file', b.file);
          c2PushStr(args, '--campaign', b.campaign);
          c2PushStr(args, '--phishlet', b.phishlet);
          c2PushStr(args, '--hostname', b.hostname);
          return sendJson(res, 200, await phishCall(args));
        }
        if (req.method === 'GET' && p === '/api/phish/events') {
          const n = Number(u.searchParams.get('limit') || 100);
          return sendJson(res, 200, await phishCall(['events', '--limit', String(n)]));
        }
        return sendJson(res, 404, { error: 'not found' });
      } catch (e) {
        return sendJson(res, 400, { error: e.message });
      }
    }

    // ---- C2 / WebShell management ------------------------------------------
    if (p.startsWith('/api/c2') || p.startsWith('/api/webshell')) {
      try {
        if (req.method === 'GET' && p === '/api/c2/status') {
          return sendJson(res, 200, await c2Call(['status']));
        }
        if (req.method === 'POST' && p === '/api/c2/enable') {
          const b = await readBody(req);
          if (!b.authorization || !String(b.authorization).trim()) {
            return sendJson(res, 400, { error: 'authorization reference is required to enable C2' });
          }
          const args = ['enable', '--authorization', String(b.authorization).trim()];
          c2PushBool(args, '--persistence', b.persistence);
          c2PushBool(args, '--lateral', b.lateral);
          c2PushBool(args, '--allow-public', b.allowPublic || b.allow_public);
          for (const h of String(b.hosts || '').split(/[,;\s]+/).filter(Boolean)) args.push('--host', h);
          return sendJson(res, 200, await c2Call(args));
        }
        if (req.method === 'POST' && p === '/api/c2/disable') {
          return sendJson(res, 200, await c2Call(['disable']));
        }
        if ((req.method === 'PUT' || req.method === 'POST') && p === '/api/c2/policy') {
          const b = await readBody(req);
          const args = ['policy'];
          c2PushStr(args, '--authorized-by', b.authorized_by);
          if (typeof b.allow_persistence === 'boolean') args.push('--persistence', String(b.allow_persistence));
          if (typeof b.allow_lateral === 'boolean') args.push('--lateral', String(b.allow_lateral));
          if (typeof b.allow_public_targets === 'boolean') args.push('--allow-public', String(b.allow_public_targets));
          if (Array.isArray(b.allowed_hosts) && b.allowed_hosts.length) {
            for (const h of b.allowed_hosts) args.push('--host', String(h));
          }
          return sendJson(res, 200, await c2Call(args));
        }

        if (req.method === 'GET' && p === '/api/c2/listeners') {
          return sendJson(res, 200, await c2Call(['listener', 'list']));
        }
        if (req.method === 'POST' && p === '/api/c2/listeners') {
          const b = await readBody(req);
          const args = ['listener', 'create', '--name', String(b.name || 'listener')];
          c2PushStr(args, '--bind-host', b.bind_host);
          if (b.bind_port) args.push('--bind-port', String(Number(b.bind_port) || 8443));
          c2PushStr(args, '--callback-host', b.callback_host);
          if (b.sleep_seconds) args.push('--sleep', String(Number(b.sleep_seconds) || 5));
          if (b.jitter_percent) args.push('--jitter', String(Number(b.jitter_percent) || 0));
          return sendJson(res, 200, await c2Call(args));
        }
        let m2 = p.match(/^\/api\/c2\/listeners\/([\w.-]+)\/(start|stop)$/);
        if (req.method === 'POST' && m2) {
          return sendJson(res, 200, await c2Call(['listener', m2[2], m2[1]]));
        }
        m2 = p.match(/^\/api\/c2\/listeners\/([\w.-]+)$/);
        if (req.method === 'DELETE' && m2) {
          return sendJson(res, 200, await c2Call(['listener', 'delete', m2[1]]));
        }

        if (req.method === 'GET' && p === '/api/c2/sessions') {
          return sendJson(res, 200, await c2Call(['session', 'list']));
        }
        m2 = p.match(/^\/api\/c2\/sessions\/([\w.-]+)\/sleep$/);
        if (req.method === 'POST' && m2) {
          const b = await readBody(req);
          const args = ['session', 'sleep', m2[1]];
          if (b.seconds) args.push('--seconds', String(Number(b.seconds) || 5));
          if (b.jitter) args.push('--jitter', String(Number(b.jitter) || 0));
          return sendJson(res, 200, await c2Call(args));
        }
        m2 = p.match(/^\/api\/c2\/sessions\/([\w.-]+)\/note$/);
        if (req.method === 'POST' && m2) {
          const b = await readBody(req);
          return sendJson(res, 200, await c2Call(['session', 'note', m2[1], '--note', String(b.note || '')]));
        }
        m2 = p.match(/^\/api\/c2\/sessions\/([\w.-]+)$/);
        if (req.method === 'DELETE' && m2) {
          return sendJson(res, 200, await c2Call(['session', 'kill', m2[1]]));
        }

        if (req.method === 'GET' && p === '/api/c2/tasks') {
          const args = ['task', 'list'];
          if (u.searchParams.get('session_id')) args.push('--session', u.searchParams.get('session_id'));
          if (u.searchParams.get('status')) args.push('--status', u.searchParams.get('status'));
          return sendJson(res, 200, await c2Call(args));
        }
        if (req.method === 'POST' && p === '/api/c2/tasks') {
          const b = await readBody(req);
          const args = ['task', 'enqueue', '--session', String(b.session_id || ''), '--type', String(b.task_type || 'exec')];
          const payload = b.payload || {};
          args.push('--payload', JSON.stringify(payload));
          if (b.wait) args.push('--wait');
          if (b.timeout) args.push('--timeout', String(Number(b.timeout) || 60));
          return sendJson(res, 200, await c2Call(args));
        }
        m2 = p.match(/^\/api\/c2\/tasks\/([\w.-]+)\/wait$/);
        if (req.method === 'GET' && m2) {
          const t = Number(u.searchParams.get('timeout') || 60);
          return sendJson(res, 200, await c2Call(['task', 'wait', m2[1], '--timeout', String(t)]));
        }
        m2 = p.match(/^\/api\/c2\/tasks\/([\w.-]+)\/cancel$/);
        if (req.method === 'POST' && m2) {
          return sendJson(res, 200, await c2Call(['task', 'cancel', m2[1]]));
        }
        m2 = p.match(/^\/api\/c2\/tasks\/([\w.-]+)$/);
        if (req.method === 'GET' && m2) {
          return sendJson(res, 200, await c2Call(['task', 'get', m2[1]]));
        }

        if (req.method === 'GET' && p === '/api/c2/events') {
          const n = Number(u.searchParams.get('limit') || 100);
          return sendJson(res, 200, await c2Call(['events', '--limit', String(n)]));
        }

        if (req.method === 'GET' && p === '/api/c2/payloads') {
          return sendJson(res, 200, await c2Call(['payload', 'list']));
        }
        m2 = p.match(/^\/api\/c2\/payloads\/([\w.-]+)$/);
        if (req.method === 'GET' && m2) {
          const safe = m2[1];
          const file = path.join(ROOT, '.neurosploit', 'c2', 'payloads', safe);
          if (!file.startsWith(path.join(ROOT, '.neurosploit', 'c2', 'payloads') + path.sep) || !fs.existsSync(file)) {
            return sendJson(res, 404, { error: 'payload not found' });
          }
          res.writeHead(200, {
            'Content-Type': 'application/octet-stream',
            'Content-Disposition': `attachment; filename="${safe.replace(/[^a-zA-Z0-9_.-]/g, '_')}"`,
          });
          return fs.createReadStream(file).pipe(res);
        }
        if (req.method === 'POST' && p === '/api/c2/payloads/webshell') {
          const b = await readBody(req);
          const args = ['payload', 'webshell', '--shell-type', String(b.shell_type || 'php')];
          c2PushStr(args, '--password', b.password);
          c2PushStr(args, '--pass-param', b.pass_param);
          c2PushStr(args, '--cmd-param', b.cmd_param);
          c2PushStr(args, '--filename', b.filename);
          return sendJson(res, 200, await c2Call(args));
        }
        if (req.method === 'POST' && p === '/api/c2/payloads/beacon') {
          const b = await readBody(req);
          const args = ['payload', 'beacon', '--listener', String(b.listener_id || ''), '--kind', String(b.kind || 'bash')];
          c2PushStr(args, '--host', b.host);
          c2PushStr(args, '--filename', b.filename);
          return sendJson(res, 200, await c2Call(args));
        }
        if (req.method === 'POST' && p === '/api/c2/payloads/oneliner') {
          const b = await readBody(req);
          return sendJson(res, 200, await c2Call(['payload', 'oneliner', '--listener', String(b.listener_id || '')]));
        }

        if (req.method === 'GET' && p === '/api/webshell/connections') {
          return sendJson(res, 200, await c2Call(['webshell', 'list']));
        }
        if (req.method === 'POST' && p === '/api/webshell/connections') {
          const b = await readBody(req);
          const args = ['webshell', 'add', '--url', String(b.url || '')];
          c2PushStr(args, '--name', b.name);
          c2PushStr(args, '--password', b.password);
          c2PushStr(args, '--shell-type', b.shell_type);
          c2PushStr(args, '--method', b.method);
          c2PushStr(args, '--cmd-param', b.cmd_param);
          c2PushStr(args, '--pass-param', b.pass_param);
          c2PushStr(args, '--os', b.os);
          c2PushStr(args, '--encoding', b.encoding);
          c2PushStr(args, '--note', b.note);
          return sendJson(res, 200, await c2Call(args));
        }
        m2 = p.match(/^\/api\/webshell\/connections\/([\w.-]+)$/);
        if ((req.method === 'PUT' || req.method === 'PATCH') && m2) {
          const b = await readBody(req);
          const args = ['webshell', 'update', m2[1]];
          for (const k of ['url', 'name', 'password', 'shell_type', 'method', 'cmd_param', 'pass_param', 'os', 'encoding', 'note']) {
            if (b[k] !== undefined) args.push('--' + k.replace(/_/g, '-'), String(b[k]));
          }
          return sendJson(res, 200, await c2Call(args));
        }
        if (req.method === 'DELETE' && m2) {
          return sendJson(res, 200, await c2Call(['webshell', 'delete', m2[1]]));
        }
        m2 = p.match(/^\/api\/webshell\/connections\/([\w.-]+)\/(test|exec|file)$/);
        if (req.method === 'POST' && m2) {
          const b = await readBody(req);
          if (m2[2] === 'test') return sendJson(res, 200, await c2Call(['webshell', 'test', m2[1]]));
          if (m2[2] === 'exec') {
            return sendJson(res, 200, await c2Call(['webshell', 'exec', '--id', m2[1], '--command', String(b.command || '')]));
          }
          const args = ['webshell', 'file', '--id', m2[1], '--action', String(b.action || 'list')];
          c2PushStr(args, '--path', b.path);
          c2PushStr(args, '--content', b.content);
          c2PushStr(args, '--target-path', b.target_path);
          return sendJson(res, 200, await c2Call(args));
        }

        return sendJson(res, 404, { error: 'not found' });
      } catch (e) {
        return sendJson(res, 400, { error: e.message });
      }
    }

    // ---- aggregate stats for the dashboard ----
    if (req.method === 'GET' && p === '/api/stats') {
      return sendJson(res, 200, await stats());
    }

    // ---- providers / API keys (persisted to .neurosploit/keys.json) ----
    if (req.method === 'GET' && p === '/api/providers') {
      // Custom providers are listed alongside the built-ins, which is the
      // whole point of registering one: it becomes selectable everywhere a
      // model is chosen, instead of only working if you type `name:model`.
      const raw = await readJsonSafe(path.join(ROOT, '.neurosploit', 'custom_providers.json'), {});
      const builtinKeys = new Set(PROVIDERS.map((x) => x.key));
      const custom = Object.entries(raw || {})
        .filter(([name]) => !builtinKeys.has(name))  // a custom name never shadows a built-in
        .map(([name, v]) => {
          const prof = typeof v === 'string' ? { base_url: v } : (v || {});
          return { key: name, label: `${name} (custom)`, kind: 'custom', models: prof.models || [], custom: true };
        });
      return sendJson(res, 200, [
        ...PROVIDERS.map(({ key, label, kind, models }) => ({ key, label, kind, models })),
        ...custom,
      ]);
    }
    {
      // Full catalog for any provider (live when a key/public endpoint exists,
      // cached for 6h, seed list as fallback). A typed custom id always works.
      const pm = p.match(/^\/api\/providers\/([\w-]+)\/models$/);
      if (req.method === 'GET' && pm) {
        const key = pm[1];
        if (!PROVIDERS.some((x) => x.key === key)) {
          // A registered custom provider answers with the ids the operator
          // listed. An empty list is not an error: any id can still be typed.
          const raw = await readJsonSafe(path.join(ROOT, '.neurosploit', 'custom_providers.json'), {});
          const v = raw && raw[key];
          if (v === undefined) return sendJson(res, 404, { error: 'unknown provider' });
          const prof = typeof v === 'string' ? {} : (v || {});
          return sendJson(res, 200, { key, models: prof.models || [], source: 'custom' });
        }
        const r = await providerModels(key);
        return sendJson(res, 200, { key, models: r.models, source: r.source });
      }
    }
    // ---- custom providers -------------------------------------------------
    // Reads go straight to the registry the harness itself reads. Writes go
    // through `neurosploit provider`, so the CLI keeps owning validation, the
    // built-in-name collision check and the merge-don't-replace semantics —
    // reimplementing those here is how the two drift apart.
    if (p === '/api/custom-providers') {
      if (req.method === 'GET') {
        const raw = await readJsonSafe(path.join(ROOT, '.neurosploit', 'custom_providers.json'), {});
        const keys = await readJsonSafe(path.join(ROOT, '.neurosploit', 'keys.json'), {});
        const out = Object.entries(raw || {}).map(([name, v]) => {
          // The registry started as {name: base_url}; both forms are live.
          const prof = typeof v === 'string' ? { base_url: v } : (v || {});
          return {
            name,
            base_url: prof.base_url || '',
            format: prof.format || 'openai',
            models: prof.models || [],
            proxy: prof.proxy || '',
            session_header: prof.session_header || '',
            user_agent: prof.user_agent || '',
            rps: prof.rps || 0,
            rpm: prof.rpm || 0,
            context_k: prof.context_k || 0,
            price_input: prof.price_input || 0,
            price_output: prof.price_output || 0,
            price_cache_read: prof.price_cache_read || 0,
            price_cache_write: prof.price_cache_write || 0,
            key_set: !!(keys && keys[name]),
          };
        });
        return sendJson(res, 200, out);
      }
      if (req.method === 'POST') {
        if (!sameOrigin(req)) return sendJson(res, 403, { error: 'cross-origin request refused' });
        const b = await readBody(req);
        const name = String(b.name || '').trim();
        if (!/^[a-z0-9][a-z0-9_-]{0,31}$/i.test(name)) {
          return sendJson(res, 400, { error: 'name must be 1-32 chars: letters, digits, dash, underscore' });
        }
        const args = ['provider', 'add', name];
        const str = { base_url: '--base-url', format: '--format', proxy: '--proxy',
          session_header: '--session-header', user_agent: '--user-agent' };
        for (const [k, flag] of Object.entries(str)) {
          const v = String(b[k] ?? '').trim();
          if (v) args.push(flag, v);
        }
        const num = { rps: '--rps', rpm: '--rpm', context_k: '--context-k',
          price_input: '--price-input', price_output: '--price-output',
          price_cache_read: '--price-cache-read', price_cache_write: '--price-cache-write' };
        for (const [k, flag] of Object.entries(num)) {
          // Only send what the form actually set: an omitted flag leaves the
          // stored value alone, which is what makes editing one field safe.
          if (b[k] === undefined || b[k] === null || b[k] === '') continue;
          const n = Number(b[k]);
          if (!Number.isFinite(n) || n < 0) return sendJson(res, 400, { error: `${k} must be a non-negative number` });
          args.push(flag, String(n));
        }
        const models = Array.isArray(b.models) ? b.models
          : String(b.models || '').split(/[,\n]/).map((s) => s.trim()).filter(Boolean);
        for (const m of models) args.push('--model', m);

        const r = await runCli(args);
        if (r.code !== 0) {
          return sendJson(res, 400, { error: cliError(r, 'provider add failed') });
        }
        // The key is a normal keystore entry under the provider's own name.
        if (b.api_key) {
          // Verification calls the operator's own gateway: bound it, and treat
          // a failure as a warning rather than losing the saved provider.
          const kr = await runCli(['key', 'add', '--provider', name, String(b.api_key)], 30000);
          if (kr.code !== 0) {
            return sendJson(res, 200, { ok: true, warning: `provider saved, key not verified: ${(kr.stderr || kr.buf).trim().slice(0, 300)}` });
          }
        }
        return sendJson(res, 200, { ok: true, message: (r.buf || '').trim() });
      }
    }
    {
      const cpm = p.match(/^\/api\/custom-providers\/([\w-]{1,32})$/);
      if (cpm && req.method === 'DELETE') {
        if (!sameOrigin(req)) return sendJson(res, 403, { error: 'cross-origin request refused' });
        const r = await runCli(['provider', 'remove', cpm[1]]);
        if (r.code !== 0) return sendJson(res, 400, { error: cliError(r, 'remove failed') });
        return sendJson(res, 200, { ok: true });
      }
    }

    if (req.method === 'GET' && p === '/api/subscriptions') {
      return sendJson(res, 200, SUB_CLIS.map((c) => ({
        provider: c.provider, label: c.label, bin: c.bin, login: c.login,
        installed: binaryOnPath(c.bin), last: subChecks.get(c.provider) || null,
      })));
    }
    if (req.method === 'POST' && p === '/api/subscriptions/check') {
      if (!sameOrigin(req)) return sendJson(res, 403, { error: 'cross-origin request refused' });
      const body = await readBody(req).catch(() => ({}));
      const cli = SUB_CLIS.find((c) => c.provider === body.provider);
      if (!cli) return sendJson(res, 400, { error: 'unknown provider' });
      const r = { ...(await checkSubscription(cli)), at: Date.now() };
      subChecks.set(cli.provider, r);
      return sendJson(res, 200, r);
    }
    if (req.method === 'GET' && p === '/api/keys') {
      return sendJson(res, 200, PROVIDERS.map((pr) => ({ provider: pr.key, set: apiKeys.has(pr.key) && !!apiKeys.get(pr.key), ...(baseUrls.has(pr.key) ? { baseUrl: baseUrls.get(pr.key) } : {}) })));
    }
    if (req.method === 'POST' && p === '/api/keys') {
      const body = await readBody(req);
      if (!body.provider || !PROVIDERS.some((pr) => pr.key === body.provider)) {
        return sendJson(res, 400, { error: 'unknown provider' });
      }
      if (body.key) apiKeys.set(body.provider, body.key);
      else apiKeys.delete(body.provider);
      if (body.baseUrl !== undefined) {
        const url = String(body.baseUrl || '').trim().replace(/\/+$/, '');
        if (!url) baseUrls.delete(body.provider);
        else if (!/^https?:\/\//i.test(url)) return sendJson(res, 400, { error: 'baseUrl must start with http:// or https://' });
        else baseUrls.set(body.provider, url);
      }
      await persistKeys();
      let verify = { ok: null, message: 'saved' };
      if (body.key && body.verify !== false) verify = await verifyKey(body.provider, body.key);
      return sendJson(res, 200, { ok: true, verify });
    }
    if (req.method === 'POST' && p === '/api/upload') {
      return handleUpload(req, res, u);
    }
    if (req.method === 'POST' && p === '/api/keys/detect') {
      if (!sameOrigin(req)) return sendJson(res, 403, { error: 'cross-origin request refused' });
      if (!BIN) return sendJson(res, 500, { error: 'neurosploit binary not found — run `cargo build --release` in neurosploit-rs/' });
      const body = await readBody(req);
      const key = String(body.key || '').trim();
      if (!key || /[\r\n]/.test(key)) return sendJson(res, 400, { error: 'paste a single API key' });
      const provider = body.provider ? String(body.provider).trim() : '';
      if (provider && !/^[a-z0-9_]{1,32}$/.test(provider)) return sendJson(res, 400, { error: 'invalid provider' });
      const baseUrl = body.baseUrl ? String(body.baseUrl).trim() : '';
      if (baseUrl && !/^https?:\/\/\S+$/i.test(baseUrl)) return sendJson(res, 400, { error: 'baseUrl must start with http:// or https://' });
      try {
        return sendJson(res, 200, await detectKeyViaCli({ key, provider, baseUrl, probeAll: body.probeAll === true }));
      } catch (e) {
        return sendJson(res, 502, { error: e.message });
      }
    }
    if (req.method === 'POST' && p === '/api/keys/verify') {
      const body = await readBody(req);
      const key = body.key || apiKeys.get(body.provider);
      if (!body.provider || !PROVIDERS.some((pr) => pr.key === body.provider)) return sendJson(res, 400, { error: 'unknown provider' });
      if (!key) return sendJson(res, 400, { error: 'no key to verify' });
      return sendJson(res, 200, await verifyKey(body.provider, key));
    }
    m = p.match(/^\/api\/keys\/([^/]+)$/);
    if (req.method === 'DELETE' && m) {
      apiKeys.delete(decodeURIComponent(m[1]));
      await persistKeys();
      return sendJson(res, 200, { ok: true });
    }

    // ---- Issues (aggregate findings across all runs) ----
    if (req.method === 'GET' && p === '/api/issues') {
      const dirs = await fsp.readdir(RUNS_DIR).catch(() => []);
      const all = [];
      for (const d of dirs) {
        const fp = path.join(RUNS_DIR, d, 'findings.json');
        try {
          const raw = await fsp.readFile(fp, 'utf8');
          const findings = JSON.parse(raw);
          let runTarget = d;
          try { const meta = JSON.parse(await fsp.readFile(path.join(RUNS_DIR, d, 'meta.json'), 'utf8')); runTarget = meta.target || d; } catch {}
          for (const f of findings) all.push({ ...f, run: d, target: f.target || runTarget });
        } catch { /* skip */ }
      }
      const sRank = (s) => { s = (s || '').toLowerCase(); return s.includes('crit') ? 0 : s.includes('high') ? 1 : s.includes('med') ? 2 : s.includes('low') ? 3 : 4; };
      all.sort((a, b) => sRank(a.severity) - sRank(b.severity));
      return sendJson(res, 200, all);
    }

    // ---- Config CRUD: repos ----
    if (req.method === 'GET' && p === '/api/config/repos') return sendJson(res, 200, await readConfig('repos'));
    if (req.method === 'POST' && p === '/api/config/repos') {
      const body = await readBody(req);
      const item = await withConfigLock('repos', async () => {
        const repos = await readConfig('repos');
        const entry = { id: crypto.randomUUID(), ...body, createdAt: new Date().toISOString() };
        repos.push(entry);
        await writeConfig('repos', repos);
        return entry;
      });
      return sendJson(res, 200, item);
    }
    m = p.match(/^\/api\/config\/repos\/([^/]+)$/);
    if (req.method === 'DELETE' && m) {
      await withConfigLock('repos', async () => {
        let repos = await readConfig('repos');
        repos = repos.filter(r => r.id !== decodeURIComponent(m[1]));
        await writeConfig('repos', repos);
      });
      return sendJson(res, 200, { ok: true });
    }

    // ---- Config CRUD: domains ----
    if (req.method === 'GET' && p === '/api/config/domains') return sendJson(res, 200, await readConfig('domains'));
    if (req.method === 'POST' && p === '/api/config/domains') {
      const body = await readBody(req);
      const item = await withConfigLock('domains', async () => {
        const domains = await readConfig('domains');
        const entry = { id: crypto.randomUUID(), ...body, createdAt: new Date().toISOString() };
        domains.push(entry);
        await writeConfig('domains', domains);
        return entry;
      });
      return sendJson(res, 200, item);
    }
    m = p.match(/^\/api\/config\/domains\/([^/]+)$/);
    if (req.method === 'DELETE' && m) {
      await withConfigLock('domains', async () => {
        let domains = await readConfig('domains');
        domains = domains.filter(d => d.id !== decodeURIComponent(m[1]));
        await writeConfig('domains', domains);
      });
      return sendJson(res, 200, { ok: true });
    }

    // ---- Config CRUD: networks ----
    if (req.method === 'GET' && p === '/api/config/networks') return sendJson(res, 200, await readConfig('networks'));
    if (req.method === 'POST' && p === '/api/config/networks') {
      const body = await readBody(req);
      const item = await withConfigLock('networks', async () => {
        const networks = await readConfig('networks');
        const entry = { id: crypto.randomUUID(), ...body, createdAt: new Date().toISOString() };
        networks.push(entry);
        await writeConfig('networks', networks);
        return entry;
      });
      return sendJson(res, 200, item);
    }
    m = p.match(/^\/api\/config\/networks\/([^/]+)$/);
    if (req.method === 'DELETE' && m) {
      await withConfigLock('networks', async () => {
        let networks = await readConfig('networks');
        networks = networks.filter(n => n.id !== decodeURIComponent(m[1]));
        await writeConfig('networks', networks);
      });
      return sendJson(res, 200, { ok: true });
    }

    // ---- Config CRUD: integrations ----
    if (req.method === 'GET' && p === '/api/config/integrations') {
      const integs = await readConfig('integrations');
      if (u.searchParams.get('reveal') === '1') {
        if (!hasTierD(req)) return sendJson(res, 403, { error: 'revealing stored secrets requires an administrator account' });
        return sendJson(res, 200, integs);
      }
      return sendJson(res, 200, integs.map((i) => maskSecrets(i, false)));
    }
    m = p.match(/^\/api\/config\/integrations\/([^/]+)$/);
    if (req.method === 'PUT' && m) {
      const body = await readBody(req);
      const id = decodeURIComponent(m[1]);
      return await withConfigLock('integrations', async () => {
        let integs = await readConfig('integrations');
        const stored = integs.find(i => i.id === id) || {};
        const restored = restoreSentinels(body, stored);
        const validation = await validateIntegration(id, restored.config || {});
        const entry = { id, ...restored, validation };
        const idx = integs.findIndex(i => i.id === id);
        if (idx >= 0) integs[idx] = { ...integs[idx], ...entry };
        else integs.push(entry);
        await writeConfig('integrations', integs);
        return sendJson(res, 200, maskSecrets({ ...integs.find(i => i.id === id), validation }, false));
      });
    }

    // ---- Config: settings ----
    if (req.method === 'GET' && p === '/api/config/settings') return sendJson(res, 200, await readConfigObj('settings'));
    if (req.method === 'PUT' && p === '/api/config/settings') {
      const body = await readBody(req);
      await writeConfig('settings', body);
      return sendJson(res, 200, body);
    }

    // ---- Config: vault ----
    if (req.method === 'GET' && p === '/api/config/vault') {
      const vault = await readConfigObj('vault');
      if (u.searchParams.get('reveal') === '1') {
        if (!hasTierD(req)) return sendJson(res, 403, { error: 'revealing stored secrets requires an administrator account' });
        return sendJson(res, 200, vault);
      }
      return sendJson(res, 200, maskSecrets(vault, true));
    }
    if (req.method === 'PUT' && p === '/api/config/vault') {
      const body = await readBody(req);
      return await withConfigLock('vault', async () => {
        const stored = await readConfigObj('vault');
        const restored = restoreSentinels(body, stored);
        await writeConfig('vault', restored);
        return sendJson(res, 200, maskSecrets(restored, true));
      });
    }

    // ---- Config CRUD: projects / orgs ----
    // A project groups every engagement (run) against one customer, domain or
    // internal target so the console can show "all tests for target X" apart
    // from everything else. Grouping only — it never touches the run data.
    if (req.method === 'GET' && p === '/api/projects') return sendJson(res, 200, await readConfig('projects'));
    if (req.method === 'POST' && p === '/api/projects') {
      const body = await readBody(req);
      const name = String(body.name || '').trim();
      if (!name) return sendJson(res, 400, { error: 'project name is required' });
      return await withConfigLock('projects', async () => {
        const projects = await readConfig('projects');
        const item = {
          id: crypto.randomUUID(),
          org: String(body.org || 'Default').trim() || 'Default',
          name,
          targets: normalizeTargets(body.targets ?? body.target),
          description: String(body.description || '').trim(),
          runIds: Array.isArray(body.runIds) ? body.runIds.map(String) : [],
          createdAt: new Date().toISOString(),
          updatedAt: new Date().toISOString(),
        };
        projects.push(item);
        await writeConfig('projects', projects);
        return sendJson(res, 200, item);
      });
    }
    m = p.match(/^\/api\/projects\/([^/]+)$/);
    if (req.method === 'PUT' && m) {
      const body = await readBody(req);
      const id = decodeURIComponent(m[1]);
      return await withConfigLock('projects', async () => {
        let projects = await readConfig('projects');
        const idx = projects.findIndex(x => x.id === id);
        if (idx < 0) return sendJson(res, 404, { error: 'project not found' });
        const prev = projects[idx];
        projects[idx] = {
          ...prev,
          org: body.org != null ? (String(body.org).trim() || 'Default') : prev.org,
          name: body.name != null ? (String(body.name).trim() || prev.name) : prev.name,
          targets: body.targets != null || body.target != null ? normalizeTargets(body.targets ?? body.target) : prev.targets,
          description: body.description != null ? String(body.description).trim() : prev.description,
          runIds: Array.isArray(body.runIds) ? body.runIds.map(String) : prev.runIds,
          updatedAt: new Date().toISOString(),
        };
        await writeConfig('projects', projects);
        return sendJson(res, 200, projects[idx]);
      });
    }
    if (req.method === 'DELETE' && m) {
      return await withConfigLock('projects', async () => {
        let projects = await readConfig('projects');
        const before = projects.length;
        projects = projects.filter(x => x.id !== decodeURIComponent(m[1]));
        await writeConfig('projects', projects);
        return sendJson(res, 200, { ok: true, removed: before - projects.length });
      });
    }

    // ---- Config: guardrails ----
    if (req.method === 'POST' && p === '/api/authorization/letter') {
      if (!sameOrigin(req)) return sendJson(res, 403, { error: 'cross-origin request refused' });
      const name = safeUploadName(u.searchParams.get('name'));
      if (!name || !AUTH_EXT.has(path.extname(name).toLowerCase())) return sendJson(res, 400, { error: 'upload a PDF, image, DOCX or text file' });
      const chunks = []; let size = 0;
      for await (const c of req) { size += c.length; if (size > 15_000_000) return sendJson(res, 413, { error: 'file larger than 15 MB' }); chunks.push(c); }
      const buf = Buffer.concat(chunks);
      if (!buf.length) return sendJson(res, 400, { error: 'empty file' });
      const sha256 = crypto.createHash('sha256').update(buf).digest('hex');
      await fsp.mkdir(AUTH_DIR, { recursive: true, mode: 0o700 });
      const file = `${sha256.slice(0, 12)}-${name}`;
      await fsp.writeFile(path.join(AUTH_DIR, file), buf, { mode: 0o600 });
      return sendJson(res, 200, { name, file, size: buf.length, sha256, uploadedAt: new Date().toISOString() });
    }
    m = p.match(/^\/api\/authorization\/letter\/([^/]+)$/);
    if (req.method === 'GET' && m) {
      const file = safeUploadName(decodeURIComponent(m[1]));
      const full = path.join(AUTH_DIR, file);
      if (!full.startsWith(AUTH_DIR + path.sep) || !fs.existsSync(full)) return sendJson(res, 404, { error: 'not found' });
      const ext = path.extname(file).toLowerCase();
      const type = { '.pdf': 'application/pdf', '.png': 'image/png', '.jpg': 'image/jpeg', '.jpeg': 'image/jpeg', '.txt': 'text/plain; charset=utf-8', '.md': 'text/plain; charset=utf-8' }[ext] || 'application/octet-stream';
      res.writeHead(200, { 'Content-Type': type, 'Content-Disposition': `inline; filename="${file.replace(/"/g, '')}"`, 'Cache-Control': 'no-store', 'X-Content-Type-Options': 'nosniff' });
      return fs.createReadStream(full).pipe(res);
    }
    if (req.method === 'GET' && p === '/api/continuous') {
      const token = await contToken();
      const events = contState.events.slice(0, 100).map((e) => {
        const j = e.jobId ? jobs.get(e.jobId) : null;
        return { ...e, runId: e.runId || j?.runId || null, jobState: j ? (j.done ? 'done' : 'running') : null };
      });
      return sendJson(res, 200, { repos: contState.repos, events, github: !!token, running: contRunning, queued: contQueue.length });
    }
    m = p.match(/^\/api\/continuous\/repos\/([^/]+)$/);
    if (req.method === 'PUT' && m) {
      if (!sameOrigin(req)) return sendJson(res, 403, { error: 'cross-origin request refused' });
      const id = decodeURIComponent(m[1]);
      const repos = await readConfig('repos');
      const repo = repos.find((r) => r.id === id);
      if (!repo) return sendJson(res, 404, { error: 'repository not found' });
      if (!contOwnerRepo(repo.url)) return sendJson(res, 400, { error: 'only GitHub repositories (owner/repo or a github.com URL) can be monitored' });
      const body = await readBody(req);
      const was = contState.repos[id]?.enabled;
      const next = { prs: true, commits: true, interval: 600, threshold: 30, autoTest: true, comment: false, failOn: '', branch: repo.branch || 'main', ...(contState.repos[id] || {}), ...body };
      next.interval = Math.max(120, Number(next.interval) || 600);
      next.threshold = Math.max(0, Math.min(100, Number(next.threshold) || 0));
      contState.repos[id] = next;
      // Turning it on: what exists now is the baseline — only new changes are triaged.
      if (next.enabled && !was) await contScan(repo, { baseline: true }).catch(() => {});
      await contSave();
      return sendJson(res, 200, next);
    }
    m = p.match(/^\/api\/continuous\/repos\/([^/]+)\/scan$/);
    if (req.method === 'POST' && m) {
      if (!sameOrigin(req)) return sendJson(res, 403, { error: 'cross-origin request refused' });
      const id = decodeURIComponent(m[1]);
      const repo = (await readConfig('repos')).find((r) => r.id === id);
      if (!repo) return sendJson(res, 404, { error: 'repository not found' });
      if (!contState.repos[id]) contState.repos[id] = { enabled: false, prs: true, commits: true, interval: 600, threshold: 30, autoTest: false, branch: repo.branch || 'main' };
      return sendJson(res, 200, await contScan(repo, { force: true }));
    }
    m = p.match(/^\/api\/continuous\/events\/([^/]+)\/test$/);
    if (req.method === 'POST' && m) {
      if (!sameOrigin(req)) return sendJson(res, 403, { error: 'cross-origin request refused' });
      const e = contState.events.find((x) => x.id === decodeURIComponent(m[1]));
      if (!e) return sendJson(res, 404, { error: 'event not found' });
      if (e.status === 'testing' || e.status === 'queued') return sendJson(res, 200, e);
      await contLaunch(e);
      return sendJson(res, 200, e);
    }
    if (req.method === 'GET' && p === '/api/config/guardrails') return sendJson(res, 200, await readConfigObj('guardrails'));
    if (req.method === 'PUT' && p === '/api/config/guardrails') {
      const body = await readBody(req);
      await writeConfig('guardrails', body);
      authzCfg = body;
      return sendJson(res, 200, body);
    }

    // ----- Persistent storage API (PostgreSQL or file fallback) -----
    if (req.method === 'GET' && p === '/api/db/runs') {
      const url = new URL(req.url, `http://${req.headers.host}`);
      const limit = Math.min(200, Number(url.searchParams.get('limit')) || 50);
      const offset = Number(url.searchParams.get('offset')) || 0;
      const pgRuns = await pgGetRuns(limit, offset);
      if (pgRuns) return sendJson(res, 200, { runs: pgRuns, source: 'postgresql' });
      const fileRuns = await readConfig('web-runs');
      return sendJson(res, 200, { runs: Array.isArray(fileRuns) ? fileRuns.slice(offset, offset + limit) : [], source: 'file' });
    }
    if (req.method === 'GET' && p.match(/^\/api\/db\/runs\/([^/]+)\/findings$/)) {
      const runId = p.split('/')[4];
      const pgFindings = await pgGetFindings(runId);
      if (pgFindings) return sendJson(res, 200, { findings: pgFindings, source: 'postgresql' });
      return sendJson(res, 200, { findings: [], source: 'file' });
    }
    if (req.method === 'GET' && p === '/api/db/stats') {
      const pgStats = await pgGetStats();
      if (pgStats) return sendJson(res, 200, pgStats);
      return sendJson(res, 200, { total_runs: 0, active_runs: 0, total_findings: 0, critical_findings: 0, high_findings: 0, validated_findings: 0 });
    }
    if (req.method === 'GET' && p === '/api/db/status') {
      return sendJson(res, 200, { connected: !!pgPool, engine: pgPool ? 'postgresql' : 'file' });
    }
    if (req.method === 'GET' && p === '/api/cost') {
      try {
        const costPath = path.join(ROOT, 'cost.json');
        const data = JSON.parse(await fsp.readFile(costPath, 'utf8'));
        return sendJson(res, 200, data);
      } catch { return sendJson(res, 200, { total_usd: 0, by_agent: {}, budget_usd: null }); }
    }
    if (req.method === 'GET' && p === '/api/coverage') {
      try {
        const covPath = path.join(ROOT, 'coverage.json');
        const data = JSON.parse(await fsp.readFile(covPath, 'utf8'));
        return sendJson(res, 200, data);
      } catch { return sendJson(res, 200, { classes: {}, gaps: [], total_classes: 0, covered: 0 }); }
    }
    if (req.method === 'GET' && p === '/api/traffic') {
      try {
        const harPath = path.join(ROOT, 'runs', 'traffic.har');
        const data = await fsp.readFile(harPath, 'utf8');
        return sendJson(res, 200, JSON.parse(data));
      } catch { return sendJson(res, 200, { log: { entries: [] } }); }
    }

    // ----- Persistent run storage (PostgreSQL) --------------------------
    if (req.method === 'POST' && p === '/api/runs' && pgPool) {
      const body = await readBody(req);
      const runId = body.run_id || `ns-${Date.now()}-${(body.target || 'unknown').replace(/[^a-zA-Z0-9]/g, '-').slice(0, 30)}`;
      await pgQuery(
        `INSERT INTO runs (run_id, target_url, mode, model_used, status, recon, config)
         VALUES ($1, $2, $3, $4, $5, $6, $7)
         ON CONFLICT (run_id) DO UPDATE SET
           status=EXCLUDED.status, recon=EXCLUDED.recon, model_used=EXCLUDED.model_used,
           finished_at=CASE WHEN EXCLUDED.status IN ('completed','failed') THEN now() ELSE runs.finished_at END`,
        [runId, body.target || '', body.mode || 'exploit', body.model || '',
         body.status || 'running', body.recon || '',
         JSON.stringify(body.config || {})]
      );
      if (Array.isArray(body.findings) && body.findings.length > 0) {
        for (const f of body.findings) {
          await pgQuery(
            `INSERT INTO findings (run_id, agent, title, severity, cwe, endpoint, payload, evidence, impact, remediation, confidence, validated, extra)
             SELECT r.id, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13
             FROM runs r WHERE r.run_id = $1`,
            [runId, f.agent || '', f.title || '', f.severity || 'Medium',
             f.cwe || null, f.endpoint || '', f.payload || '',
             f.evidence || '', f.impact || '', f.remediation || '',
             f.confidence || 0.5, f.validated || false,
             JSON.stringify({ votes: f.votes, owasp: f.owasp, mitre: f.mitre, stage: f.stage })]
          );
        }
      }
      return sendJson(res, 200, { run_id: runId, saved: true });
    }
    if (req.method === 'GET' && p === '/api/runs' && pgPool) {
      const page = parseInt(url.searchParams.get('page') || '1');
      const limit = Math.min(parseInt(url.searchParams.get('limit') || '20'), 100);
      const offset = (page - 1) * limit;
      const res2 = await pgQuery(
        `SELECT r.id, r.run_id, r.target_url, r.mode, r.model_used, r.status,
                r.started_at, r.finished_at, r.tokens_in, r.tokens_out,
                (SELECT count(*) FROM findings f WHERE f.run_id = r.id) as finding_count
         FROM runs r ORDER BY r.started_at DESC LIMIT $1 OFFSET $2`, [limit, offset]
      );
      const total = await pgQuery('SELECT count(*) as c FROM runs');
      return sendJson(res, 200, {
        runs: res2 ? res2.rows : [],
        total: total ? parseInt(total.rows[0].c) : 0,
        page, limit
      });
    }
    m = p.match(/^\/api\/runs\/([^/]+)$/);
    if (req.method === 'GET' && m && pgPool) {
      const runId = decodeURIComponent(m[1]);
      const res2 = await pgQuery(
        `SELECT r.*, (SELECT json_agg(f.*) FROM findings f WHERE f.run_id = r.id) as findings
         FROM runs r WHERE r.run_id = $1`, [runId]
      );
      if (!res2 || res2.rows.length === 0) return sendJson(res, 404, { error: 'run not found' });
      return sendJson(res, 200, res2.rows[0]);
    }
    m = p.match(/^\/api\/runs\/([^/]+)\/findings$/);
    if (req.method === 'GET' && m && pgPool) {
      const runId = decodeURIComponent(m[1]);
      const res2 = await pgQuery(
        `SELECT f.* FROM findings f JOIN runs r ON f.run_id = r.id WHERE r.run_id = $1
         ORDER BY CASE f.severity WHEN 'Critical' THEN 0 WHEN 'High' THEN 1 WHEN 'Medium' THEN 2 WHEN 'Low' THEN 3 ELSE 4 END`,
        [runId]
      );
      return sendJson(res, 200, res2 ? res2.rows : []);
    }
    m = p.match(/^\/api\/runs\/([^/]+)$/);
    if (req.method === 'DELETE' && m && pgPool) {
      const runId = decodeURIComponent(m[1]);
      await pgQuery('DELETE FROM runs WHERE run_id = $1', [runId]);
      return sendJson(res, 200, { deleted: true });
    }
    // ----- Budget / cost endpoint -----------------------------------------
    if (req.method === 'GET' && p === '/api/budget') {
      const costFile = path.join(RUNS_DIR, 'cost.json');
      try {
        const data = JSON.parse(await fsp.readFile(costFile, 'utf8'));
        return sendJson(res, 200, data);
      } catch { return sendJson(res, 200, { total_usd: 0, agents: {} }); }
    }

    // ── Workflow orchestration API ───────────────────────────────────────
    if (req.method === 'POST' && p === '/api/workflows') {
      const body = await readBody(req);
      const { target, title, plan, source } = body;
      const workers = plan?.workers || [];
      if (plan && !Array.isArray(workers)) return sendJson(res, 400, { error: 'plan.workers must be an array' });
      const wfId = `wf-${Date.now()}-${crypto.randomBytes(4).toString('hex')}`;
      const res2 = await pgQuery(
        `INSERT INTO workflows (workflow_id, target_url, title, plan_json, source, started_by)
         VALUES ($1, $2, $3, $4, $5, $6) RETURNING id, workflow_id, status, created_at`,
        [wfId, target || '', title || `Workflow ${wfId}`, JSON.stringify(plan), source || 'chat', req.authUser?.id || null]
      );
      if (!res2) return sendJson(res, 500, { error: 'failed to create workflow' });
      const wf = res2.rows[0];
      for (const w of workers) {
        await pgQuery(
          `INSERT INTO workflow_workers (workflow_id, worker_id, name, role, instruction, model_used, depends_on, tools_used)
           VALUES ($1, $2, $3, $4, $5, $6, $7, $8)`,
          [wf.id, w.id || `w-${crypto.randomBytes(3).toString('hex')}`, w.name, w.role || 'specialist',
           w.instruction || '', w.model || null, w.depends_on || [], w.tools || []]
        );
      }
      return sendJson(res, 201, { workflow_id: wf.workflow_id, id: wf.id, status: wf.status });
    }

    if (req.method === 'GET' && p === '/api/workflows') {
      const limit = Math.min(parseInt(u.searchParams.get('limit') || '50'), 200);
      const offset = parseInt(u.searchParams.get('offset') || '0');
      const status = u.searchParams.get('status');
      let sql = 'SELECT id, workflow_id, target_url, title, status, source, tokens_in, tokens_out, cost_usd, started_at, finished_at, created_at FROM workflows';
      const params = [];
      if (status) { sql += ' WHERE status = $1'; params.push(status); }
      sql += ` ORDER BY created_at DESC LIMIT $${params.length + 1} OFFSET $${params.length + 2}`;
      params.push(limit, offset);
      const res2 = await pgQuery(sql, params);
      return sendJson(res, 200, { workflows: res2?.rows || [] });
    }

    if (req.method === 'GET' && /^\/api\/workflows\/(\d+)$/.test(p)) {
      const wfDbId = RegExp.$1;
      const wf = await pgQuery('SELECT * FROM workflows WHERE id = $1', [wfDbId]);
      if (!wf?.rows?.[0]) return sendJson(res, 404, { error: 'workflow not found' });
      const workers = await pgQuery(
        'SELECT * FROM workflow_workers WHERE workflow_id = $1 ORDER BY created_at', [wfDbId]
      );
      const boardTasks = await pgQuery(
        'SELECT * FROM board_tasks WHERE workflow_id = $1 ORDER BY created_at', [wfDbId]
      );
      const boardNotes = await pgQuery(
        'SELECT * FROM board_notes WHERE workflow_id = $1 ORDER BY created_at DESC LIMIT 50', [wfDbId]
      );
      return sendJson(res, 200, {
        ...wf.rows[0],
        workers: workers?.rows || [],
        board_tasks: boardTasks?.rows || [],
        board_notes: boardNotes?.rows || [],
      });
    }

    if (req.method === 'PUT' && /^\/api\/workflows\/(\d+)\/status$/.test(p)) {
      const wfDbId = RegExp.$1;
      const body = await readBody(req);
      if (!body.status) return sendJson(res, 400, { error: 'status is required' });
      const extra = body.status === 'running' ? ', started_at = now()' : body.status === 'completed' || body.status === 'failed' ? ', finished_at = now()' : '';
      await pgQuery(`UPDATE workflows SET status = $1${extra} WHERE id = $2`, [body.status, wfDbId]);
      return sendJson(res, 200, { ok: true });
    }

    if (req.method === 'PUT' && /^\/api\/workflows\/(\d+)\/workers\/(.+?)\/status$/.test(p)) {
      const [, wfDbId, workerId] = p.match(/^\/api\/workflows\/(\d+)\/workers\/(.+?)\/status$/);
      const body = await readBody(req);
      if (!body.status) return sendJson(res, 400, { error: 'status is required' });
      const extra = body.status === 'running' ? ', started_at = now()' : body.status === 'done' || body.status === 'error' ? ', finished_at = now()' : '';
      const sets = [`status = $1${extra}`];
      const params = [body.status];
      if (body.output) { params.push(body.output); sets.push(`output = $${params.length}`); }
      if (body.error) { params.push(body.error); sets.push(`error = $${params.length}`); }
      if (body.tokens_in) { params.push(body.tokens_in); sets.push(`tokens_in = $${params.length}`); }
      if (body.tokens_out) { params.push(body.tokens_out); sets.push(`tokens_out = $${params.length}`); }
      params.push(wfDbId, workerId);
      await pgQuery(`UPDATE workflow_workers SET ${sets.join(', ')} WHERE workflow_id = $${params.length - 1} AND worker_id = $${params.length}`, params);
      return sendJson(res, 200, { ok: true });
    }

    // ── Worker config API (per-worker model, instructions, skills) ─────
    if (req.method === 'PUT' && /^\/api\/workflows\/(\d+)\/workers\/(.+?)\/config$/.test(p)) {
      const [, wfDbId, workerId] = p.match(/^\/api\/workflows\/(\d+)\/workers\/(.+?)\/config$/);
      const body = await readBody(req);
      const sets = []; const params = [];
      if (body.model !== undefined) { params.push(body.model); sets.push(`model_used = $${params.length}`); }
      if (body.instruction !== undefined) { params.push(body.instruction); sets.push(`instruction = $${params.length}`); }
      if (body.name !== undefined) { params.push(body.name); sets.push(`name = $${params.length}`); }
      if (body.role !== undefined) { params.push(body.role); sets.push(`role = $${params.length}`); }
      if (body.tools !== undefined) { params.push(body.tools); sets.push(`tools_used = $${params.length}`); }
      if (body.skills !== undefined) { params.push(JSON.stringify(body.skills)); sets.push(`skill_hints = $${params.length}`); }
      if (!sets.length) return sendJson(res, 400, { error: 'nothing to update' });
      params.push(wfDbId, workerId);
      await pgQuery(`UPDATE workflow_workers SET ${sets.join(', ')} WHERE workflow_id = $${params.length - 1} AND worker_id = $${params.length}`, params);
      return sendJson(res, 200, { ok: true });
    }

    // ── Add worker to existing workflow ──────────────────────────────────
    if (req.method === 'POST' && /^\/api\/workflows\/(\d+)\/workers$/.test(p)) {
      const wfDbId = p.match(/^\/api\/workflows\/(\d+)\/workers$/)[1];
      const body = await readBody(req);
      const { name, role, instruction, model, tools, skills, depends_on } = body;
      if (!name) return sendJson(res, 400, { error: 'name is required' });
      const workerId = `w-${crypto.randomBytes(3).toString('hex')}`;
      await pgQuery(
        `INSERT INTO workflow_workers (workflow_id, worker_id, name, role, instruction, model_used, depends_on, tools_used, skill_hints)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)`,
        [wfDbId, workerId, name, role || 'specialist', instruction || '', model || null, depends_on || [], tools || [], JSON.stringify(skills || [])]
      );
      return sendJson(res, 201, { worker_id: workerId, name, role: role || 'specialist' });
    }

    // ── Worker findings (results per worker) ─────────────────────────────
    if (req.method === 'GET' && /^\/api\/workflows\/(\d+)\/findings$/.test(p)) {
      const wfDbId = p.match(/^\/api\/workflows\/(\d+)\/findings$/)[1];
      const res2 = await pgQuery(
        `SELECT f.* FROM findings f WHERE f.run_id IN (SELECT workflow_id FROM workflows WHERE id = $1) ORDER BY f.severity_rank, f.created_at DESC`,
        [wfDbId]
      );
      if (!res2?.rows?.length) {
        const res3 = await pgQuery(
          `SELECT ww.worker_id, ww.name, ww.output FROM workflow_workers ww WHERE ww.workflow_id = $1 AND ww.output IS NOT NULL`,
          [wfDbId]
        );
        const findings = [];
        for (const w of (res3?.rows || [])) {
          const output = w.output || '';
          const vulnMatches = output.match(/(?:vulnerability|finding|CVE-|CRITICAL|HIGH|MEDIUM|LOW|IDOR|XSS|SQL|SSRF|RCE|LFI|RFI|XXE|CSRF)[^\n]*/gi) || [];
          vulnMatches.forEach(v => findings.push({ worker: w.name, worker_id: w.worker_id, raw: v.trim() }));
        }
        return sendJson(res, 200, { findings, source: 'parsed' });
      }
      return sendJson(res, 200, { findings: res2.rows, source: 'db' });
    }

    // ── Workflow ↔ Engagement bridge ─────────────────────────────────────
    if (req.method === 'POST' && /^\/api\/workflows\/(\d+)\/link-engagement$/.test(p)) {
      const wfDbId = p.match(/^\/api\/workflows\/(\d+)\/link-engagement$/)[1];
      const body = await readBody(req);
      const { engagement_id } = body;
      if (!engagement_id) return sendJson(res, 400, { error: 'engagement_id is required' });
      await pgQuery(`UPDATE workflows SET engagement_id = $1 WHERE id = $2`, [engagement_id, wfDbId]);
      return sendJson(res, 200, { ok: true });
    }

    // ── Chat-driven workflow modification ────────────────────────────────
    if (req.method === 'POST' && /^\/api\/workflows\/(\d+)\/chat-modify$/.test(p)) {
      const wfDbId = p.match(/^\/api\/workflows\/(\d+)\/chat-modify$/)[1];
      const body = await readBody(req);
      const { action, payload } = body;
      if (!action) return sendJson(res, 400, { error: 'action is required' });

      if (action === 'add_worker') {
        const { name, role, instruction, model, tools, skills, depends_on } = payload || {};
        if (!name) return sendJson(res, 400, { error: 'payload.name is required' });
        const workerId = `w-${crypto.randomBytes(3).toString('hex')}`;
        await pgQuery(
          `INSERT INTO workflow_workers (workflow_id, worker_id, name, role, instruction, model_used, depends_on, tools_used, skill_hints)
           VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)`,
          [wfDbId, workerId, name, role || 'specialist', instruction || '', model || null, depends_on || [], tools || [], JSON.stringify(skills || [])]
        );
        return sendJson(res, 201, { action: 'worker_added', worker_id: workerId });
      }
      if (action === 'update_worker') {
        const { worker_id, model, instruction, skills, tools } = payload || {};
        if (!worker_id) return sendJson(res, 400, { error: 'payload.worker_id is required' });
        const sets = []; const params = [];
        if (model) { params.push(model); sets.push(`model_used = $${params.length}`); }
        if (instruction) { params.push(instruction); sets.push(`instruction = $${params.length}`); }
        if (skills) { params.push(JSON.stringify(skills)); sets.push(`skill_hints = $${params.length}`); }
        if (tools) { params.push(tools); sets.push(`tools_used = $${params.length}`); }
        if (sets.length) {
          params.push(wfDbId, worker_id);
          await pgQuery(`UPDATE workflow_workers SET ${sets.join(', ')} WHERE workflow_id = $${params.length - 1} AND worker_id = $${params.length}`, params);
        }
        return sendJson(res, 200, { action: 'worker_updated' });
      }
      if (action === 'remove_worker') {
        const { worker_id } = payload || {};
        if (!worker_id) return sendJson(res, 400, { error: 'payload.worker_id is required' });
        await pgQuery('DELETE FROM workflow_workers WHERE workflow_id = $1 AND worker_id = $2', [wfDbId, worker_id]);
        return sendJson(res, 200, { action: 'worker_removed' });
      }
      if (action === 'update_plan') {
        const { plan } = payload || {};
        if (!plan) return sendJson(res, 400, { error: 'payload.plan is required' });
        await pgQuery('UPDATE workflows SET plan_json = $1 WHERE id = $2', [JSON.stringify(plan), wfDbId]);
        return sendJson(res, 200, { action: 'plan_updated' });
      }
      return sendJson(res, 400, { error: `unknown action: ${action}` });
    }

    // ── Workflow templates API ────────────────────────────────────────────
    if (req.method === 'GET' && p === '/api/workflow-templates') {
      return sendJson(res, 200, { templates: [
        { key: 'full_pentest', name: 'Full pentest', description: 'Recon, auth bypass, exploit chaining, and final report in one pipeline.', icon: 'radar', workers: [
          { name: 'Recon Scanner', role: 'recon', instruction: 'Enumerate subdomains, ports, services, and technologies on the target.', model: 'auto' },
          { name: 'Auth Tester', role: 'authz', instruction: 'Test authentication mechanisms: JWT, session management, OAuth, brute force protections.', model: 'auto', depends_on: ['Recon Scanner'] },
          { name: 'Exploit Chainer', role: 'exploit', instruction: 'Chain discovered vulnerabilities into multi-step exploitation paths.', model: 'auto', depends_on: ['Auth Tester'] },
          { name: 'Report Writer', role: 'reporter', instruction: 'Compile all findings into a structured pentest report with severity ratings and remediation.', model: 'auto', depends_on: ['Exploit Chainer'] },
        ]},
        { key: 'api_audit', name: 'API audit', description: 'Map endpoints, fuzz parameters, test auth and BOLA/IDOR.', icon: 'globe', workers: [
          { name: 'API Mapper', role: 'recon', instruction: 'Crawl and map all API endpoints, parameters, and authentication patterns.', model: 'auto' },
          { name: 'IDOR Hunter', role: 'exploit', instruction: 'Test for IDOR/BOLA vulnerabilities across all object references.', model: 'auto', depends_on: ['API Mapper'] },
          { name: 'Fuzzer', role: 'fuzz', instruction: 'Fuzz all input parameters for injection, overflow, and logic flaws.', model: 'auto', depends_on: ['API Mapper'] },
          { name: 'Auth Validator', role: 'authz', instruction: 'Verify access controls, role separation, and privilege escalation paths.', model: 'auto', depends_on: ['API Mapper'] },
        ]},
        { key: 'auth_deep', name: 'Auth deep-dive', description: 'JWT, session, OAuth, CSRF — specialist workers per auth surface.', icon: 'shield', workers: [
          { name: 'JWT Analyst', role: 'authz', instruction: 'Analyze JWT implementation: signing algorithms, claim validation, key management, token forgery.', model: 'auto' },
          { name: 'Session Tester', role: 'authz', instruction: 'Test session management: fixation, hijacking, timeout, concurrent sessions, cookie security.', model: 'auto' },
          { name: 'OAuth Inspector', role: 'authz', instruction: 'Audit OAuth/OIDC flow: redirect URI validation, state parameter, scope escalation, token leakage.', model: 'auto' },
          { name: 'CSRF Checker', role: 'validate', instruction: 'Verify CSRF protections across all state-changing operations.', model: 'auto' },
        ]},
        { key: 'web_app', name: 'Web app scan', description: 'Spider, passive scan, active scan, XSS/SQLi/SSRF checks.', icon: 'app', workers: [
          { name: 'Spider', role: 'recon', instruction: 'Crawl the entire web application, discover all pages, forms, and dynamic content.', model: 'auto' },
          { name: 'XSS Hunter', role: 'exploit', instruction: 'Test for reflected, stored, and DOM-based XSS across all injection points.', model: 'auto', depends_on: ['Spider'] },
          { name: 'SQLi Prober', role: 'exploit', instruction: 'Test for SQL injection in all parameters, headers, and cookies.', model: 'auto', depends_on: ['Spider'] },
          { name: 'SSRF Scanner', role: 'exploit', instruction: 'Probe for SSRF via URL parameters, file uploads, and webhook-like features.', model: 'auto', depends_on: ['Spider'] },
        ]},
        { key: 'recon_only', name: 'Recon only', description: 'Subdomain enum, port scan, tech fingerprint, no exploitation.', icon: 'search', workers: [
          { name: 'Subdomain Enumerator', role: 'recon', instruction: 'Enumerate subdomains using passive and active techniques.', model: 'auto' },
          { name: 'Port Scanner', role: 'recon', instruction: 'Scan discovered hosts for open ports and running services.', model: 'auto', depends_on: ['Subdomain Enumerator'] },
          { name: 'Tech Fingerprinter', role: 'recon', instruction: 'Identify technologies, frameworks, versions, and known CVEs.', model: 'auto', depends_on: ['Port Scanner'] },
        ]},
      ]});
    }

    // ── Learning API (PG-backed technique library) ──────────────────────
    if (req.method === 'GET' && p === '/api/learning/techniques') {
      const minConf = parseFloat(u.searchParams.get('min_confidence') || '0');
      const category = u.searchParams.get('category');
      const limit = Math.min(parseInt(u.searchParams.get('limit') || '100'), 500);
      let sql = 'SELECT id, category, trigger_pattern, technique, success_count, fail_count, confidence, source_run, source_target, tags, last_used_at, created_at FROM learned_techniques WHERE confidence >= $1';
      const params = [minConf];
      if (category) { params.push(category); sql += ` AND category = $${params.length}`; }
      sql += ` ORDER BY confidence DESC, success_count DESC LIMIT $${params.length + 1}`;
      params.push(limit);
      const res2 = await pgQuery(sql, params);
      return sendJson(res, 200, { techniques: res2?.rows || [] });
    }

    if (req.method === 'POST' && p === '/api/learning/techniques') {
      const body = await readBody(req);
      const { category, trigger_pattern, technique, source_run, source_target, source_worker, tags } = body;
      if (!category || !technique) return sendJson(res, 400, { error: 'category and technique are required' });
      const res2 = await pgQuery(
        `INSERT INTO learned_techniques (category, trigger_pattern, technique, source_run, source_target, source_worker, tags)
         VALUES ($1, $2, $3, $4, $5, $6, $7)
         ON CONFLICT (category, md5(trigger_pattern), md5(technique))
         DO UPDATE SET success_count = learned_techniques.success_count + 1, last_used_at = now()
         RETURNING id, category, technique, success_count, fail_count, confidence`,
        [category, trigger_pattern || '', technique, source_run || null, source_target || null, source_worker || null, tags || []]
      );
      return sendJson(res, 201, res2?.rows?.[0] || { ok: true });
    }

    if (req.method === 'POST' && /^\/api\/learning\/techniques\/(\d+)\/feedback$/.test(p)) {
      const techId = RegExp.$1;
      const body = await readBody(req);
      const success = body.success === true;
      await pgQuery(
        `UPDATE learned_techniques SET
           success_count = success_count + CASE WHEN $2 THEN 1 ELSE 0 END,
           fail_count = fail_count + CASE WHEN $2 THEN 0 ELSE 1 END,
           confidence = (success_count + CASE WHEN $2 THEN 1 ELSE 0 END)::real
                      / NULLIF(success_count + fail_count + 1, 0),
           last_used_at = now()
         WHERE id = $1`,
        [techId, success]
      );
      return sendJson(res, 200, { ok: true });
    }

    // ── Cross-run memory API ────────────────────────────────────────────
    if (req.method === 'GET' && p === '/api/memory') {
      const scope = u.searchParams.get('scope') || 'global';
      const scopeId = u.searchParams.get('scope_id') || '';
      const res2 = await pgQuery(
        'SELECT id, scope, scope_id, content, created_at, updated_at FROM memory_docs WHERE scope = $1 AND COALESCE(scope_id, \'\') = $2',
        [scope, scopeId]
      );
      return sendJson(res, 200, { memory: res2?.rows?.[0] || null });
    }

    if (req.method === 'PUT' && p === '/api/memory') {
      const body = await readBody(req);
      const { scope, scope_id, content } = body;
      if (!scope || content == null) return sendJson(res, 400, { error: 'scope and content are required' });
      const res2 = await pgQuery(
        `INSERT INTO memory_docs (scope, scope_id, content) VALUES ($1, $2, $3)
         ON CONFLICT (scope, COALESCE(scope_id, '')) DO UPDATE SET content = $3
         RETURNING id, scope, scope_id, updated_at`,
        [scope, scope_id || null, content]
      );
      return sendJson(res, 200, res2?.rows?.[0] || { ok: true });
    }

    // ── Lessons API (operator corrections) ──────────────────────────────
    if (req.method === 'GET' && p === '/api/lessons') {
      const scope = u.searchParams.get('scope') || 'global';
      const status = u.searchParams.get('status') || 'active';
      const res2 = await pgQuery(
        'SELECT * FROM lessons WHERE scope = $1 AND status = $2 ORDER BY created_at DESC',
        [scope, status]
      );
      return sendJson(res, 200, { lessons: res2?.rows || [] });
    }

    if (req.method === 'POST' && p === '/api/lessons') {
      const body = await readBody(req);
      const { text, scope, scope_id, why, source_run } = body;
      if (!text) return sendJson(res, 400, { error: 'text is required' });
      const res2 = await pgQuery(
        'INSERT INTO lessons (scope, scope_id, text, why, source_run) VALUES ($1, $2, $3, $4, $5) RETURNING *',
        [scope || 'global', scope_id || null, text, why || null, source_run || null]
      );
      return sendJson(res, 201, res2?.rows?.[0] || { ok: true });
    }

    if (req.method === 'PUT' && /^\/api\/lessons\/(\d+)$/.test(p)) {
      const lessonId = RegExp.$1;
      const body = await readBody(req);
      if (body.status) await pgQuery('UPDATE lessons SET status = $1 WHERE id = $2', [body.status, lessonId]);
      if (body.text) await pgQuery('UPDATE lessons SET text = $1 WHERE id = $2', [body.text, lessonId]);
      return sendJson(res, 200, { ok: true });
    }

    // ── Board API (inter-worker coordination) ───────────────────────────
    if (req.method === 'POST' && /^\/api\/workflows\/(\d+)\/board\/tasks$/.test(p)) {
      const wfDbId = RegExp.$1;
      const body = await readBody(req);
      if (!body.title) return sendJson(res, 400, { error: 'title is required' });
      const res2 = await pgQuery(
        'INSERT INTO board_tasks (workflow_id, title) VALUES ($1, $2) RETURNING *',
        [wfDbId, body.title]
      );
      return sendJson(res, 201, res2?.rows?.[0] || { ok: true });
    }

    if (req.method === 'PUT' && /^\/api\/workflows\/(\d+)\/board\/tasks\/(\d+)$/.test(p)) {
      const [, wfDbId, taskId] = p.match(/^\/api\/workflows\/(\d+)\/board\/tasks\/(\d+)$/);
      const body = await readBody(req);
      const sets = []; const params = [];
      if (body.state) { params.push(body.state); sets.push(`state = $${params.length}`); }
      if (body.claimed_by) { params.push(body.claimed_by); sets.push(`claimed_by = $${params.length}`); }
      if (body.result) { params.push(body.result); sets.push(`result = $${params.length}`); }
      if (sets.length) {
        params.push(taskId, wfDbId);
        await pgQuery(`UPDATE board_tasks SET ${sets.join(', ')} WHERE id = $${params.length - 1} AND workflow_id = $${params.length}`, params);
      }
      return sendJson(res, 200, { ok: true });
    }

    if (req.method === 'POST' && /^\/api\/workflows\/(\d+)\/board\/notes$/.test(p)) {
      const wfDbId = RegExp.$1;
      const body = await readBody(req);
      if (!body.text || !body.worker_id) return sendJson(res, 400, { error: 'text and worker_id are required' });
      const res2 = await pgQuery(
        'INSERT INTO board_notes (workflow_id, worker_id, worker_name, text, to_worker) VALUES ($1, $2, $3, $4, $5) RETURNING *',
        [wfDbId, body.worker_id, body.worker_name || null, body.text, body.to_worker || null]
      );
      return sendJson(res, 201, res2?.rows?.[0] || { ok: true });
    }

    sendJson(res, 404, { error: 'not found' });
  } catch (err) {
    if (res.writableEnded || res.destroyed) return;
    if (res.headersSent) return res.end();
    sendJson(res, err.status || 500, { error: err.message });
  }
}

function startServer({ port = PORT, host = process.env.NEUROSPLOIT_WEB_HOST } = {}) {
  loadPersistedJobs();
  loadKeys();
  const devRequested = process.env.NEUROSPLOIT_WEB_AUTH === 'none';
  const webAuth = { dev: false, ready: JWT_SECRET ? ensureDefaultUser() : Promise.resolve() };
  webAuth.ready.catch(() => console.error('  WARNING: console account initialization failed'));

  const server = http.createServer((req, res) => handleRequest(req, res, webAuth));
  return server.listen(port, host || '127.0.0.1', async () => {
    const { address, port: boundPort } = server.address();
    const urlHost = address.includes(':') ? `[${address}]` : address;
    const loopback = isLoopback(address);
    webAuth.dev = devRequested && loopback;
    console.log(`NeuroSploit v${VERSION} web console → http://${urlHost}:${boundPort}`);
    if (webAuth.dev) {
      console.log('  WARNING: console authentication is disabled (local development only; do not forward this port)');
    } else if (devRequested) {
      console.log('  WARNING: NEUROSPLOIT_WEB_AUTH=none ignored on a non-loopback bind');
    }
    if (!loopback) {
      console.log(`  WARNING: non-loopback web console bind at ${urlHost}:${boundPort} (auth: JWT)`);
    }
    if (!JWT_SECRET && !webAuth.dev) console.log('  WARNING: console sign-in unavailable until NS_JWT_SECRET is configured');
    console.log(`  binary : ${BIN || '(not found — build neurosploit-rs first)'}`);
    console.log(`  agents : ${AGENTS_DIR}`);
    console.log(`  runs   : ${RUNS_DIR}`);
    console.log(`  db     : PostgreSQL`);
    const resumable = [...jobs.values()].filter((j) => j.interrupted && j.resumable).length;
    if (resumable) console.log(`  jobs   : ${resumable} interrupted run(s) can be resumed`);
    const scheduler = setInterval(contPoll, 60000);
    scheduler.unref();
    const pruner = setInterval(sweepPrunable, Math.min(60_000, Math.max(250, Math.min(JOB_TTL_MS, REPL_IDLE_MS) / 3)));
    pruner.unref();
    server.once('close', () => { clearInterval(scheduler); clearInterval(pruner); });
    await pgInitSchema();
  });
}

if (require.main === module) startServer();

module.exports = { startServer, atomicWriteSync, readJson };
