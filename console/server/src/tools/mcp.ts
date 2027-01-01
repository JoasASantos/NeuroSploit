/**
 * MCP client: the user's Model Context Protocol servers, whose tools agents can use.
 *
 * Three transports: stdio (a local program, started on demand), Streamable HTTP and the older HTTP+SSE.
 * Remote servers can use no auth, a bearer token / custom headers, or OAuth (discovery, dynamic client
 * registration and PKCE through the official SDK; tokens are refreshed automatically and stored encrypted).
 *
 * Tool lists are cached when a server is connected, so building an agent's tool set never waits on the
 * network; a connection is opened on the first call and closed again after a while without use.
 */
import crypto from 'node:crypto';
import os from 'node:os';
import path from 'node:path';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StdioClientTransport } from '@modelcontextprotocol/sdk/client/stdio.js';
import { StreamableHTTPClientTransport } from '@modelcontextprotocol/sdk/client/streamableHttp.js';
import { SSEClientTransport } from '@modelcontextprotocol/sdk/client/sse.js';
import { auth, type OAuthClientProvider } from '@modelcontextprotocol/sdk/client/auth.js';
import { all, get, id as newId, now, parse, run as sqlRun } from '../db.ts';
import { decrypt, encrypt, hostExecAllowed } from '../security.ts';
import { SEARCH_PATH } from '../providers/cli.ts';
import { saveInlineMedia } from '../engine/artifacts.ts';
import type { ToolImpl, ToolRunOpts } from './index.ts';

export type Transport = 'stdio' | 'http' | 'sse';
export type AuthMode = 'none' | 'bearer' | 'oauth';

export interface McpConfig {
  command?: string;
  args?: string[];
  env?: Record<string, string>;
  cwd?: string;
  url?: string;
  headers?: Record<string, string>;
  token?: string;
  /** Per-call timeout (long video renders need minutes). Reset whenever the server reports progress. */
  timeoutSec?: number;
}

export interface McpTool {
  name: string;
  description: string;
  inputSchema: Record<string, any>;
  readOnly?: boolean;
}

export interface McpServer {
  id: string;
  userId: string;
  name: string;
  slug: string;
  preset: string | null;
  transport: Transport;
  auth: AuthMode;
  config: McpConfig;
  enabled: boolean;
  tools: McpTool[];
  disabledTools: string[];
  status: 'unknown' | 'ok' | 'error' | 'needs_auth';
  error: string | null;
  checkedAt: number | null;
  updatedAt: number;
  hasOAuthTokens: boolean;
  logo: string | null;
}

interface OAuthState {
  /** The redirect URL of the last interactive sign-in (token exchange and refresh must use the same). */
  redirectUrl?: string;
  client?: any;
  /** The redirect URL the stored client was registered with. */
  clientRedirect?: string;
  tokens?: any;
  savedAt?: number;
  verifier?: string;
  discovery?: any;
}

// ---------------------------------------------------------------- presets

export interface McpPreset {
  key: string;
  label: string;
  transport: Transport;
  auth: AuthMode;
  blurb: string;
  docs?: string;
  config: McpConfig;
  /** Fields the user should fill in (env vars / token), shown in the form. */
  needs?: { key: string; label: string; secret?: boolean; target: 'env' | 'token' | 'arg' }[];
  color: string;
  /** Built-in logo (a bundled icon name); presets without one show a letter in their color. */
  logo?: string;
  /**
   * A lucide icon name, for a preset with no logo of its own.
   *
   * A brand gets its logo; a capability gets an icon, because "AFL++" in a grid of wordmarks is a name
   * you have to read, and a bug is one you do not.
   */
  icon?: string;
  /** Custom presets: the "add your own server" section. */
  custom?: boolean;
  /** Which section of the page it sits in. Without one it is grouped with the tools. */
  group?: 'c2' | 'tools' | 'fuzz' | 'mobile' | 'research';
}

/** The sections of the ready-made list, in the order an engagement actually uses them. */
export const PRESET_GROUPS: { key: 'tools' | 'c2' | 'fuzz' | 'mobile' | 'research'; label: string; blurb: string }[] = [
  { key: 'tools', label: 'Offensive tooling', blurb: 'Scanners, browsers and the NeuroSploit engine itself.' },
  { key: 'c2', label: 'Command and control', blurb: 'Team servers, for post-exploitation inside an engagement. Every call through one is intrusive and is gated by the engagement scope.' },
  { key: 'fuzz', label: 'Fuzzing and crash triage', blurb: 'Finding memory bugs in code you have, and telling a real one from a crash. These run on your own machine against your own build — nothing here reaches a target.' },
  { key: 'mobile', label: 'Mobile and emulators', blurb: 'Android and iOS packages, and a device to run them on. The emulator is yours; the app under test is the target.' },
  { key: 'research', label: 'Research and code', blurb: 'Reading material: source, documentation, pages. No target is touched.' },
];

export const MCP_PRESETS: McpPreset[] = [
  // Offensive tooling — what actually reaches a target.
  { key: 'neurosploit', label: 'NeuroSploit engine', group: 'tools', transport: 'stdio', auth: 'none', color: '#22a8ff', blurb: 'The NeuroSploit CLI as an MCP server: recon, the toolbox, validators and reports, inside the engagement scope.', docs: 'https://github.com/JoasASantos/NeuroSploit', config: { command: 'neurosploit', args: ['mcp'] } },
  { key: 'kali', label: 'Kali toolbox', group: 'tools', transport: 'stdio', auth: 'none', color: '#367bf0', blurb: 'The Kali tool server: 80+ command-line tools behind one MCP.', docs: 'https://www.kali.org', config: { command: 'kali-mcp', args: [] } },
  { key: 'nmap', label: 'Nmap', group: 'tools', transport: 'stdio', auth: 'none', color: '#5ec8e0', blurb: 'Port and service discovery.', docs: 'https://nmap.org', config: { command: 'npx', args: ['-y', 'gc-nmap-mcp'], env: { NMAP_PATH: 'nmap' } } },
  { key: 'burpsuite', label: 'Burp Suite', group: 'tools', transport: 'http', auth: 'bearer', color: '#ff6633', blurb: 'Burp’s REST API: the proxy history, the scanner and Repeater.', docs: 'https://portswigger.net/burp/documentation/desktop/extend-burp/rest-api', config: { url: 'http://127.0.0.1:1337/v0.1' }, needs: [{ key: 'token', label: 'Burp API key', secret: true, target: 'token' }] },
  { key: 'playwright', label: 'Playwright browser', group: 'tools', transport: 'stdio', auth: 'none', color: '#2ead33', blurb: 'Drive a headless browser: navigate, click, fill forms, take screenshots.', docs: 'https://github.com/microsoft/playwright-mcp', config: { command: 'npx', args: ['-y', '@playwright/mcp@latest', '--headless'] } },

  // Command and control. Each of these is a team server someone already stood up; NeuroSploit only talks to it.
  { key: 'sliver', label: 'Sliver C2', group: 'c2', transport: 'stdio', auth: 'none', color: '#e5e5e5', blurb: 'Sessions, beacons and post-exploitation on a Sliver team server.', docs: 'https://github.com/BishopFox/sliver', config: { command: 'node', args: ['/opt/sec-sliver-c2-mcp/dist/index.js', '--operator-config', '/etc/sliver/operator.cfg'] }, needs: [{ key: 'SLIVER_OPERATOR_CONFIG', label: 'Operator config path', target: 'env' }] },
  { key: 'havoc', label: 'Havoc C2', group: 'c2', transport: 'stdio', auth: 'none', color: '#6ee7b7', blurb: 'Demons, BOFs, .NET and token work on a Havoc team server.', docs: 'https://github.com/HavocFramework/Havoc', config: { command: 'python3', args: ['/opt/havoc-c2-mcp/havoc_mcp.py'], env: { HAVOC_TEAMSERVER_PORT: '40056' } }, needs: [{ key: 'HAVOC_TEAMSERVER_HOST', label: 'Team server host', target: 'env' }, { key: 'HAVOC_PASSWORD', label: 'Operator password', secret: true, target: 'env' }] },
  { key: 'mythic', label: 'Mythic C2', group: 'c2', transport: 'stdio', auth: 'none', color: '#f472b6', blurb: 'Mythic’s REST API: Apollo, Poseidon, Medusa and the other agents.', docs: 'https://docs.mythic-c2.net', config: { command: 'python3', args: ['/opt/mythic-c2-mcp/mythic_mcp.py'], env: { MYTHIC_SERVER_PORT: '7443' } }, needs: [{ key: 'MYTHIC_SERVER_HOST', label: 'Server host', target: 'env' }, { key: 'MYTHIC_API_KEY', label: 'API key', secret: true, target: 'env' }] },
  { key: 'adaptix', label: 'Adaptix C2', group: 'c2', transport: 'stdio', auth: 'none', color: '#fbbf24', blurb: 'Beacons, BOFs, Kerberos and execute-assembly on AdaptixC2.', docs: 'https://github.com/Adaptix-Framework/AdaptixC2', config: { command: 'uv', args: ['--directory', '/opt/AdaptixC2_mcp', 'run', 'AdaptixC2_mcp.py'] }, needs: [{ key: 'ADAPTIX_ENDPOINT', label: 'Endpoint', target: 'env' }, { key: 'ADAPTIX_PASSWORD', label: 'Operator password', secret: true, target: 'env' }] },
  { key: 'cobaltstrike', label: 'Cobalt Strike', group: 'c2', transport: 'http', auth: 'none', color: '#dc2626', blurb: 'The official team-server MCP (Cobalt Strike 4.13+).', docs: 'https://github.com/Cobalt-Strike/cobaltstrike-mcp-server', config: { url: 'http://127.0.0.1:50051/mcp' }, needs: [{ key: 'CS_MCP_USERNAME', label: 'Operator name', target: 'env' }, { key: 'CS_MCP_PASSWORD', label: 'Operator password', secret: true, target: 'env' }] },
  { key: 'nukerat', label: 'Nukerat', group: 'c2', transport: 'http', auth: 'bearer', color: '#a78bfa', blurb: 'Nukerat’s built-in MCP. Sessions are named by tag, not by id.', docs: 'https://github.com/nukeratframework/nukerat', config: { url: 'http://127.0.0.1:9100/mcp' }, needs: [{ key: 'token', label: 'Access token (server.conf → [mcp.http])', secret: true, target: 'token' }] },

  // Reading material. Nothing here touches a target.
  { key: 'github', logo: 'github', label: 'GitHub', group: 'research', transport: 'http', auth: 'bearer', color: '#e5e5e5', blurb: 'Source, issues and pull requests — for reading a target’s code and tracking findings.', docs: 'https://github.com/github/github-mcp-server', config: { url: 'https://api.githubcopilot.com/mcp/' }, needs: [{ key: 'token', label: 'Personal access token', secret: true, target: 'token' }] },
  { key: 'context7', label: 'Context7', group: 'research', transport: 'http', auth: 'none', color: '#34d399', blurb: 'Up-to-date library documentation — for knowing how a dependency really behaves.', docs: 'https://github.com/upstash/context7', config: { url: 'https://mcp.context7.com/mcp' } },
  { key: 'fetch', label: 'Fetch', group: 'research', transport: 'stdio', auth: 'none', color: '#60a5fa', blurb: 'Fetch web pages as markdown (runs locally with uvx).', docs: 'https://github.com/modelcontextprotocol/servers/tree/main/src/fetch', config: { command: 'uvx', args: ['mcp-server-fetch'] } },
  { key: 'filesystem', label: 'Filesystem', group: 'research', transport: 'stdio', auth: 'none', color: '#f0b429', blurb: 'Read and write files in folders you choose — loot, wordlists, reports.', docs: 'https://github.com/modelcontextprotocol/servers/tree/main/src/filesystem', config: { command: 'npx', args: ['-y', '@modelcontextprotocol/server-filesystem', '~/loot'] } },
  { key: 'memory', label: 'Memory', group: 'research', transport: 'stdio', auth: 'none', color: '#f472b6', blurb: 'A persistent knowledge graph agents can read and add to across runs.', docs: 'https://github.com/modelcontextprotocol/servers/tree/main/src/memory', config: { command: 'npx', args: ['-y', '@modelcontextprotocol/server-memory'] } },

  // Fuzzing. These do not touch a target: they run a build you have, on your own machine, and the thing
  // they produce is a crash to triage rather than a finding to report.
  { key: 'aflplusplus', label: 'AFL++', group: 'fuzz', icon: 'bug', transport: 'stdio', auth: 'none', color: '#f97316', blurb: 'Coverage-guided fuzzing of a target you can build: instrument, run a campaign, keep the corpus, hand back crashes with the input that caused each.', docs: 'https://aflplus.plus', config: { command: 'neurosploit', args: ['mcp', '--profile', 'fuzz-afl'], env: { AFL_PATH: '/usr/local/bin', AFL_SKIP_CPUFREQ: '1' } }, needs: [{ key: 'AFL_TARGET', label: 'Binary to fuzz (absolute path)', target: 'env' }, { key: 'AFL_INPUT_DIR', label: 'Seed corpus folder', target: 'env' }, { key: 'AFL_OUTPUT_DIR', label: 'Findings folder', target: 'env' }] },
  { key: 'kasan', label: 'KASAN triage', group: 'fuzz', icon: 'shield-alert', transport: 'stdio', auth: 'none', color: '#ef4444', blurb: 'Reads KASAN, UBSAN and ASAN reports from a kernel or a sanitiser build: what kind of bug, which allocation, which line, and whether two crashes are the same one.', docs: 'https://www.kernel.org/doc/html/latest/dev-tools/kasan.html', config: { command: 'neurosploit', args: ['mcp', '--profile', 'fuzz-kasan'] }, needs: [{ key: 'KASAN_LOG', label: 'Log or dmesg file', target: 'env' }, { key: 'KASAN_VMLINUX', label: 'vmlinux for symbols (optional)', target: 'env' }] },
  { key: 'syzkaller', label: 'syzkaller', group: 'fuzz', icon: 'bug', transport: 'stdio', auth: 'none', color: '#eab308', blurb: 'Kernel syscall fuzzing: run a campaign against a VM image and read back reproducers. Pairs with KASAN triage.', docs: 'https://github.com/google/syzkaller', config: { command: 'neurosploit', args: ['mcp', '--profile', 'fuzz-syzkaller'] }, needs: [{ key: 'SYZ_MANAGER_CFG', label: 'Manager config (.cfg)', target: 'env' }] },

  // Mobile. The emulator is a machine you own; the package running on it is what is being tested.
  { key: 'android-emulator', label: 'Android emulator', group: 'mobile', icon: 'smartphone', transport: 'stdio', auth: 'none', color: '#3ddc84', blurb: 'Drive an AVD over adb: boot it, install an APK, tap and type, read logcat, pull files, take screenshots. The emulator runs on this machine.', docs: 'https://developer.android.com/studio/run/emulator-commandline', config: { command: 'npx', args: ['-y', '@landicefu/android-adb-mcp-server'], env: { ANDROID_SDK_ROOT: '~/Library/Android/sdk' } }, needs: [{ key: 'ANDROID_SERIAL', label: 'Device serial (blank: the only one attached)', target: 'env' }] },
  { key: 'rea-android', label: 'APK analysis (REA)', group: 'mobile', icon: 'package-search', transport: 'stdio', auth: 'none', color: '#22c55e', blurb: 'Static analysis of an APK: manifest, components, secrets, native libraries and what the app talks to. The same engine profile the CLI uses.', docs: 'https://github.com/JoasASantos/NeuroSploit', config: { command: 'rea', args: ['--mode', 'android'] } },
  { key: 'rea-ios', label: 'IPA analysis (REA)', group: 'mobile', icon: 'package-search', transport: 'stdio', auth: 'none', color: '#a1a1aa', blurb: 'Static analysis of an IPA: entitlements, binary protections, embedded keys and endpoints.', docs: 'https://github.com/JoasASantos/NeuroSploit', config: { command: 'rea', args: ['--mode', 'ios'] } },
  { key: 'frida', label: 'Frida', group: 'mobile', icon: 'syringe', transport: 'stdio', auth: 'none', color: '#8b5cf6', blurb: 'Instrument a running app: hook functions, bypass pinning and root checks, read what crosses a boundary at runtime.', docs: 'https://frida.re', config: { command: 'uvx', args: ['frida-mcp'] }, needs: [{ key: 'FRIDA_DEVICE', label: 'Device id (blank: USB)', target: 'env' }] },

  { key: 'custom-http', custom: true, logo: 'mcp', label: 'Custom (Streamable HTTP)', transport: 'http', auth: 'none', color: '#a1a1aa', blurb: 'Any remote MCP server URL — no auth, a bearer token / headers, or OAuth.', config: { url: '' } },
  { key: 'custom-sse', custom: true, logo: 'mcp', label: 'Custom (HTTP + SSE, legacy)', transport: 'sse', auth: 'none', color: '#a1a1aa', blurb: 'Older remote servers that use a GET /sse event stream.', config: { url: '' } },
  { key: 'custom-stdio', custom: true, logo: 'mcp', label: 'Custom (stdio command)', transport: 'stdio', auth: 'none', color: '#a1a1aa', blurb: 'A local program that speaks MCP on stdin/stdout (npx, uvx, docker, a binary…).', config: { command: '', args: [] } },
];

// ---------------------------------------------------------------- storage

export const slugify = (s: string) => s.toLowerCase().replace(/[^a-z0-9]+/g, '_').replace(/^_+|_+$/g, '').slice(0, 24) || 'server';

function fromRow(r: Record<string, any>): McpServer {
  let config: McpConfig = {};
  try {
    config = JSON.parse(decrypt(r.config_enc));
  } catch {}
  return {
    id: r.id, userId: r.user_id, name: r.name, slug: r.slug, preset: r.preset, transport: r.transport, auth: r.auth, config,
    enabled: !!r.enabled, tools: parse(r.tools_json, []), disabledTools: parse(r.disabled_tools_json, []), status: r.status, error: r.error,
    checkedAt: r.checked_at, updatedAt: r.updated_at, hasOAuthTokens: !!readOAuth(r.oauth_enc).tokens, logo: r.logo || null,
  };
}

const readOAuth = (blob: string | null | undefined): OAuthState => {
  try {
    return blob ? JSON.parse(decrypt(blob)) : {};
  } catch {
    return {};
  }
};

export const listServers = (userId: string) => all('SELECT * FROM mcp_servers WHERE user_id=? ORDER BY created_at', userId).map(fromRow);
export function getServer(userId: string, id: string): McpServer | null {
  const r = get('SELECT * FROM mcp_servers WHERE id=? AND user_id=?', id, userId);
  return r ? fromRow(r) : null;
}

const SECRET_MASK = '••••••••';
/** For the UI: secrets replaced with a mask (sent back unchanged = keep the stored value). */
export function publicServer(s: McpServer) {
  const mask = (o?: Record<string, string>) => (o ? Object.fromEntries(Object.entries(o).map(([k, v]) => [k, v ? SECRET_MASK : ''])) : undefined);
  return {
    id: s.id, name: s.name, slug: s.slug, preset: s.preset, transport: s.transport, auth: s.auth, enabled: s.enabled,
    config: { ...s.config, env: mask(s.config.env), headers: mask(s.config.headers), token: s.config.token ? SECRET_MASK : '' },
    tools: s.tools.map((t) => ({ name: t.name, description: t.description, toolName: toolNameFor(s.slug, t.name) })),
    disabledTools: s.disabledTools, status: s.status, error: s.error, checkedAt: s.checkedAt, connectedWithOAuth: s.hasOAuthTokens, logo: s.logo,
  };
}

/** Keep stored secrets where the client sent the mask back. */
function mergeSecrets(next: McpConfig, prev: McpConfig): McpConfig {
  const keep = (n?: Record<string, string>, p?: Record<string, string>) =>
    n ? Object.fromEntries(Object.entries(n).map(([k, v]) => [k, v === SECRET_MASK ? p?.[k] ?? '' : v])) : n;
  return { ...next, env: keep(next.env, prev.env), headers: keep(next.headers, prev.headers), token: next.token === SECRET_MASK ? prev.token : next.token };
}

export interface ServerInput {
  name: string;
  preset?: string | null;
  transport: Transport;
  auth: AuthMode;
  config: McpConfig;
  enabled?: boolean;
  disabledTools?: string[];
  /** null removes it. */
  logo?: string | null;
}

function validate(userId: string, b: ServerInput) {
  if (b.transport === 'stdio') {
    if (!hostExecAllowed(userId)) throw new Error('Local (stdio) MCP servers run programs on the NeuroSploit host; only the instance owner may add them (set NEUROSPLOIT_HOST_EXEC=all to allow every account).');
    if (!b.config.command?.trim()) throw new Error('A command is required (e.g. npx, uvx, docker or a path to a binary).');
  } else {
    let u: URL;
    try {
      u = new URL(String(b.config.url || ''));
    } catch {
      throw new Error('A valid server URL is required.');
    }
    if (!/^https?:$/.test(u.protocol)) throw new Error('The URL must start with https:// (or http:// for a local server).');
  }
}

export function createServer(userId: string, b: ServerInput): McpServer {
  validate(userId, b);
  let slug = slugify(b.name);
  for (let i = 2; get('SELECT 1 AS ok FROM mcp_servers WHERE user_id=? AND slug=?', userId, slug); i++) slug = `${slugify(b.name).slice(0, 21)}_${i}`;
  const id = newId('mcp_');
  sqlRun(
    'INSERT INTO mcp_servers (id,user_id,name,slug,preset,transport,auth,config_enc,enabled,disabled_tools_json,logo,created_at,updated_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)',
    id, userId, b.name, slug, b.preset ?? null, b.transport, b.auth, encrypt(JSON.stringify(b.config)), b.enabled === false ? 0 : 1, JSON.stringify(b.disabledTools || []), b.logo ?? null, now(), now(),
  );
  return getServer(userId, id)!;
}

export function updateServer(userId: string, id: string, b: Partial<ServerInput>): McpServer {
  const cur = getServer(userId, id);
  if (!cur) throw new Error('Not found');
  const config = b.config ? mergeSecrets(b.config, cur.config) : cur.config;
  const next: ServerInput = { name: b.name ?? cur.name, transport: b.transport ?? cur.transport, auth: b.auth ?? cur.auth, config, preset: cur.preset };
  const connectionChanged = !!b.config || !!b.transport || !!b.auth;
  if (connectionChanged) validate(userId, next);
  if (b.logo !== undefined) sqlRun('UPDATE mcp_servers SET logo=? WHERE id=?', b.logo, id);
  sqlRun(
    'UPDATE mcp_servers SET name=?, transport=?, auth=?, config_enc=?, enabled=?, disabled_tools_json=?, updated_at=? WHERE id=?',
    next.name, next.transport, next.auth, encrypt(JSON.stringify(config)), (b.enabled ?? cur.enabled) ? 1 : 0, JSON.stringify(b.disabledTools ?? cur.disabledTools), now(), id,
  );
  if (connectionChanged) {
    // Another URL means another authorization server: forget tokens and the registered client.
    if (b.config?.url && b.config.url !== cur.config.url) sqlRun('UPDATE mcp_servers SET oauth_enc=NULL WHERE id=?', id);
    void closeConnection(id);
  }
  return getServer(userId, id)!;
}

export function deleteServer(userId: string, id: string) {
  void closeConnection(id);
  sqlRun('DELETE FROM mcp_servers WHERE id=? AND user_id=?', id, userId);
}

function setStatus(id: string, status: McpServer['status'], error: string | null) {
  sqlRun('UPDATE mcp_servers SET status=?, error=?, checked_at=? WHERE id=?', status, error ? error.slice(0, 600) : null, now(), id);
}

// ---------------------------------------------------------------- OAuth

const pendingAuth = new Map<string, { serverId: string; userId: string; at: number; redirectUrl: string }>();

class StoredOAuth implements OAuthClientProvider {
  authorizationUrl?: URL;
  private serverId: string;
  private interactive: { redirectUrl: string; state: string } | null;
  constructor(serverId: string, interactive: { redirectUrl: string; state: string } | null = null) {
    this.serverId = serverId;
    this.interactive = interactive;
  }
  private read(): OAuthState {
    return readOAuth(get('SELECT oauth_enc FROM mcp_servers WHERE id=?', this.serverId)?.oauth_enc);
  }
  private write(patch: Partial<OAuthState>) {
    const next = { ...this.read(), ...patch };
    sqlRun('UPDATE mcp_servers SET oauth_enc=? WHERE id=?', encrypt(JSON.stringify(next)), this.serverId);
  }
  get redirectUrl() {
    return this.interactive?.redirectUrl || this.read().redirectUrl || this.read().clientRedirect || '';
  }
  get clientMetadata() {
    return {
      client_name: 'NeuroSploit',
      redirect_uris: [this.redirectUrl],
      grant_types: ['authorization_code', 'refresh_token'],
      response_types: ['code'],
      token_endpoint_auth_method: 'none',
    };
  }
  state() {
    return this.interactive?.state || crypto.randomBytes(16).toString('base64url');
  }
  clientInformation() {
    const s = this.read();
    if (this.interactive) {
      // A client registered for another redirect URL can't be reused for this one: register again.
      return s.client && s.clientRedirect === this.interactive.redirectUrl ? s.client : undefined;
    }
    // Background calls only refresh tokens; registering a client needs the browser sign-in.
    if (!s.client) throw new Error('Sign-in required: open MCP servers and click Sign in.');
    return s.client;
  }
  saveClientInformation(info: any) {
    if (!this.interactive) throw new Error('Sign-in required: open MCP servers and click Sign in.');
    this.write({ client: info, clientRedirect: this.interactive.redirectUrl });
  }
  tokens() {
    return this.read().tokens;
  }
  saveTokens(tokens: any) {
    this.write({ tokens, savedAt: Date.now() });
  }
  redirectToAuthorization(url: URL) {
    this.authorizationUrl = url;
    if (!this.interactive) setStatus(this.serverId, 'needs_auth', 'Sign-in required: open MCP servers and click Connect.');
  }
  saveCodeVerifier(v: string) {
    this.write({ verifier: v });
  }
  codeVerifier() {
    return this.read().verifier || '';
  }
  invalidateCredentials(scope: 'all' | 'client' | 'tokens' | 'verifier' | 'discovery') {
    const s = this.read();
    if (scope === 'all') return this.write({ client: undefined, tokens: undefined, verifier: undefined, discovery: undefined });
    if (scope === 'client') delete s.client;
    if (scope === 'tokens') delete s.tokens;
    if (scope === 'verifier') delete s.verifier;
    if (scope === 'discovery') delete s.discovery;
    sqlRun('UPDATE mcp_servers SET oauth_enc=? WHERE id=?', encrypt(JSON.stringify(s)), this.serverId);
  }
  saveDiscoveryState(d: any) {
    this.write({ discovery: d });
  }
  discoveryState() {
    return this.read().discovery;
  }
}

/** Begin the browser sign-in. Returns the URL to open, or authorized=true when stored tokens already work. */
export async function startOAuth(userId: string, id: string, origin: string): Promise<{ url?: string; authorized?: boolean }> {
  const s = getServer(userId, id);
  if (!s) throw new Error('Not found');
  if (s.transport === 'stdio') throw new Error('OAuth is only for remote servers');
  const state = crypto.randomBytes(18).toString('base64url');
  const redirectUrl = `${origin.replace(/\/+$/, '')}/api/mcp/oauth/callback`;
  for (const [k, v] of pendingAuth) if (Date.now() - v.at > 15 * 60_000) pendingAuth.delete(k);
  pendingAuth.set(state, { serverId: id, userId, at: Date.now(), redirectUrl });
  const provider = new StoredOAuth(id, { redirectUrl, state });
  const result = await auth(provider, { serverUrl: s.config.url! });
  if (result === 'AUTHORIZED') {
    pendingAuth.delete(state);
    await closeConnection(id);
    return { authorized: true };
  }
  if (!provider.authorizationUrl) throw new Error('The server did not return an authorization URL');
  return { url: provider.authorizationUrl.toString() };
}

/** The browser comes back here with ?code&state (no NeuroSploit session: the state ties it to the server). */
export async function finishOAuth(code: string, state: string): Promise<McpServer> {
  const p = pendingAuth.get(state);
  if (!p || Date.now() - p.at > 15 * 60_000) throw new Error('This sign-in link expired. Start again from the MCP servers page.');
  pendingAuth.delete(state);
  const s = getServer(p.userId, p.serverId);
  if (!s) throw new Error('Server not found');
  // Same redirect URL as the authorization request, or the token endpoint rejects the code.
  const provider = new StoredOAuth(s.id, { redirectUrl: p.redirectUrl, state });
  const res = await auth(provider, { serverUrl: s.config.url!, authorizationCode: code });
  if (res !== 'AUTHORIZED') throw new Error('Authorization did not complete');
  const st = readOAuth(get('SELECT oauth_enc FROM mcp_servers WHERE id=?', s.id)?.oauth_enc);
  sqlRun('UPDATE mcp_servers SET oauth_enc=? WHERE id=?', encrypt(JSON.stringify({ ...st, redirectUrl: p.redirectUrl })), s.id);
  await closeConnection(s.id);
  await refreshTools(p.userId, s.id).catch(() => {});
  return getServer(p.userId, s.id)!;
}

export function disconnectOAuth(userId: string, id: string) {
  if (!getServer(userId, id)) return;
  sqlRun('UPDATE mcp_servers SET oauth_enc=NULL WHERE id=?', id);
  setStatus(id, 'needs_auth', null);
  void closeConnection(id);
}

// ---------------------------------------------------------------- connections

const expandHome = (p: string) => (p === '~' ? os.homedir() : p.startsWith('~/') ? path.join(os.homedir(), p.slice(2)) : p);

function headersOf(s: McpServer): Record<string, string> {
  const h: Record<string, string> = { ...(s.config.headers || {}) };
  for (const k of Object.keys(h)) if (!h[k]) delete h[k];
  if (s.auth === 'bearer' && s.config.token) h.Authorization = `Bearer ${s.config.token}`;
  return h;
}

function stdioEnv(s: McpServer): Record<string, string> {
  const env: Record<string, string> = { PATH: SEARCH_PATH.join(path.delimiter) };
  for (const [k, v] of Object.entries(s.config.env || {})) if (v) env[k] = expandHome(v);
  return env;
}

interface Conn {
  client: Client;
  lastUsed: number;
  stderr: string[];
}
const conns = new Map<string, Promise<Conn>>();
/** Forget a connection that closed by itself (server exited), unless a newer one replaced it. */
function watchClose(id: string, p: Promise<Conn>) {
  p.then((c) => {
    c.client.onclose = () => conns.get(id) === p && conns.delete(id);
  }).catch(() => {});
}

async function openConnection(s: McpServer): Promise<Conn> {
  const client = new Client({ name: 'neurosploit', version: '1.0.0' }, { capabilities: {} });
  const stderr: string[] = [];
  let transport;
  if (s.transport === 'stdio') {
    if (!hostExecAllowed(s.userId)) throw new Error('Local (stdio) MCP servers are disabled for this account');
    const t = new StdioClientTransport({
      command: expandHome(s.config.command!),
      args: (s.config.args || []).map(expandHome),
      env: stdioEnv(s),
      cwd: s.config.cwd ? expandHome(s.config.cwd) : os.homedir(),
      stderr: 'pipe',
    });
    t.stderr?.on('data', (d: Buffer) => {
      stderr.push(...d.toString('utf8').split('\n').filter(Boolean));
      if (stderr.length > 40) stderr.splice(0, stderr.length - 40);
    });
    transport = t;
  } else {
    const url = new URL(s.config.url!);
    const opts = { requestInit: { headers: headersOf(s) }, ...(s.auth === 'oauth' ? { authProvider: new StoredOAuth(s.id) } : {}) };
    transport = s.transport === 'sse' ? new SSEClientTransport(url, opts) : new StreamableHTTPClientTransport(url, opts);
  }
  try {
    await client.connect(transport, { timeout: 60_000 });
  } catch (e: any) {
    await client.close().catch(() => {});
    const tail = stderr.slice(-3).join(' | ');
    const msg = String(e?.message || e);
    if (/unauthorized|401|invalid_token|sign-in required/i.test(msg) && s.auth === 'oauth') throw new Error('Sign-in required: click Connect on the MCP servers page.');
    throw new Error(`${msg}${tail ? ` — ${tail}` : ''}`.slice(0, 600));
  }
  return { client, lastUsed: Date.now(), stderr };
}

/** Identifies what a connection was opened with: a change to the connection settings means a new one. */
const versionOf = (s: McpServer) => crypto.createHash('sha1').update(JSON.stringify([s.transport, s.auth, s.config])).digest('hex');

async function connection(s: McpServer): Promise<Conn> {
  const version = versionOf(s);
  const cur = conns.get(s.id);
  if (cur && (cur as any).version === version) {
    const c = await cur;
    c.lastUsed = Date.now();
    return c;
  }
  // Replace synchronously, so parallel callers share the one new connection instead of each opening their own.
  if (cur) cur.then((c) => c.client.close()).catch(() => {});
  const p = openConnection(s);
  (p as any).version = version;
  conns.set(s.id, p);
  watchClose(s.id, p);
  p.catch(() => conns.get(s.id) === p && conns.delete(s.id));
  return p;
}

export async function closeConnection(id: string) {
  const p = conns.get(id);
  conns.delete(id);
  if (p) await p.then((c) => c.client.close()).catch(() => {});
}

// Idle servers (stdio processes especially) are stopped after 10 minutes without a call.
setInterval(() => {
  for (const [id, p] of conns)
    p.then((c) => {
      if (Date.now() - c.lastUsed > 10 * 60_000) void closeConnection(id);
    }).catch(() => {});
}, 60_000).unref();

/** Connect, list the server's tools and cache them. */
export async function refreshTools(userId: string, id: string): Promise<McpServer> {
  const s = getServer(userId, id);
  if (!s) throw new Error('Not found');
  try {
    const c = await connection(s);
    const tools: McpTool[] = [];
    let cursor: string | undefined;
    do {
      const page = await c.client.listTools(cursor ? { cursor } : undefined, { timeout: 60_000 });
      for (const t of page.tools) tools.push({ name: t.name, readOnly: t.annotations?.readOnlyHint === true, description: (t.description || t.title || '').slice(0, 1500), inputSchema: (t.inputSchema as any) || { type: 'object', properties: {} } });
      cursor = page.nextCursor;
    } while (cursor && tools.length < 2000);
    sqlRun('UPDATE mcp_servers SET tools_json=? WHERE id=?', JSON.stringify(tools), id);
    setStatus(id, 'ok', null);
  } catch (e: any) {
    const msg = String(e?.message || e);
    setStatus(id, /sign-in required/i.test(msg) ? 'needs_auth' : 'error', msg);
    throw e;
  }
  return getServer(userId, id)!;
}

// ---------------------------------------------------------------- tools for agents

/** Tool names must fit [a-zA-Z0-9_-]{1,64} for every provider; keep them stable and unique. */
export function toolNameFor(slug: string, tool: string): string {
  const name = `mcp__${slug}__${tool.replace(/[^A-Za-z0-9_-]/g, '_')}`;
  if (name.length <= 64) return name;
  const h = crypto.createHash('sha1').update(tool).digest('hex').slice(0, 8);
  return `${name.slice(0, 55)}_${h}`;
}
/** `mcp__<slug>__*` in an agent's tool list = every enabled tool of that server. */
export const serverWildcard = (slug: string) => `mcp__${slug}__*`;

function convertResult(res: any, opts: ToolRunOpts | undefined, hint: string): string {
  if (res?.toolResult !== undefined && !res.content) return typeof res.toolResult === 'string' ? res.toolResult : JSON.stringify(res.toolResult, null, 2);
  const parts: string[] = [];
  for (const c of res?.content || []) {
    if (c.type === 'text') parts.push(c.text);
    else if ((c.type === 'image' || c.type === 'audio') && c.data) {
      const file = opts?.userId ? saveInlineMedia({ userId: opts.userId, runId: opts.runId, base64: c.data, mime: c.mimeType || '', hint, source: 'mcp' }) : null;
      parts.push(file ? `[${c.type} saved as artifact: ${path.basename(file)}]` : `[${c.type} (${c.mimeType}) returned]`);
    } else if (c.type === 'resource_link') parts.push(`[resource] ${c.name || ''} ${c.uri}${c.mimeType ? ` (${c.mimeType})` : ''}`.trim());
    else if (c.type === 'resource') {
      const r = c.resource || {};
      if (typeof r.text === 'string') parts.push(r.text);
      else if (r.blob && r.mimeType && opts?.userId) {
        const file = saveInlineMedia({ userId: opts.userId, runId: opts.runId, base64: r.blob, mime: r.mimeType, hint, source: 'mcp' });
        parts.push(file ? `[resource saved as artifact: ${path.basename(file)}]` : `[binary resource ${r.uri} (${r.mimeType})]`);
      } else parts.push(`[resource ${r.uri || ''}]`);
    }
  }
  if (!parts.length && res?.structuredContent) parts.push(JSON.stringify(res.structuredContent, null, 2));
  const text = parts.join('\n\n') || '(no content)';
  if (res?.isError) throw new Error(text.slice(0, 4000));
  return text;
}

async function callTool(s: McpServer, tool: string, args: Record<string, any>, signal?: AbortSignal, opts?: ToolRunOpts): Promise<string> {
  const timeout = Math.min(Math.max(Number(s.config.timeoutSec) || 300, 10), 6 * 3600) * 1000;
  const run = async () => {
    const c = await connection(s);
    c.lastUsed = Date.now();
    const res = await c.client.callTool({ name: tool, arguments: args }, undefined, {
      signal,
      timeout,
      resetTimeoutOnProgress: true,
      onprogress: opts?.onLog ? (p: any) => opts.onLog!(`${s.name} · ${tool}: ${p.message || ''} ${p.total ? `${p.progress}/${p.total}` : p.progress ?? ''}`.trim()) : undefined,
    });
    c.lastUsed = Date.now();
    return res;
  };
  let res;
  try {
    res = await run();
  } catch (e: any) {
    const msg = String(e?.message || e);
    // A dropped connection (server restarted, stdio process died): reconnect once.
    if (signal?.aborted || !/closed|ECONNRESET|EPIPE|not connected|session/i.test(msg)) throw e;
    await closeConnection(s.id);
    // "Not connected", a dead pipe or an unknown session mean the request never reached the server, so any
    // tool can be sent again. A connection that closed mid-call may have run it: only read-only tools retry.
    const neverSent = /not connected|EPIPE|session/i.test(msg);
    if (!neverSent && !s.tools.find(t => t.name === tool)?.readOnly) throw new Error('Connection closed with an unknown outcome. Verify the previous operation before retrying.');
    res = await run();
  }
  return convertResult(res, opts, `${s.slug}-${tool}`);
}

/** Every enabled tool of the user's enabled, connected servers. */
export function mcpToolImpls(userId: string): ToolImpl[] {
  const out: ToolImpl[] = [];
  for (const s of listServers(userId)) {
    if (!s.enabled) continue;
    if (s.transport === 'stdio' && !hostExecAllowed(userId)) continue;
    const off = new Set(s.disabledTools);
    for (const t of s.tools) {
      if (off.has(t.name)) continue;
      const schema = t.inputSchema && typeof t.inputSchema === 'object' ? { type: 'object', properties: {}, ...t.inputSchema } : { type: 'object', properties: {} };
      out.push({
        label: t.name,
        category: 'mcp',
        untrusted: true,
        server: { id: s.id, slug: s.slug, name: s.name, tool: t.name, readOnly: t.readOnly },
        def: { name: toolNameFor(s.slug, t.name), description: `[${s.name}] ${t.description || t.name}`.slice(0, 1024), parameters: schema },
        run: (args, signal, opts) => callTool(getServer(userId, s.id) || s, t.name, args, signal, opts),
      });
    }
  }
  return out;
}
