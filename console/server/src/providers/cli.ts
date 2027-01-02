/**
 * "Bring your own subscription": drive a vendor CLI (Claude Code, Codex, Gemini CLI, …) that the user has
 * already signed in to with their own plan. Each call spawns the CLI in headless mode with its built-in
 * tools disabled or read-only, feeds it the conversation, and parses its JSON event stream.
 *
 * CLIs don't accept our function-calling schema, so tools are emulated with a small text protocol:
 * the model answers with <tool_call>{…}</tool_call> blocks, which we parse into regular tool calls.
 */
import { KEY_SHAPE } from '../api-keys.ts';
import { spawn, execFile } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { DATA_DIR } from '../db.ts';
import type { ChatMessage, ModelInfo, ProviderRecord, ToolCall, ToolDef, Usage } from '../types.ts';
import { PRESETS } from './catalog.ts';
import { claudeProfileEnv } from './claude-profiles.ts';
import type { StreamOptions, StreamResult } from './llm.ts';

type Parser = 'claude' | 'gemini' | 'codex' | 'opencode' | 'cursor' | 'text';

interface Built {
  args: string[];
  stdin?: string;
  /** Extra environment for this call only (e.g. the MCP bridge address, kept out of argv). */
  env?: Record<string, string>;
}

/** Extras for one call. */
interface BuildExtras {
  /** Work on files in the working folder with the CLI's own confined tools. */
  native?: boolean;
  /** Path of a generated MCP config (CLIs with their own MCP client). */
  mcpConfig?: string;
  /** The same servers as an object, for CLIs configured on the command line (Codex). */
  mcpServers?: Record<string, { command: string; args?: string[]; env?: Record<string, string> }>;
  /** Tools of those MCP servers the CLI may call without asking. */
  allowedTools?: string[];
  /** Claude Code: load ~/.claude user settings and skills. */
  userSettings?: boolean;
  /** Full machine access: the CLI's own shell and every tool, no sandbox, any folder, network. */
  full?: boolean;
  effort?: 'low' | 'medium' | 'high';
}

interface Driver {
  parser: Parser;
  /** System prompt is passed natively (otherwise it is folded into the prompt). */
  nativeSystem?: boolean;
  build(model: string | undefined, prompt: string, system: string, x: BuildExtras): Built;
  /** The CLI has its own MCP client: NeuroSploit hands it the servers instead of bridging their tools. */
  nativeMcp?: boolean;
  /** How the model sees a tool of an MCP server (Claude Code: mcp__server__tool). Unset: the plain tool name. */
  mcpToolName?: (server: string, tool: string) => string;
  /**
   * The CLI can read, search and edit files in its working folder with its own tools, confined to that
   * folder (used for patch runs: one CLI process does the whole job instead of one per emulated tool call).
   */
  nativeFiles?: boolean;
  models: ModelInfo[];
  listModels?: (bin: string) => Promise<ModelInfo[]>;
  /** Extra environment for headless runs (e.g. to lock down the CLI's own tools). */
  /**
   * Environment for this CLI. Given the MCP servers too, for a CLI like opencode that is configured
   * through one config blob rather than through arguments.
   */
  env?:
    | Record<string, string>
    | ((native: boolean, full: boolean, mcpServers?: Record<string, { command: string; args?: string[]; env?: Record<string, string> }>) => Record<string, string>);
  /** At most this many headless processes at once (OpenCode's local database can't take parallel writers). */
  maxParallel?: number;
  /** Added to the system prompt: what the CLI's own tools may and may not do here. */
  note?: string | ((native: boolean, full: boolean) => string);
  auth?: (bin: string, env?: NodeJS.ProcessEnv) => Promise<AuthState>;
  login?: string[];
  loginHint: string;
  install: string;
}

export interface AuthState {
  ok: boolean | null; // null = unknown
  detail: string;
  /** Email of the signed-in account: several logins can share one organization and plan. */
  account?: string;
}

const m = (id: string, name = id, contextWindow?: number): ModelInfo => ({ id, name, contextWindow });
const DEFAULT = m('default', 'CLI default');

/** CLIs NeuroSploit knows how to unlock for full machine access (/permissions). The others stay as they are. */
export const FULL_ACCESS_KINDS = new Set(['cli-claude', 'cli-codex', 'cli-gemini', 'cli-opencode']);
const FULL_ACCESS_NOTE = [
  'Full machine access is on for this run: you may use your own shell and tools, read and write any folder and use the network.',
  'Your current folder is where this run works; use absolute paths for anything elsewhere.',
  'If the task needs a command-line tool that is not installed, install it yourself (Homebrew, pipx/pip, npm, go install, cargo, apt, or its official GitHub release), preferring the official source, and check that it runs.',
  "Do not delete, overwrite or move the user's existing files unless the task asks for it, and never run destructive commands (rm -rf on broad paths, disk or system changes) on your own initiative.",
].join(' ');

const DRIVERS: Record<string, Driver> = {
  'cli-claude': {
    parser: 'claude',
    nativeSystem: true,
    nativeFiles: true,
    nativeMcp: true,
    mcpToolName: (server, tool) => `mcp__${server}__${tool}`,
    // Only the servers NeuroSploit hands it: not the claude.ai connectors of the signed-in account. Bridged
    // NeuroSploit tools (renders) may run for hours.
    env: { ENABLE_CLAUDEAI_MCP_SERVERS: 'false', MCP_TOOL_TIMEOUT: String(24 * 3600_000) },
    build: (model, prompt, system, x) => {
      // Built-in tools: none (or file tools confined to the working folder for patch runs); Skill when the
      // user's ~/.claude skills are loaded. MCP servers: only the ones NeuroSploit generated a config for.
      const builtin = [...(x.native ? ['Read', 'Edit', 'Write', 'Glob', 'Grep'] : []), ...(x.userSettings ? ['Skill'] : [])].join(',');
      return {
        args: [
          '-p', '--output-format', 'stream-json', '--verbose', '--include-partial-messages',
          // Full access: every built-in tool (Bash included), no permission prompts, the whole disk.
          ...(x.full
            ? ['--permission-mode', 'bypassPermissions', '--add-dir', '/']
            // Native: --restricted removes Bash & co and keeps edits inside the working folder.
            : [...(x.native ? ['--restricted', '--permission-mode', 'acceptEdits'] : []), '--tools', builtin]),
          '--strict-mcp-config', ...(x.mcpConfig ? ['--mcp-config', x.mcpConfig] : []),
          ...(x.allowedTools?.length ? ['--allowedTools', x.allowedTools.join(',')] : []),
          '--setting-sources', x.userSettings ? 'user' : '', '--no-session-persistence',
          ...(x.effort ? ['--effort', x.effort] : []),
          '--system-prompt', system || 'You are a helpful assistant.',
          ...(model ? ['--model', model] : []),
        ],
        stdin: prompt,
      };
    },
    models: [
      DEFAULT,
      m('opus', 'Claude Opus (latest)'), m('sonnet', 'Claude Sonnet (latest)'), m('haiku', 'Claude Haiku (latest)'), m('fable', 'Claude Fable (latest)'),
      m('claude-opus-5-6', 'Claude Opus 5.6', 1_000_000), m('claude-sonnet-5-6', 'Claude Sonnet 5.6', 1_000_000),
      m('claude-opus-5-5', 'Claude Opus 5.5', 1_000_000), m('claude-sonnet-5-5', 'Claude Sonnet 5.5', 1_000_000),
      m('claude-haiku-5-5', 'Claude Haiku 5.5', 1_000_000), m('claude-fable-5-2', 'Claude Fable 5.2', 1_000_000),
    ],
    auth: async (bin, env) => {
      const out = await run(bin, ['auth', 'status', '--json'], 10_000, env);
      try {
        const j = JSON.parse(out.stdout);
        if (!j.loggedIn) return { ok: false, detail: 'Not signed in' };
        const plan = j.subscriptionType ? `${j.subscriptionType} plan` : j.authMethod;
        return { ok: true, detail: `Signed in · ${plan}${j.orgName ? ` · ${j.orgName}` : ''}`, ...(typeof j.email === 'string' ? { account: j.email } : {}) };
      } catch {
        return { ok: null, detail: out.stderr.trim().slice(0, 160) || 'Could not read auth status' };
      }
    },
    login: ['auth', 'login'],
    loginHint: 'claude auth login',
    install: 'curl -fsSL https://claude.ai/install.sh | bash',
  },
  'cli-codex': {
    parser: 'codex',
    nativeFiles: true,
    // Codex ignores the text tool protocol (it answers that the tool "is not available"), so NeuroSploit's tools
    // reach it as a real MCP server. Its tools are pre-approved: exec mode cannot ask, and NeuroSploit already
    // decides which tools a step gets. The bridge address (it holds the call's token) goes in the environment,
    // not on the command line.
    nativeMcp: true,
    build: (model, prompt, _system, { native, full, effort, mcpServers }) => ({
      args: [
        'exec', '--json', '--skip-git-repo-check',
        ...(effort ? ['-c', `model_reasoning_effort="${effort}"`] : []),
        ...Object.entries(mcpServers || {}).flatMap(([name, s]) => {
          const key = `mcp_servers.${name.replace(/[^\w-]/g, '_')}`;
          return [
            '-c', `${key}.command=${JSON.stringify(s.command)}`,
            '-c', `${key}.args=${JSON.stringify(s.args || [])}`,
            ...(s.env && Object.keys(s.env).length ? ['-c', `${key}.env_vars=${JSON.stringify(Object.keys(s.env))}`] : []),
            '-c', `${key}.default_tools_approval_mode="approve"`,
            '-c', `${key}.startup_timeout_sec=60`,
            '-c', `${key}.tool_timeout_sec=86400`,
          ];
        }),
        // Full access: no sandbox at all (any folder, network).
        // Native: writes only inside the working folder (no /tmp exceptions), no network.
        ...(full ? ['--sandbox', 'danger-full-access'] : native
          ? ['--sandbox', 'workspace-write', '-c', 'sandbox_workspace_write.exclude_slash_tmp=true', '-c', 'sandbox_workspace_write.exclude_tmpdir_env_var=true', '-c', 'sandbox_workspace_write.network_access=false']
          : ['--sandbox', 'read-only']),
        '--color', 'never', ...(model ? ['-m', model] : []), '-',
      ],
      stdin: prompt,
      env: Object.assign({}, ...Object.values(mcpServers || {}).map((s) => s.env || {})),
    }),
    models: [DEFAULT],
    // Codex keeps the models your account can use in ~/.codex/models_cache.json (refreshed by the CLI itself).
    listModels: async () => {
      const file = path.join(process.env.CODEX_HOME || path.join(os.homedir(), '.codex'), 'models_cache.json');
      const raw = JSON.parse(fs.readFileSync(file, 'utf8'));
      const list: any[] = Array.isArray(raw) ? raw : raw.models || [];
      return [DEFAULT, ...list.filter((x) => x?.slug && x.visibility !== 'hide').map((x) => m(x.slug, x.display_name || x.slug))];
    },
    auth: async (bin) => {
      const out = await run(bin, ['login', 'status'], 10_000);
      const txt = (out.stdout + out.stderr).trim();
      return out.code === 0 ? { ok: true, detail: txt.split('\n')[0] || 'Signed in' } : { ok: false, detail: txt.split('\n')[0] || 'Not signed in' };
    },
    login: ['login'],
    loginHint: 'codex login',
    install: 'npm i -g @openai/codex',
  },
  'cli-gemini': {
    parser: 'gemini',
    build: (model, prompt, _system, { full }) => ({
      args: ['-p', 'Respond to the request above.', '-o', 'stream-json', '--approval-mode', full ? 'yolo' : 'plan', '--skip-trust', ...(model ? ['-m', model] : [])],
      stdin: prompt,
    }),
    models: [DEFAULT, m('gemini-2.5-pro', 'Gemini 2.5 Pro', 1_048_576), m('gemini-3.5-flash', 'Gemini 3.5 Flash', 1_048_576)],
    listModels: async (bin) => {
      const out = await run(bin, ['models', '-o', 'json'], 20_000);
      const list = JSON.parse(out.stdout);
      return list.map((x: any) => ({ id: x.id === 'auto' ? 'default' : x.id, name: x.id === 'auto' ? 'Auto (CLI picks)' : x.displayName || x.id, contextWindow: x.contextLimits?.inputTokens }));
    },
    auth: async () => {
      if (process.env.GEMINI_API_KEY || process.env.GOOGLE_API_KEY) return { ok: true, detail: 'Using GEMINI_API_KEY from the environment' };
      if (fs.existsSync(path.join(os.homedir(), '.gemini', 'oauth_creds.json'))) return { ok: true, detail: 'Signed in with Google' };
      return { ok: false, detail: 'Not signed in — run `gemini` once in a terminal and choose “Sign in with Google”' };
    },
    loginHint: 'gemini   (then pick “Sign in with Google”)',
    install: 'npm i -g @google/gemini-cli',
  },
  'cli-cursor': {
    parser: 'cursor',
    build: (model, prompt) => ({ args: ['-p', '--output-format', 'stream-json', ...(model ? ['--model', model] : []), prompt] }),
    models: [DEFAULT, m('auto', 'Auto'), m('sonnet-4.5', 'Claude Sonnet'), m('gpt-5', 'GPT-5')],
    auth: async (bin) => {
      const out = await run(bin, ['status'], 10_000);
      const txt = stripAnsi(out.stdout + out.stderr).trim();
      return { ok: /logged in|signed in|authenticated/i.test(txt) && !/not (logged|signed)/i.test(txt), detail: txt.split('\n').find(Boolean)?.slice(0, 160) || 'Unknown' };
    },
    login: ['login'],
    loginHint: 'cursor-agent login',
    install: 'curl https://cursor.com/install -fsS | bash',
  },
  'cli-copilot': {
    parser: 'text',
    build: (model, prompt) => ({ args: ['-p', prompt, ...(model ? ['--model', model] : [])] }),
    models: [DEFAULT, m('claude-sonnet-4.5', 'Claude Sonnet 4.5'), m('gpt-5', 'GPT-5')],
    loginHint: 'copilot   (then /login)',
    install: 'npm i -g @github/copilot',
  },
  'cli-opencode': {
    parser: 'opencode',
    maxParallel: 1,
    build: (model, prompt) => ({ args: ['run', '--format', 'json', '--pure', ...(model ? ['-m', model] : []), prompt] }),
    // Read-only: no shell, no edits, nothing outside its folder. NeuroSploit's own tools are bridged in instead.
    nativeFiles: true,
    /*
     * opencode runs MCP servers, so NeuroSploit's tools go to it as real tools.
     *
     * Without this it fell back to the text protocol, and a model that already has native tools of its
     * own does not reach for a protocol described in its prompt: it called `dns_lookup` the native way,
     * opencode answered "unavailable tool", and the agent reported — correctly, from where it sat — that
     * the environment had no network tools. A whole engagement stopped on that.
     */
    nativeMcp: true,
    note: (native, full) =>
      full ? '' : native
        ? 'Your shell and web tools are switched off here: do not try them. Read, search and edit files in the current folder only, using relative paths.'
        : 'Your own shell, file-editing and web tools are switched off here: do not try them. You may read and search files in the current folder only, using relative paths.',
    env: (native, full, mcpServers) => ({ OPENCODE_CONFIG_CONTENT: JSON.stringify({
      permission: full
        ? { bash: 'allow', edit: 'allow', webfetch: 'allow', external_directory: 'allow' }
        : { bash: 'deny', edit: native ? 'allow' : 'deny', webfetch: 'deny', external_directory: 'deny' },
      // opencode's own shape: a command as one array, and `environment` rather than `env`.
      ...(mcpServers
        ? {
            mcp: Object.fromEntries(
              Object.entries(mcpServers).map(([name, srv]: [string, any]) => [
                name,
                { type: 'local', command: [srv.command, ...(srv.args ?? [])], environment: srv.env ?? {}, enabled: true },
              ]),
            ),
          }
        : {}),
    }) }),
    models: [DEFAULT],
    listModels: async (bin) => {
      const out = await run(bin, ['models'], 30_000);
      const ids = out.stdout.split('\n').map((s) => s.trim()).filter((s) => /^[\w.-]+\/[\w.:-]+$/.test(s));
      return [DEFAULT, ...ids.map((id) => m(id))];
    },
    loginHint: 'opencode auth login',
    install: 'curl -fsSL https://opencode.ai/install | bash',
  },
  'cli-qwen': {
    parser: 'text',
    build: (model, prompt) => ({ args: ['-p', prompt, ...(model ? ['-m', model] : [])] }),
    models: [DEFAULT, m('qwen3-coder-plus', 'Qwen3 Coder Plus')],
    loginHint: 'qwen   (then sign in with Qwen OAuth)',
    install: 'npm i -g @qwen-code/qwen-code',
  },
  'cli-grok': {
    parser: 'text',
    build: (model, prompt) => ({ args: ['-p', prompt, ...(model ? ['-m', model] : [])] }),
    models: [DEFAULT, m('grok-4', 'Grok 4'), m('grok-code-fast-1', 'Grok Code Fast')],
    loginHint: 'grok   (set GROK_API_KEY or sign in)',
    install: 'npm i -g @vibe-kit/grok-cli',
  },
  'custom-cli': {
    parser: 'text',
    build: (_model, prompt) => ({ args: [], stdin: prompt }),
    models: [DEFAULT],
    loginHint: '',
    install: '',
  },
};

export const isCliKind = (kind: string) => kind in DRIVERS;

// ---------------------------------------------------------------- process helpers

const EXTRA_DIRS = [
  path.join(os.homedir(), '.local/bin'), path.join(os.homedir(), '.claude/local'), path.join(os.homedir(), '.opencode/bin'),
  path.join(os.homedir(), '.bun/bin'), path.join(os.homedir(), '.npm-global/bin'), path.join(os.homedir(), '.cursor/bin'),
  path.join(os.homedir(), '.codex/bin'), '/opt/homebrew/bin', '/usr/local/bin', '/usr/bin',
];
export const SEARCH_PATH = [...(process.env.PATH || '').split(path.delimiter), ...EXTRA_DIRS].filter(Boolean);

/** Find an executable by name (or verify an explicit path). */
export function resolveBin(bin: string): string | null {
  if (!bin) return null;
  if (bin.includes('/')) return isExec(bin) ? bin : null;
  for (const dir of SEARCH_PATH) {
    const p = path.join(dir, bin);
    if (isExec(p)) return p;
  }
  return null;
}
function isExec(p: string) {
  try {
    fs.accessSync(p, fs.constants.X_OK);
    return fs.statSync(p).isFile();
  } catch {
    return false;
  }
}

export function childEnv(cwd: string = WORKDIR): NodeJS.ProcessEnv {
  // PWD too: some CLIs (OpenCode) take their working folder from it rather than from the process cwd.
  const env: NodeJS.ProcessEnv = { ...process.env, PWD: cwd, NO_COLOR: '1', FORCE_COLOR: '0', TERM: 'dumb', PATH: SEARCH_PATH.join(path.delimiter) };
  // Don't let a CLI think it is nested inside another agent session.
  for (const k of Object.keys(env)) if (k === 'CLAUDECODE' || k.startsWith('CLAUDE_CODE_')) delete env[k];
  // Nor give it a key to this server: an agent in a workflow must not start workflows without end.
  for (const [k, v] of Object.entries(env)) if (v && KEY_SHAPE.test(v.trim())) delete env[k];
  return env;
}

export const WORKDIR = path.join(DATA_DIR, 'cli-workspace');
const MCP_DIR = path.join(DATA_DIR, 'cli-mcp');
fs.mkdirSync(WORKDIR, { recursive: true });

function run(bin: string, args: string[], timeoutMs: number, extraEnv?: NodeJS.ProcessEnv): Promise<{ code: number | null; stdout: string; stderr: string }> {
  return new Promise((resolve) => {
    execFile(bin, args, { cwd: WORKDIR, env: { ...childEnv(), ...extraEnv }, timeout: timeoutMs, maxBuffer: 8 << 20 }, (err: any, stdout, stderr) => {
      resolve({ code: err ? (typeof err.code === 'number' ? err.code : 1) : 0, stdout: String(stdout), stderr: String(stderr || err?.message || '') });
    });
  });
}

const stripAnsi = (s: string) => s.replace(/\x1b\[[0-9;?]*[ -/]*[@-~]/g, '').replace(/\x1b\][^\x07]*\x07/g, '');

/** Terminal-capability notices CLIs print to stderr (we run them with TERM=dumb): not the reason they failed. */
const CLI_NOISE = /^(Warning: )?(Basic terminal detected|256-color support not detected|Visual rendering will be limited|For the best experience|Using a terminal with|Ripgrep is not available|Falling back to GrepTool)[^.]*\.?\s*/i;

/** The last few meaningful stderr lines of a failed CLI, without terminal notices. */
export function cliErrorText(stderr: string) {
  const sentences = stripAnsi(stderr).trim().split('\n').slice(-6).join(' ').split(/(?<=\.)\s+/);
  const kept = sentences.filter((x) => x.trim() && !CLI_NOISE.test(x.trim()));
  return (kept.length ? kept : sentences).join(' ').trim().slice(0, 400);
}

/** Split a command line ("llm -m gpt-4o") into argv, honoring simple quotes. */
function splitCommand(cmd: string): string[] {
  const out: string[] = [];
  const re = /"([^"]*)"|'([^']*)'|(\S+)/g;
  let mm: RegExpExecArray | null;
  while ((mm = re.exec(cmd))) out.push(mm[1] ?? mm[2] ?? mm[3]);
  return out;
}

// ---------------------------------------------------------------- status / login / models

export interface CliStatus {
  kind: string;
  bin: string;
  installed: boolean;
  path?: string;
  version?: string;
  auth: AuthState;
  install: string;
  loginHint: string;
  canLogin: boolean;
}

/** Environment of the login this provider uses. */
const loginEnv = (kind: string, profile?: string) => (kind === 'cli-claude' ? claudeProfileEnv(profile) : {});

export async function cliStatus(kind: string, binOverride?: string, claudeProfile?: string): Promise<CliStatus> {
  const d = DRIVERS[kind];
  const bin = binOverride || PRESETS.find((p) => p.kind === kind)?.baseUrl || '';
  const resolved = resolveBin(bin);
  const base = { kind, bin, install: d.install, loginHint: d.loginHint, canLogin: !!d.login };
  if (!resolved) return { ...base, installed: false, auth: { ok: false, detail: 'Not installed' } };
  const [ver, auth] = await Promise.all([
    run(resolved, ['--version'], 8_000),
    d.auth ? (async () => d.auth!(resolved, loginEnv(kind, claudeProfile)))().catch((e) => ({ ok: null, detail: String(e?.message || e) })) : Promise.resolve({ ok: null, detail: 'Uses the CLI’s own sign-in' } as AuthState),
  ]);
  const version = stripAnsi(ver.stdout || ver.stderr).trim().split('\n')[0]?.slice(0, 60);
  return { ...base, installed: true, path: resolved, version, auth };
}

export async function allCliStatus(claudeProfile?: string): Promise<CliStatus[]> {
  return Promise.all(PRESETS.filter((p) => p.protocol === 'cli' && p.kind !== 'custom-cli').map((p) => cliStatus(p.kind, undefined, claudeProfile)));
}

/** Start the CLI's browser sign-in flow (runs detached; the CLI opens the browser itself). */
export function cliLogin(kind: string): { started: boolean; hint: string } {
  const d = DRIVERS[kind];
  const bin = resolveBin(PRESETS.find((p) => p.kind === kind)?.baseUrl || '');
  if (!d?.login || !bin) return { started: false, hint: d?.loginHint || '' };
  const child = spawn(bin, d.login, { cwd: WORKDIR, env: childEnv(), stdio: 'ignore', detached: true });
  child.on('error', () => {});
  child.unref();
  // Don't leave a half-finished login hanging forever.
  setTimeout(() => {
    try {
      process.kill(-child.pid!, 'SIGTERM');
    } catch {}
  }, 10 * 60_000).unref();
  return { started: true, hint: d.loginHint };
}

export async function cliListModels(p: ProviderRecord): Promise<ModelInfo[]> {
  const d = DRIVERS[p.kind];
  if (!d) throw new Error(`Unknown CLI provider: ${p.kind}`);
  if (p.kind === 'custom-cli') {
    const argv = splitCommand(p.baseUrl);
    if (!argv.length || !resolveBin(argv[0])) throw new Error(`Command not found: ${argv[0] || '(empty)'}`);
    return d.models;
  }
  const bin = resolveBin(p.baseUrl);
  if (!bin) throw new Error(`\`${p.baseUrl}\` is not installed or not on PATH. Install it with: ${d.install}`);
  if (d.auth) {
    const a = await d.auth(bin, loginEnv(p.kind, p.options?.claudeProfile));
    if (a.ok === false) throw new Error(`${a.detail}. Sign in with: ${d.loginHint}`);
  }
  if (d.listModels) {
    try {
      const list = await d.listModels(bin);
      if (list.length) return list;
    } catch {}
  }
  return d.models;
}

// ---------------------------------------------------------------- prompt rendering + tool protocol

function toolProtocol(tools: ToolDef[]): string {
  const spec = tools.map((t) => ({ name: t.name, description: t.description, parameters: t.parameters }));
  return [
    '## Tools',
    'You can use the tools below. The host runs them and sends the results back to you.',
    `<tools>${JSON.stringify(spec)}</tools>`,
    'To call tools, reply with one or more blocks in exactly this form and nothing after them:',
    '<tool_call>{"name": "tool_name", "arguments": {"arg": "value"}}</tool_call>',
    'You will get the results in the next message. When you have what you need, reply with the final answer and no <tool_call> blocks.',
    'Never invent tool results, and do not use any other built-in tools you may have.',
    // The failure this names really happened: a model with native tools of its own called one of these
    // the native way, its CLI answered "unavailable tool", and the agent reported the environment as
    // having no network tools at all. Saying what that error means costs one line.
    'These tools are NOT built-in tools of your CLI. If you try to call one the way you call your own tools, you will be told it is unavailable — that means you used the wrong form, not that the tool is missing. Use a <tool_call> block and it will run. Never report a tool above as unavailable without having tried it in a <tool_call> block first.',
  ].join('\n');
}

function renderTranscript(messages: ChatMessage[]): string {
  if (messages.length === 1 && messages[0].role === 'user') return messages[0].content;
  const parts: string[] = [];
  for (const msg of messages) {
    if (msg.role === 'user') parts.push(`[user]\n${msg.content}`);
    else if (msg.role === 'assistant') {
      const calls = (msg.toolCalls || []).map((c) => `<tool_call>${JSON.stringify({ name: c.name, arguments: c.args })}</tool_call>`).join('\n');
      parts.push(`[assistant]\n${[msg.content, calls].filter(Boolean).join('\n')}`);
    } else parts.push(`[tool result: ${msg.toolName || 'tool'}]\n${msg.content}`);
  }
  parts.push('Continue as the assistant. Reply with your next message only.');
  return parts.join('\n\n');
}

function parseToolCalls(text: string): { text: string; calls: ToolCall[] } {
  const calls: ToolCall[] = [];
  const found: { at: number; name: string; args: Record<string, unknown> }[] = [];
  let mm: RegExpExecArray | null;
  // Our protocol: <tool_call>{"name": …, "arguments": {…}}</tool_call>
  const re = /<tool_call>\s*([\s\S]*?)\s*<\/tool_call>/g;
  while ((mm = re.exec(text))) {
    const body = mm[1].replace(/^```(?:json)?\s*|\s*```$/g, '');
    try {
      const j = JSON.parse(body);
      if (j && typeof j.name === 'string') found.push({ at: mm.index, name: j.name, args: j.arguments ?? j.args ?? j.input ?? {} });
    } catch {}
  }
  // Models trained on XML tool use sometimes answer in that format instead:
  // <invoke name="read_file"><parameter name="path">a.js</parameter></invoke> (optionally inside <function_calls>, possibly namespaced).
  const inv = /<(?:[\w-]+:)?invoke\s+name="([^"]+)"\s*>([\s\S]*?)<\/(?:[\w-]+:)?invoke>/g;
  while ((mm = inv.exec(text))) {
    const args: Record<string, unknown> = {};
    const par = /<(?:[\w-]+:)?parameter\s+name="([^"]+)"\s*>([\s\S]*?)<\/(?:[\w-]+:)?parameter>/g;
    let pm: RegExpExecArray | null;
    while ((pm = par.exec(mm[2]))) {
      const raw = pm[2].trim();
      try {
        args[pm[1]] = /^[\[{"\d-]|^(true|false|null)$/.test(raw) ? JSON.parse(raw) : raw;
      } catch {
        args[pm[1]] = raw;
      }
    }
    const wrap = text.lastIndexOf('<', mm.index - 1);
    const at = wrap >= 0 && /^<(?:[\w-]+:)?function_calls>\s*$/.test(text.slice(wrap, mm.index)) ? wrap : mm.index;
    found.push({ at, name: mm[1], args });
  }
  found.sort((a, b) => a.at - b.at);
  for (const f of found) calls.push({ id: `call_${calls.length}_${Date.now().toString(36)}`, name: f.name, args: f.args });
  return { text: found.length ? text.slice(0, found[0].at).trim() : text, calls };
}

const CALL_MARKERS = ['<tool_call', '<function_calls', '<invoke'];

/** Text that is safe to show while streaming: everything before a (possibly partial) tool call. */
function visible(full: string): string {
  const hits = CALL_MARKERS.map((m) => full.search(new RegExp(m.replace('<', '<(?:[\\w-]+:)?')))).filter((i) => i >= 0);
  if (hits.length) return full.slice(0, Math.min(...hits));
  // A marker still arriving: "<inv", "<fn:invo", "<tool_c"…
  const tail = full.match(/<(?:[\w-]+:)?([\w]*)$/);
  if (tail && CALL_MARKERS.some((m) => m.slice(1).startsWith(tail[1]))) return full.slice(0, tail.index);
  return full;
}

// ---------------------------------------------------------------- streaming

// Silence before the CLI prints anything usually means it is stuck on a sign-in prompt.
const IDLE_TIMEOUT = 180_000;
// Once it has started streaming, a reasoning model can think quietly for a long time on a big task.
const ACTIVE_IDLE_TIMEOUT = 900_000;

// Per-CLI queues for drivers that can't run in parallel.
const slots = new Map<string, { active: number; waiting: (() => void)[] }>();
async function withSlot<T>(kind: string, max: number | undefined, fn: () => Promise<T>): Promise<T> {
  if (!max) return fn();
  const s = slots.get(kind) || { active: 0, waiting: [] };
  slots.set(kind, s);
  while (s.active >= max) await new Promise<void>((r) => s.waiting.push(r));
  s.active++;
  try {
    return await fn();
  } finally {
    s.active--;
    s.waiting.shift()?.();
  }
}

export async function cliStream(p: ProviderRecord, o: StreamOptions): Promise<StreamResult> {
  return withSlot(p.kind, DRIVERS[p.kind]?.maxParallel, () => cliStreamGuarded(p, o));
}

async function cliStreamGuarded(p: ProviderRecord, o: StreamOptions): Promise<StreamResult> {
  try {
    return await cliStreamOnce(p, o);
  } catch (e: any) {
    // A CLI that tried one of its own locked-down tools may stop the whole turn; try once more, warned.
    if (o.signal?.aborted || !/rejected permission|permission denied|not allowed/i.test(String(e?.message))) throw e;
    return cliStreamOnce(p, {
      ...o,
      system: `${o.system || ''}\n\nIMPORTANT: your previous attempt stopped because it used a tool that is blocked here (${String(e.message).slice(0, 120)}). Do not run shell commands, edit files or read anything outside the current folder.`,
    });
  }
}

async function cliStreamOnce(p: ProviderRecord, o: StreamOptions): Promise<StreamResult> {
  const d = DRIVERS[p.kind];
  if (!d) throw new Error(`Unknown CLI provider: ${p.kind}`);
  let argv0: string;
  let extra: string[] = [];
  if (p.kind === 'custom-cli') {
    const argv = splitCommand(p.baseUrl);
    argv0 = resolveBin(argv[0] || '') || '';
    extra = argv.slice(1);
  } else argv0 = resolveBin(p.baseUrl) || '';
  if (!argv0) throw new Error(`\`${p.baseUrl}\` is not installed or not on PATH${d.install ? `. Install: ${d.install}` : ''}`);

  const native = !!o.nativeFiles && !!d.nativeFiles;
  const full = !!o.fullAccess && FULL_ACCESS_KINDS.has(p.kind);
  const userSettings = p.kind === 'cli-claude' && !!p.options?.userSettings;
  const mcp = d.nativeMcp && o.mcp ? o.mcp : undefined;
  const note = [
    full ? FULL_ACCESS_NOTE : typeof d.note === 'function' ? d.note(native, false) : d.note || '',
    mcp
      ? d.mcpToolName
        ? `MCP tools from the configured servers are available to you directly: call them yourself when they help. NeuroSploit tools named in your instructions (run_media_pipeline, generate_image, web_fetch, ...) are the ${d.mcpToolName('neurosploit', '*')} tools.`
        : 'NeuroSploit tools named in your instructions (run_media_pipeline, generate_image, web_fetch, ...) are real tools of the MCP server "neurosploit" that you have in this session: call them yourself, they are already approved. Never say they are unavailable without calling them first.'
      : '',
    userSettings && !full ? 'Your installed Claude Code skills are available through the Skill tool. You cannot run shell commands here: when a skill says to run a script with Bash, use the run_media_pipeline tool instead if it is offered.' : '',
    userSettings && full ? 'Your installed Claude Code skills are available through the Skill tool, and you can run the scripts they mention yourself.' : '',
  ].filter(Boolean).join('\n');
  const system = [o.system, note, o.tools?.length ? toolProtocol(o.tools) : ''].filter(Boolean).join('\n\n');
  const transcript = renderTranscript(o.messages);
  const prompt = d.nativeSystem || !system ? transcript : `<instructions>\n${system}\n</instructions>\n\n${transcript}`;
  const model = o.model && o.model !== 'default' ? o.model : undefined;
  let mcpFile: string | undefined;
  if (mcp) {
    // Holds tokens: private file, removed when the call ends.
    fs.mkdirSync(MCP_DIR, { recursive: true, mode: 0o700 });
    mcpFile = path.join(MCP_DIR, `${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 10)}.json`);
    fs.writeFileSync(mcpFile, JSON.stringify(mcp.config), { mode: 0o600 });
  }
  const built = d.build(model, prompt, system, { native, full, effort: o.effort, mcpConfig: mcpFile, mcpServers: mcp?.config?.mcpServers, allowedTools: mcp?.allowedTools, userSettings });
  try {
    return await spawnAndParse(p, o, d, argv0, extra, built, system, prompt);
  } finally {
    if (mcpFile) fs.rmSync(mcpFile, { force: true });
  }
}

async function spawnAndParse(p: ProviderRecord, o: StreamOptions, d: Driver, argv0: string, extra: string[], built: Built, system: string, prompt: string): Promise<StreamResult> {
  const login = loginEnv(p.kind, p.options?.claudeProfile);
  const native = !!o.nativeFiles && !!d.nativeFiles;
  const unlocked = !!o.fullAccess && FULL_ACCESS_KINDS.has(p.kind);

  const cwd = o.cwd && fs.existsSync(o.cwd) ? o.cwd : WORKDIR;
  const child = spawn(argv0, [...extra, ...built.args], { cwd, env: { ...childEnv(cwd), ...login, ...(typeof d.env === 'function' ? d.env(native, unlocked, o.mcp?.config?.mcpServers) : d.env), ...(built.env || {}) }, stdio: ['pipe', 'pipe', 'pipe'] });
  let full = '';
  let shown = 0;
  let usage: Usage | null = null;
  let error = '';
  let stderr = '';
  const push = (t: string) => {
    if (!t) return;
    full += t;
    const v = visible(full);
    if (v.length > shown) {
      o.onDelta?.(v.slice(shown));
      shown = v.length;
    }
  };

  const onAbort = () => child.kill('SIGTERM');
  o.signal?.addEventListener('abort', onAbort, { once: true });
  let idle: NodeJS.Timeout;
  let started = false;
  const bump = (active = false) => {
    started ||= active;
    clearTimeout(idle);
    const limit = started ? ACTIVE_IDLE_TIMEOUT : IDLE_TIMEOUT;
    idle = setTimeout(() => {
      if (o.busy?.()) return bump(); // waiting on a bridged tool call (a render can run for hours)
      error ||= started
        ? `${path.basename(argv0)} went quiet for ${limit / 60_000} minutes and was stopped`
        : `${path.basename(argv0)} produced no output for ${limit / 1000}s (is it signed in? try: ${d.loginHint})`;
      child.kill('SIGTERM');
    }, limit);
  };
  bump();

  const handle = (line: string) => {
    if (process.env.NEUROSPLOIT_CLI_DEBUG) console.error(`[cli:${p.kind}]`, line.slice(0, 600));
    if (d.parser === 'text') return push(stripAnsi(line) + '\n');
    let j: any;
    try {
      j = JSON.parse(line);
    } catch {
      return;
    }
    switch (d.parser) {
      case 'claude':
        if (j.type === 'stream_event' && j.event?.type === 'content_block_delta' && j.event.delta?.type === 'text_delta') push(j.event.delta.text);
        else if (j.type === 'result' || (j.duration_api_ms !== undefined && j.usage)) {
          const u = j.usage || {};
          usage = { input: (u.input_tokens || 0) + (u.cache_creation_input_tokens || 0) + (u.cache_read_input_tokens || 0), output: u.output_tokens || 0, cached: u.cache_read_input_tokens || 0 };
          if (j.is_error) error = String(j.result || j.error || 'Claude Code returned an error');
          if (!full && typeof j.result === 'string') push(j.result);
        }
        break;
      case 'gemini':
        if (j.type === 'message' && j.role === 'assistant' && typeof j.content === 'string') push(j.content);
        else if (j.type === 'result') {
          const s = j.stats || {};
          usage = { input: s.input_tokens ?? s.prompt_tokens ?? s.input ?? 0, output: s.output_tokens ?? s.candidates_tokens ?? s.output ?? 0 };
          if (j.status && j.status !== 'success') error = String(j.error?.message || j.status);
        } else if (j.type === 'error') error = String(j.message || j.error?.message || 'Gemini CLI error');
        break;
      case 'codex':
        if (j.type === 'item.completed' && j.item?.type === 'agent_message') push((full ? '\n\n' : '') + (j.item.text || ''));
        else if (j.type === 'turn.completed' && j.usage) usage = { input: j.usage.input_tokens || 0, output: j.usage.output_tokens || 0, cached: j.usage.cached_input_tokens || 0 };
        else if (j.type === 'turn.failed' || j.type === 'error') error = String(j.error?.message || j.message || 'Codex error');
        break;
      case 'cursor':
        if (j.type === 'assistant') for (const c of j.message?.content || []) if (c.type === 'text') push(c.text);
        if (j.type === 'result') {
          if (j.usage) usage = { input: j.usage.input_tokens || j.usage.inputTokens || 0, output: j.usage.output_tokens || j.usage.outputTokens || 0 };
          if (j.is_error) error = String(j.result || 'Cursor Agent error');
          if (!full && typeof j.result === 'string') push(j.result);
        }
        break;
      case 'opencode':
        if (j.type === 'text' && j.part?.text) push((full ? '\n' : '') + j.part.text);
        else if (j.type === 'step_finish' && j.part?.tokens) {
          const t = j.part.tokens;
          usage = { input: (usage?.input || 0) + (t.input || 0) + (t.cache?.read || 0), output: (usage?.output || 0) + (t.output || 0) + (t.reasoning || 0), cached: (usage?.cached || 0) + (t.cache?.read || 0) };
        } else if (j.type === 'error') error = String(j.error?.data?.message || j.error?.message || 'OpenCode error');
        break;
    }
  };

  let buf = '';
  child.stdout.setEncoding('utf8');
  child.stdout.on('data', (chunk: string) => {
    bump(true);
    buf += chunk;
    let i: number;
    while ((i = buf.indexOf('\n')) >= 0) {
      const line = buf.slice(0, i);
      buf = buf.slice(i + 1);
      if (line.trim() || d.parser === 'text') handle(line);
    }
  });
  child.stderr.setEncoding('utf8');
  child.stderr.on('data', (c: string) => {
    bump();
    stderr = (stderr + c).slice(-4000);
  });

  if (built.stdin !== undefined) child.stdin.end(built.stdin);
  else child.stdin.end();

  const code: number | null = await new Promise((resolve, reject) => {
    child.on('error', reject);
    child.on('close', resolve);
  }).finally(() => {
    clearTimeout(idle);
    o.signal?.removeEventListener('abort', onAbort);
  }) as number | null;
  if (buf.trim()) handle(buf);

  if (o.signal?.aborted) throw new Error('Cancelled');
  if (error) throw new Error(error);
  if (code !== 0 && !full.trim()) throw new Error(cliErrorText(stderr) || `${path.basename(argv0)} exited with code ${code}`);

  const text = d.parser === 'text' ? full.trim() : full;
  const parsed = o.tools?.length ? parseToolCalls(text) : { text, calls: [] };
  const est = (s: string) => Math.max(1, Math.ceil(s.length / 4));
  return {
    text: parsed.text,
    toolCalls: parsed.calls,
    usage: usage || { input: est(system + prompt), output: est(text) },
    stopReason: parsed.calls.length ? 'tool_use' : 'end_turn',
  };
}

/** For unit tests. */
export const __test = { parseToolCalls, visible, buildArgs: (kind: string, x: BuildExtras) => DRIVERS[kind].build(undefined, 'p', 's', x).args };

/** Whether this provider can work on files natively in a working folder (patch runs). */
export const cliSupportsNativeFiles = (kind: string) => !!DRIVERS[kind]?.nativeFiles;
/** Whether this CLI runs MCP servers itself (NeuroSploit passes it a config instead of bridging the tools). */
export const cliSupportsNativeMcp = (kind: string) => !!DRIVERS[kind]?.nativeMcp;
/** The name a CLI's model sees for an MCP tool, when it differs from the plain tool name. */
export const cliMcpToolName = (kind: string, server: string, tool: string) => DRIVERS[kind]?.mcpToolName?.(server, tool) ?? tool;
