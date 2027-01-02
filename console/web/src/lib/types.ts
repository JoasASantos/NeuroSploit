export type { RunState, RunEvent, NodeRunState, WorkerState, ToolTrace, NodeStatus, RunStatus, TokenUsage } from '@shared/reducer.ts';

/**
 * The steps a workflow is made of.
 *
 * The last five are the offensive ones. `engagement` is a step of its own kind: it binds the run to an
 * authorization and shows the boundary before anything active happens. `recon`, `exploit-chain` and
 * `retest` are agent steps that arrive with their playbooks and tools already on them, and `report` is an
 * output — see offensive/nodes.ts for what each becomes.
 */
export type NodeType = 'trigger' | 'agent' | 'tool' | 'condition' | 'approval' | 'output'
  | 'engagement' | 'recon' | 'exploit-chain' | 'retest' | 'report';

export interface GraphNode {
  id: string;
  type: NodeType;
  position: { x: number; y: number };
  data: Record<string, any>;
}
export interface GraphEdge {
  id: string;
  source: string;
  target: string;
  sourceHandle?: string | null;
  targetHandle?: string | null;
}
export interface Graph {
  nodes: GraphNode[];
  edges: GraphEdge[];
}

export type Role = 'viewer' | 'member' | 'admin' | 'owner';

export interface User {
  id: string;
  email: string;
  name: string;
  settings: { defaultModel?: ModelRef; plannerModel?: ModelRef; allowPrivateNetwork?: boolean };
  createdAt: number;
  /** The organization they are working in; null in their personal space. */
  org?: { id: string; name: string; role: Role } | null;
}

export interface ModelRef {
  providerId?: string;
  model?: string;
}

export interface ModelInfo {
  id: string;
  name: string;
  contextWindow?: number;
  maxOutput?: number;
  /** 'ok' = verified to answer for this account; 'unavailable' = the account/plan can't use it. */
  status?: 'ok' | 'unavailable';
  note?: string;
  checkedAt?: number;
}

export interface Provider {
  id: string;
  name: string;
  kind: string;
  baseUrl: string;
  hasKey: boolean;
  keyPreview: string;
  models: ModelInfo[];
  color: string;
  logo?: string;
  protocol?: string;
  builtin: boolean;
  options?: { userSettings?: boolean; claudeProfile?: string };
  /** API keys calls are spread over (previews only). */
  keys?: { id: string; label: string; preview: string; restUntil?: number; why?: string }[];
  pooling?: boolean;
}

/** A Claude Code login on the server's machine; name '' is the default one. */
export interface ClaudeProfile {
  name: string;
  auth: CliStatus['auth'];
}

export interface CliStatus {
  kind: string;
  bin: string;
  installed: boolean;
  path?: string;
  version?: string;
  auth: { ok: boolean | null; detail: string; account?: string };
  install: string;
  loginHint: string;
  canLogin: boolean;
}

export interface Preset {
  kind: string;
  label: string;
  protocol: string;
  baseUrl: string;
  keyRequired: boolean;
  docs?: string;
  color: string;
  group: 'api' | 'subscription' | 'local' | 'custom';
  logo?: string;
  blurb?: string;
  hidden?: boolean;
}

export interface ToolInfo {
  name: string;
  label: string;
  category: 'web' | 'security' | 'data' | 'host' | 'mcp';
  description: string;
  parameters: { properties?: Record<string, { type: string; description?: string }>; required?: string[] };
  /** MCP tools: the server they come from. */
  server?: { id: string; slug: string; name: string };
}

export type McpTransport = 'stdio' | 'http' | 'sse';
export type McpAuth = 'none' | 'bearer' | 'oauth';
export interface McpConfig {
  command?: string;
  args?: string[];
  env?: Record<string, string>;
  cwd?: string;
  url?: string;
  headers?: Record<string, string>;
  token?: string;
  timeoutSec?: number;
}
export interface McpServer {
  id: string;
  name: string;
  slug: string;
  preset: string | null;
  transport: McpTransport;
  auth: McpAuth;
  enabled: boolean;
  config: McpConfig;
  tools: { name: string; description: string; toolName: string }[];
  disabledTools: string[];
  status: 'unknown' | 'ok' | 'error' | 'needs_auth';
  error: string | null;
  checkedAt: number | null;
  connectedWithOAuth: boolean;
  /** Uploaded image (data: URL) or https image URL. */
  logo?: string | null;
}
export interface McpPreset {
  key: string;
  label: string;
  transport: McpTransport;
  auth: McpAuth;
  blurb: string;
  docs?: string;
  config: McpConfig;
  needs?: { key: string; label: string; secret?: boolean; target: 'env' | 'token' | 'arg' }[];
  color: string;
  /** Bundled icon name. */
  logo?: string;
  /** A lucide glyph, for a preset that is a capability rather than a product. */
  icon?: string;
  custom?: boolean;
  /** Which section of the ready-made list it belongs to. */
  group?: 'c2' | 'tools' | 'research';
}

/** A section of the ready-made list, as the server orders them. */
export interface PresetGroup {
  key: 'c2' | 'tools' | 'research';
  label: string;
  blurb: string;
}

export interface Artifact {
  id: string;
  runId: string | null;
  name: string;
  mime: string;
  kind: 'video' | 'audio' | 'image' | 'text' | 'doc';
  size: number;
  source: string;
  createdAt: number;
  exists: boolean;
  url: string;
  location: string;
  /** HTML only: preview URL that also serves the files beside it (CSS, images). */
  siteUrl?: string;
}

export interface WorkflowSummary {
  kind?: 'workflow' | 'patch';
  id: string;
  name: string;
  description: string;
  graph?: Graph;
  stats: { nodes: number; agents: number };
  preview: { type: NodeType; x: number; y: number }[];
  trigger: { mode: string; schedule?: any; nextRun?: number | null } | null;
  webhookToken: string;
  lastRun: { id: string; status: string; startedAt: number; tokensIn: number; tokensOut: number } | null;
  createdAt: number;
  updatedAt: number;
}

export interface RunSummary {
  id: string;
  workflowId: string | null;
  sessionId: string | null;
  workflowName: string;
  trigger: string;
  status: string;
  input: string;
  tokensIn: number;
  tokensOut: number;
  error?: string;
  /** Paused on a usage limit: when it starts again by itself. */
  retryAt?: number;
  startedAt: number;
  finishedAt?: number;
  /** Who started it, in an organization. */
  startedBy?: string | null;
}

export interface SessionSummary {
  id: string;
  title: string;
  workflowId: string | null;
  tokensIn: number;
  tokensOut: number;
  createdAt: number;
  updatedAt: number;
  runs: number;
  projectId?: string | null;
  /** How far this chat's agents may reach: confined to the project, or the whole machine (/permissions). */
  access?: 'project' | 'full';
  /** /mode auto: approval steps approve themselves. */
  mode?: 'auto' | 'manual';
  /** What the chat is doing now, or how its last run ended. */
  status?: 'planning' | 'running' | 'waiting' | 'completed' | 'failed' | 'paused' | 'stopped' | null;
}

export interface Project {
  id: string;
  name: string;
  color: string;
  instructions: string;
  /** Linked folder on this machine: its files are the project's, and run changes are written back there. */
  folder?: string | null;
  createdAt: number;
  updatedAt: number;
}

export interface ChatMessage {
  id: string;
  role: 'user' | 'assistant';
  content: string;
  meta: {
    workflowId?: string;
    /** Follow-up that changed the session's existing project instead of rebuilding it. */
    patch?: { baseRunId: string; files: number };
    /** A follow-up changed the workflow: what changed, the version to Undo to, and what happens to the work. */
    changes?: { added: { id: string; label: string }[]; removed: { id: string; label: string }[]; changed: { id: string; label: string; fields: string[] }[]; rewired: { id: string; label: string }[] };
    versionId?: string;
    followUp?: { applied?: string[]; later?: boolean; kept?: number; redo?: number; runId?: string };
    undo?: boolean;
    /** The planned workflow was armed on a schedule instead of run now. */
    schedule?: { describe: string; nextRun: number | null; watching?: boolean };
    /** Posted by the scheduler when a scheduled run starts. */
    scheduled?: boolean;
    /** Other chats referenced with @. */
    refs?: { id: string; title: string }[];
    workflow?: { name: string; description: string; input: string; graph: Graph } | null;
    runId?: string;
    usage?: { input: number; output: number };
    model?: string;
    provider?: string;
    error?: boolean;
    attachments?: (Upload & { kind: string })[];
    pendingAttachments?: number;
    skills?: { name: string; title: string; color: string }[];
    /** A "!cmd" typed by the person. */
    shell?: boolean;
    /** Who sent it, in an organization. */
    author?: { id: string; name: string };
    /** A shell command: proposed by the planner (suggested) or run, with its output. */
    command?: { suggested?: string; confirm?: boolean; command?: string; cwd?: string; code?: number | null; output?: string; ms?: number; truncated?: boolean; stopped?: boolean };
    interrupted?: boolean;
    /** The rule this message taught. */
    learned?: string;
    /** Rules a troubled run suggests. */
    lessons?: string[];
  };
  createdAt: number;
}

export interface Template {
  key: string;
  name: string;
  description: string;
  icon: string;
  input: string;
  graph: Graph;
}

export interface Skill {
  id: string;
  name: string;
  title: string;
  description: string;
  instructions: string;
  tools: string[];
  color: string;
  uses: number;
  createdAt: number;
  updatedAt: number;
  /** Folder of the skill on the NeuroSploit machine (scripts/, templates…). */
  dir?: string | null;
  scripts?: string[];
  overrides?: string;
  replacements?: { from: string; to: string }[];
  category?: string;
}

export interface Upload {
  id: string;
  name: string;
  mime: string;
  size: number;
  kind: 'text' | 'document' | 'spreadsheet' | 'presentation' | 'archive' | 'image' | 'media' | 'binary';
  note?: string | null;
  chars: number;
  createdAt: number;
}
