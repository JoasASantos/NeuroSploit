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

export interface ModelRef {
  providerId?: string; // '' / undefined => user default
  model?: string;
}

export interface Worker extends ModelRef {
  id: string;
  name: string;
  instruction: string;
  tools?: string[];
}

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

export interface Usage {
  input: number;
  output: number;
  /** Part of `input` read from the prompt cache. */
  cached?: number;
}

export interface ToolCall {
  id: string;
  name: string;
  args: Record<string, any>;
}

/** Provider-neutral chat message. `raw` holds the provider-native assistant content to replay verbatim. */
export interface ChatMessage {
  role: 'user' | 'assistant' | 'tool';
  content: string;
  toolCalls?: ToolCall[];
  toolCallId?: string;
  toolName?: string;
  /** The run's own id of this tool call: a shortened result is read again by it. */
  trace?: string;
  /** Pictures a tool returned (a screenshot), for models that can see. Not saved. */
  images?: ToolImage[];
  raw?: unknown;
}

export interface ToolImage {
  mime: string;
  /** base64 */
  data: string;
}

export interface ToolDef {
  name: string;
  description: string;
  parameters: Record<string, any>; // JSON schema (object)
}

export interface ModelInfo {
  id: string;
  name: string;
  contextWindow?: number;
  maxOutput?: number;
  /** Learned from use or a test: 'ok' = answered, 'unavailable' = this account/plan can't use it. */
  status?: 'ok' | 'unavailable';
  /** Why it is unavailable (the provider's message). */
  note?: string;
  checkedAt?: number;
}

export interface ProviderRecord {
  id: string;
  userId: string;
  name: string;
  kind: string;
  baseUrl: string;
  apiKey: string;
  headers: Record<string, string>;
  models: ModelInfo[];
  /** Provider-specific switches (e.g. Claude Code: load ~/.claude user settings and skills). */
  options?: ProviderOptions;
  /** More API keys for the same provider, besides apiKey. */
  keys?: { id: string; label: string; key: string }[];
}

export interface ProviderOptions {
  /** cli-claude: pass --setting-sources user so skills in ~/.claude/skills (and user settings) load. */
  userSettings?: boolean;
  /** cli-claude: which login to use, a folder name in ~/.claude-profiles. Empty: the default login. */
  claudeProfile?: string;
}
