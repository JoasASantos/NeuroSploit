import { Bot, CalendarClock, Bell, Crosshair, FileText, GitBranch, Globe, Hand, Lock, Network, Radar, RotateCcw, ScrollText, Send, Shield, ShieldCheck, Swords, Webhook, Wrench, Zap, MonitorPlay, Search, Clapperboard, Blocks, Braces } from 'lucide-react';
import type { NodeType } from '@/lib/types';
import { uid } from '@/lib/format';

export const NODE_META: Record<NodeType, { label: string; icon: any; color: string; hint: string }> = {
  trigger: { label: 'Trigger', icon: Zap, color: '#f5a524', hint: 'Start a run manually, on a schedule or via webhook' },
  agent: { label: 'Agent', icon: Bot, color: '#b79cff', hint: 'An LLM agent with its own prompt, model, tools and workers' },
  tool: { label: 'Tool', icon: Wrench, color: '#5ec8e0', hint: 'Run a deterministic tool (HTTP, DNS, TLS, scans…)' },
  condition: { label: 'Condition', icon: GitBranch, color: '#f472b6', hint: 'Branch on an LLM judgement, keyword or regex' },
  approval: { label: 'Approval', icon: Hand, color: '#f5a524', hint: 'Pause until a human approves' },
  output: { label: 'Output', icon: Send, color: '#5ee08f', hint: 'Deliver the result: preview, report, notification, webhook' },
  // The offensive steps. One colour between them, because what they have in common — they belong to an
  // authorized engagement — matters more on a canvas than what separates them.
  engagement: { label: 'Engagement', icon: ScrollText, color: '#ff8f5e', hint: 'Show the scope and who authorized it, and wait for a yes. Nothing active runs before it' },
  recon: { label: 'Recon', icon: Radar, color: '#ff8f5e', hint: 'Map the attack surface inside the engagement, and emit the recon JSON later steps read' },
  'exploit-chain': { label: 'Exploit chain', icon: Swords, color: '#ff8f5e', hint: 'Work the candidates in order, proving each one independently before it counts as a finding' },
  retest: { label: 'Retest', icon: RotateCcw, color: '#ff8f5e', hint: 'Re-run the recorded steps of each finding and say whether it still reproduces' },
  report: { label: 'Report', icon: FileText, color: '#ff8f5e', hint: 'The write-up, from the evidence only' },
};

/** The steps that reach a target: the canvas marks them, and they may only follow an engagement. */
export const ACTIVE_NODE_TYPES: NodeType[] = ['recon', 'exploit-chain', 'retest'];
export const isActiveNode = (t: NodeType) => ACTIVE_NODE_TYPES.includes(t);
export const isOffensiveNode = (t: NodeType) => t === 'engagement' || t === 'report' || isActiveNode(t);

export const TOOL_ICONS: Record<string, any> = {
  web_fetch: Globe,
  http_request: Network,
  dns_lookup: Search,
  port_scan: Radar,
  tls_inspect: Lock,
  security_headers: ShieldCheck,
  subdomain_enum: Shield,
  run_media_pipeline: Clapperboard,
  run_script: Braces,
};

/** Icon for any tool name (MCP tools share one). */
export const toolIcon = (name: string) => TOOL_ICONS[name] || (name.startsWith('mcp__') ? Blocks : Wrench);

/** Short label for a tool name in chips: MCP tools as "server · tool", a whole server as "server · all tools". */
export function toolChipLabel(name: string): string {
  const m = name.match(/^mcp__([a-z0-9_]+)__(.+)$/);
  if (!m) return name;
  return m[2] === '*' ? `${m[1]} · all tools` : `${m[1]} · ${m[2]}`;
}

export const TRIGGER_ICONS: Record<string, any> = { manual: Zap, schedule: CalendarClock, webhook: Webhook };
export const OUTPUT_ICONS: Record<string, any> = { notification: Bell, report: FileText, preview: MonitorPlay, webhook: Webhook };

export function defaultData(type: NodeType, extra: Record<string, any> = {}): Record<string, any> {
  switch (type) {
    case 'trigger':
      return { label: 'Trigger', mode: 'manual', input: '', schedule: { every: 'weekly', day: 'Mon', time: '09:00' }, ...extra };
    case 'agent':
      return { label: 'Agent', agentName: 'New agent', instruction: '', outputFormat: 'markdown', tools: [], workers: [], ...extra };
    case 'tool':
      return { label: 'Tool', tool: 'http_request', params: { url: '{{input}}' }, ...extra };
    case 'condition':
      return { label: 'Condition', mode: 'llm', value: 'Does the output fully answer the task?', ...extra };
    case 'approval':
      return { label: 'Approval', question: 'Is this ready to share?', ...extra };
    case 'output':
      return { label: 'Output', kind: 'notification', title: 'Result is ready', ...extra };
    // The server puts the playbooks, tools and instruction on these when the step runs (offensive/nodes.ts);
    // what a fresh node holds here is only what the operator edits.
    case 'engagement':
      return { label: 'Engagement', engagementId: '', question: '', ...extra };
    case 'recon':
      return { label: 'Recon', agentName: 'Recon', instruction: '', agents: ['recon'], tools: [], effort: 'medium', ...extra };
    case 'exploit-chain':
      return { label: 'Exploit chain', agentName: 'Exploit chain', instruction: '', agents: ['exploit-validator', 'false-positive-filter'], tools: [], effort: 'high', ...extra };
    case 'retest':
      return { label: 'Retest', agentName: 'Retest', instruction: '', agents: ['exploit-validator'], tools: [], effort: 'medium', ...extra };
    case 'report':
      return { label: 'Report', kind: 'report', title: 'Engagement report', ...extra };
  }
}

export const newWorker = () => ({ id: uid('w_'), name: 'Worker', instruction: '' });
