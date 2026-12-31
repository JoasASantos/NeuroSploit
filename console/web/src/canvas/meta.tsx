import { Bot, CalendarClock, Bell, FileText, GitBranch, Globe, Hand, Lock, Network, Radar, Send, Shield, ShieldCheck, Webhook, Wrench, Zap, MonitorPlay, Search, Clapperboard, Blocks, Braces } from 'lucide-react';
import type { NodeType } from '@/lib/types';
import { uid } from '@/lib/format';

export const NODE_META: Record<NodeType, { label: string; icon: any; color: string; hint: string }> = {
  trigger: { label: 'Trigger', icon: Zap, color: '#f5a524', hint: 'Start a run manually, on a schedule or via webhook' },
  agent: { label: 'Agent', icon: Bot, color: '#b79cff', hint: 'An LLM agent with its own prompt, model, tools and workers' },
  tool: { label: 'Tool', icon: Wrench, color: '#5ec8e0', hint: 'Run a deterministic tool (HTTP, DNS, TLS, scans…)' },
  condition: { label: 'Condition', icon: GitBranch, color: '#f472b6', hint: 'Branch on an LLM judgement, keyword or regex' },
  approval: { label: 'Approval', icon: Hand, color: '#f5a524', hint: 'Pause until a human approves' },
  output: { label: 'Output', icon: Send, color: '#5ee08f', hint: 'Deliver the result: preview, report, notification, webhook' },
};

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
  }
}

export const newWorker = () => ({ id: uid('w_'), name: 'Worker', instruction: '' });
