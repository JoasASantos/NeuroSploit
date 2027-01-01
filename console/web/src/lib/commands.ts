/** Chat slash commands handled by NeuroSploit itself (skills are the other things `/` offers). */
export interface ChatCommand {
  name: string;
  title: string;
  description: string;
  usage?: string;
  color: string;
  /** Choices offered after the command name (typing "/mode " shows them). */
  args?: { value: string; label: string; description: string }[];
  /**
   * Whether choosing an argument writes it into the box instead of sending at once.
   * `/mode auto` is the whole message; `/skill bola` is the start of one.
   */
  insert?: boolean;
  /** Its choices are not a fixed list: the composer supplies them. */
  dynamic?: boolean;
}

export const CHAT_COMMANDS: ChatCommand[] = [
  { name: 'help', title: 'Commands', description: 'List the chat commands', color: '#a3a3a3' },
  {
    name: 'skill',
    title: 'Playbook or class',
    description: 'Put a reviewed playbook on this work, or a whole class and let the planner pick inside it',
    usage: '/skill <name>  ·  /skill <group>  ·  /skill bola, sqli',
    color: '#45b4ff',
    insert: true,
    dynamic: true,
    args: [],
  },
  { name: 'permissions', title: 'Permissions', description: 'Keep agents in the project, or give them the whole machine', usage: '/permissions [project|full]', color: '#f87171', args: [
    { value: 'project', label: 'project', description: 'Agents stay in the project: sandboxed CLIs, commands in Docker' },
    { value: 'full', label: 'full', description: 'Whole machine: shell with no sandbox, any folder, network (asks to confirm)' },
  ] },
  { name: 'mode', title: 'Mode', description: 'auto: approval steps approve themselves, no need to be at the screen · manual: ask me', usage: '/mode [auto|manual]', color: '#fbbf24', args: [
    { value: 'auto', label: 'auto', description: 'Approval steps approve themselves; sending, paying and deleting still ask' },
    { value: 'manual', label: 'manual', description: 'Approval steps wait for you to decide' },
  ] },
  { name: 'deep', title: 'Deep work', description: 'Keep digging in rounds until nothing new turns up, with every finding checked (takes longer, costs more; how many rounds and how stubbornly is in Settings → Run limits)', usage: '/deep <what to do>', color: '#22d3ee' },
  { name: 'stop', title: 'Stop run', description: 'Stop the run in this chat (finished steps are kept)', color: '#fbbf24' },
  { name: 'resume', title: 'Resume run', description: 'Continue the last stopped or failed run from where it was', color: '#34d399' },
  { name: 'new', title: 'New chat', description: 'Start a fresh chat and workflow', color: '#7c8cff' },
  { name: 'btw', title: 'Quick status', description: 'Check how things are — runs, server health, extension', usage: '/btw [question]', color: '#7cc7ff', args: [
    { value: '', label: '(just status)', description: 'Runs, server health and the browser extension' },
    { value: 'what is running right now?', label: 'what is running right now?', description: 'Ask anything about the current state' },
  ] },
];

/** `/name rest` → the command and its argument text, for NeuroSploit's own commands only. */
export function parseCommand(text: string): { name: string; arg: string } | null {
  const m = text.trim().match(/^\/([a-z]+)\b\s*([\s\S]*)$/i);
  if (!m) return null;
  const name = m[1].toLowerCase();
  return CHAT_COMMANDS.some((c) => c.name === name) ? { name, arg: m[2].trim() } : null;
}

/** "full", "machine", "máquina", "total", "on" → full; "project", "projeto", "off" → project. */
export function accessArg(arg: string): 'full' | 'project' | null {
  const a = arg.toLowerCase().normalize('NFD').replace(/[\u0300-\u036f]/g, '');
  if (/^(full|machine|maquina|maquina inteira|total|all|on|host)$/.test(a)) return 'full';
  if (/^(project|projeto|sandbox|off|default|padrao)$/.test(a)) return 'project';
  return null;
}
