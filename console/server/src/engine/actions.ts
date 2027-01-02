/**
 * Actions with an effect outside NeuroSploit: what kind each tool call is, what the person's rules say about it
 * (allow, ask, block), and the record of everything that was done.
 */
import { all, get, id as newId, now, parse, run as sqlRun } from '../db.ts';
import { looksDestructive } from '../chat-command.ts';
import { userSettings } from '../providers/registry.ts';
import type { Graph } from '../types.ts';

/**
 * read = no effect; change = creates or updates something; the others are harder or impossible to take back.
 *
 * `intrusive` is the one that reaches a target of an engagement. It is last because it is unlike the others:
 * the rest are about what a call does to something the person owns, and this one is about touching something
 * they were authorized to touch. Its rule can be tightened to `block` but never usefully loosened to `allow`
 * — see offensive/gate.ts, which refuses an out-of-scope target before any rule here is consulted.
 */
export type ActionKind = 'read' | 'change' | 'send' | 'pay' | 'delete' | 'intrusive';
export type ActionRule = 'allow' | 'ask' | 'block';
export type ActionPolicy = Record<Exclude<ActionKind, 'read'>, ActionRule>;

export const DEFAULT_POLICY: ActionPolicy = { change: 'allow', send: 'ask', pay: 'ask', delete: 'ask', intrusive: 'ask' };

export function actionPolicy(userId: string): ActionPolicy {
  const p = (userSettings(userId) as any).actionPolicy || {};
  const out = { ...DEFAULT_POLICY };
  for (const k of Object.keys(out) as (keyof ActionPolicy)[]) if (['allow', 'ask', 'block'].includes(p[k])) out[k] = p[k];
  return out;
}

const words = (s: string) => new Set(s.replace(/([a-z0-9])([A-Z])/g, '$1 $2').toLowerCase().split(/[^a-z0-9]+/).filter(Boolean));
const any = (w: Set<string>, list: string) => list.split(' ').some((x) => w.has(x));

const PAY = 'pay payment payments purchase buy checkout charge refund payout transfer invoice subscribe order orders trade withdraw';
const DELETE = 'delete remove destroy drop purge erase wipe trash truncate terminate revoke uninstall archive unpublish';
const SEND = 'send reply forward post publish comment invite email mail message sms tweet share notify broadcast merge deploy release submit approve';
const READ = 'get list search read fetch find query lookup describe view show count check status download export browse inspect resolve preview estimate validate';

export interface ActionTool {
  def: { name: string };
  server?: { readOnly?: boolean; name: string; tool: string };
}

/**
 * What a call does outside. Reading is only assumed when the server says so or the name plainly does; a name that
 * says "delete" is a deletion even if the server claims it only reads.
 */
export function classifyAction(name: string, args: Record<string, unknown>, impl?: ActionTool, host = false): ActionKind {
  if (name === 'run_command') return host && looksDestructive(String(args.command || '')) ? 'delete' : host ? 'change' : 'read';
  if (name === 'http_request') {
    const m = String(args.method || 'GET').toUpperCase();
    if (['GET', 'HEAD', 'OPTIONS'].includes(m)) return 'read';
    if (m === 'DELETE') return 'delete';
    // Trying out an app on this machine sends nothing to anyone.
    return /^(https?:\/\/)?(localhost|127\.\d+\.\d+\.\d+|\[::1\]|[\w-]+\.localhost)(:|\/|$)/i.test(String(args.url || '').trim()) ? 'change' : 'send';
  }
  if (!impl?.server) return 'read'; // NeuroSploit's own tools write only inside the project or the media folders
  const w = words(impl.server.tool);
  const first = [...w][0] || '';
  // "list_orders", "get_invoice", "search_messages": the verb decides, not what it is about.
  if (READ.split(' ').includes(first)) return any(w, 'delete remove destroy purge erase wipe') ? 'delete' : 'read';
  if (any(w, DELETE)) return 'delete';
  if (any(w, PAY)) return 'pay';
  if (any(w, SEND)) return 'send';
  return impl.server.readOnly ? 'read' : 'change';
}

/** What the extension says a browser action would touch. */
export interface BrowserTarget { title?: string; url?: string; name?: string; role?: string; secret?: string; submits?: boolean; formButton?: string; missing?: boolean; /** Why it could not be found. */ why?: string; /** Another site's frame: what is inside is not known. */ opaque?: boolean }

// What buttons say, in the languages most sites use, without accents.
const BUTTON: [Exclude<ActionKind, 'read' | 'change'>, RegExp][] = [
  ['pay', /\b(buy|pay|purchase|place (your |the )?order|order now|checkout|complete (the )?order|subscribe|donate|transfer|withdraw|bid|comprar|pagar|finalizar (a )?(compra|pedido)|fechar pedido|confirmar (a )?(compra|pagamento|pedido|transferencia|pix)|assinar|doar|transferir|sacar|realizar pago|suscribir(se|me)?|enviar pix)\b/],
  ['delete', /\b(delete|remove|erase|discard|destroy|deactivate|close account|cancel (my |the )?(subscription|order|plan|account)|move to trash|excluir|apagar|remover|deletar|descartar|desativar|encerrar conta|cancelar (assinatura|pedido|plano|conta)|mover para (a )?lixeira|eliminar|borrar|quitar)\b/],
  ['send', /\b(send|publish|post|tweet|reply|comment|share|submit|invite|merge|deploy|release|book|apply( now)?|sign and send|enviar|publicar|postar|responder|comentar|compartilhar|convidar|reservar|agendar|candidatar(-se)?|compartir|invitar|solicitar)\b/],
];
const plain = (s: string) => s.normalize('NFD').replace(/[\u0300-\u036f]/g, '').toLowerCase();

/** Keys that press the focused button or send the form. */
const activates = (args: Record<string, unknown>) => !args.key || ['Enter', ' ', 'Space'].includes(String(args.key));

const ORDER: ActionKind[] = ['read', 'change', 'send', 'pay', 'delete'];
const strictest = (kinds: ActionKind[]) => kinds.reduce((a, b) => (ORDER.indexOf(b) > ORDER.indexOf(a) ? b : a));

/** What an action in the browser does, from what the button or field says. */
export function classifyBrowser(args: Record<string, unknown>, t: BrowserTarget): ActionKind {
  const cmd = String(args.command);
  // Saying yes to a question of the page: what the question says decides, and it is never just reading.
  if (typeof args.accept_dialog === 'string' && args.accept_dialog) {
    const asks = plain(args.accept_dialog);
    return BUTTON.find(([, re]) => re.test(asks))?.[0] || strictest(['change', classifyBrowser({ ...args, accept_dialog: undefined }, t)]);
  }
  // The file leaves this machine: many pages send it as soon as it is chosen.
  if (cmd === 'attach_file') return 'send';
  if (cmd === 'execute_js') return /\.(click|submit|requestSubmit|send|dispatchEvent)\s*\(|\bfetch\s*\(|XMLHttpRequest|sendBeacon/.test(String(args.code || '')) ? 'send' : 'read';
  // Inside another site's frame (payment and sign-in forms are often there) nothing can be read: ask.
  if (t.opaque && (['click', 'drag', 'type', 'form_input'].includes(cmd) || (cmd === 'press' && activates(args)))) return 'send';
  // A password or card number leaves the person's hands: always the stricter rules.
  if (cmd === 'type' || cmd === 'form_input') return t.secret === 'card' ? 'pay' : t.secret === 'password' ? 'send' : 'read';
  if (!['click', 'drag', 'press'].includes(cmd)) return 'read';
  if (cmd === 'press' && !activates(args)) return 'read';
  const button = cmd === 'press' && t.role === 'button';
  // Space presses only the button that has the focus.
  if (cmd === 'press' && args.key && args.key !== 'Enter' && !button) return 'read';
  // A link only opens something; what it says ("Delete account…") is about the next page. Enter in a form presses its button.
  const says = plain(cmd === 'press' && !button ? t.formButton || '' : t.name || '').slice(0, 120);
  if (cmd === 'click' && t.role === 'link') return 'read';
  // Long text is a card or a row that happens to be clickable, not a button.
  if (says.length < 60) for (const [kind, re] of BUTTON) if (re.test(says)) return kind;
  return t.submits && !/\b(search|find|filter|next|continue|log ?in|sign ?in|go|buscar|pesquisar|filtrar|proximo|continuar|entrar|acessar|siguiente|iniciar sesion)\b/.test(says) ? 'change' : 'read';
}

export function browserQuestion(step: string, kind: Exclude<ActionKind, 'read'>, args: Record<string, unknown>, t: BrowserTarget): string {
  const what = args.command === 'attach_file' ? `Give this page the file "${String(args.file || '').slice(0, 200)}"${t.name ? ` ("${t.name}")` : ''}`
    : typeof args.accept_dialog === 'string' && args.accept_dialog ? `Answer yes to: "${args.accept_dialog.slice(0, 600)}"${t.name ? `\nafter pressing "${t.name}"` : ''}`
    : args.command === 'execute_js' ? `Run this code in the page:\n${String(args.code).slice(0, 1500)}`
    : args.command === 'press' ? `Press ${args.key === ' ' ? 'Space' : args.key || 'Enter'}${t.role === 'button' && t.name ? ` on "${t.name}"` : t.formButton ? `, which uses "${t.formButton}"` : ''}`
    : args.command === 'click' ? (t.opaque ? `Click inside an embedded frame${t.name ? ` ("${t.name}")` : ''}, whose content NeuroSploit cannot read` : `Click "${t.name || args.target || args.selector || `the point ${args.x}, ${args.y}`}"`)
    : t.opaque ? 'Type inside an embedded frame, whose content NeuroSploit cannot read'
    : `Fill in the ${t.secret === 'card' ? 'card details' : 'password'} field "${t.name || ''}"`;
  return `"${step}" wants to ${args.command === 'type' || args.command === 'form_input' ? 'enter private data' : VERB[kind]} in your browser\n${what}\non ${t.title || 'a page'}\n${t.url || ''}`;
}

const SECRET = /token|secret|password|passwd|api[-_]?key|authorization|cookie|credential/i;
/** Arguments as shown to the person and kept in the record: no secrets, long texts shortened. */
export function redact(v: unknown, max = 600, depth = 0): unknown {
  if (typeof v === 'string') return v.length > max ? `${v.slice(0, max)}… (${v.length} characters)` : v;
  if (Array.isArray(v)) return v.slice(0, 30).map((x) => redact(x, max, depth + 1));
  if (v && typeof v === 'object') return depth > 5 ? '…' : Object.fromEntries(Object.entries(v).slice(0, 60).map(([k, x]) => [k, SECRET.test(k) && x ? '••••' : redact(x, max, depth + 1)]));
  return v;
}

const VERB: Record<Exclude<ActionKind, 'read'>, string> = {
  change: 'change something', send: 'send or publish something', pay: 'spend or move money', delete: 'delete something',
  // The question names the target, because that is the only thing the person is really being asked about.
  intrusive: 'reach a target of this engagement',
};

/** The question the person answers before the action runs: exactly what will be done. */
export function actionQuestion(step: string, kind: Exclude<ActionKind, 'read'>, name: string, args: Record<string, unknown>, impl?: ActionTool): string {
  const lines = Object.entries(redact(args, 900) as Record<string, unknown>).map(([k, v]) => `${k}: ${typeof v === 'string' ? v : JSON.stringify(v)}`);
  return `"${step}" wants to ${VERB[kind]}${impl?.server ? ` in ${impl.server.name}` : ''}\n${impl?.server?.tool || name}\n${lines.join('\n')}`.slice(0, 3500);
}

export const ALWAYS = 'Always allow this action in this workflow';

/** Tools the person allowed for good in a workflow. */
export const allowedActions = (g?: Graph | null): string[] => {
  const t = g?.nodes.find((n) => n.type === 'trigger');
  return Array.isArray(t?.data?.allowActions) ? t!.data.allowActions.map(String) : [];
};

/**
 * Whether a standing yes may cover this call at all — an "allow" rule in Settings → Actions, or
 * "always allow" given once in this workflow.
 *
 * Every action a standing yes covers is repeated work of the same shape: the person said yes once
 * because the tenth time asks the same question as the first. Raising a tunnel is the one thing
 * that is not. The profile can be a different network each time, and it changes what this whole
 * machine reaches rather than what is done to a target, so there is no question to answer in
 * advance. It asks every time, whatever the rules say.
 *
 * This lives here, as something that can be called and tested, because the rule used to be written
 * in a comment in the gate and quietly contradicted twenty lines below it.
 */
export const mayStand = (toolName: string) => toolName !== 'vpn_connect';

export function allowAlways(graph: Graph, runId: string, workflowId: string | null | undefined, userId: string, key: string) {
  const add = (g: Graph) => {
    const t = g.nodes.find((n) => n.type === 'trigger');
    if (t) t.data.allowActions = [...new Set([...allowedActions(g), key])];
  };
  add(graph);
  sqlRun('UPDATE runs SET graph_json=? WHERE id=?', JSON.stringify(graph), runId);
  const row = workflowId ? get('SELECT graph_json FROM workflows WHERE id=? AND user_id=?', workflowId, userId) : undefined;
  const g = parse<Graph | null>(row?.graph_json, null);
  if (!g) return;
  add(g);
  sqlRun('UPDATE workflows SET graph_json=? WHERE id=?', JSON.stringify(g), workflowId!);
}

export interface ActionRecord {
  id: string;
  runId: string;
  sessionId: string | null;
  workflow: string;
  step: string;
  tool: string;
  server: string | null;
  kind: ActionKind;
  args: unknown;
  /** allowed = by the rules, approved = by the person, auto = auto mode, declined / blocked = it did not run. */
  decision: 'allowed' | 'approved' | 'auto' | 'declined' | 'blocked';
  /** running until it ends; unknown = interrupted, check before repeating. */
  outcome: 'running' | 'done' | 'failed' | 'unknown' | 'not_run';
  detail: string;
  createdAt: number;
}

export function recordAction(o: { userId: string; runId: string; step: string; tool: string; server?: string; kind: ActionKind; args: unknown; decision: ActionRecord['decision']; outcome: ActionRecord['outcome']; detail?: string }): string {
  const id = newId('act_');
  sqlRun('INSERT INTO actions (id,user_id,run_id,step,tool,server,kind,args_json,decision,outcome,detail,created_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)',
    id, o.userId, o.runId, o.step, o.tool, o.server ?? null, o.kind, JSON.stringify(redact(o.args)), o.decision, o.outcome, (o.detail || '').slice(0, 1000), now());
  return id;
}
export const finishAction = (id: string, outcome: ActionRecord['outcome'], detail: string) => sqlRun('UPDATE actions SET outcome=?, detail=? WHERE id=?', outcome, detail.slice(0, 1000), id);

export function listActions(userId: string, o: { runId?: string; kind?: string; before?: number; limit?: number } = {}): ActionRecord[] {
  const where = ['a.user_id=?'];
  const params: any[] = [userId];
  if (o.runId) where.push('a.run_id=?'), params.push(o.runId);
  if (o.kind) where.push('a.kind=?'), params.push(o.kind);
  if (o.before) where.push('a.created_at<?'), params.push(o.before);
  return all(`SELECT a.*, r.session_id, r.workflow_name FROM actions a LEFT JOIN runs r ON r.id=a.run_id WHERE ${where.join(' AND ')} ORDER BY a.created_at DESC, a.rowid DESC LIMIT ?`, ...params, Math.min(o.limit || 100, 200)).map((r) => ({
    id: r.id, runId: r.run_id, sessionId: r.session_id || null, workflow: r.workflow_name || '', step: r.step, tool: r.tool, server: r.server, kind: r.kind, args: parse(r.args_json, {}), decision: r.decision, outcome: r.outcome, detail: r.detail, createdAt: r.created_at,
  }));
}

/** After a restart: actions that were running have an unknown outcome. */
export const closeInterruptedActions = () => sqlRun("UPDATE actions SET outcome='unknown', detail='Interrupted: check whether it happened before repeating it' WHERE outcome='running'");
