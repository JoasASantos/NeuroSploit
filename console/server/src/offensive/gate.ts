/**
 * The gate every call passes before it can reach a target.
 *
 * Two things happen here that do not happen anywhere else in the console:
 *
 *   1. A call that reaches a target is named `intrusive`, which is its own action kind with its own rule.
 *      It is never auto-approved and never inherited from "always allow" on another engagement.
 *   2. Its target is checked against the engagement's boundary **in the server**, before the person is even
 *      asked. Out of scope is a refusal, not a question: an operator cannot approve their way past the
 *      boundary they themselves declared, and a model that is told no cannot ask a second time.
 *
 * That ordering is the whole point. If scope were a question, a long run would eventually be answered yes by
 * someone tired, and the boundary would be advisory. Here the only way to touch something is to have
 * authorized it before the run started.
 */
import { mayTouch } from './engagement.ts';
import { hostOf } from './scope.ts';
import type { Decision } from './scope.ts';

/** Tools whose whole purpose is to reach a target. Anything the offensive layer registers belongs here. */
export const INTRUSIVE_TOOLS = new Set([
  /*
   * Raising a VPN tunnel.
   *
   * It is the odd one in this list: it reaches no target. It is here because the gate is what makes
   * a person look before something happens, and a tunnel is the single thing an agent can do that
   * changes the machine rather than a target — what every run and every person on this host can
   * reach, for as long as it is up. If anything is worth stopping to ask about, it is that.
   */
  'vpn_connect',
  // A command line on this machine, aimed at a target. It checks the boundary itself before running,
  // and it is named here too so that the gate asks, and the ledger records, like any other reach.
  'run_tool',
  'neurosploit_run',
  'neurosploit_tool',
  'neurosploit_recon',
  'neurosploit_validate',
  'neurosploit_retest',
  'c2_task',
  'c2_sync',
]);

/** Where a call would go, as far as the console can tell from its arguments. '' when it names no host. */
export function targetOf(name: string, args: Record<string, unknown>): string {
  for (const k of ['url', 'target', 'host', 'hostname', 'domain', 'ip', 'address', 'endpoint', 'base_url', 'baseUrl']) {
    const v = args[k];
    if (typeof v === 'string' && v.trim()) return hostOf(v);
  }
  // A command line: take the first thing in it that looks like a host or a URL.
  const cmd = [args.command, args.args, args.argv].find((v) => typeof v === 'string') as string | undefined;
  if (cmd) {
    const m = cmd.match(/\bhttps?:\/\/[^\s'"]+|\b(?:\d{1,3}\.){3}\d{1,3}\b|\b[a-z0-9-]+(?:\.[a-z0-9-]+)+\b/i);
    if (m) return hostOf(m[0]);
  }
  return '';
}

const LOOPBACK = /^(localhost|127\.\d{1,3}\.\d{1,3}\.\d{1,3}|::1|\[::1\]|[\w-]+\.localhost)$/i;
/** This machine, which is not a target: trying out an app here reaches nobody. */
export const isLocal = (host: string) => !host || LOOPBACK.test(host);

export interface Call {
  name: string;
  args: Record<string, unknown>;
  /** An MCP server behind the call, when there is one. */
  server?: { slug?: string; name: string; tool: string; readOnly?: boolean };
}

/**
 * Would this call reach a target?
 *
 * A tool of the offensive layer always would. Anything else counts when it names a host that is not this
 * machine — which deliberately includes a plain `http_request` to the target, because a request shaped by an
 * agent is as much a probe as a scanner is.
 */
export function isIntrusive(call: Call): boolean {
  if (INTRUSIVE_TOOLS.has(call.name)) return true;
  if (call.server?.slug && /^(c2|sliver|havoc|mythic|nukerat|kali|nmap)/i.test(call.server.slug)) return true;
  if (call.name === 'http_request' || call.name === 'web_fetch' || call.name === 'browser_control') return !isLocal(targetOf(call.name, call.args));
  if (call.name === 'run_command') return !isLocal(targetOf(call.name, call.args));
  return false;
}

export type Guarded =
  | { intrusive: false }
  | { intrusive: true; target: string; decision: Decision };

/**
 * What the executor needs to know about one call: whether it is intrusive, where it goes, and whether the
 * engagement lets it.
 *
 * With no engagement, an intrusive call is refused outright. That is the default this product needs: a run
 * that nobody authorized touches nothing, and the message says what is missing rather than what failed.
 */
export function guard(engagementId: string | undefined, call: Call, opts: { requireEngagement?: boolean } = {}): Guarded {
  if (!isIntrusive(call)) return { intrusive: false };
  const target = targetOf(call.name, call.args);

  /*
   * Joining a network is not touching a host.
   *
   * vpn_connect is intrusive — it is asked about and it is recorded — but scope cannot decide it:
   * scope lists the hosts that may be reached, and a tunnel reaches none of them. Put through the
   * check below it would be refused for "not saying what it would touch", which is true and is not
   * a reason: the whole point is that it touches nothing and makes other things reachable.
   *
   * What stops it going wrong is elsewhere and is stronger: the setting is off by default, the
   * person is asked every time and sees the gateway and the routes, and every call made *through*
   * the tunnel afterwards is scope-checked exactly as it was before.
   */
  if (call.name === 'vpn_connect') return { intrusive: true, target: '', decision: { allowed: true } };

  if (!engagementId) {
    // With the requirement turned off (Settings → Engagements) a run may reach a target without one. The
    // call stays intrusive, so it is still asked about and still recorded; what is gone is the proof that
    // somebody authorized it. That is the operator's decision to make, and it is theirs alone.
    if (opts.requireEngagement === false) return { intrusive: true, target, decision: { allowed: true } };
    return {
      intrusive: true,
      target,
      decision: { allowed: false, why: `${call.name} reaches ${target || 'a target'}, and this run belongs to no engagement. Open one, record who authorized the work, and run it from there — or turn the requirement off in Settings → Engagements.` },
    };
  }
  if (!target)
    return {
      intrusive: true,
      target,
      decision: { allowed: false, why: `${call.name} does not say what it would touch, so it cannot be checked against the engagement's scope. Name the target.` },
    };
  return { intrusive: true, target, decision: mayTouch(engagementId, target) };
}

/** What the model is told when the boundary refuses. It must not read as something to work around. */
export const refusal = (why: string) =>
  `Out of scope: ${why} This is the engagement's boundary, not a preference, and nobody in this run can approve past it. Do not try another host, another tool or another spelling of the same target. Continue within scope, or answer BLOCKED: and say what is left undone.`;

/**
 * The engagement a run belongs to, taken from its trigger step.
 *
 * It lives in the graph rather than in the run's options so that a resumed run, a retried run and a run
 * started from a schedule all carry the same boundary as the one that was authorized — the graph is what is
 * persisted and replayed, and a boundary that could be lost on resume would be no boundary at all.
 */
export function engagementOf(graph: { nodes: { type: string; data?: Record<string, any> }[] }): string | undefined {
  const t = graph.nodes.find((n) => n.type === 'trigger');
  const id = t?.data?.engagementId;
  return typeof id === 'string' && id ? id : undefined;
}
