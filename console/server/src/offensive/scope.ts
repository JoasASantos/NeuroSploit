/**
 * The boundary of an engagement: what may be touched, what may never be, and whether one boundary fits inside another.
 *
 * Two rules decide everything here, and they are the same two the Rust engine enforces on the wire
 * (see docs/v5-offensive-edition.md and the Playbook authorization model):
 *
 *   1. An exclusion always wins. A target that any out-of-scope rule matches is refused, even when an
 *      in-scope rule matches it too. There is no ordering to get wrong and no rule that can override one.
 *   2. A boundary can only narrow. `fits` is how a proposal is checked against the operator's grant: every
 *      rule of the proposal must already be contained by a rule of the grant. Nothing a model, a chat or a
 *      pasted document says can widen what the operator authorized.
 *
 * Nothing in this file reads the database or the network, so the compiler that checks a plan and the gate
 * that checks a single call both use it, and both refuse the same way.
 */

/** A rule as the operator wrote it. */
export type Pattern = string;

export interface Scope {
  inScope: Pattern[];
  outOfScope: Pattern[];
}

export type Decision = { allowed: true } | { allowed: false; why: string };

const lower = (s: string) => s.trim().toLowerCase();

/** The host a rule or a target names, without scheme, port, path or a trailing dot. */
export function hostOf(target: string): string {
  let t = lower(target);
  if (!t) return '';
  if (t.includes('://')) {
    try {
      t = new URL(t).hostname;
    } catch {
      t = t.slice(t.indexOf('://') + 3);
    }
  }
  t = t.split('/')[0].split('?')[0].split('#')[0];
  // A bracketed IPv6 literal keeps its colons; anything else loses its port.
  if (t.startsWith('[')) t = t.slice(1, t.indexOf(']') === -1 ? undefined : t.indexOf(']'));
  else if ((t.match(/:/g) || []).length === 1) t = t.split(':')[0];
  return t.replace(/\.$/, '');
}

const V4 = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/;
/** An IPv4 address as a number, or null when it is not one. */
function v4(host: string): number | null {
  const m = host.match(V4);
  if (!m) return null;
  const parts = m.slice(1, 5).map(Number);
  if (parts.some((n) => n > 255)) return null;
  return ((parts[0] << 24) >>> 0) + (parts[1] << 16) + (parts[2] << 8) + parts[3];
}

/** `10.0.0.0/8` as a range, or null. A /0 is accepted and means every address: the caller decides if that is sane. */
function cidr(rule: string): { base: number; bits: number } | null {
  const [addr, len] = rule.split('/');
  if (len === undefined) return null;
  const base = v4(addr);
  const bits = Number(len);
  if (base === null || !Number.isInteger(bits) || bits < 0 || bits > 32) return null;
  const mask = bits === 0 ? 0 : (0xffffffff << (32 - bits)) >>> 0;
  return { base: (base & mask) >>> 0, bits };
}

const inCidr = (ip: number, c: { base: number; bits: number }) => {
  const mask = c.bits === 0 ? 0 : (0xffffffff << (32 - c.bits)) >>> 0;
  return ((ip & mask) >>> 0) === c.base;
};

/**
 * Does `rule` cover `target`?
 *
 * `example.com` covers the host itself and nothing below it. `*.example.com` covers every subdomain and the
 * domain itself, because an operator who authorizes the subdomains and not the apex is a surprise nobody wants.
 * `10.0.0.0/8` covers the addresses in it. A rule is never a regular expression: an operator writing a scope
 * must not have to escape a dot.
 */
export function covers(rule: Pattern, target: string): boolean {
  const r = lower(rule).replace(/\.$/, '');
  if (!r) return false;
  const host = hostOf(target);
  if (!host) return false;
  if (r === '*') return true;

  const c = cidr(r);
  if (c) {
    const ip = v4(host);
    return ip !== null && inCidr(ip, c);
  }
  if (r.startsWith('*.')) {
    const base = r.slice(2);
    return host === base || host.endsWith(`.${base}`);
  }
  return host === hostOf(r);
}

/**
 * Is every target `inner` could reach also reachable by `outer`?
 *
 * This is containment between rules, not between hosts, and it is deliberately conservative: when it cannot
 * prove containment it answers false, so an unusual pair of rules is refused rather than waved through.
 */
export function contains(outer: Pattern, inner: Pattern): boolean {
  const o = lower(outer).replace(/\.$/, '');
  const i = lower(inner).replace(/\.$/, '');
  if (!o || !i) return false;
  if (o === '*') return true;
  if (i === '*') return false;

  const oc = cidr(o);
  const ic = cidr(i);
  if (oc && ic) return ic.bits >= oc.bits && inCidr(ic.base, oc);
  if (oc) {
    const ip = v4(hostOf(i));
    return ip !== null && inCidr(ip, oc);
  }
  // A host rule never contains a whole network.
  if (ic) return false;

  if (o.startsWith('*.')) {
    const base = o.slice(2);
    const host = i.startsWith('*.') ? i.slice(2) : hostOf(i);
    return host === base || host.endsWith(`.${base}`);
  }
  // A single host contains only itself, never a wildcard.
  return !i.startsWith('*.') && hostOf(o) === hostOf(i);
}

/** Why this scope may not be used as it stands, or null. An empty boundary is never a boundary. */
export function scopeProblem(s: Scope): string | null {
  if (!s.inScope.length) return 'This engagement names nothing that is in scope, so there is nothing it may touch.';
  const wide = s.inScope.find((p) => lower(p) === '*' || cidr(p)?.bits === 0);
  if (wide) return `"${wide}" is every address there is. Name the hosts or networks this engagement covers.`;
  return null;
}

/**
 * May this engagement touch `target`?
 *
 * The order is fixed: an exclusion refuses before an allowance is even looked for.
 */
export function check(s: Scope, target: string): Decision {
  const host = hostOf(target);
  if (!host) return { allowed: false, why: `"${target}" names no host, so it cannot be checked against the scope.` };

  const excluded = s.outOfScope.find((p) => covers(p, host));
  if (excluded) return { allowed: false, why: `${host} is out of scope for this engagement ("${excluded}"). Out of scope wins, and nobody can approve past it.` };

  const allowed = s.inScope.find((p) => covers(p, host));
  if (!allowed) return { allowed: false, why: `${host} is not in this engagement's scope. In scope: ${s.inScope.join(', ')}.` };

  return { allowed: true };
}

/**
 * Does `proposal` stay inside `grant`?
 *
 * Every rule the proposal allows must already be contained by a rule of the grant, and the grant's exclusions
 * are inherited whether the proposal repeats them or not. A proposal that names a boundary the grant does not
 * cover is refused with the rule that failed, so the operator can see exactly what was asked for.
 */
export function fits(grant: Scope, proposal: Scope): Decision {
  const problem = scopeProblem(proposal);
  if (problem) return { allowed: false, why: problem };

  for (const rule of proposal.inScope) {
    if (!grant.inScope.some((g) => contains(g, rule))) {
      return { allowed: false, why: `"${rule}" is outside what you authorized (${grant.inScope.join(', ')}). An engagement can narrow the boundary and never widen one.` };
    }
    const hit = grant.outOfScope.find((x) => contains(x, rule) || covers(x, rule));
    if (hit) return { allowed: false, why: `"${rule}" is excluded by your own scope ("${hit}").` };
  }
  return { allowed: true };
}

/** The boundary actually enforced: the proposal's allowances, with every exclusion from both sides. */
export const narrow = (grant: Scope, proposal: Scope): Scope => ({
  inScope: [...proposal.inScope],
  outOfScope: [...new Set([...grant.outOfScope, ...proposal.outOfScope])],
});
