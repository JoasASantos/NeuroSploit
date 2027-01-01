/** Hides secrets in text that is kept for a trace or leaves this machine. */
import { all, parse } from '../db.ts';
import { decrypt } from '../security.ts';

const HIDDEN = '••••';
const PATTERNS: [RegExp, string][] = [
  [/-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z ]*PRIVATE KEY-----|$)/g, HIDDEN],
  [/\beyJ[\w-]{8,}\.[\w-]{8,}\.[\w-]*/g, HIDDEN], // JWT
  [/\b(?:sk|pk|rk)[-_][\w-]{16,}/g, HIDDEN],
  [/\b(?:gh[pousr]_\w{20,}|github_pat_\w{20,}|glpat-[\w-]{16,}|xox[abeprs]-[\w-]{10,}|AIza[\w-]{30,}|hf_\w{20,}|npm_\w{30,})/g, HIDDEN],
  [/\b(?:AKIA|ASIA)[A-Z0-9]{16}\b/g, HIDDEN],
  [/\b(Bearer|Basic|ApiKey)\s+[\w.~+/=-]{12,}/gi, `$1 ${HIDDEN}`],
  [/([a-z][a-z0-9+.-]*:\/\/)[^\s/@:]*:[^\s/@]+@/gi, `$1${HIDDEN}@`], // user:password@host
  [/((?:api[-_ ]?key|access[-_ ]?key|secret|password|passwd|pwd|token|credential)s?["']?\s*[:=]\s*["']?)(?!••••)[^\s"',;&}]{6,}/gi, `$1${HIDDEN}`],
];

/** What this person stored as secret: provider keys, and what MCP servers and git use to sign in. */
function known(userId: string): string[] {
  const out: unknown[] = [];
  const open = (enc: unknown) => {
    try {
      return typeof enc === 'string' && enc ? decrypt(enc) : '';
    } catch {
      return '';
    }
  };
  for (const r of all('SELECT api_key_enc, keys_json, headers_json FROM providers WHERE user_id=?', userId))
    out.push(open(r.api_key_enc), ...open(r.api_key_enc).split(':'), ...parse<{ enc: string }[]>(r.keys_json, []).map((k) => open(k.enc)), ...Object.values(parse<Record<string, string>>(r.headers_json, {})));
  for (const r of all('SELECT config_enc, oauth_enc FROM mcp_servers WHERE user_id=?', userId)) {
    const c = parse<any>(open(r.config_enc), {});
    out.push(c.token, ...Object.values(c.env || {}), ...Object.values(c.headers || {}));
    const o = parse<any>(open(r.oauth_enc), {});
    out.push(o.tokens?.access_token, o.tokens?.refresh_token, o.client?.client_secret);
  }
  for (const r of all('SELECT git_json FROM projects WHERE user_id=?', userId)) out.push(open(parse<any>(r.git_json, {}).tokenEnc));
  // Short values ("true", "8080") are settings, and hiding them would garble the text.
  return [...new Set(out.filter((s): s is string => typeof s === 'string' && s.length >= 12))].sort((a, b) => b.length - a.length);
}

export function masker(userId: string): (s: string) => string {
  const secrets = known(userId);
  return (s) => {
    for (const k of secrets) if (s.includes(k)) s = s.split(k).join(HIDDEN);
    for (const [re, to] of PATTERNS) s = s.replace(re, to);
    return s;
  };
}
