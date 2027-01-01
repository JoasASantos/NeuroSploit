/** Reads an OpenAPI 3 or Swagger 2 description into the few facts an MCP server needs. */
import YAML from 'yaml';

export interface ApiParam {
  name: string;
  /** The tool's argument: the name, made safe and unique. */
  arg: string;
  in: 'path' | 'query' | 'header';
  required: boolean;
  description?: string;
  schema: Record<string, any>;
  explode?: boolean;
  separator?: string;
  deep?: boolean;
}
export interface ApiOperation {
  name: string;
  method: string;
  path: string;
  description: string;
  params: ApiParam[];
  body?: { type: string; required: boolean; schema: Record<string, any>; /** Form fields sent as "a[b]=c". */ deep?: string[] };
  /** Ways of signing in; each is a list of schemes used together. Empty = none needed. */
  auth: string[][];
  /** Read from documentation or code by a model: where it says so, and whether that was found in the text. */
  evidence?: string;
  unsure?: string;
}
export interface ApiAuth { id: string; type: 'apiKey' | 'bearer' | 'basic'; in?: 'header' | 'query' | 'cookie'; name?: string; env: string[]; note?: string }
export interface ApiModel {
  title: string;
  version: string;
  baseUrl: string;
  auth: ApiAuth[];
  operations: ApiOperation[];
}
export interface ReadResult { api: ApiModel; warnings: string[] }

const METHODS = ['get', 'post', 'put', 'patch', 'delete', 'head'];
const MAX_SCHEMA = 24_000;
const isObj = (v: unknown): v is Record<string, any> => !!v && typeof v === 'object' && !Array.isArray(v);

/** JSON or YAML; null when it is not an API description at all. */
export function parseSpec(text: string): Record<string, any> | null {
  let d: any;
  try {
    d = JSON.parse(text);
  } catch {
    try {
      // Aliases are limited, so a small file cannot unfold into a huge one.
      d = YAML.parse(text, { maxAliasCount: 100, logLevel: 'silent' });
    } catch {
      return null;
    }
  }
  return isObj(d) && (d.openapi || d.swagger) && isObj(d.paths) ? d : null;
}

const safe = (s: string) => s.replace(/[^A-Za-z0-9]+/g, '_').replace(/^_+|_+$/g, '');
function unique(want: string, used: Set<string>, max: number): string {
  let n = want.slice(0, max) || 'x';
  for (let i = 2; used.has(n.toLowerCase()); i++) n = `${want.slice(0, max - String(i).length - 1)}_${i}`;
  used.add(n.toLowerCase());
  return n;
}

function reader(doc: Record<string, any>) {
  const at = (ref: string) => {
    if (!ref.startsWith('#/')) return undefined;
    let v: any = doc;
    for (const k of ref.slice(2).split('/')) v = isObj(v) || Array.isArray(v) ? (v as any)[decodeURIComponent(k).replace(/~1/g, '/').replace(/~0/g, '~')] : undefined;
    return v;
  };
  const deref = (v: any): any => {
    for (let i = 0; isObj(v) && typeof v.$ref === 'string' && i < 20; i++) v = at(v.$ref);
    return v;
  };
  const KEEP = ['type', 'description', 'enum', 'const', 'format', 'default', 'minimum', 'maximum', 'minLength', 'maxLength', 'minItems', 'maxItems', 'uniqueItems', 'multipleOf'];
  /** A schema with its references filled in, as deep as is useful. */
  const schema = (raw: any, deep: number, seen: string[] = []): Record<string, any> => {
    let path = seen;
    let s = raw;
    for (let i = 0; isObj(s) && typeof s.$ref === 'string' && i < 20; i++) {
      if (path.includes(s.$ref)) return { type: 'object', description: `Nested ${s.$ref.split('/').pop()}` };
      path = [...path, s.$ref];
      s = at(s.$ref);
    }
    if (!isObj(s)) return {};
    const o: Record<string, any> = {};
    for (const k of KEEP) if (s[k] !== undefined) o[k] = s[k];
    if (typeof o.description === 'string') o.description = o.description.slice(0, 400);
    if (o.type === 'file') o.type = 'string';
    if (s.nullable && typeof o.type === 'string') o.type = [o.type, 'null'];
    if (deep <= 0) return o.type ? { type: o.type, ...(o.type === 'array' ? { items: {} } : {}), ...(o.description ? { description: o.description } : {}) } : {};
    if (isObj(s.properties)) {
      o.type ||= 'object';
      // What the API fills in itself is not asked for.
      const props = Object.entries(s.properties).filter(([, v]) => !deref(v)?.readOnly);
      o.properties = Object.fromEntries(props.map(([k, v]) => [k, schema(v, deep - 1, path)]));
      if (Array.isArray(s.required)) o.required = s.required.filter((k: any) => props.some(([p]) => p === k));
      if (!o.required?.length) delete o.required;
    }
    if (s.items) o.items = schema(s.items, deep - 1, path);
    else if (o.type === 'array') o.items = {};
    if (isObj(s.additionalProperties)) o.additionalProperties = schema(s.additionalProperties, deep - 1, path);
    if (Array.isArray(s.allOf)) {
      for (const part of s.allOf) {
        const p = schema(part, deep, path);
        if (p.properties) o.properties = { ...o.properties, ...p.properties };
        if (p.required) o.required = [...new Set([...(o.required || []), ...p.required])];
        for (const [k, v] of Object.entries(p)) o[k] ??= v;
      }
    }
    for (const k of ['oneOf', 'anyOf'] as const) if (Array.isArray(s[k])) o[k] = s[k].slice(0, 12).map((x: any) => schema(x, deep - 1, path));
    return o;
  };
  const fit = (raw: any) => {
    for (let d = 6; d > 0; d--) {
      const s = schema(raw, d);
      if (JSON.stringify(s).length <= MAX_SCHEMA) return s;
    }
    return schema(raw, 0);
  };
  return { deref, fit };
}

export function readSpec(doc: Record<string, any>, from?: string): ReadResult {
  const warnings: string[] = [];
  const old = !!doc.swagger;
  const { deref, fit } = reader(doc);

  // ---- address
  let baseUrl = '';
  if (old) {
    const host = doc.host || (from ? new URL(from).host : '');
    const scheme = (doc.schemes || []).includes('https') || !doc.schemes?.length ? 'https' : doc.schemes[0];
    if (host) baseUrl = `${scheme}://${host}${doc.basePath || ''}`;
  } else {
    const sv = doc.servers?.[0];
    baseUrl = String(sv?.url || '').replace(/\{(\w+)\}/g, (_, k) => String(sv.variables?.[k]?.default ?? `{${k}}`));
    if (baseUrl && !/^https?:/i.test(baseUrl)) baseUrl = from ? new URL(baseUrl, from).href : '';
  }
  baseUrl = baseUrl.replace(/\/+$/, '');
  if (!baseUrl || baseUrl.includes('{')) warnings.push('The description does not say where the API is. Fill in the address before you use the server.');
  if (doc.servers?.length > 1) warnings.push(`The description lists ${doc.servers.length} addresses. The first one is used: ${baseUrl}`);

  // ---- sign-in
  const auth: ApiAuth[] = [];
  const envs = new Set<string>();
  const schemes: Record<string, any> = old ? doc.securityDefinitions || {} : doc.components?.securitySchemes || {};
  for (const [id, raw] of Object.entries(schemes)) {
    const s = deref(raw);
    if (!isObj(s)) continue;
    const env = (x: string) => unique(x, envs, 60).toUpperCase();
    const http = String(s.scheme || '').toLowerCase();
    if (s.type === 'apiKey' && s.name) auth.push({ id, type: 'apiKey', in: s.in, name: s.name, env: [env('API_KEY')] });
    else if (s.type === 'basic' || http === 'basic') auth.push({ id, type: 'basic', env: [env('API_USERNAME'), env('API_PASSWORD')] });
    else if (http === 'bearer') auth.push({ id, type: 'bearer', env: [env('API_TOKEN')] });
    else if (s.type === 'oauth2' || s.type === 'openIdConnect') auth.push({ id, type: 'bearer', env: [env('API_TOKEN')], note: 'The API uses OAuth. Get an access token from it and paste it here; it is not renewed by itself.' });
    else warnings.push(`The sign-in "${id}" is of a kind that is not supported (${s.type}${http ? ` ${http}` : ''}).`);
  }
  const authOf = (sec: any): string[][] => {
    if (!Array.isArray(sec) || !sec.length) return [];
    const ways = sec.filter(isObj).map((o) => Object.keys(o));
    if (ways.some((w) => !w.length)) return []; // may also be used without signing in
    return ways.filter((w) => w.every((id) => auth.some((a) => a.id === id)));
  };

  // ---- operations
  const operations: ApiOperation[] = [];
  const names = new Set<string>();
  const skipped: string[] = [];
  for (const [path, rawItem] of Object.entries(doc.paths)) {
    const item = deref(rawItem);
    if (!isObj(item) || !path.startsWith('/')) continue;
    for (const m of METHODS) {
      const op = item[m];
      if (!isObj(op)) continue;
      const where = `${m.toUpperCase()} ${path}`;
      const raw = new Map<string, any>();
      for (const p of [...(item.parameters || []), ...(op.parameters || [])].map(deref)) if (isObj(p) && p.name) raw.set(`${p.in}/${p.name}`, p);
      const args = new Set<string>(['body']);
      const params: ApiParam[] = [];
      let body: ApiOperation['body'];
      const form: any[] = [];
      for (const p of raw.values()) {
        if (p.in === 'body') body = { type: (op.consumes || doc.consumes || [])[0] || 'application/json', required: !!p.required, schema: fit(p.schema) };
        else if (p.in === 'formData') form.push(p);
        else if (['path', 'query', 'header'].includes(p.in)) {
          // These headers are set by the server itself.
          if (p.in === 'header' && /^(accept|content-type|authorization)$/i.test(p.name)) continue;
          const sch = fit(old ? p : p.schema || (Object.values(p.content || {})[0] as any)?.schema);
          delete sch.description;
          const style = p.style || (p.in === 'query' ? 'form' : 'simple');
          params.push({
            name: p.name, arg: unique(safe(p.name), args, 60), in: p.in, required: p.in === 'path' || !!p.required, schema: sch,
            ...(p.description ? { description: String(p.description).slice(0, 600) } : {}),
            ...(p.in === 'query' ? {
              explode: old ? p.collectionFormat === 'multi' : p.explode ?? style === 'form',
              ...(style === 'deepObject' ? { deep: true } : {}),
              ...(style === 'pipeDelimited' || p.collectionFormat === 'pipes' ? { separator: '|' } : style === 'spaceDelimited' || p.collectionFormat === 'ssv' ? { separator: ' ' } : {}),
            } : {}),
          });
        }
      }
      // A path may name something nobody described.
      for (const [, k] of path.matchAll(/\{([^}]+)\}/g)) if (!params.some((p) => p.in === 'path' && p.name === k)) params.push({ name: k, arg: unique(safe(k), args, 60), in: 'path', required: true, schema: { type: 'string' } });
      if (form.length) {
        if (form.some((p) => p.type === 'file')) { skipped.push(`${where} (uploads a file)`); continue; }
        body = { type: 'application/x-www-form-urlencoded', required: form.some((p) => p.required), schema: { type: 'object', properties: Object.fromEntries(form.map((p) => [p.name, fit(p)])), required: form.filter((p) => p.required).map((p) => p.name) } };
      }
      const rb = deref(op.requestBody);
      // Some descriptions give reading requests a body. It has no meaning there, and cannot be sent.
      if (['get', 'head'].includes(m)) body = undefined;
      else if (isObj(rb) && isObj(rb.content)) {
        const types = Object.keys(rb.content);
        const type = types.find((t) => /^application\/json/i.test(t)) || types.find((t) => /\+json/i.test(t)) || types.find((t) => /x-www-form-urlencoded/i.test(t)) || types.find((t) => /^text\/|xml/i.test(t));
        if (!type) {
          if (rb.required || types.some((t) => /multipart|octet-stream|image|video|audio/i.test(t))) { skipped.push(`${where} (takes ${types.join(', ') || 'an unknown kind of data'})`); continue; }
        } else body = { type: type === '*/*' ? 'application/json' : type, required: !!rb.required, schema: /json|form/i.test(type) ? fit(rb.content[type]?.schema) : { type: 'string', description: `The text to send, as ${type}` } };
        const deep = Object.entries<any>(rb.content[type || '']?.encoding || {}).filter(([, e]) => e?.style === 'deepObject').map(([k]) => k);
        if (body && deep.length && /form/i.test(body.type)) body.deep = deep;
      }
      if (body && !Object.keys(body.schema).length) body.schema = { type: 'object' };
      const said = [op.summary, op.description].filter((x) => typeof x === 'string' && x.trim()).join('\n').slice(0, 1200);
      let name = safe(op.operationId || `${m}_${path}`);
      // Whether a deletion waits for the person's OK is decided by the tool's name, so the name has to say it.
      if (m === 'delete' && !/delete|remove/i.test(name)) name = `delete_${name}`;
      operations.push({
        name: unique(name, names, 48), method: m.toUpperCase(), path, params, ...(body ? { body } : {}),
        description: `${said || where}${op.deprecated ? '\nDeprecated.' : ''}\n(${where})`, auth: authOf(op.security ?? doc.security),
        ...(typeof op['x-evidence'] === 'string' ? { evidence: op['x-evidence'].slice(0, 400) } : {}),
      });
    }
  }
  if (skipped.length) warnings.push(`${skipped.length} left out because they send files or other data an agent cannot give: ${skipped.slice(0, 5).join('; ')}${skipped.length > 5 ? '…' : ''}`);
  if (!operations.length) throw new Error('No operation was found that a tool could be made of.');
  return { api: { title: String(doc.info?.title || 'API').slice(0, 80), version: String(doc.info?.version || '1.0.0').slice(0, 40), baseUrl: baseUrl.includes('{') ? '' : baseUrl, auth, operations }, warnings };
}
