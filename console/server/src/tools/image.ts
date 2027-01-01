/**
 * generate_image: any agent (API models, and CLI models such as Codex through the <tool_call> protocol) can
 * create images with an image model from one of the user's API providers — OpenAI-style /images/generations
 * (OpenAI gpt-image / DALL·E, xAI, Together, Azure, compatible endpoints), Gemini image models, or OpenRouter
 * image models. Images are saved as run artifacts (Code tab → Media) and, when asked, into the media output
 * folder at a relative path (e.g. canal-dark/05-tema/imagens/c1-intro/01.png) for the video pipeline.
 */
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawn } from 'node:child_process';
import { getProvider, listProviders, userSettings } from '../providers/registry.ts';
import { resolveBin } from '../providers/cli.ts';
import { presetOf } from '../providers/catalog.ts';
import { registerArtifact, saveInlineMedia } from '../engine/artifacts.ts';
import { mediaConfig } from './media.ts';
import type { ProviderRecord } from '../types.ts';
import type { ToolImpl } from './index.ts';

export const IMAGE_TOOL = 'generate_image';

export interface ImageSettings {
  /** Image generation switched off on purpose (otherwise, with nothing chosen, NeuroSploit picks automatically). */
  off?: boolean;
  providerId?: string;
  model?: string;
  size?: string;
}

/** Suggested image models per provider kind (the Settings page offers them; any id can be typed). */
export const IMAGE_MODELS: Record<string, string[]> = {
  openai: ['gpt-image-1', 'gpt-image-1-mini', 'dall-e-3'],
  azure: ['gpt-image-1', 'dall-e-3'],
  google: ['gemini-2.5-flash-image', 'imagen-4.0-generate-001'],
  xai: ['grok-2-image'],
  openrouter: ['google/gemini-2.5-flash-image', 'openai/gpt-image-1'],
  together: ['black-forest-labs/FLUX.1-schnell', 'black-forest-labs/FLUX.1.1-pro'],
  // Codex's own image generation tool, billed to the ChatGPT plan it is signed in with.
  'cli-codex': ['default'],
};

const trim = (u: string) => u.replace(/\/+$/, '');

/** Which providers can make images: API providers with an image endpoint, and Codex CLI (its built-in image tool). */
export const canMakeImages = (p: ProviderRecord) =>
  p.kind === 'cli-codex' ? !!resolveBin(p.baseUrl) : ['openai', 'google'].includes(presetOf(p.kind).protocol);

export interface ImageCandidate { provider: ProviderRecord; model: string; size: string; auto?: boolean }

/** Recent failures per provider: an automatic pick skips a provider that just failed, for a while. */
const failing = new Map<string, { detail: string; at: number }>();
const FAIL_TTL = 30 * 60_000;
export const markImageFailure = (p: ProviderRecord, detail: string) => failing.set(p.id, { detail: detail.slice(0, 300), at: Date.now() });
const recentFailure = (p: ProviderRecord) => {
  const f = failing.get(p.id);
  return f && Date.now() - f.at < FAIL_TTL ? f : undefined;
};

/**
 * Everything that can make images for this account, best first: the provider chosen in Settings (if any),
 * then API providers with image models, then Codex CLI (its built-in image tool, on the ChatGPT plan).
 * Same CLI binary twice counts once.
 */
export function imageCandidates(userId: string): ImageCandidate[] {
  const s: ImageSettings = (userSettings(userId) as any).imageGen || {};
  if (s.off) return [];
  const size = s.size || '1536x1024';
  const out: ImageCandidate[] = [];
  const seen = new Set<string>();
  const add = (provider: ProviderRecord, model: string, auto: boolean) => {
    const key = provider.kind === 'cli-codex' ? `codex:${resolveBin(provider.baseUrl)}` : provider.id;
    if (seen.has(key)) return;
    seen.add(key);
    out.push({ provider, model, size, auto });
  };
  if (s.providerId && s.model) {
    const p = getProvider(userId, s.providerId);
    if (p && canMakeImages(p)) add(p, s.model, false);
  }
  const usable = listProviders(userId).filter(canMakeImages);
  for (const p of usable) if (p.kind !== 'cli-codex' && IMAGE_MODELS[p.kind]?.length && p.apiKey) add(p, IMAGE_MODELS[p.kind][0], true);
  for (const p of usable) if (p.kind === 'cli-codex') add(p, 'default', true);
  return out;
}

/** The image model agents use now: the chosen one, else the first candidate that has not just failed. */
export function imageConfig(userId: string): ImageCandidate | null {
  const list = imageCandidates(userId);
  if (!list.length) return null;
  if (!list[0].auto) return list[0];
  return list.find((c) => !recentFailure(c.provider)) || list[0];
}

/** Settings → Image generation: what is set up, what works, and what is missing. */
export async function imageDoctor(userId: string, checkCli: (kind: string, bin: string) => Promise<{ installed: boolean; auth: { ok: boolean | null; detail: string } }>) {
  const s: ImageSettings = (userSettings(userId) as any).imageGen || {};
  const list = s.off ? [] : imageCandidates(userId);
  const chosen = imageConfig(userId);
  const rows = await Promise.all(list.map(async (c, i) => {
    let status: 'ready' | 'failing' | 'signed-out' | 'not-installed' = 'ready';
    let detail = c.provider.kind === 'cli-codex' ? 'Uses your ChatGPT plan · about a minute per image' : `API key set · ${c.model}`;
    if (c.provider.kind === 'cli-codex') {
      const st = await checkCli('cli-codex', c.provider.baseUrl).catch(() => null);
      if (!st?.installed) { status = 'not-installed'; detail = 'Codex CLI is not installed'; }
      else if (st.auth.ok === false) { status = 'signed-out'; detail = `Not signed in — run \`codex login\` (${st.auth.detail})`; }
    }
    const f = recentFailure(c.provider);
    if (status === 'ready' && f) { status = 'failing'; detail = `Failed ${Math.round((Date.now() - f.at) / 60000)} min ago: ${f.detail}`; }
    return { order: i + 1, providerId: c.provider.id, name: c.provider.name, kind: c.provider.kind, model: c.model, label: imageModelLabel(c.provider, c.model), auto: !!c.auto, status, detail, inUse: chosen?.provider.id === c.provider.id };
  }));
  const kinds = new Set(listProviders(userId).map((p) => p.kind));
  const tips: string[] = [];
  if (!rows.some((r) => r.kind !== 'cli-codex')) tips.push('Add an OpenAI, Google Gemini, xAI, OpenRouter or Together key under Providers for fast API image models (gpt-image-1, Imagen, FLUX…).');
  if (!kinds.has('cli-codex')) tips.push('Connect Codex CLI under Providers to make images with your ChatGPT plan, no key needed.');
  if (kinds.has('cli-claude') || kinds.has('cli-gemini') || kinds.has('cli-opencode')) tips.push('Claude Code, Gemini CLI and OpenCode cannot make images themselves; their agents still get generate_image through the providers above.');
  return { mode: s.off ? 'off' : s.providerId ? 'fixed' : 'auto', candidates: rows, tips };
}

/** How the configured image model is named to agents and in Settings. */
export const imageModelLabel = (p: ProviderRecord, model: string) => (p.kind === 'cli-codex' ? `${p.name} image generation (ChatGPT plan)` : `${model} (${p.name})`);

/**
 * Codex CLI: one `codex exec` call that uses its built-in image generation tool. Codex saves the images under
 * ~/.codex/generated_images/<thread id>/; they are read from there once the call ends.
 */
async function codexImages(p: ProviderRecord, prompt: string, size: string, n: number, signal?: AbortSignal): Promise<Img[]> {
  const bin = resolveBin(p.baseUrl);
  if (!bin) throw new Error(`Codex CLI (${p.baseUrl}) is not installed`);
  const [w, h] = size.split('x').map(Number);
  const shape = w && h ? (w > h * 1.15 ? 'landscape' : h > w * 1.15 ? 'portrait' : 'square') + ` (about ${w}x${h})` : 'landscape';
  const ask = [
    `Use your built-in image generation tool now to create ${n === 1 ? 'one image' : `${n} separate images`}, ${shape}.`,
    'Do not read any files, open skills or run commands: call the image tool directly with the prompt below, then reply with just DONE.',
    '',
    'Prompt:',
    prompt,
  ].join('\n');
  const cwd = fs.mkdtempSync(path.join(os.tmpdir(), 'neurosploit-img-'));
  const home = process.env.CODEX_HOME || path.join(os.homedir(), '.codex');
  try {
    const { thread, text, stderr, code } = await new Promise<{ thread: string; text: string; stderr: string; code: number | null }>((resolve, reject) => {
      const child = spawn(bin, ['exec', '--json', '--skip-git-repo-check', '--sandbox', 'read-only', '--color', 'never', '-'], { cwd, stdio: ['pipe', 'pipe', 'pipe'] });
      let out = '';
      let err = '';
      child.stdout.on('data', (c) => (out += c));
      child.stderr.on('data', (c) => (err = (err + c).slice(-4000)));
      const kill = () => child.kill('SIGTERM');
      signal?.addEventListener('abort', kill, { once: true });
      child.on('error', reject);
      child.on('close', (code) => {
        signal?.removeEventListener('abort', kill);
        let thread = '';
        let text = '';
        for (const line of out.split('\n')) {
          try {
            const e = JSON.parse(line);
            if (e.type === 'thread.started') thread = e.thread_id || thread;
            if (e.type === 'item.completed' && e.item?.type === 'agent_message') text = e.item.text || text;
            if (e.type === 'error' || e.type === 'turn.failed') text = e.message || e.error?.message || text;
          } catch {}
        }
        resolve({ thread, text, stderr: err, code });
      });
      child.stdin.end(ask);
    });
    signal?.throwIfAborted();
    const dir = thread && path.join(home, 'generated_images', thread.replace(/[^\w-]/g, ''));
    const files = dir && fs.existsSync(dir)
      ? fs.readdirSync(dir).filter((f) => /\.(png|jpe?g|webp)$/i.test(f)).map((f) => path.join(dir, f)).sort((a, b) => fs.statSync(a).mtimeMs - fs.statSync(b).mtimeMs)
      : [];
    if (!files.length) throw new Error(`Codex made no image${code ? ` (exit ${code})` : ''}: ${(text || stderr.trim().split('\n').pop() || 'no reason given').slice(0, 300)}`);
    return files.slice(0, n).map((f) => ({ b64: fs.readFileSync(f).toString('base64'), mime: /\.jpe?g$/i.test(f) ? 'image/jpeg' : /\.webp$/i.test(f) ? 'image/webp' : 'image/png' }));
  } finally {
    fs.rmSync(cwd, { recursive: true, force: true });
  }
}

async function errorText(res: Response) {
  const t = await res.text().catch(() => '');
  try {
    const j = JSON.parse(t);
    return `${res.status} ${j.error?.message || j.message || t}`.slice(0, 500);
  } catch {
    return `${res.status} ${t.slice(0, 400)}`;
  }
}

interface Img {
  b64?: string;
  url?: string;
  mime: string;
}

async function openaiImages(p: ProviderRecord, model: string, prompt: string, size: string, n: number, signal?: AbortSignal): Promise<Img[]> {
  const headers: Record<string, string> = { 'content-type': 'application/json', ...p.headers };
  if (p.kind === 'azure') headers['api-key'] = p.apiKey;
  else if (p.apiKey) headers.authorization = `Bearer ${p.apiKey}`;
  const body: Record<string, any> = { model, prompt, n };
  if (size) body.size = size;
  // gpt-image models always return base64 and reject response_format; others default to URLs.
  if (!/gpt-image/i.test(model)) body.response_format = 'b64_json';
  let res: Response | undefined;
  for (let i = 0; i < 3; i++) {
    res = await fetch(`${trim(p.baseUrl)}/images/generations`, { method: 'POST', headers, body: JSON.stringify(body), signal });
    if (res.ok) break;
    const err = await errorText(res);
    // Providers disagree on optional fields: drop the one named in the error and try again.
    if (res.status === 400 && /response_format/i.test(err) && body.response_format) delete body.response_format;
    else if (res.status === 400 && /size/i.test(err) && body.size) delete body.size;
    else throw new Error(err);
  }
  if (!res?.ok) throw new Error(await errorText(res!));
  const j: any = await res.json();
  return (j.data || []).map((d: any) => ({ b64: d.b64_json, url: d.url, mime: 'image/png' }));
}

async function geminiImages(p: ProviderRecord, model: string, prompt: string, n: number, size: string, signal?: AbortSignal): Promise<Img[]> {
  const aspect = (() => {
    const [w, h] = size.split('x').map(Number);
    if (!w || !h) return undefined;
    const r = w / h;
    return r > 1.6 ? '16:9' : r > 1.2 ? '3:2' : r < 0.6 ? '9:16' : r < 0.8 ? '2:3' : '1:1';
  })();
  const out: Img[] = [];
  if (/^imagen/i.test(model)) {
    const res = await fetch(`${trim(p.baseUrl)}/models/${encodeURIComponent(model)}:predict`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', 'x-goog-api-key': p.apiKey, ...p.headers },
      body: JSON.stringify({ instances: [{ prompt }], parameters: { sampleCount: n, ...(aspect ? { aspectRatio: aspect } : {}) } }),
      signal,
    });
    if (!res.ok) throw new Error(await errorText(res));
    const j: any = await res.json();
    for (const pr of j.predictions || []) if (pr.bytesBase64Encoded) out.push({ b64: pr.bytesBase64Encoded, mime: pr.mimeType || 'image/png' });
    return out;
  }
  for (let i = 0; i < n; i++) {
    const res = await fetch(`${trim(p.baseUrl)}/models/${encodeURIComponent(model)}:generateContent`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', 'x-goog-api-key': p.apiKey, ...p.headers },
      body: JSON.stringify({ contents: [{ role: 'user', parts: [{ text: prompt }] }], generationConfig: { responseModalities: ['TEXT', 'IMAGE'], ...(aspect ? { imageConfig: { aspectRatio: aspect } } : {}) } }),
      signal,
    });
    if (!res.ok) throw new Error(await errorText(res));
    const j: any = await res.json();
    for (const part of j.candidates?.[0]?.content?.parts || []) if (part.inlineData?.data) out.push({ b64: part.inlineData.data, mime: part.inlineData.mimeType || 'image/png' });
  }
  return out;
}

async function openrouterImages(p: ProviderRecord, model: string, prompt: string, n: number, signal?: AbortSignal): Promise<Img[]> {
  const out: Img[] = [];
  for (let i = 0; i < n; i++) {
    const res = await fetch(`${trim(p.baseUrl)}/chat/completions`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', authorization: `Bearer ${p.apiKey}`, 'X-Title': 'NeuroSploit', ...p.headers },
      body: JSON.stringify({ model, modalities: ['image', 'text'], messages: [{ role: 'user', content: prompt }] }),
      signal,
    });
    if (!res.ok) throw new Error(await errorText(res));
    const j: any = await res.json();
    for (const im of j.choices?.[0]?.message?.images || []) {
      const u: string = im.image_url?.url || '';
      const m = u.match(/^data:([^;]+);base64,(.+)$/);
      if (m) out.push({ b64: m[2], mime: m[1] });
      else if (u) out.push({ url: u, mime: 'image/png' });
    }
  }
  return out;
}

/** Make images and return them as base64 (URLs are downloaded). */
export async function makeImages(p: ProviderRecord, model: string, prompt: string, size: string, n: number, signal?: AbortSignal): Promise<{ b64: string; mime: string }[]> {
  const proto = presetOf(p.kind).protocol;
  const imgs = p.kind === 'cli-codex' ? await codexImages(p, prompt, size, n, signal) : proto === 'google' ? await geminiImages(p, model, prompt, n, size, signal) : p.kind === 'openrouter' ? await openrouterImages(p, model, prompt, n, signal) : await openaiImages(p, model, prompt, size, n, signal);
  const out: { b64: string; mime: string }[] = [];
  for (const im of imgs) {
    if (im.b64) out.push({ b64: im.b64, mime: im.mime });
    else if (im.url && /^https:\/\//.test(im.url)) {
      const r = await fetch(im.url, { signal });
      if (r.ok) out.push({ b64: Buffer.from(await r.arrayBuffer()).toString('base64'), mime: r.headers.get('content-type')?.split(';')[0] || im.mime });
    }
  }
  if (!out.length) throw new Error('The image model returned no image (it may have refused the prompt)');
  return out;
}

const EXT: Record<string, string> = { 'image/png': 'png', 'image/jpeg': 'jpg', 'image/webp': 'webp' };

export function imageToolImpl(userId: string): ToolImpl | null {
  const cfg = imageConfig(userId);
  if (!cfg) return null;
  const media = mediaConfig(userId);
  return {
    label: 'Generate image',
    category: 'data',
    def: {
      name: IMAGE_TOOL,
      description:
        `Create images with ${imageModelLabel(cfg.provider, cfg.model)} from a detailed prompt. Images are saved as artifacts of the run (shown in the Code tab).` +
        (media.enabled ? ` Give save_as to also write the first image into the media output folder (${media.outputDir}), at a relative path such as "canal-dark/05-tema/imagens/c1-intro/01-ia.png".` : ''),
      parameters: {
        type: 'object',
        properties: {
          prompt: { type: 'string', description: 'What to draw: subject, composition, style, lighting, mood. No text in the image unless needed.' },
          size: { type: 'string', description: `e.g. 1536x1024 (landscape, default ${cfg.size}), 1024x1024, 1024x1536 (portrait)` },
          n: { type: 'number', description: 'How many images (1-4, default 1)' },
          ...(media.enabled ? { save_as: { type: 'string', description: 'Relative path inside the media output folder for the image (.png/.jpg/.webp); with n>1, -2, -3… are added' } } : {}),
        },
        required: ['prompt'],
      },
    },
    async run(a, signal, opts) {
      const prompt = String(a.prompt || '').trim();
      if (!prompt) throw new Error('prompt is required');
      const n = Math.min(Math.max(Number(a.n) || 1, 1), 4);
      const size = typeof a.size === 'string' && /^\d{3,4}x\d{3,4}$/.test(a.size) ? a.size : cfg.size;
      // Check where it goes before paying for the image.
      let target: string | null = null;
      if (a.save_as && media.enabled) {
        const rel = String(a.save_as);
        if (path.isAbsolute(rel) || rel.split('/').some((s) => s === '..' || s === '') || !/\.(png|jpe?g|webp)$/i.test(rel)) throw new Error('save_as must be a relative .png/.jpg/.webp path inside the media output folder, without ".."');
        target = path.join(media.outputDir, rel);
      }
      // Automatic choice: when one provider fails, try the next one that can make images.
      const chain = cfg.auto ? [cfg, ...imageCandidates(userId).filter((c) => c.provider.id !== cfg.provider.id)] : [cfg];
      let imgs: { b64: string; mime: string }[] = [];
      let used = cfg;
      for (let i = 0; i < chain.length; i++) {
        const c = chain[i];
        const ms = c.provider.kind === 'cli-codex' ? 600_000 : 300_000;
        try {
          imgs = await makeImages(c.provider, c.model, prompt, size, n, signal ? AbortSignal.any([signal, AbortSignal.timeout(ms)]) : AbortSignal.timeout(ms));
          used = c;
          failing.delete(c.provider.id);
          break;
        } catch (e: any) {
          if (signal?.aborted) throw e;
          markImageFailure(c.provider, String(e?.message || e));
          if (i === chain.length - 1) throw e;
          opts?.onLog?.(`${imageModelLabel(c.provider, c.model)} failed (${String(e?.message || e).slice(0, 120)}) — trying ${imageModelLabel(chain[i + 1].provider, chain[i + 1].model)}`);
        }
      }
      const saved: string[] = [];
      imgs.forEach((im, i) => {
        if (target) {
          const file = i === 0 ? target : target.replace(/(\.\w+)$/, `-${i + 1}$1`);
          const fixed = file.replace(/\.(png|jpe?g|webp)$/i, `.${EXT[im.mime] || 'png'}`);
          fs.mkdirSync(path.dirname(fixed), { recursive: true });
          fs.writeFileSync(fixed, Buffer.from(im.b64, 'base64'));
          if (opts?.userId) registerArtifact({ userId: opts.userId, runId: opts.runId, file: fixed, source: 'image' });
          saved.push(path.relative(media.outputDir, fixed));
        } else if (opts?.userId) {
          const f = saveInlineMedia({ userId: opts.userId, runId: opts.runId, base64: im.b64, mime: im.mime, hint: prompt.slice(0, 40), source: 'image' });
          if (f) saved.push(path.basename(f));
        }
      });
      opts?.onLog?.(`Generated ${saved.length} image(s) with ${imageModelLabel(used.provider, used.model)}`);
      return { model: imageModelLabel(used.provider, used.model), images: saved, savedIn: target ? media.outputDir : 'run artifacts (Code tab → Media)' };
    },
  };
}
