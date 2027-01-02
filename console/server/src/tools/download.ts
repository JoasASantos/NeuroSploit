/**
 * download: agents fetch material they need — any file (PDF, image, audio, video, archive, dataset) by URL, or a
 * video / audio from YouTube, Vimeo, TikTok, X, Instagram… with yt-dlp (optionally only a section, e.g. a short
 * trailer clip). Files land in the media output folder (with the media pipeline on) or with the run, and are
 * recorded as run artifacts.
 */
import fs from 'node:fs';
import path from 'node:path';
import { spawn } from 'node:child_process';
import { Readable } from 'node:stream';
import { pipeline } from 'node:stream/promises';
import { ARTIFACT_DIR, registerArtifact } from '../engine/artifacts.ts';
import { resolveBin } from '../providers/cli.ts';
import { hostExecAllowed } from '../security.ts';
import { mediaConfig } from './media.ts';
import { assertReachable, guardedFetch, type ToolImpl } from './index.ts';

const MAX_BYTES = 4 * 1024 ** 3;
const VIDEO_SITES = /(^|\.)(youtube\.com|youtu\.be|vimeo\.com|tiktok\.com|instagram\.com|twitter\.com|x\.com|dailymotion\.com|twitch\.tv|facebook\.com|fb\.watch|reddit\.com|soundcloud\.com|bilibili\.com|rumble\.com|streamable\.com)$/i;
const EXT_BY_MIME: Record<string, string> = {
  'application/pdf': 'pdf', 'image/png': 'png', 'image/jpeg': 'jpg', 'image/webp': 'webp', 'image/gif': 'gif', 'image/svg+xml': 'svg',
  'video/mp4': 'mp4', 'video/webm': 'webm', 'video/quicktime': 'mov', 'audio/mpeg': 'mp3', 'audio/mp4': 'm4a', 'audio/wav': 'wav', 'audio/ogg': 'ogg',
  'application/zip': 'zip', 'text/csv': 'csv', 'application/json': 'json', 'text/plain': 'txt', 'text/html': 'html',
};

const safeName = (s: string) => s.replace(/[^\w.\- ]+/g, '_').replace(/\s+/g, '_').replace(/^\.+/, '').slice(0, 120) || 'download';

/** Where a download goes: the media folder (relative save_as allowed) or this run's folder. */
function destination(userId: string, runId: string | undefined, saveAs: string | undefined) {
  const media = mediaConfig(userId);
  if (saveAs) {
    const rel = String(saveAs);
    if (path.isAbsolute(rel) || rel.split(/[\\/]/).some((s) => s === '..' || s === '')) throw new Error('save_as must be a relative path without ".."');
    if (!media.enabled) throw new Error('save_as needs the media pipeline (Settings → Media pipeline); without it, leave save_as out and the file is kept with the run');
    return { dir: path.dirname(path.join(media.outputDir, rel)), name: path.basename(rel), root: media.outputDir };
  }
  const root = media.enabled ? path.join(media.outputDir, 'downloads') : path.join(ARTIFACT_DIR, runId || 'no-run', 'downloads');
  return { dir: root, name: '', root };
}

function ytdlp(bin: string, args: string[], signal: AbortSignal | undefined, onLog?: (l: string) => void): Promise<{ code: number | null; out: string; err: string }> {
  return new Promise((resolve) => {
    const c = spawn(bin, args, { stdio: ['ignore', 'pipe', 'pipe'] });
    let out = '';
    let err = '';
    let last = 0;
    c.stdout.on('data', (d) => (out += d));
    c.stderr.on('data', (d) => {
      err = (err + d).slice(-6000);
      const now = Date.now();
      if (onLog && now - last > 15_000) {
        last = now;
        onLog(String(d).trim().split('\n').pop()!.slice(0, 200));
      }
    });
    const kill = () => c.kill('SIGTERM');
    signal?.addEventListener('abort', kill, { once: true });
    c.on('close', (code) => {
      signal?.removeEventListener('abort', kill);
      resolve({ code, out, err });
    });
    c.on('error', (e) => resolve({ code: null, out, err: e.message }));
  });
}

export function downloadToolImpl(userId: string): ToolImpl {
  const yt = resolveBin('yt-dlp');
  const canYt = !!yt && hostExecAllowed(userId);
  return {
    label: 'Download',
    category: 'web',
    def: {
      name: 'download',
      description:
        'Download something you need from the web and keep it as a file: any direct link (PDF, image, audio, video, archive, CSV…)' +
        (canYt ? ', or a video/audio page on YouTube, Vimeo, TikTok, X, Instagram and similar sites (yt-dlp; set section to take only part, e.g. a 10-second clip)' : '') +
        '. Use it instead of asking the person for material you can fetch. Returns the saved path. Respect copyright: take short excerpts of others\' videos, not whole works, unless the task says it is allowed.',
      parameters: {
        type: 'object',
        properties: {
          url: { type: 'string', description: 'Direct file URL, or a video page URL' },
          kind: { type: 'string', enum: ['auto', 'file', 'video', 'audio'], description: 'auto (default): video sites use yt-dlp, everything else a plain download. audio: extract the sound as mp3.' },
          save_as: { type: 'string', description: 'Relative path in the media output folder, e.g. "canal/ep5/trailers/matrix.mp4" (media pipeline only). Default: a downloads folder.' },
          section: { type: 'string', description: 'Video/audio only: part to keep, "start-end" in seconds or mm:ss, e.g. "1:10-1:22"' },
          max_height: { type: 'number', description: 'Video only: highest resolution (default 1080)' },
        },
        required: ['url'],
      },
    },
    async run(a, signal, opts) {
      const uid = opts?.userId || userId;
      let url: URL;
      try {
        url = new URL(String(a.url || '').trim());
      } catch {
        throw new Error('A full http(s) URL is required');
      }
      if (!/^https?:$/.test(url.protocol)) throw new Error('Only http(s) URLs can be downloaded');
      const kind = String(a.kind || 'auto');
      const dest = destination(uid, opts?.runId, a.save_as);
      fs.mkdirSync(dest.dir, { recursive: true });
      const viaYt = kind === 'video' || kind === 'audio' || (kind === 'auto' && VIDEO_SITES.test(url.hostname));

      let file: string;
      let title: string | undefined;
      if (viaYt) {
        if (!yt) throw new Error('yt-dlp is not installed on the NeuroSploit machine (brew install yt-dlp / pipx install yt-dlp). For a direct file link use kind "file".');
        if (!hostExecAllowed(uid)) throw new Error('Video downloads run yt-dlp on the NeuroSploit host, which this account may not do.');
        await assertReachable(url.hostname, opts);
        const h = Math.min(Math.max(Number(a.max_height) || 1080, 144), 4320);
        const base = dest.name ? dest.name.replace(/\.[^.]+$/, '') : '%(title).80s [%(id)s]';
        const args = [
          '--no-playlist', '--no-progress', '--newline', '--restrict-filenames', '--no-mtime',
          '-o', path.join(dest.dir, `${base}.%(ext)s`),
          '--print', 'after_move:filepath', '--print', 'title',
          ...(kind === 'audio'
            ? ['-x', '--audio-format', 'mp3']
            : ['-f', `bv*[height<=${h}]+ba/b[height<=${h}]/b`, '--merge-output-format', 'mp4']),
        ];
        if (a.section) {
          const m = String(a.section).trim().match(/^([\d:.]+)\s*-\s*([\d:.]+)$/);
          if (!m) throw new Error('section must look like "70-82" or "1:10-1:22"');
          args.push('--download-sections', `*${m[1]}-${m[2]}`, '--force-keyframes-at-cuts');
        }
        args.push(url.toString());
        opts?.onLog?.(`yt-dlp ${url.hostname}${a.section ? ` (section ${a.section})` : ''}`);
        const limit = () => (signal ? AbortSignal.any([signal, AbortSignal.timeout(45 * 60_000)]) : AbortSignal.timeout(45 * 60_000));
        let r = await ytdlp(yt, args, limit(), opts?.onLog);
        // Video sites fail now and then (throttling, a cut that ffmpeg trips on): one more try.
        if (r.code !== 0 && !signal?.aborted) {
          opts?.onLog?.('yt-dlp failed once — trying again');
          r = await ytdlp(yt, args, limit(), opts?.onLog);
        }
        if (r.code !== 0) throw new Error(`yt-dlp failed: ${r.err.trim().split('\n').filter((l) => /ERROR|error/.test(l)).pop() || r.err.trim().split('\n').pop() || `exit ${r.code}`}`.slice(0, 500));
        const lines = r.out.trim().split('\n').filter(Boolean);
        title = lines.find((l) => !fs.existsSync(l));
        file = [...lines].reverse().find((l) => fs.existsSync(l)) || '';
        if (!file) throw new Error('yt-dlp finished but the file was not found');
      } else {
        const res = await guardedFetch(url.toString(), { headers: { 'User-Agent': 'Mozilla/5.0 (compatible; NeuroSploitAgent/1.0)', Accept: '*/*' }, signal: signal ? AbortSignal.any([signal, AbortSignal.timeout(30 * 60_000)]) : AbortSignal.timeout(30 * 60_000) }, opts);
        if (!res.ok || !res.body) throw new Error(`The server answered ${res.status} ${res.statusText}${res.status === 403 || res.status === 429 ? ' — the site blocks direct downloads; try opening it with browser_control' : ''}`);
        const size = Number(res.headers.get('content-length') || 0);
        if (size > MAX_BYTES) throw new Error(`The file is ${(size / 1024 ** 3).toFixed(1)} GB; the limit is 4 GB`);
        const mime = (res.headers.get('content-type') || '').split(';')[0].trim().toLowerCase();
        const disp = res.headers.get('content-disposition') || '';
        const fromHeader = disp.match(/filename\*?=(?:UTF-8'')?"?([^";]+)"?/i)?.[1];
        let name = dest.name || safeName(decodeURIComponent(fromHeader || path.basename(url.pathname) || 'download'));
        if (!path.extname(name) && EXT_BY_MIME[mime]) name += `.${EXT_BY_MIME[mime]}`;
        file = path.join(dest.dir, name);
        // Never overwrite: add -2, -3… unless save_as named the file.
        for (let i = 2; !dest.name && fs.existsSync(file); i++) file = path.join(dest.dir, name.replace(/(\.[^.]+)?$/, `-${i}$1`));
        let seen = 0;
        const limit = new TransformStream<Uint8Array, Uint8Array>({
          transform(chunk, ctl) {
            seen += chunk.byteLength;
            if (seen > MAX_BYTES) ctl.error(new Error('The file is larger than 4 GB'));
            else ctl.enqueue(chunk);
          },
        });
        try {
          await pipeline(Readable.fromWeb(res.body.pipeThrough(limit) as any), fs.createWriteStream(file));
        } catch (e) {
          fs.rmSync(file, { force: true });
          throw e;
        }
      }
      const bytes = fs.statSync(file).size;
      // keep: the agent named this URL and the file is on disk because of that. A source map, a JAR, a
      // backup with no extension — none of them are a type the artifact table predicts, and all of them
      // are why the download was made, so the run's Files lists the file rather than the type.
      if (opts?.userId) registerArtifact({ userId: opts.userId, runId: opts.runId, file, source: 'download', keep: true });
      opts?.onLog?.(`Downloaded ${path.basename(file)} (${(bytes / 1024 ** 2).toFixed(1)} MB)`);
      return { saved: file, file: path.relative(dest.root, file), bytes, ...(title ? { title } : {}) };
    },
  };
}
