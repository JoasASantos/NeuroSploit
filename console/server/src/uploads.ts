/**
 * Chat attachments: store the original file and extract readable text so agents can use it.
 * Text, code, data, PDF, Word, Excel, PowerPoint, OpenDocument, ZIP archives (text files inside),
 * RTF and email are read; images, audio, video and other binaries are kept with their metadata.
 */
import fs from 'node:fs';
import path from 'node:path';
import JSZip from 'jszip';
import { DATA_DIR } from './db.ts';

export const UPLOAD_DIR = path.join(DATA_DIR, 'uploads');
fs.mkdirSync(UPLOAD_DIR, { recursive: true });

export const MAX_UPLOAD = 25 * 1024 * 1024;
const MAX_TEXT = 200_000;

const TEXT_EXT = new Set(
  'txt md markdown mdx rst csv tsv json jsonl ndjson yaml yml toml ini cfg conf env log xml html htm css scss sass less svg js mjs cjs jsx ts tsx vue svelte astro py rb php java kt kts scala go rs c h cpp hpp cc cs swift m mm dart lua r pl sh bash zsh fish ps1 bat sql graphql gql proto tf hcl dockerfile makefile gradle properties lock gitignore editorconfig tex bib srt vtt ics vcf eml ipynb'.split(' '),
);
const IMAGE_EXT = new Set('png jpg jpeg gif webp bmp tiff tif heic heif avif ico'.split(' '));
const MEDIA_EXT = new Set('mp3 wav ogg m4a flac aac mp4 mov webm mkv avi'.split(' '));

export type UploadKind = 'text' | 'document' | 'spreadsheet' | 'presentation' | 'archive' | 'image' | 'media' | 'binary';

export interface Extracted {
  kind: UploadKind;
  text: string;
  note?: string;
}

const extOf = (name: string) => {
  const base = name.toLowerCase().split('/').pop() || '';
  if (base === 'dockerfile' || base === 'makefile') return base;
  return base.includes('.') ? base.split('.').pop()! : '';
};

const clip = (s: string) => (s.length > MAX_TEXT ? s.slice(0, MAX_TEXT) + `\n\n[… truncated, ${s.length - MAX_TEXT} more characters]` : s);

/** Heuristic: is this buffer readable text? */
function looksText(buf: Buffer) {
  const n = Math.min(buf.length, 8000);
  if (!n) return true;
  let bad = 0;
  for (let i = 0; i < n; i++) {
    const c = buf[i];
    if (c === 0) return false;
    if (c < 9 || (c > 13 && c < 32)) bad++;
  }
  return bad / n < 0.02;
}

const xmlText = (xml: string, tag: string) =>
  [...xml.matchAll(new RegExp(`<${tag}[^>]*>([^<]*)</${tag}>`, 'g'))].map((m) => m[1]).join(' ').replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&amp;/g, '&').replace(/&quot;/g, '"').replace(/&apos;/g, "'");

export async function extractText(name: string, mime: string, buf: Buffer): Promise<Extracted> {
  const ext = extOf(name);
  try {
    if (ext === 'pdf' || mime === 'application/pdf') {
      const { extractText: pdf, getDocumentProxy } = await import('unpdf');
      const doc = await getDocumentProxy(new Uint8Array(buf));
      const { text, totalPages } = await pdf(doc, { mergePages: false });
      const pages = (text as string[]).map((t, i) => `--- page ${i + 1} ---\n${t.trim()}`).join('\n\n');
      return { kind: 'document', text: clip(pages), note: `${totalPages} page${totalPages === 1 ? '' : 's'}${pages.replace(/--- page \d+ ---/g, '').trim() ? '' : ' · no text layer (scanned?)'}` };
    }
    if (ext === 'docx') {
      const mammoth = (await import('mammoth')).default;
      const r = await mammoth.extractRawText({ buffer: buf });
      return { kind: 'document', text: clip(r.value.trim()) };
    }
    if (ext === 'xlsx' || ext === 'xlsm') {
      const ExcelJS = (await import('exceljs')).default;
      const wb = new ExcelJS.Workbook();
      await wb.xlsx.load(buf as any);
      const parts: string[] = [];
      wb.eachSheet((ws) => {
        const rows: string[] = [];
        ws.eachRow({ includeEmpty: false }, (row) => {
          const vals = (row.values as any[]).slice(1).map((v) => {
            if (v == null) return '';
            if (typeof v === 'object') return v.result ?? v.text ?? (v.richText ? v.richText.map((t: any) => t.text).join('') : v instanceof Date ? v.toISOString() : JSON.stringify(v));
            return String(v);
          });
          rows.push(vals.map((x) => (/[",\n]/.test(x) ? `"${x.replace(/"/g, '""')}"` : x)).join(','));
        });
        parts.push(`--- sheet: ${ws.name} (${rows.length} rows) ---\n${rows.join('\n')}`);
      });
      return { kind: 'spreadsheet', text: clip(parts.join('\n\n')), note: `${parts.length} sheet${parts.length === 1 ? '' : 's'}` };
    }
    if (ext === 'pptx') {
      const zip = await JSZip.loadAsync(buf);
      const slides = Object.keys(zip.files).filter((f) => /^ppt\/slides\/slide\d+\.xml$/.test(f)).sort((a, b) => Number(a.match(/\d+/)![0]) - Number(b.match(/\d+/)![0]));
      const parts: string[] = [];
      for (const [i, f] of slides.entries()) parts.push(`--- slide ${i + 1} ---\n${xmlText(await zip.files[f].async('string'), 'a:t')}`);
      return { kind: 'presentation', text: clip(parts.join('\n\n')), note: `${slides.length} slides` };
    }
    if (ext === 'odt' || ext === 'ods' || ext === 'odp') {
      const zip = await JSZip.loadAsync(buf);
      const xml = (await zip.file('content.xml')?.async('string')) || '';
      const text = xml.replace(/<text:(p|h)[^>]*>/g, '\n').replace(/<table:table-cell[^>]*>/g, '\t').replace(/<[^>]+>/g, '').replace(/&amp;/g, '&').replace(/&lt;/g, '<').replace(/&gt;/g, '>');
      return { kind: ext === 'ods' ? 'spreadsheet' : ext === 'odp' ? 'presentation' : 'document', text: clip(text.trim()) };
    }
    if (ext === 'rtf') {
      const s = buf.toString('latin1');
      const text = s.replace(/\\par[d]?/g, '\n').replace(/\{\\\*[^}]*\}/g, '').replace(/\\'[0-9a-f]{2}/gi, '').replace(/\\[a-z]+-?\d* ?/gi, '').replace(/[{}]/g, '');
      return { kind: 'document', text: clip(text.trim()) };
    }
    if (ext === 'zip' || ext === 'jar' || mime === 'application/zip') {
      const zip = await JSZip.loadAsync(buf);
      const entries = Object.values(zip.files).filter((f) => !f.dir && !f.name.includes('__MACOSX') && !f.name.split('/').some((p) => p.startsWith('.') || p === 'node_modules'));
      const listing = entries.map((f) => f.name);
      const parts: string[] = [`Archive with ${entries.length} files:\n${listing.slice(0, 400).join('\n')}${listing.length > 400 ? '\n…' : ''}`];
      let budget = MAX_TEXT;
      for (const f of entries) {
        if (budget <= 0) break;
        const e = extOf(f.name);
        if (!TEXT_EXT.has(e)) continue;
        const content = await f.async('string');
        if (content.length > 100_000) continue;
        const block = `\n\n--- ${f.name} ---\n${content}`;
        parts.push(block.slice(0, budget));
        budget -= block.length;
      }
      return { kind: 'archive', text: clip(parts.join('')), note: `${entries.length} files` };
    }
    if (ext === 'ipynb') {
      const nb = JSON.parse(buf.toString('utf8'));
      const text = (nb.cells || []).map((c: any) => `# [${c.cell_type}]\n${(Array.isArray(c.source) ? c.source.join('') : c.source) || ''}`).join('\n\n');
      return { kind: 'text', text: clip(text) };
    }
    if (IMAGE_EXT.has(ext) || mime.startsWith('image/')) {
      if (ext === 'svg') return { kind: 'text', text: clip(buf.toString('utf8')) };
      return { kind: 'image', text: '', note: 'image — available to the workflow as a file reference' };
    }
    if (MEDIA_EXT.has(ext) || mime.startsWith('audio/') || mime.startsWith('video/')) {
      return { kind: 'media', text: '', note: 'audio/video — stored, not transcribed' };
    }
    if (TEXT_EXT.has(ext) || mime.startsWith('text/') || /json|xml|javascript|yaml/.test(mime) || looksText(buf)) {
      return { kind: 'text', text: clip(buf.toString('utf8')) };
    }
  } catch (e: any) {
    return { kind: 'binary', text: '', note: `could not read: ${String(e?.message || e).slice(0, 160)}` };
  }
  return { kind: 'binary', text: '', note: 'binary file — stored, contents not readable as text' };
}

/** Render attachments for a prompt, keeping the total under `budget` characters. */
export function attachmentsBlock(files: { name: string; kind: string; size: number; text: string; note?: string }[], budget = 120_000): string {
  if (!files.length) return '';
  const per = Math.max(4000, Math.floor(budget / files.length));
  const parts = files.map((f) => {
    const head = `### Attached file: ${f.name} (${f.kind}, ${(f.size / 1024).toFixed(1)} KB${f.note ? `, ${f.note}` : ''})`;
    if (!f.text) return `${head}\n(no readable text)`;
    const body = f.text.length > per ? f.text.slice(0, per) + `\n[… ${f.text.length - per} more characters not shown]` : f.text;
    return `${head}\n\`\`\`\n${body}\n\`\`\``;
  });
  return `# Attached files\n\n${parts.join('\n\n')}`;
}
