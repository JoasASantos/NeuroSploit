/**
 * Download the engagement as a report.
 *
 * Four formats off one gather on the server, so the JSON a pipeline reads and the PDF a client
 * reads cannot disagree about what was found. They are four entries rather than one "export" that
 * guesses: the person choosing knows whether this is going into a ticket, a browser, a pipeline or
 * an envelope, and we do not.
 *
 * Each one shows it is working. The PDF shells out to Typst and takes a second or two, and a menu
 * item that does nothing visible for two seconds is one people click again.
 */
import { useEffect, useRef, useState } from 'react';
import { ChevronDown, Download, Loader2 } from 'lucide-react';
import { download } from '@/lib/api';
import { toast } from '@/components/ui';

const FORMATS: { ext: string; label: string; hint: string }[] = [
  { ext: 'pdf', label: 'PDF', hint: 'The deliverable. Needs Typst on the server.' },
  { ext: 'html', label: 'HTML', hint: 'One file, no network. Opens and prints anywhere.' },
  { ext: 'md', label: 'Markdown', hint: 'For a repository or a ticket.' },
  { ext: 'json', label: 'JSON', hint: 'For whatever comes next.' },
];

export function ReportMenu({ engagementId }: { engagementId: string }) {
  const [open, setOpen] = useState(false);
  const [busy, setBusy] = useState('');
  const box = useRef<HTMLDivElement>(null);

  useEffect(() => {
    if (!open) return;
    const away = (e: MouseEvent) => {
      if (!box.current?.contains(e.target as Node)) setOpen(false);
    };
    const esc = (e: KeyboardEvent) => e.key === 'Escape' && setOpen(false);
    window.addEventListener('mousedown', away);
    window.addEventListener('keydown', esc);
    return () => {
      window.removeEventListener('mousedown', away);
      window.removeEventListener('keydown', esc);
    };
  }, [open]);

  const take = (ext: string) => {
    setBusy(ext);
    download(`/offensive/engagements/${engagementId}/report.${ext}`, `report.${ext}`)
      .then(() => setOpen(false))
      // The PDF's failure is usually "Typst is not installed", which names the fix. Showing it is
      // the whole point; swallowing it would leave somebody clicking a button that never works.
      .catch((e) => toast(String(e.message || e), 'error'))
      .finally(() => setBusy(''));
  };

  return (
    <div className="relative" ref={box}>
      <button
        onClick={() => setOpen((v) => !v)}
        className="flex items-center gap-1 rounded-md border border-edge/[0.08] bg-edge/[0.03] px-2 py-1 text-[11.5px] text-ink-200 transition hover:bg-edge/[0.06]"
      >
        <Download className="size-3" /> Report <ChevronDown className="size-3 text-ink-400" />
      </button>
      {open && (
        <div className="absolute end-0 z-20 mt-1 w-[242px] overflow-hidden rounded-lg border border-edge/[0.09] bg-ink-850 shadow-xl">
          {FORMATS.map((f) => (
            <button
              key={f.ext}
              disabled={!!busy}
              onClick={() => take(f.ext)}
              className="flex w-full items-start gap-2 px-3 py-2 text-start transition hover:bg-edge/[0.05] disabled:opacity-50"
            >
              <span className="min-w-0 flex-1">
                <span className="block text-[12.5px] text-ink-50">{f.label}</span>
                <span className="mt-0.5 block text-[10.5px] leading-snug text-ink-500">{f.hint}</span>
              </span>
              {busy === f.ext && <Loader2 className="mt-0.5 size-3 shrink-0 animate-spin text-ink-400" />}
            </button>
          ))}
        </div>
      )}
    </div>
  );
}
