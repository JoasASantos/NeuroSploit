import clsx from 'clsx';
import { ExternalLink, Maximize2, RotateCw, Scan } from 'lucide-react';
import { useEffect, useRef, useState } from 'react';

/**
 * Renders an HTML file from the run's folder in a sandboxed frame, with its CSS and images (served from the same folder).
 * "Fit" lays the page out at 1920×1080 and scales it to the panel, the way a video frame or slide is shown;
 * "Page" lets it lay out at the panel's own width, like a website.
 */
export function HtmlFilePreview({ src, className, toolbar = true }: { src: string; className?: string; toolbar?: boolean }) {
  const box = useRef<HTMLDivElement>(null);
  const [mode, setMode] = useState<'fit' | 'page'>('fit');
  const [size, setSize] = useState({ w: 0, h: 0 });
  const [nonce, setNonce] = useState(0);
  useEffect(() => {
    const el = box.current;
    if (!el) return;
    const ro = new ResizeObserver(() => setSize({ w: el.clientWidth, h: el.clientHeight }));
    ro.observe(el);
    return () => ro.disconnect();
  }, []);
  const W = 1920, H = 1080;
  const scale = size.w && size.h ? Math.min(size.w / W, size.h / H) : 0;
  const btn = (on: boolean) => clsx('h-6 px-2 rounded inline-flex items-center gap-1 text-[11px]', on ? 'bg-lav-400/15 text-lav-200' : 'text-ink-300 hover:bg-white/[0.06]');
  return (
    <div className={clsx('h-full flex flex-col min-h-0', className)}>
      {toolbar && (
        <div className="h-8 flex items-center gap-1 px-2 border-b border-white/[0.05] shrink-0">
          <button className={btn(mode === 'fit')} onClick={() => setMode('fit')} title="Lay out at 1920×1080 and scale to fit (videos, slides, diagrams)">
            <Scan className="size-3.5" /> Fit 1920×1080
          </button>
          <button className={btn(mode === 'page')} onClick={() => setMode('page')} title="Lay out at the panel's width (websites)">
            <Maximize2 className="size-3.5" /> Page
          </button>
          <div className="ml-auto flex items-center gap-0.5">
            <button className={btn(false)} onClick={() => setNonce((n) => n + 1)} title="Replay from the start">
              <RotateCw className="size-3.5" />
            </button>
            <a className={btn(false)} href={src} target="_blank" rel="noreferrer" title="Open in a new tab">
              <ExternalLink className="size-3.5" />
            </a>
          </div>
        </div>
      )}
      <div ref={box} className="flex-1 min-h-0 relative overflow-hidden bg-black/40">
        {mode === 'page' ? (
          <iframe key={`${src}#${nonce}`} src={src} sandbox="allow-scripts" title="HTML preview" className="absolute inset-0 w-full h-full border-0 bg-white" />
        ) : scale > 0 ? (
          <div className="absolute" style={{ width: W * scale, height: H * scale, left: (size.w - W * scale) / 2, top: (size.h - H * scale) / 2 }}>
            <iframe
              key={`${src}#${nonce}`}
              src={src}
              sandbox="allow-scripts"
              title="HTML preview"
              className="border-0 bg-white origin-top-left"
              style={{ width: W, height: H, transform: `scale(${scale})` }}
            />
          </div>
        ) : null}
      </div>
    </div>
  );
}

export const isHtmlFile = (name: string) => /\.html?$/i.test(name);
