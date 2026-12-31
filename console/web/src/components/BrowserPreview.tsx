import clsx from 'clsx';
import { ArrowLeft, ArrowRight, Code2, ExternalLink, Lock, Monitor, RotateCw, Smartphone, Tablet } from 'lucide-react';
import { useEffect, useMemo, useRef, useState } from 'react';

const PREVIEW_FRAME = '/api/preview-frame';

/** Hands the page to a preview frame once it says it is ready. Returns how to stop waiting. */
function sendWhenReady(target: () => Window | null, html: string) {
  const stop = () => window.removeEventListener('message', onMessage);
  const onMessage = (e: MessageEvent) => {
    const to = target();
    if (!to || e.source !== to || e.data !== 'neurosploit-preview-ready') return;
    stop();
    to.postMessage({ neurosploitPreview: html }, '*');
  };
  window.addEventListener('message', onMessage);
  return stop;
}

/**
 * Embedded browser that renders agent-generated HTML. While the agent is still
 * streaming, the document is re-rendered every ~700ms so the site visibly
 * "comes to life".
 */
export function BrowserPreview({ html, streaming, title = 'preview', className }: { html?: string; streaming?: boolean; title?: string; className?: string }) {
  const [device, setDevice] = useState<'desktop' | 'tablet' | 'mobile'>('desktop');
  const [view, setView] = useState<'page' | 'code'>('page');
  const [shown, setShown] = useState<string | undefined>(html);
  const [nonce, setNonce] = useState(0);
  const last = useRef(0);
  const pending = useRef<number | null>(null);
  const frame = useRef<HTMLIFrameElement>(null);
  const version = useRef(0);

  // Throttle iframe updates while streaming to avoid flicker.
  useEffect(() => {
    if (!streaming) {
      setShown(html);
      return;
    }
    const wait = Math.max(0, 700 - (Date.now() - last.current));
    if (pending.current) window.clearTimeout(pending.current);
    pending.current = window.setTimeout(() => {
      last.current = Date.now();
      setShown(html);
    }, wait);
    return () => {
      if (pending.current) window.clearTimeout(pending.current);
    };
  }, [html, streaming]);

  // Each version of the page loads the empty frame again and is written into it.
  useEffect(() => {
    const el = frame.current;
    if (view !== 'page' || !shown || !el) return;
    const stop = sendWhenReady(() => el.contentWindow, shown);
    el.src = `${PREVIEW_FRAME}?v=${++version.current}`;
    return stop;
  }, [shown, view, nonce]);

  const slug = useMemo(() => title.toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '').slice(0, 40) || 'preview', [title]);
  const openTab = () => {
    if (!html) return;
    // Never a blob: URL, which would run the page as NeuroSploit itself, with this browser's sign-in.
    const tab = window.open(PREVIEW_FRAME, '_blank');
    if (tab) sendWhenReady(() => tab, html);
  };
  const width = device === 'desktop' ? '100%' : device === 'tablet' ? 820 : 390;
  const bytes = html ? new Blob([html]).size : 0;

  return (
    <div className={clsx('flex flex-col h-full rounded-2xl overflow-hidden border border-white/[0.07] bg-ink-850 shadow-2xl shadow-black/50', className)}>
      {/* chrome */}
      <div className="flex items-center gap-2 px-3 h-11 border-b border-white/[0.06] bg-ink-800">
        <div className="flex gap-1.5 mr-1">
          <span className="size-3 rounded-full bg-[#ff5f57]" />
          <span className="size-3 rounded-full bg-[#febc2e]" />
          <span className="size-3 rounded-full bg-[#28c840]" />
        </div>
        <ArrowLeft className="size-4 text-ink-500" />
        <ArrowRight className="size-4 text-ink-500" />
        <button onClick={() => setNonce((n) => n + 1)} className="text-ink-300 hover:text-ink-50" title="Reload">
          <RotateCw className={clsx('size-3.5', streaming && 'animate-spin')} />
        </button>
        <div className="flex-1 mx-2 h-7 rounded-lg bg-ink-900 border border-white/[0.05] flex items-center gap-2 px-3 text-[12px] text-ink-300 min-w-0 relative overflow-hidden">
          <Lock className="size-3 text-ok shrink-0" />
          <span className="truncate">
            <span className="text-ink-500">https://</span>
            {slug}.neurosploit.local
          </span>
          {streaming && <span className="absolute inset-x-0 bottom-0 h-[2px] shimmer" />}
        </div>
        <div className="flex items-center gap-0.5">
          {(
            [
              ['desktop', Monitor],
              ['tablet', Tablet],
              ['mobile', Smartphone],
            ] as const
          ).map(([d, I]) => (
            <button key={d} onClick={() => setDevice(d)} className={clsx('size-7 grid place-items-center rounded-md', device === d ? 'bg-white/10 text-ink-50' : 'text-ink-400 hover:text-ink-100')}>
              <I className="size-3.5" />
            </button>
          ))}
          <button onClick={() => setView(view === 'page' ? 'code' : 'page')} className={clsx('size-7 grid place-items-center rounded-md ml-1', view === 'code' ? 'bg-white/10 text-ink-50' : 'text-ink-400 hover:text-ink-100')} title="View source">
            <Code2 className="size-3.5" />
          </button>
          <button onClick={openTab} disabled={!html} className="size-7 grid place-items-center rounded-md text-ink-400 hover:text-ink-100 disabled:opacity-30" title="Open in new tab">
            <ExternalLink className="size-3.5" />
          </button>
        </div>
      </div>

      {/* viewport */}
      <div className="flex-1 min-h-0 relative bg-ink-900 dots-bg flex justify-center overflow-auto">
        {!shown ? (
          <div className="absolute inset-0 grid place-items-center">
            <div className="text-center">
              <div className="mx-auto mb-4 w-56 space-y-2">
                {[80, 100, 64, 90].map((w, i) => (
                  <div key={i} className="h-2.5 rounded-full bg-white/[0.05] overflow-hidden" style={{ width: `${w}%` }}>
                    <div className="h-full shimmer" />
                  </div>
                ))}
              </div>
              <div className="text-[13px] text-ink-300">{streaming ? 'Agent is writing the page…' : 'No page yet. Runs that produce HTML render here.'}</div>
            </div>
          </div>
        ) : view === 'code' ? (
          <pre className="w-full p-4 text-[11.5px] font-mono text-ink-200 whitespace-pre-wrap break-all">{html}</pre>
        ) : (
          <div className="h-full transition-all duration-300" style={{ width, maxWidth: '100%', padding: device === 'desktop' ? 0 : '16px 0' }}>
            <iframe
              key={nonce}
              ref={frame}
              title="preview"
              sandbox="allow-scripts allow-forms allow-modals allow-popups"
              className={clsx('w-full h-full bg-white', device !== 'desktop' && 'rounded-2xl border-[6px] border-ink-700 shadow-2xl')}
            />
          </div>
        )}
      </div>
      <div className="h-7 px-3 flex items-center justify-between text-[10.5px] font-mono text-ink-400 border-t border-white/[0.05] bg-ink-800">
        <span>{streaming ? '● live — rendering as the agent writes' : shown ? '● ready' : '○ idle'}</span>
        <span>{bytes ? `${(bytes / 1024).toFixed(1)} KB` : ''}</span>
      </div>
    </div>
  );
}
