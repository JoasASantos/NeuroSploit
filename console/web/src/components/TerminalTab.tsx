import { useEffect, useRef, useState } from 'react';
import { Terminal } from '@xterm/xterm';
import { FitAddon } from '@xterm/addon-fit';
import '@xterm/xterm/css/xterm.css';
import { Copy, RotateCcw } from 'lucide-react';
import { auth } from '@/lib/api';
import { toast } from './ui';

/**
 * A shell on this computer, opened in the folder the run works in (its project's repository or the folder
 * holding the files it made). It stays alive while you switch tabs; closing the run panel ends it.
 */
export function TerminalTab({ runId, visible }: { runId: string; visible: boolean }) {
  const box = useRef<HTMLDivElement>(null);
  const term = useRef<Terminal | null>(null);
  const fit = useRef<FitAddon | null>(null);
  const ws = useRef<WebSocket | null>(null);
  const [cwd, setCwd] = useState<{ dir: string; why: string } | null>(null);
  const [state, setState] = useState<'connecting' | 'open' | 'closed'>('connecting');
  const [session, setSession] = useState(0);

  useEffect(() => {
    const el = box.current;
    if (!el) return;
    const t = new Terminal({
      fontFamily: 'ui-monospace, SFMono-Regular, Menlo, monospace',
      fontSize: 12.5,
      cursorBlink: true,
      scrollback: 5000,
      allowProposedApi: false,
      theme: { background: '#0b0b0d', foreground: '#e6e6ea', cursor: '#45b4ff', selectionBackground: '#45b4ff44' },
    });
    const f = new FitAddon();
    t.loadAddon(f);
    t.open(el);
    try {
      f.fit();
    } catch {}
    term.current = t;
    fit.current = f;

    const proto = location.protocol === 'https:' ? 'wss' : 'ws';
    const qs = new URLSearchParams({ token: auth.token || '', runId, cols: String(t.cols), rows: String(t.rows) });
    const sock = new WebSocket(`${proto}://${location.host}/ws/terminal?${qs}`);
    ws.current = sock;
    setState('connecting');
    let opened = false;
    sock.onopen = () => {
      opened = true;
      setState('open');
    };
    sock.onmessage = (e) => {
      const m = JSON.parse(String(e.data));
      if (m.t === 'out') t.write(m.d);
      else if (m.t === 'cwd') setCwd({ dir: m.d, why: m.why });
      else if (m.t === 'exit') t.write('\r\n\x1b[90m[terminal closed]\x1b[0m\r\n');
    };
    sock.onclose = (e) => {
      setState('closed');
      if (!opened && e.code === 1006) t.write('\x1b[90mThe terminal works only on the computer NeuroSploit runs on, for an account allowed to run programs there.\x1b[0m\r\n');
    };
    const input = t.onData((d) => sock.readyState === WebSocket.OPEN && sock.send(JSON.stringify({ t: 'in', d })));
    const resized = t.onResize(({ cols, rows }) => sock.readyState === WebSocket.OPEN && sock.send(JSON.stringify({ t: 'resize', cols, rows })));
    const ro = new ResizeObserver(() => {
      if (el.offsetParent === null) return; // hidden tab: keep the last size
      try {
        f.fit();
      } catch {}
    });
    ro.observe(el);
    return () => {
      ro.disconnect();
      input.dispose();
      resized.dispose();
      sock.close();
      t.dispose();
      term.current = null;
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [runId, session]);

  // Coming back to the tab: fit to the panel and take the keyboard.
  useEffect(() => {
    if (!visible) return;
    const id = requestAnimationFrame(() => {
      try {
        fit.current?.fit();
      } catch {}
      term.current?.focus();
    });
    return () => cancelAnimationFrame(id);
  }, [visible]);

  return (
    <div className="h-full flex flex-col min-h-0 bg-[#0b0b0d]">
      <div className="h-8 shrink-0 flex items-center gap-2 px-3 border-b border-white/[0.05] text-[11.5px] text-ink-400">
        <span className={`size-1.5 rounded-full ${state === 'open' ? 'bg-ok' : state === 'connecting' ? 'bg-warn animate-pulse' : 'bg-ink-500'}`} />
        <span className="font-mono truncate text-ink-300" title={cwd ? `${cwd.dir} (${cwd.why})` : undefined}>
          {cwd ? cwd.dir : 'Connecting…'}
        </span>
        {cwd && <span className="shrink-0 text-ink-500">· {cwd.why}</span>}
        <div className="ml-auto flex items-center gap-0.5">
          {cwd && (
            <button title="Copy folder path" onClick={() => navigator.clipboard.writeText(cwd.dir).then(() => toast('Path copied', 'ok'))} className="size-6 grid place-items-center rounded hover:text-ink-50 hover:bg-white/[0.06]">
              <Copy className="size-3.5" />
            </button>
          )}
          <button title="New terminal" onClick={() => setSession((s) => s + 1)} className="size-6 grid place-items-center rounded hover:text-ink-50 hover:bg-white/[0.06]">
            <RotateCcw className="size-3.5" />
          </button>
        </div>
      </div>
      <div ref={box} className="flex-1 min-h-0 px-2 py-1.5" />
    </div>
  );
}

