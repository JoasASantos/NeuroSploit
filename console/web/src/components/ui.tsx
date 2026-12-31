import clsx from 'clsx';
import { Logo as BrandLogo, modelLogo } from './logos';
import { AnimatePresence, motion } from 'motion/react';
import { Check, ChevronDown, Loader2, Search, Users, X } from 'lucide-react';
import { forwardRef, useEffect, useMemo, useRef, useState, type ButtonHTMLAttributes, type ReactNode } from 'react';
import { createPortal } from 'react-dom';
import ReactMarkdown from 'react-markdown';
import remarkGfm from 'remark-gfm';
import { modelLabel, useApp } from '@/lib/store';

// ---------------------------------------------------------------- Button

type Variant = 'primary' | 'secondary' | 'ghost' | 'danger' | 'accent';
interface BtnProps extends ButtonHTMLAttributes<HTMLButtonElement> {
  variant?: Variant;
  size?: 'sm' | 'md' | 'lg';
  loading?: boolean;
  icon?: ReactNode;
}

export const Button = forwardRef<HTMLButtonElement, BtnProps>(function Button(
  { variant = 'secondary', size = 'md', loading, icon, className, children, disabled, ...rest },
  ref,
) {
  return (
    <button
      ref={ref}
      disabled={disabled || loading}
      className={clsx(
        'inline-flex items-center justify-center gap-1.5 rounded-lg font-medium transition-all select-none whitespace-nowrap',
        'disabled:opacity-50 disabled:pointer-events-none active:scale-[0.98]',
        size === 'sm' && 'h-7 px-2.5 text-[12px]',
        size === 'md' && 'h-8.5 px-3.5 text-[13px]',
        size === 'lg' && 'h-10 px-5 text-[14px]',
        variant === 'primary' && 'bg-ink-50 text-ink-950 hover:bg-white shadow-[0_1px_0_0_rgba(255,255,255,.4)_inset]',
        variant === 'accent' && 'bg-lav-400 text-ink-950 hover:bg-lav-300 shadow-[0_0_24px_-6px_rgba(183,156,255,.7)]',
        variant === 'secondary' && 'bg-ink-750 text-ink-100 border border-white/[0.08] hover:bg-ink-700 hover:border-white/[0.12]',
        variant === 'ghost' && 'text-ink-200 hover:bg-white/[0.05] hover:text-ink-50',
        variant === 'danger' && 'bg-bad/10 text-bad border border-bad/20 hover:bg-bad/20',
        className,
      )}
      {...rest}
    >
      {loading ? <Loader2 className="size-3.5 animate-spin" /> : icon}
      {children}
    </button>
  );
});

export function IconButton({ className, active, ...rest }: ButtonHTMLAttributes<HTMLButtonElement> & { active?: boolean }) {
  return (
    <button
      className={clsx(
        'inline-grid place-items-center size-8 rounded-lg text-ink-300 hover:text-ink-50 hover:bg-white/[0.06] transition disabled:opacity-40',
        active && 'bg-white/[0.08] text-ink-50',
        className,
      )}
      {...rest}
    />
  );
}

// ---------------------------------------------------------------- status

const STATUS: Record<string, { label: string; cls: string; dot: string }> = {
  idle: { label: 'Idle', cls: 'text-ink-300 bg-white/[0.04] border-white/[0.06]', dot: 'bg-ink-400' },
  queued: { label: 'Queued', cls: 'text-ink-300 bg-white/[0.04] border-white/[0.06]', dot: 'bg-ink-400' },
  running: { label: 'Running', cls: 'text-lav-300 bg-lav-400/10 border-lav-400/20', dot: 'bg-lav-400 animate-pulse' },
  waiting: { label: 'Waiting', cls: 'text-warn bg-warn/10 border-warn/20', dot: 'bg-warn animate-pulse' },
  done: { label: 'Done', cls: 'text-ok bg-ok/10 border-ok/20', dot: 'bg-ok' },
  completed: { label: 'Completed', cls: 'text-ok bg-ok/10 border-ok/20', dot: 'bg-ok' },
  error: { label: 'Error', cls: 'text-bad bg-bad/10 border-bad/20', dot: 'bg-bad' },
  failed: { label: 'Failed', cls: 'text-bad bg-bad/10 border-bad/20', dot: 'bg-bad' },
  paused: { label: 'Paused', cls: 'text-warn bg-warn/10 border-warn/20', dot: 'bg-warn' },
  skipped: { label: 'Skipped', cls: 'text-ink-400 bg-white/[0.03] border-white/[0.05]', dot: 'bg-ink-500' },
  cancelled: { label: 'Cancelled', cls: 'text-ink-300 bg-white/[0.04] border-white/[0.06]', dot: 'bg-ink-400' },
};

/** A run that ran out of usage is paused, not failed: it goes on by itself when the limit resets. */
export const runStatus = (status: string, error?: string | null) => (status === 'failed' && /resumes this run by itself/.test(error || '') ? 'paused' : status);

export function StatusBadge({ status, className }: { status: string; className?: string }) {
  const s = STATUS[status] || STATUS.idle;
  return (
    <span className={clsx('inline-flex items-center gap-1.5 rounded-full border px-2 py-0.5 text-[11px] font-medium', s.cls, className)}>
      <span className={clsx('size-1.5 rounded-full', s.dot)} />
      {s.label}
    </span>
  );
}

export const Spinner = ({ className }: { className?: string }) => <Loader2 className={clsx('animate-spin', className || 'size-4')} />;

export function TokenPill({ input, output, className }: { input: number; output: number; className?: string }) {
  const f = (n: number) => (n >= 1000 ? `${(n / 1000).toFixed(n >= 10000 ? 0 : 1)}k` : String(n));
  return (
    <span className={clsx('inline-flex items-center gap-2 font-mono text-[11px] text-ink-300', className)} title={`${input.toLocaleString()} input · ${output.toLocaleString()} output tokens`}>
      <span className="inline-flex items-center gap-1">
        <span className="text-ink-500">↑</span>
        {f(input)}
      </span>
      <span className="inline-flex items-center gap-1">
        <span className="text-ink-500">↓</span>
        {f(output)}
      </span>
    </span>
  );
}

// ---------------------------------------------------------------- Modal

export function Modal({ open, onClose, title, children, width = 520, footer }: { open: boolean; onClose: () => void; title?: ReactNode; children: ReactNode; width?: number; footer?: ReactNode }) {
  useEffect(() => {
    if (!open) return;
    const k = (e: KeyboardEvent) => e.key === 'Escape' && onClose();
    window.addEventListener('keydown', k);
    return () => window.removeEventListener('keydown', k);
  }, [open, onClose]);
  return createPortal(
    <AnimatePresence>
      {open && (
        <motion.div className="fixed inset-0 z-50 grid place-items-center p-6" initial={{ opacity: 0 }} animate={{ opacity: 1 }} exit={{ opacity: 0 }}>
          <div className="absolute inset-0 bg-black/60 backdrop-blur-sm" onClick={onClose} />
          <motion.div
            className="relative panel shadow-2xl shadow-black/60 max-h-[88vh] flex flex-col w-full"
            style={{ maxWidth: width }}
            initial={{ y: 16, scale: 0.97, opacity: 0 }}
            animate={{ y: 0, scale: 1, opacity: 1 }}
            exit={{ y: 8, scale: 0.98, opacity: 0 }}
            transition={{ type: 'spring', stiffness: 420, damping: 32 }}
          >
            {title && (
              <div className="flex items-center justify-between px-5 pt-4 pb-3 border-b border-white/[0.05]">
                <div className="text-[15px] font-semibold text-ink-50">{title}</div>
                <IconButton onClick={onClose}>
                  <X className="size-4" />
                </IconButton>
              </div>
            )}
            <div className="p-5 overflow-auto">{children}</div>
            {footer && <div className="px-5 py-3 border-t border-white/[0.05] flex justify-end gap-2">{footer}</div>}
          </motion.div>
        </motion.div>
      )}
    </AnimatePresence>,
    document.body,
  );
}

// ---------------------------------------------------------------- Popover / dropdown

export function Popover({ trigger, children, align = 'left', width = 300, open: ctrlOpen, onOpenChange }: { trigger: (open: boolean) => ReactNode; children: (close: () => void) => ReactNode; align?: 'left' | 'right'; width?: number; open?: boolean; onOpenChange?: (o: boolean) => void }) {
  const [inner, setInner] = useState(false);
  const open = ctrlOpen ?? inner;
  const setOpen = (o: boolean) => (onOpenChange ? onOpenChange(o) : setInner(o));
  const ref = useRef<HTMLDivElement>(null);
  const [pos, setPos] = useState<{ top?: number; bottom?: number; left: number; up: boolean }>({ top: 0, left: 0, up: false });
  useEffect(() => {
    if (!open) return;
    const r = ref.current!.getBoundingClientRect();
    const up = r.bottom + 360 > window.innerHeight && r.top > 360;
    const left = align === 'right' ? r.right - width : r.left;
    const l = Math.max(8, Math.min(left, window.innerWidth - width - 8));
    setPos(up ? { bottom: window.innerHeight - r.top + 6, left: l, up } : { top: r.bottom + 6, left: l, up });
    const close = (e: MouseEvent) => {
      const t = e.target as HTMLElement;
      if (!ref.current?.contains(t) && !t.closest('[data-popover]')) setOpen(false);
    };
    window.addEventListener('mousedown', close);
    return () => window.removeEventListener('mousedown', close);
  }, [open]);
  return (
    <div ref={ref} className="inline-flex nodrag" onClick={(e) => e.stopPropagation()}>
      <div onClick={() => setOpen(!open)} className="contents">
        {trigger(open)}
      </div>
      {open &&
        createPortal(
          <motion.div
            data-popover
            initial={{ opacity: 0, y: pos.up ? 4 : -4 }}
            animate={{ opacity: 1, y: 0 }}
            className="fixed z-[60] panel shadow-2xl shadow-black/70 overflow-hidden"
            style={{ top: pos.top, bottom: pos.bottom, left: pos.left, width }}
          >
            {children(() => setOpen(false))}
          </motion.div>,
          document.body,
        )}
    </div>
  );
}

// ---------------------------------------------------------------- ModelPicker

export function ModelPicker({
  providerId,
  model,
  onChange,
  allowDefault = true,
  compact,
  className,
}: {
  providerId?: string;
  model?: string;
  onChange: (providerId: string | undefined, model: string | undefined) => void;
  allowDefault?: boolean;
  compact?: boolean;
  className?: string;
}) {
  const providers = useApp((s) => s.providers);
  const [q, setQ] = useState('');
  const lbl = modelLabel(providers, providerId, model);
  const [showAll, setShowAll] = useState(false);
  const hiddenCount = providers.reduce((n, p) => n + p.models.filter((m) => m.status === 'unavailable').length, 0);
  const groups = useMemo(
    () =>
      providers
        .map((p) => ({ p, models: p.models.filter((m) => (showAll || m.status !== 'unavailable' || (p.id === providerId && m.id === model)) && (!q || `${m.id} ${m.name} ${p.name}`.toLowerCase().includes(q.toLowerCase()))) }))
        .filter((g) => g.models.length),
    [providers, q, showAll, providerId, model],
  );
  return (
    <Popover
      width={320}
      align={compact ? 'right' : 'left'}
      trigger={() => (
        <button
          className={clsx(
            'inline-flex items-center gap-1.5 min-w-0 transition',
            compact ? 'text-[12px] text-ink-200 hover:text-ink-50' : 'field justify-between hover:border-white/15',
            className,
          )}
        >
          <ProviderGlyph color={lbl.color} logo={lbl.logo} />
          <span className="truncate">{lbl.text}</span>
          <ChevronDown className="size-3 shrink-0 text-ink-400" />
        </button>
      )}
    >
      {(close) => (
        <div>
          <div className="flex items-center gap-2 px-3 py-2 border-b border-white/[0.06]">
            <Search className="size-3.5 text-ink-400" />
            <input autoFocus value={q} onChange={(e) => setQ(e.target.value)} placeholder="Search models…" className="bg-transparent outline-none text-[13px] flex-1 placeholder:text-ink-400" />
          </div>
          <div className="max-h-[320px] overflow-auto p-1">
            {allowDefault && !q && (
              <PickRow
                active={!providerId}
                onClick={() => {
                  onChange(undefined, undefined);
                  close();
                }}
              >
                <ProviderGlyph color="#8e8e98" /> Default model
              </PickRow>
            )}
            {groups.map(({ p, models }) => (
              <div key={p.id} className="mt-1">
                <div className="px-2.5 pt-2 pb-1 text-[10.5px] uppercase tracking-wider text-ink-400 flex items-center gap-1.5">
                  <ProviderGlyph color={p.color} logo={p.logo} className="!size-3" />
                  {p.name}
                </div>
                {models.map((m) => (
                  <PickRow
                    key={m.id}
                    active={providerId === p.id && model === m.id}
                    onClick={() => {
                      onChange(p.id, m.id);
                      close();
                    }}
                  >
                    <ProviderGlyph color="#5b5b66" logo={modelLogo(m.id) || p.logo} className="!size-3.5 opacity-90" />
                    <span className={clsx('truncate', m.status === 'unavailable' && 'opacity-50')}>{m.name}</span>
                    {m.status === 'ok' && <span className="size-1.5 rounded-full bg-ok shrink-0" title="Verified for this account" />}
                    {m.status === 'unavailable' && <span className="text-[10px] text-ink-500 shrink-0" title={m.note}>not on plan</span>}
                    {m.name !== m.id && <span className="ml-auto pl-2 font-mono text-[10px] text-ink-400 truncate max-w-[120px]">{m.id}</span>}
                  </PickRow>
                ))}
              </div>
            ))}
            {!groups.length && <div className="px-3 py-6 text-center text-[12px] text-ink-400">No models. Connect a provider first.</div>}
            {hiddenCount > 0 && (
              <button onMouseDown={(e) => e.preventDefault()} onClick={() => setShowAll((v) => !v)} className="w-full mt-1 px-2.5 py-2 text-left text-[11.5px] text-ink-400 hover:text-ink-100 border-t border-white/[0.05]">
                {showAll ? 'Hide' : 'Show'} {hiddenCount} model{hiddenCount === 1 ? '' : 's'} your plans can't use
              </button>
            )}
          </div>
        </div>
      )}
    </Popover>
  );
}

/** Multi-select of models the planner may cast agents from ("the team"). Empty = planner picks from every connected model. */
export function TeamPicker({ value, onChange }: { value: { providerId: string; model: string }[]; onChange: (v: { providerId: string; model: string }[]) => void }) {
  const providers = useApp((s) => s.providers);
  const [q, setQ] = useState('');
  const valid = value.filter((t) => providers.some((p) => p.id === t.providerId && p.models.some((m) => m.id === t.model)));
  const has = (pid: string, mid: string) => valid.some((t) => t.providerId === pid && t.model === mid);
  const toggle = (pid: string, mid: string) => onChange(has(pid, mid) ? valid.filter((t) => !(t.providerId === pid && t.model === mid)) : [...valid, { providerId: pid, model: mid }].slice(0, 8));
  const [showAll, setShowAll] = useState(false);
  const hiddenCount = providers.reduce((n, p) => n + p.models.filter((m) => m.status === 'unavailable').length, 0);
  const groups = useMemo(
    () =>
      providers
        .map((p) => ({ p, models: p.models.filter((m) => m.id !== 'default' && (showAll || m.status !== 'unavailable' || has(p.id, m.id)) && (!q || `${m.id} ${m.name} ${p.name}`.toLowerCase().includes(q.toLowerCase()))) }))
        .filter((g) => g.models.length),
    [providers, q, showAll, value],
  );
  const labels = valid.map((t) => {
    const p = providers.find((x) => x.id === t.providerId)!;
    const m = p.models.find((x) => x.id === t.model);
    return { key: `${t.providerId}::${t.model}`, logo: modelLogo(t.model) || p.logo, color: p.color, name: m?.name || t.model, via: p.name };
  });
  return (
    <Popover
      width={340}
      align="right"
      trigger={() => (
        <button className="inline-flex items-center gap-1.5 text-[12px] text-ink-200 hover:text-ink-50 transition min-w-0 max-w-full" title={labels.length ? labels.map((l, i) => `${l.name} · ${l.via}${i === 0 ? ' (plans)' : ''}`).join('\n') : 'Default model'}>
          {labels.length > 1 ? (
            <span className="flex shrink-0 -space-x-1 @[375px]:@max-[455px]:[&>span:not(:first-child)]:hidden">
              {labels.slice(0, 4).map((l) => (
                <span key={l.key} className="size-[18px] rounded-full bg-ink-900 ring-1 ring-white/10 grid place-items-center">
                  <ProviderGlyph color={l.color} logo={l.logo} className="!size-3" />
                </span>
              ))}
            </span>
          ) : labels.length === 1 ? (
            <ProviderGlyph color={labels[0].color} logo={labels[0].logo} />
          ) : (
            <ProviderGlyph color="#8e8e98" />
          )}
          <span className="truncate">{labels[0]?.name || 'Default model'}</span>
          {labels.length > 1 && <span className="shrink-0">+{labels.length - 1}</span>}
          <ChevronDown className="size-3 shrink-0 text-ink-400" />
        </button>
      )}
    >
      {() => (
        <div>
          <div className="px-3 pt-2.5 pb-2 border-b border-white/[0.06]">
            <div className="flex items-center justify-between">
              <span className="text-[12.5px] font-medium text-ink-50">Models</span>
              {!!valid.length && (
                <button className="text-[11.5px] text-ink-400 hover:text-ink-100" onClick={() => onChange([])}>
                  Clear
                </button>
              )}
            </div>
            <p className="text-[11.5px] text-ink-400 mt-0.5 leading-snug">Pick one or more. The first plans the workflow; with several, each agent gets the best fit: the strongest for building, faster ones for research and parallel work.</p>
            {!!labels.length && (
              <div className="flex flex-wrap gap-1 mt-2">
                {labels.map((l) => (
                  <span key={l.key} className="inline-flex items-center gap-1 rounded-md bg-white/[0.05] border border-white/[0.07] pl-1.5 pr-1 py-0.5 text-[11px] text-ink-100">
                    <ProviderGlyph color={l.color} logo={l.logo} className="!size-3" />
                    {l.name}
                    {l.key === labels[0].key && labels.length > 1 && <span className="text-[9.5px] uppercase tracking-wide text-lav-300">plans</span>}
                    <button className="text-ink-400 hover:text-ink-50" onClick={() => { const [pid, mid] = [l.key.split('::')[0], l.key.slice(l.key.indexOf('::') + 2)]; toggle(pid, mid); }}>
                      <X className="size-3" />
                    </button>
                  </span>
                ))}
              </div>
            )}
          </div>
          <div className="flex items-center gap-2 px-3 py-2 border-b border-white/[0.06]">
            <Search className="size-3.5 text-ink-400" />
            <input autoFocus value={q} onChange={(e) => setQ(e.target.value)} placeholder="Search models…" className="bg-transparent outline-none text-[13px] flex-1 placeholder:text-ink-400" />
          </div>
          <div className="max-h-[300px] overflow-auto p-1">
            {groups.map(({ p, models }) => (
              <div key={p.id} className="mt-1">
                <div className="px-2.5 pt-2 pb-1 text-[10.5px] uppercase tracking-wider text-ink-400 flex items-center gap-1.5">
                  <ProviderGlyph color={p.color} logo={p.logo} className="!size-3" />
                  {p.name}
                </div>
                {models.map((m) => (
                  <PickRow key={m.id} active={has(p.id, m.id)} onClick={() => toggle(p.id, m.id)}>
                    <ProviderGlyph color="#5b5b66" logo={modelLogo(m.id) || p.logo} className="!size-3.5 opacity-90" />
                    <span className={clsx('truncate', m.status === 'unavailable' && 'opacity-50')}>{m.name}</span>
                    {m.status === 'ok' && <span className="size-1.5 rounded-full bg-ok shrink-0" title="Verified for this account" />}
                    {m.status === 'unavailable' && <span className="text-[10px] text-ink-500 shrink-0" title={m.note}>not on plan</span>}
                    {m.name !== m.id && <span className="ml-auto pl-2 font-mono text-[10px] text-ink-400 truncate max-w-[110px]">{m.id}</span>}
                  </PickRow>
                ))}
              </div>
            ))}
            {!groups.length && <div className="px-3 py-6 text-center text-[12px] text-ink-400">No models. Connect a provider first.</div>}
            {hiddenCount > 0 && (
              <button onMouseDown={(e) => e.preventDefault()} onClick={() => setShowAll((v) => !v)} className="w-full mt-1 px-2.5 py-2 text-left text-[11.5px] text-ink-400 hover:text-ink-100 border-t border-white/[0.05]">
                {showAll ? 'Hide' : 'Show'} {hiddenCount} model{hiddenCount === 1 ? '' : 's'} your plans can't use
              </button>
            )}
          </div>
        </div>
      )}
    </Popover>
  );
}

function PickRow({ active, children, onClick }: { active?: boolean; children: ReactNode; onClick: () => void }) {
  return (
    <button onClick={onClick} className={clsx('w-full flex items-center gap-2 px-2.5 py-1.5 rounded-md text-[12.5px] text-left hover:bg-white/[0.06]', active ? 'text-ink-50' : 'text-ink-200')}>
      {children}
      {active && <Check className="size-3.5 text-lav-400 shrink-0 ml-1" />}
    </button>
  );
}

export function ProviderGlyph({ color, logo, className }: { color: string; logo?: string; className?: string }) {
  return <BrandLogo name={logo} fallbackColor={color} className={className} />;
}

// ---------------------------------------------------------------- Select

export function Select({ value, onChange, options, className }: { value: string; onChange: (v: string) => void; options: { value: string; label: string }[]; className?: string }) {
  return (
    <div className={clsx('relative', className)}>
      <select value={value} onChange={(e) => onChange(e.target.value)} className="field appearance-none pr-8 cursor-pointer">
        {options.map((o) => (
          <option key={o.value} value={o.value} className="bg-ink-800">
            {o.label}
          </option>
        ))}
      </select>
      <ChevronDown className="size-3.5 text-ink-400 absolute right-2.5 top-1/2 -translate-y-1/2 pointer-events-none" />
    </div>
  );
}

export function Segmented<T extends string>({ value, onChange, options, className }: { value: T; onChange: (v: T) => void; options: { value: T; label: ReactNode }[]; className?: string }) {
  return (
    <div className={clsx('inline-flex p-0.5 rounded-lg bg-ink-750 border border-white/[0.06]', className)}>
      {options.map((o) => (
        <button
          type="button"
          key={o.value}
          onClick={() => onChange(o.value)}
          className={clsx('px-2.5 h-7 rounded-md text-[12px] font-medium transition inline-flex items-center gap-1.5', value === o.value ? 'bg-ink-600 text-ink-50 shadow' : 'text-ink-300 hover:text-ink-100')}
        >
          {o.label}
        </button>
      ))}
    </div>
  );
}

export function Toggle({ checked, onChange }: { checked: boolean; onChange: (v: boolean) => void }) {
  return (
    <button onClick={() => onChange(!checked)} className={clsx('relative shrink-0 w-8 h-[18px] rounded-full transition', checked ? 'bg-lav-400' : 'bg-ink-600')}>
      <span className={clsx('absolute top-0.5 size-3.5 rounded-full bg-white transition-all shadow', checked ? 'left-[16px]' : 'left-0.5')} />
    </button>
  );
}

// ---------------------------------------------------------------- Markdown

/** A file's YAML front matter (--- … --- at the top) shows as a code block, not as a giant heading. */
function frontMatterAsCode(md: string): string {
  const m = typeof md === 'string' ? md.match(/^\uFEFF?---[ \t]*\r?\n([\s\S]*?)\r?\n---[ \t]*(?:\r?\n|$)/) : null;
  return m ? '```yaml\n' + m[1] + '\n```\n\n' + md.slice(m[0].length) : md;
}

export function Markdown({ children, className }: { children: string; className?: string }) {
  return (
    <div className={clsx('md', className)}>
      <ReactMarkdown remarkPlugins={[remarkGfm]} components={{ a: (p) => <a {...p} target="_blank" rel="noreferrer" /> }}>
        {frontMatterAsCode(children)}
      </ReactMarkdown>
    </div>
  );
}

export function Empty({ icon, title, children, action }: { icon?: ReactNode; title: string; children?: ReactNode; action?: ReactNode }) {
  return (
    <div className="flex flex-col items-center justify-center text-center py-16 px-6">
      {icon && <div className="size-12 rounded-2xl bg-ink-750 border border-white/[0.06] grid place-items-center text-ink-300 mb-4">{icon}</div>}
      <div className="text-[15px] font-semibold text-ink-50">{title}</div>
      {children && <div className="text-[13px] text-ink-300 mt-1.5 max-w-sm">{children}</div>}
      {action && <div className="mt-5">{action}</div>}
    </div>
  );
}

export function Logo({ className, withText = true }: { className?: string; withText?: boolean }) {
  return (
    <div className={clsx('flex items-center gap-2.5', className)}>
      <svg viewBox="0 0 32 32" className="size-7">
        <defs>
          <linearGradient id="lg" x1="0" y1="0" x2="1" y2="1">
            <stop offset="0" stopColor="#e3d9ff" />
            <stop offset="1" stopColor="#9d7bff" />
          </linearGradient>
        </defs>
        <rect width="32" height="32" rx="9" fill="#18181b" stroke="rgba(255,255,255,.08)" />
        <path d="M9 10 C 16 10, 16 22, 16 22 M23 10 C 16 10, 16 22, 16 22" stroke="url(#lg)" strokeWidth="1.8" fill="none" />
        <circle cx="9" cy="10" r="2.6" fill="#e3d9ff" />
        <circle cx="23" cy="10" r="2.6" fill="#b79cff" />
        <circle cx="16" cy="22.5" r="2.8" fill="#9d7bff" />
      </svg>
      {withText && <span className="text-[15px] font-semibold tracking-tight text-ink-50">NeuroSploit</span>}
    </div>
  );
}

export function toast(message: string, kind: 'ok' | 'error' | 'info' = 'info') {
  window.dispatchEvent(new CustomEvent('neurosploit:toast', { detail: { message, kind } }));
}

export function Toaster() {
  const [items, setItems] = useState<{ id: number; message: string; kind: string }[]>([]);
  useEffect(() => {
    const h = (e: Event) => {
      const d = (e as CustomEvent).detail;
      const id = Date.now() + Math.random();
      setItems((x) => [...x, { id, ...d }]);
      setTimeout(() => setItems((x) => x.filter((i) => i.id !== id)), 4200);
    };
    window.addEventListener('neurosploit:toast', h);
    return () => window.removeEventListener('neurosploit:toast', h);
  }, []);
  return createPortal(
    <div className="fixed bottom-5 right-5 z-[80] flex flex-col gap-2 items-end">
      <AnimatePresence>
        {items.map((t) => (
          <motion.div
            key={t.id}
            initial={{ opacity: 0, y: 12, scale: 0.96 }}
            animate={{ opacity: 1, y: 0, scale: 1 }}
            exit={{ opacity: 0, x: 20 }}
            className={clsx(
              'panel px-4 py-2.5 text-[13px] shadow-2xl shadow-black/60 max-w-sm flex items-center gap-2',
              t.kind === 'error' && 'border-bad/30 text-bad',
              t.kind === 'ok' && 'border-ok/25 text-ink-50',
            )}
          >
            {t.kind === 'ok' && <Check className="size-4 text-ok" />}
            {t.message}
          </motion.div>
        ))}
      </AnimatePresence>
    </div>,
    document.body,
  );
}
