import { CHAT_COMMANDS, type ChatCommand } from '@/lib/commands';
import clsx from 'clsx';
import { AnimatePresence, motion } from 'motion/react';
import { ArrowUp, File, FileArchive, FileAudio, FileImage, FileSpreadsheet, FileText, Loader2, Mic, MicOff, Paperclip, Presentation, Radar, Sparkles, X, AlertTriangle, Upload as UploadIcon, AtSign, MessageSquare, KeyRound, History } from 'lucide-react';
import { useCallback, useEffect, useMemo, useRef, useState, type ReactNode } from 'react';
import { useNavigate } from 'react-router-dom';
import { auth } from '@/lib/api';
import { useApp } from '@/lib/store';
import { usePlaybooks } from '@/lib/playbooks';
import type { Skill, Upload } from '@/lib/types';

interface Pending {
  key: string;
  name: string;
  size: number;
  status: 'uploading' | 'ready' | 'error';
  upload?: Upload;
  error?: string;
}

const MAX = 25 * 1024 * 1024;

export const KIND_ICON: Record<string, any> = {
  text: FileText, document: FileText, spreadsheet: FileSpreadsheet, presentation: Presentation, archive: FileArchive, image: FileImage, media: FileAudio, binary: File,
};
export const fmtSize = (n: number) => (n < 1024 ? `${n} B` : n < 1024 * 1024 ? `${(n / 1024).toFixed(1)} KB` : `${(n / 1024 / 1024).toFixed(1)} MB`);

async function uploadFile(f: File): Promise<Upload> {
  const res = await fetch(`/api/uploads?name=${encodeURIComponent(f.name)}&type=${encodeURIComponent(f.type || 'application/octet-stream')}`, {
    method: 'POST',
    headers: { 'content-type': 'application/octet-stream', ...(auth.token ? { authorization: `Bearer ${auth.token}` } : {}) },
    body: f,
  });
  const j = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(j.error || `Upload failed (${res.status})`);
  return j;
}

const SpeechRecognition = (window as any).SpeechRecognition || (window as any).webkitSpeechRecognition;

/**
 * Dictation that writes as you speak (like Claude): interim words show up in the box right away and are
 * replaced by the final text. It keeps listening through pauses until you press the mic again.
 * `onText(text)` receives everything said since the mic was turned on.
 */
function useSpeechInput(onStart: () => void, onText: (text: string) => void) {
  const [listening, setListening] = useState(false);
  const recRef = useRef<any>(null);
  const wantRef = useRef(false);
  const finalRef = useRef('');
  const ignoreRef = useRef(false);
  const stop = useCallback(() => {
    wantRef.current = false;
    recRef.current?.stop();
  }, []);
  const begin = useCallback(() => {
    const rec = new SpeechRecognition();
    rec.continuous = true;
    rec.interimResults = true;
    rec.lang = navigator.language || 'pt-BR';
    rec.onresult = (e: any) => {
      if (ignoreRef.current) return;
      let interim = '';
      for (let i = e.resultIndex; i < e.results.length; i++) {
        const t = e.results[i][0].transcript;
        if (e.results[i].isFinal) finalRef.current += (finalRef.current && !/^\s/.test(t) ? ' ' : '') + t.trim();
        else interim += t;
      }
      const sep = finalRef.current && interim && !/^\s/.test(interim) ? ' ' : '';
      onText((finalRef.current + sep + interim.trim()).trim());
    };
    // The browser ends a session after a pause: start a new one while the mic is still on.
    rec.onend = () => {
      if (wantRef.current) { try { begin(); return; } catch { /* fall through */ } }
      recRef.current = null;
      setListening(false);
    };
    rec.onerror = (e: any) => {
      if (e?.error === 'no-speech' || e?.error === 'aborted') return;
      wantRef.current = false;
      setListening(false);
    };
    recRef.current = rec;
    rec.start();
  }, [onText]);
  /** Stop and drop anything still being recognized (the message was sent). */
  const cancel = useCallback(() => {
    if (!wantRef.current && !recRef.current) return;
    ignoreRef.current = true;
    wantRef.current = false;
    try { recRef.current?.abort(); } catch { /* not running */ }
  }, []);
  const toggle = useCallback(() => {
    if (!SpeechRecognition) return;
    if (wantRef.current) return stop();
    finalRef.current = '';
    ignoreRef.current = false;
    wantRef.current = true;
    onStart();
    begin();
    setListening(true);
  }, [begin, onStart, stop]);
  useEffect(() => () => { wantRef.current = false; recRef.current?.stop(); }, []);
  return { listening, toggle, cancel, supported: !!SpeechRecognition };
}

/** Chat input with `/skill` autocomplete and file attachments (button, drag & drop, paste). */
export function Composer({
  value,
  onChange,
  onSend,
  busy,
  placeholder,
  left,
  mentions = [],
  secrets = [],
  chats = [],
}: {
  value: string;
  onChange: (v: string) => void;
  onSend: (text: string, attachmentIds: string[], refs: string[]) => void;
  /** File mentions stay in the text. Only chat IDs go into refs. */
  mentions?: { id: string; title: string; sub?: string; file?: boolean }[];
  /** Vault entries, offered behind `$`. Names only: no value ever reaches this component. */
  secrets?: { name: string; sub?: string }[];
  /**
   * Earlier chats, offered behind `#`.
   *
   * Their own sigil because referencing a chat is a different act from attaching a file: it brings
   * what that work decided and produced into this one, which is how a test continues from the last
   * one instead of starting again.
   */
  chats?: { id: string; title: string; sub?: string }[];
  busy?: boolean;
  placeholder?: string;
  left?: ReactNode;
}) {
  const skills = useApp((s) => s.skills);
  const nav = useNavigate();
  const ta = useRef<HTMLTextAreaElement>(null);
  const fileInput = useRef<HTMLInputElement>(null);
  const [files, setFiles] = useState<Pending[]>([]);
  const [drag, setDrag] = useState(false);
  const [slash, setSlash] = useState<{ q: string; start: number } | null>(null);
  // The shipped playbooks, offered in the same menu. A category comes first among them, because choosing a
  // class of testing and letting the planner pick inside it is the commoner move than naming one playbook.
  const pack = usePlaybooks();
  const skillArgs = useMemo(
    () => [
      ...pack.categories.map((c) => ({ value: c.name, label: `${c.name} — whole class`, description: `${c.count} playbooks. The planner picks the ones recon justifies.` })),
      ...pack.playbooks.map((p) => ({ value: p.name, label: p.title, description: p.triggers.length ? `${p.category} · looks for ${p.triggers.slice(0, 4).join(', ')}` : p.category })),
    ],
    [pack],
  );
  // "/mode " typed: offer the command's choices.
  const [argMenu, setArgMenu] = useState<{ cmd: ChatCommand; q: string } | null>(null);
  const argMatches = useMemo(() => {
    if (!argMenu) return [];
    // `/skill` is matched on the last word being typed, so earlier names in the list stay chosen.
    const q = (argMenu.cmd.insert ? argMenu.q.split(/[,\s]+/).pop() || '' : argMenu.q).toLowerCase();
    const list = argMenu.cmd.dynamic ? skillArgs : argMenu.cmd.args || [];
    return argMenu.cmd.dynamic
      ? list.filter((a) => !q || a.value.includes(q) || a.label.toLowerCase().includes(q)).slice(0, 10)
      : list.filter((a) => !q || a.label.toLowerCase().startsWith(q));
  }, [argMenu, skillArgs]);
  const [hi, setHi] = useState(0);
  const [mention, setMention] = useState<{ q: string; start: number } | null>(null);
  // `$` opens the vault. It is its own trigger rather than a section of the `@` menu because the two are
  // substituted by different things at different moments, and the sigil is the only place that is visible.
  const [dollar, setDollar] = useState<{ q: string; start: number } | null>(null);
  const [hash, setHash] = useState<{ q: string; start: number } | null>(null);
  /*
   * Keep the highlighted row in view.
   *
   * Arrowing down moved the highlight and nothing else: past the visible rows the selection was
   * somewhere below the fold and the list looked frozen. `block: 'nearest'` scrolls only when the row
   * is actually outside, so moving within view does not jerk the list about.
   */
  const keepInView = (on: boolean) => (el: HTMLElement | null) => {
    if (on && el) el.scrollIntoView({ block: 'nearest' });
  };
  const [picked, setPicked] = useState<{ id: string; title: string }[]>([]);
  const mentionMatches = useMemo(() => {
    if (!mention) return [];
    const q = mention.q.toLowerCase();
    return mentions.filter((m) => m.title.toLowerCase().includes(q)).slice(0, 8);
  }, [mention, mentions]);
  const hashMatches = useMemo(() => {
    if (!hash) return [];
    const q = hash.q.toLowerCase();
    return chats.filter((c) => c.title.toLowerCase().includes(q)).slice(0, 8);
  }, [hash, chats]);
  const dollarMatches = useMemo(() => {
    if (!dollar) return [];
    const q = dollar.q.toLowerCase();
    return secrets.filter((x) => x.name.includes(q)).slice(0, 8);
  }, [dollar, secrets]);
  const refsUsed = picked.filter((r) => value.includes(`@${r.title}`) || value.includes(`#${r.title}`));

  const builtinCommands: Skill[] = useMemo(() => CHAT_COMMANDS.map((c) => ({
    id: `__${c.name}`, name: c.name, title: c.title, description: c.usage ? `${c.description} · ${c.usage}` : c.description,
    instructions: '', tools: [], color: c.color, uses: 0, createdAt: 0, updatedAt: 0,
  })), []);
  const matches = useMemo(() => {
    if (!slash) return [];
    const q = slash.q.toLowerCase();
    return [...builtinCommands, ...skills].filter((s) => s.name.includes(q) || s.title.toLowerCase().includes(q)).slice(0, 10);
  }, [slash, skills, builtinCommands]);
  const used = useMemo(() => {
    const names = new Set([...value.matchAll(/(?:^|\s)\/([a-z0-9][a-z0-9-]*)/g)].map((m) => m[1]));
    return skills.filter((s) => names.has(s.name));
  }, [value, skills]);

  const add = (list: FileList | File[]) => {
    for (const f of Array.from(list)) {
      const key = `${f.name}-${f.size}-${Math.random().toString(36).slice(2, 7)}`;
      if (f.size > MAX) {
        setFiles((x) => [...x, { key, name: f.name, size: f.size, status: 'error', error: 'Larger than 25 MB' }]);
        continue;
      }
      setFiles((x) => [...x, { key, name: f.name, size: f.size, status: 'uploading' }]);
      uploadFile(f)
        .then((u) => setFiles((x) => x.map((p) => (p.key === key ? { ...p, status: 'ready', upload: u } : p))))
        .catch((e) => setFiles((x) => x.map((p) => (p.key === key ? { ...p, status: 'error', error: e.message } : p))));
    }
  };

  // Paste files anywhere on the page while the composer is mounted.
  useEffect(() => {
    const onPaste = (e: ClipboardEvent) => {
      if (e.clipboardData?.files.length) {
        e.preventDefault();
        add(e.clipboardData.files);
      }
    };
    window.addEventListener('paste', onPaste);
    return () => window.removeEventListener('paste', onPaste);
  }, []);

  const detectSlash = (text: string, caret: number) => {
    const before = text.slice(0, caret);
    // "/mode" or "/mode au": the command is complete, so offer its choices (no space needed).
    // A whole-message command like /mode only counts at the start; /skill names a playbook inside a
    // sentence, so it counts wherever it is written.
    const whole = before.match(/^\s*\/([a-z]+)(?:\s+([^\n]*))?$/i);
    const inline = before.match(/(?:^|\s)\/([a-z]+)(?:[ \t]+([^\n]*))?$/i);
    const pick = (m: RegExpMatchArray | null, insertOnly: boolean) => {
      if (!m) return undefined;
      const c = CHAT_COMMANDS.find((x) => x.name === m[1].toLowerCase() && (x.args?.length || x.dynamic));
      return c && (!insertOnly || c.insert) ? ([c, m] as const) : undefined;
    };
    const hit = pick(whole, false) || pick(inline, true);
    const cmd = hit?.[0];
    const am = hit?.[1];
    setArgMenu(cmd ? { cmd, q: am![2] || '' } : null);
    if (cmd) setHi(0);
    const m = cmd ? null : before.match(/(?:^|\s)\/([a-z0-9-]*)$/i);
    if (m) {
      setSlash({ q: m[1], start: caret - m[1].length - 1 });
      setHi(0);
    } else setSlash(null);
    const hsh = chats.length ? before.match(/(?:^|\s)#([^\n#]{0,120})$/) : null;
    if (hsh) {
      setHash({ q: hsh[1] || '', start: caret - (hsh[1] || '').length - 1 });
      setHi(0);
    } else setHash(null);
    const d = secrets.length ? before.match(/(?<![\w$])\$([a-z0-9][a-z0-9._-]{0,47})?$/i) : null;
    if (d) {
      setDollar({ q: d[1] || '', start: caret - (d[1] || '').length - 1 });
      setHi(0);
    } else setDollar(null);
    const a = mentions.length ? before.match(/(?:^|\s)@([^\s@]{0,300})$/) : null;
    if (a) {
      setMention({ q: a[1], start: caret - a[1].length - 1 });
      setHi(0);
    } else setMention(null);
  };
  const pickChat = (c: { id: string; title: string }) => {
    if (!hash) return;
    const caret = ta.current?.selectionStart ?? value.length;
    const next = `${value.slice(0, hash.start)}#${c.title} ${value.slice(caret)}`;
    onChange(next);
    setPicked((p) => (p.some((x) => x.id === c.id) ? p : [...p, { id: c.id, title: c.title }]));
    setHash(null);
    requestAnimationFrame(() => {
      const pos = hash.start + c.title.length + 2;
      ta.current?.focus();
      ta.current?.setSelectionRange(pos, pos);
    });
  };
  const pickSecret = (x: { name: string }) => {
    if (!dollar) return;
    const caret = ta.current?.selectionStart ?? value.length;
    const next = `${value.slice(0, dollar.start)}$${x.name}${value.slice(caret)}`;
    onChange(next);
    setDollar(null);
    requestAnimationFrame(() => {
      const pos = dollar.start + x.name.length + 1;
      ta.current?.focus();
      ta.current?.setSelectionRange(pos, pos);
    });
  };
  const pickMention = (m: { id: string; title: string; file?: boolean }) => {
    if (!mention) return;
    const caret = ta.current?.selectionStart ?? value.length;
    const title = m.file && /\s/.test(m.title) ? '`' + m.title + '`' : m.title;
    const next = `${value.slice(0, mention.start)}@${title} ${value.slice(caret)}`;
    onChange(next);
    if (!m.file) setPicked((p) => (p.some((x) => x.id === m.id) ? p : [...p, { id: m.id, title: m.title }]));
    setMention(null);
    requestAnimationFrame(() => {
      const pos = mention.start + title.length + 2;
      ta.current?.focus();
      ta.current?.setSelectionRange(pos, pos);
    });
  };
  const pick = (s: Skill) => {
    if (!slash) return;
    const caret = ta.current?.selectionStart ?? value.length;
    const next = `${value.slice(0, slash.start)}/${s.name} ${value.slice(caret)}`;
    onChange(next);
    setSlash(null);
    const pos = slash.start + s.name.length + 2;
    // A command with choices shows them right away.
    detectSlash(next, pos);
    requestAnimationFrame(() => {
      ta.current?.focus();
      ta.current?.setSelectionRange(pos, pos);
    });
  };

  // Inline completion: the rest of the highlighted command or option, shown faded after the caret.
  const caretAtEnd = (ta.current?.selectionStart ?? value.length) === value.length && !value.includes('\n');
  const ghost = (() => {
    if (!caretAtEnd) return '';
    if (slash && slash.q && matches[hi]?.name.startsWith(slash.q.toLowerCase())) return matches[hi].name.slice(slash.q.length);
    if (argMenu && argMatches[hi]?.value) {
      const typed = argMenu.q;
      const label = argMatches[hi].value;
      if (!typed) return (value.endsWith(' ') ? '' : ' ') + label;
      if (label.toLowerCase().startsWith(typed.toLowerCase())) return label.slice(typed.length);
    }
    return '';
  })();
  const acceptGhost = () => {
    const next = value + ghost;
    onChange(next);
    detectSlash(next, next.length);
    requestAnimationFrame(() => ta.current?.setSelectionRange(next.length, next.length));
  };

  /** Choosing an option runs the command at once. */
  const pickArg = (a: { value: string }) => {
    if (!argMenu) return;
    if (argMenu.cmd.insert) {
      // Replace the partial word being typed, keep the names already chosen, and leave the caret in the box:
      // choosing a playbook is the start of a request, not the whole of one.
      const caret = ta.current?.selectionStart ?? value.length;
      const head = value.slice(0, caret).replace(/[a-z0-9_:-]*$/i, '');
      const next = `${head}${a.value}, ${value.slice(caret)}`;
      onChange(next);
      setArgMenu(null);
      requestAnimationFrame(() => {
        const pos = head.length + a.value.length + 2;
        ta.current?.focus();
        ta.current?.setSelectionRange(pos, pos);
      });
      return;
    }
    setArgMenu(null);
    onChange('');
    onSend(`/${argMenu.cmd.name}${a.value ? ' ' + a.value : ''}`, [], []);
  };

  const valRef = useRef(value);
  valRef.current = value;
  // What was in the box when the mic was turned on: dictated text goes after it and is rewritten live.
  const speechBase = useRef('');
  const startSpeech = useCallback(() => { speechBase.current = valRef.current.replace(/\s+$/, ''); }, []);
  const speechText = useCallback((text: string) => {
    const base = speechBase.current;
    onChange(base && text ? `${base} ${text}` : base || text);
    const el = ta.current;
    if (el) { el.focus(); el.selectionStart = el.selectionEnd = el.value.length; }
  }, [onChange]);
  const speech = useSpeechInput(startSpeech, speechText);

  const uploading = files.some((f) => f.status === 'uploading');
  const ready = files.filter((f) => f.status === 'ready');
  const canSend = (!!value.trim() || ready.length > 0) && !busy && !uploading;
  const send = () => {
    speech.cancel();
    if (!canSend) return;
    const text = value.trim() || `Use the attached file${ready.length > 1 ? 's' : ''}.`;
    onSend(text, ready.map((f) => f.upload!.id), refsUsed.map((r) => r.id));
    setFiles([]);
    setSlash(null);
    setMention(null);
    setPicked([]);
  };

  return (
    <div
      className={clsx(
        '@container relative rounded-xl border bg-ink-800 transition',
        drag ? 'border-acc-400/60 ring-4 ring-acc-400/10' : 'border-edge/[0.08] focus-within:border-acc-400/40 focus-within:ring-4 focus-within:ring-acc-400/[0.06]',
      )}
      onDragOver={(e) => {
        if (e.dataTransfer.types.includes('Files')) {
          e.preventDefault();
          setDrag(true);
        }
      }}
      onDragLeave={(e) => {
        if (!e.currentTarget.contains(e.relatedTarget as Node)) setDrag(false);
      }}
      onDrop={(e) => {
        if (!e.dataTransfer.files.length) return;
        e.preventDefault();
        setDrag(false);
        add(e.dataTransfer.files);
      }}
    >
      {/* command options ("/mode " → auto, manual) */}
      <AnimatePresence>
        {argMenu && !slash && argMatches.length > 0 && (
          <motion.div
            initial={{ opacity: 0, y: 6 }}
            animate={{ opacity: 1, y: 0 }}
            exit={{ opacity: 0, y: 6 }}
            transition={{ duration: 0.12 }}
            className="absolute left-2 right-2 bottom-full mb-2 z-30 rounded-xl border border-edge/[0.08] bg-ink-850/95 backdrop-blur-xl shadow-2xl overflow-hidden"
          >
            <div className="px-3 py-2 text-[10.5px] uppercase tracking-[0.12em] text-ink-400 border-b border-edge/[0.05] flex items-center gap-1.5">
              <span style={{ color: argMenu.cmd.color }} className="font-mono normal-case tracking-normal text-[11.5px]">/{argMenu.cmd.name}</span> {argMenu.cmd.title}
              <span className="ms-auto normal-case tracking-normal">↑↓ to choose · Enter to {argMenu.cmd.insert ? 'add' : 'run'}</span>
            </div>
            <div className="max-h-[280px] overflow-auto p-1">
              {argMatches.map((a, i) => (
                <button
                  key={a.label}
                  ref={keepInView(i === hi)}
                  onMouseDown={(e) => {
                    e.preventDefault();
                    pickArg(a);
                  }}
                  onMouseEnter={() => setHi(i)}
                  className={clsx('w-full flex items-center gap-3 px-2.5 py-2 rounded-lg text-left', i === hi ? 'bg-edge/[0.07]' : '')}
                >
                  <span className="font-mono text-[12.5px] whitespace-nowrap shrink-0 min-w-[90px]" style={{ color: argMenu.cmd.color }}>{a.label}</span>
                  <span className="text-[12px] text-ink-300 truncate">{a.description}</span>
                </button>
              ))}
            </div>
          </motion.div>
        )}
      </AnimatePresence>

      {/* slash menu */}
      <AnimatePresence>
        {slash && (
          <motion.div
            initial={{ opacity: 0, y: 6 }}
            animate={{ opacity: 1, y: 0 }}
            exit={{ opacity: 0, y: 6 }}
            transition={{ duration: 0.12 }}
            className="absolute left-2 right-2 bottom-full mb-2 z-30 rounded-xl border border-edge/[0.08] bg-ink-850/95 backdrop-blur-xl shadow-2xl overflow-hidden"
          >
            <div className="px-3 py-2 text-[10.5px] uppercase tracking-[0.12em] text-ink-400 border-b border-edge/[0.05] flex items-center gap-1.5">
              <Sparkles className="size-3" /> Commands & skills
              <span className="ms-auto normal-case tracking-normal">↑↓ to choose · Enter to insert</span>
            </div>
            <div className="max-h-[260px] overflow-auto p-1">
              {matches.map((s, i) => (
                <button
                  key={s.id}
                  ref={keepInView(i === hi)}
                  onMouseDown={(e) => {
                    e.preventDefault();
                    pick(s);
                  }}
                  onMouseEnter={() => setHi(i)}
                  className={clsx('w-full flex items-center gap-2.5 px-2.5 py-2 rounded-lg text-left', i === hi ? 'bg-edge/[0.07]' : '')}
                >
                  <span className="size-6 rounded-md grid place-items-center shrink-0" style={{ background: s.color + '22' }}>
                    {s.id.startsWith('__') ? <Radar className="size-3" style={{ color: s.color }} /> : <Sparkles className="size-3" style={{ color: s.color }} />}
                  </span>
                  <span className="font-mono text-[12.5px] whitespace-nowrap shrink-0" style={{ color: s.color }}>
                    /{s.name}
                  </span>
                  <span className="text-[12px] text-ink-300 truncate">{s.description || s.title}</span>
                </button>
              ))}
              {!matches.length && (
                <div className="px-3 py-4 text-[12px] text-ink-400 text-center">
                  {skills.length ? 'No command or skill by that name.' : 'No skills yet. Playbooks live behind /skill.'}{' '}
                  <button onMouseDown={(e) => (e.preventDefault(), nav('/skills'))} className="text-acc-300 hover:text-acc-200">
                    {skills.length ? 'Manage skills' : 'Browse the library'} →
                  </button>
                </div>
              )}
            </div>
          </motion.div>
        )}
      </AnimatePresence>

      <AnimatePresence>
        {hash && hashMatches.length > 0 && (
          <motion.div
            initial={{ opacity: 0, y: 6 }}
            animate={{ opacity: 1, y: 0 }}
            exit={{ opacity: 0, y: 6 }}
            transition={{ duration: 0.12 }}
            className="absolute left-2 right-2 bottom-full mb-2 z-30 rounded-xl border border-edge/[0.08] bg-ink-850/95 backdrop-blur-xl shadow-2xl overflow-hidden"
          >
            <div className="px-3 py-2 text-[10.5px] uppercase tracking-[0.12em] text-ink-400 border-b border-edge/[0.05] flex items-center gap-1.5">
              <History className="size-3" /> Continue from an earlier chat
              <span className="ms-auto normal-case tracking-normal">What it decided and produced comes with it</span>
            </div>
            <div className="max-h-[280px] overflow-auto p-1">
              {hashMatches.map((c, i) => (
                <button
                  key={c.id}
                  ref={keepInView(i === hi)}
                  onMouseDown={(e) => {
                    e.preventDefault();
                    pickChat(c);
                  }}
                  onMouseEnter={() => setHi(i)}
                  className={clsx('w-full flex items-center gap-2.5 px-2.5 py-2 rounded-lg text-left', i === hi ? 'bg-edge/[0.07]' : '')}
                >
                  <span className="size-6 rounded-md grid place-items-center shrink-0 bg-acc-400/15">
                    <History className="size-3 text-acc-300" />
                  </span>
                  <span className="text-[12.5px] text-ink-50 truncate">{c.title}</span>
                  {c.sub && <span className="ms-auto ps-2 text-[11px] text-ink-400 shrink-0">{c.sub}</span>}
                </button>
              ))}
            </div>
          </motion.div>
        )}
        {dollar && dollarMatches.length > 0 && (
          <motion.div
            initial={{ opacity: 0, y: 6 }}
            animate={{ opacity: 1, y: 0 }}
            exit={{ opacity: 0, y: 6 }}
            transition={{ duration: 0.12 }}
            className="absolute left-2 right-2 bottom-full mb-2 z-30 rounded-xl border border-edge/[0.08] bg-ink-850/95 backdrop-blur-xl shadow-2xl overflow-hidden"
          >
            <div className="px-3 py-2 text-[10.5px] uppercase tracking-[0.12em] text-ink-400 border-b border-edge/[0.05] flex items-center gap-1.5">
              <KeyRound className="size-3" /> From the vault
              <span className="ms-auto normal-case tracking-normal">The value is put in when the command runs</span>
            </div>
            <div className="max-h-[260px] overflow-auto p-1">
              {dollarMatches.map((x, i) => (
                <button
                  key={x.name}
                  ref={keepInView(i === hi)}
                  onMouseDown={(e) => {
                    e.preventDefault();
                    pickSecret(x);
                  }}
                  onMouseEnter={() => setHi(i)}
                  className={clsx('w-full flex items-center gap-2.5 px-2.5 py-2 rounded-lg text-left', i === hi ? 'bg-edge/[0.07]' : '')}
                >
                  <span className="size-6 rounded-md grid place-items-center shrink-0 bg-warn/15">
                    <KeyRound className="size-3 text-warn" />
                  </span>
                  <span className="text-[12.5px] font-mono text-ink-50 truncate">${x.name}</span>
                  {x.sub && <span className="ms-auto ps-2 text-[11px] text-ink-400 shrink-0 truncate">{x.sub}</span>}
                </button>
              ))}
            </div>
          </motion.div>
        )}
        {mention && (
          <motion.div
            initial={{ opacity: 0, y: 6 }}
            animate={{ opacity: 1, y: 0 }}
            exit={{ opacity: 0, y: 6 }}
            transition={{ duration: 0.12 }}
            className="absolute left-2 right-2 bottom-full mb-2 z-30 rounded-xl border border-edge/[0.08] bg-ink-850/95 backdrop-blur-xl shadow-2xl overflow-hidden"
          >
            <div className="px-3 py-2 text-[10.5px] uppercase tracking-[0.12em] text-ink-400 border-b border-edge/[0.05] flex items-center gap-1.5">
              <AtSign className="size-3" /> Reference a file or chat
              <span className="ms-auto normal-case tracking-normal">Up to 4 files</span>
            </div>
            <div className="max-h-[260px] overflow-auto p-1">
              {mentionMatches.map((m, i) => (
                <button
                  key={m.id}
                  ref={keepInView(i === hi)}
                  onMouseDown={(e) => {
                    e.preventDefault();
                    pickMention(m);
                  }}
                  onMouseEnter={() => setHi(i)}
                  className={clsx('w-full flex items-center gap-2.5 px-2.5 py-2 rounded-lg text-left', i === hi ? 'bg-edge/[0.07]' : '')}
                >
                  <span className="size-6 rounded-md grid place-items-center shrink-0 bg-acc-400/15">
                    {m.file ? <File className="size-3 text-acc-300" /> : <MessageSquare className="size-3 text-acc-300" />}
                  </span>
                  <span className="text-[12.5px] text-ink-50 truncate">{m.title}</span>
                  {m.sub && <span className="ms-auto ps-2 text-[11px] text-ink-400 shrink-0">{m.sub}</span>}
                </button>
              ))}
              {!mentionMatches.length && <div className="px-3 py-4 text-[12px] text-ink-400 text-center">No file or chat matches “{mention.q}”.</div>}
            </div>
          </motion.div>
        )}
      </AnimatePresence>

      {drag && (
        <div className="absolute inset-0 z-20 rounded-xl bg-ink-900/80 grid place-items-center text-[13px] text-acc-200 pointer-events-none">
          <span className="inline-flex items-center gap-2">
            <UploadIcon className="size-4" /> Drop files to attach
          </span>
        </div>
      )}

      {files.length > 0 && (
        <div className="flex flex-wrap gap-1.5 px-3 pt-3">
          {files.map((f) => {
            const I = f.status === 'error' ? AlertTriangle : KIND_ICON[f.upload?.kind || 'binary'] || File;
            return (
              <div
                key={f.key}
                title={f.error || f.upload?.note || ''}
                className={clsx(
                  'group inline-flex items-center gap-2 rounded-lg border pl-2 pr-1 py-1 text-[11.5px] max-w-[220px]',
                  f.status === 'error' ? 'border-bad/30 bg-bad/[0.06] text-bad' : 'border-edge/[0.08] bg-ink-750 text-ink-100',
                )}
              >
                {f.status === 'uploading' ? <Loader2 className="size-3.5 animate-spin text-acc-300 shrink-0" /> : <I className="size-3.5 shrink-0 text-ink-300" />}
                <span className="truncate">{f.name}</span>
                <span className="text-ink-400 shrink-0">{f.status === 'error' ? 'failed' : fmtSize(f.size)}</span>
                <button onClick={() => setFiles((x) => x.filter((p) => p.key !== f.key))} className="size-5 grid place-items-center rounded text-ink-400 hover:text-ink-50 hover:bg-edge/[0.08] shrink-0">
                  <X className="size-3" />
                </button>
              </div>
            );
          })}
        </div>
      )}

      {/^!/.test(value) && (
        <div className="px-4 pt-2.5 -mb-1 text-[11px] text-ink-400 flex items-center gap-1.5">
          <span className="rounded bg-acc-400/15 text-acc-200 font-mono px-1.5 py-px">!</span>
          Shell command — runs on this machine in the chat's folder (like the Terminal tab); <code className="text-ink-300">cd</code> sticks.
        </div>
      )}
      <div className="relative">
      {ghost && (
        <div aria-hidden className="pointer-events-none absolute left-0 right-0 top-0 px-4 pt-3 text-[13.5px] whitespace-pre-wrap break-words">
          <span className="invisible">{value}</span>
          <span className="text-ink-500">{ghost}</span>
          <span className="ms-2 text-[10.5px] text-ink-600 align-middle">Tab</span>
        </div>
      )}
      <textarea
        ref={ta}
        value={value}
        onChange={(e) => {
          onChange(e.target.value);
          detectSlash(e.target.value, e.target.selectionStart);
        }}
        onClick={(e) => detectSlash(value, (e.target as HTMLTextAreaElement).selectionStart)}
        onBlur={() => setTimeout(() => (setSlash(null), setMention(null), setDollar(null), setHash(null), setArgMenu(null)), 120)}
        onKeyDown={(e) => {
          if (hash && hashMatches.length) {
            if (e.key === 'ArrowDown') return e.preventDefault(), setHi((h) => (h + 1) % hashMatches.length);
            if (e.key === 'ArrowUp') return e.preventDefault(), setHi((h) => (h - 1 + hashMatches.length) % hashMatches.length);
            if (e.key === 'Enter' || e.key === 'Tab') return e.preventDefault(), pickChat(hashMatches[hi] || hashMatches[0]);
          }
          if (e.key === 'Escape' && hash) return setHash(null);
          if (dollar && dollarMatches.length) {
            if (e.key === 'ArrowDown') return e.preventDefault(), setHi((h) => (h + 1) % dollarMatches.length);
            if (e.key === 'ArrowUp') return e.preventDefault(), setHi((h) => (h - 1 + dollarMatches.length) % dollarMatches.length);
            if (e.key === 'Enter' || e.key === 'Tab') return e.preventDefault(), pickSecret(dollarMatches[hi] || dollarMatches[0]);
          }
          if (e.key === 'Escape' && dollar) return setDollar(null);
          if (mention && mentionMatches.length) {
            if (e.key === 'ArrowDown') return e.preventDefault(), setHi((h) => (h + 1) % mentionMatches.length);
            if (e.key === 'ArrowUp') return e.preventDefault(), setHi((h) => (h - 1 + mentionMatches.length) % mentionMatches.length);
            if (e.key === 'Enter' || e.key === 'Tab') return e.preventDefault(), pickMention(mentionMatches[hi] || mentionMatches[0]);
          }
          if (e.key === 'Escape' && mention) return setMention(null);
          // Tab or → at the end takes the faded completion.
          if (ghost && (e.key === 'Tab' || (e.key === 'ArrowRight' && caretAtEnd))) return e.preventDefault(), acceptGhost();
          if (argMenu && !slash && argMatches.length) {
            if (e.key === 'ArrowDown') return e.preventDefault(), setHi((h) => (h + 1) % argMatches.length);
            if (e.key === 'ArrowUp') return e.preventDefault(), setHi((h) => (h - 1 + argMatches.length) % argMatches.length);
            // Enter runs the highlighted option, unless what was typed already names one exactly.
            if (e.key === 'Tab' || (e.key === 'Enter' && !e.shiftKey && !argMatches.some((a) => a.value && a.value === argMenu.q.trim())))
              return e.preventDefault(), pickArg(argMatches[hi] || argMatches[0]);
          }
          if (e.key === 'Escape' && argMenu) return setArgMenu(null);
          if (slash && matches.length) {
            if (e.key === 'ArrowDown') return e.preventDefault(), setHi((h) => (h + 1) % matches.length);
            if (e.key === 'ArrowUp') return e.preventDefault(), setHi((h) => (h - 1 + matches.length) % matches.length);
            if (e.key === 'Enter' || e.key === 'Tab') return e.preventDefault(), pick(matches[hi]);
          }
          if (e.key === 'Escape' && slash) return setSlash(null);
          if (e.key === 'Enter' && !e.shiftKey) {
            e.preventDefault();
            send();
          }
        }}
        rows={3}
        placeholder={placeholder}
        className="w-full bg-transparent resize-none outline-none px-4 pt-3 text-[13.5px] text-ink-50 placeholder:text-ink-400"
      />
      </div>
      {(used.length > 0 || refsUsed.length > 0) && (
        <div className="flex flex-wrap gap-1 px-3 -mt-1 pb-1.5">
          {refsUsed.map((r) => (
            <span key={r.id} className="inline-flex items-center gap-1 rounded-md px-1.5 py-0.5 text-[10.5px] bg-acc-400/12 text-acc-200">
              <AtSign className="size-2.5" /> {r.title}
            </span>
          ))}
          {used.map((s) => (
            <span key={s.id} className="inline-flex items-center gap-1 rounded-md px-1.5 py-0.5 text-[10.5px]" style={{ background: s.color + '18', color: s.color }}>
              <Sparkles className="size-2.5" /> {s.title}
            </span>
          ))}
        </div>
      )}
      <div className="flex items-center gap-1.5 px-3 pb-2.5 @max-[375px]:flex-wrap @max-[375px]:gap-y-2 @max-[300px]:gap-x-1 @max-[300px]:px-2">
        <button title="Attach files (or drop / paste them)" onClick={() => fileInput.current?.click()} className="size-7 shrink-0 grid place-items-center rounded-lg text-ink-300 hover:text-ink-50 hover:bg-edge/[0.06]">
          <Paperclip className="size-4" />
        </button>
        {speech.supported && (
          <button
            title={speech.listening ? 'Stop listening' : 'Voice input'}
            onClick={speech.toggle}
            className={clsx('size-7 shrink-0 grid place-items-center rounded-lg transition', speech.listening ? 'bg-bad/20 text-bad animate-pulse' : 'text-ink-300 hover:text-ink-50 hover:bg-edge/[0.06]')}
          >
            {speech.listening ? <MicOff className="size-4" /> : <Mic className="size-4" />}
          </button>
        )}
        <input
          ref={fileInput}
          type="file"
          multiple
          className="hidden"
          onChange={(e) => {
            if (e.target.files) add(e.target.files);
            e.target.value = '';
          }}
        />
        {left}
        <button aria-label="Send message" onClick={send} disabled={!canSend} className="ms-auto size-8 shrink-0 rounded-xl bg-ink-50 text-ink-950 grid place-items-center hover:bg-white disabled:opacity-30 transition">
          {busy || uploading ? <Loader2 className="size-4 animate-spin" /> : <ArrowUp className="size-4" />}
        </button>
      </div>
    </div>
  );
}
