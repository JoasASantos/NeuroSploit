import clsx from 'clsx';
import { ArrowUp, ChevronDown, ChevronUp, Loader2, Sparkles, Square } from 'lucide-react';
import { useCallback, useEffect, useRef, useState } from 'react';
import { api } from '@/lib/api';
import type { Graph } from '@/lib/types';
import { ChangeSummary } from './ChangeSummary';
import { LessonNotice } from './Lessons';

import { Markdown, ModelPicker, toast } from './ui';

interface Msg { id: string; role: 'user' | 'assistant'; content: string; meta: Record<string, any>; createdAt: number }
interface Chat { busy: boolean; messages: Msg[] }

const IDEAS = ['Every Monday, research my competitors and send me a one-page summary', 'Read a CSV of sales, find what changed, and write a report with charts', 'Review the code of a project and list the bugs by severity'];

/** Build the workflow by talking to it. The canvas is locked while a message is being worked on. */
export function EditorChat({ workflowId, blank, beforeSend, onBusy, onGraph }: {
  workflowId: string;
  blank: boolean;
  /** Saves what is on the canvas, so the message works on it. */
  beforeSend: () => Promise<void>;
  onBusy: (busy: boolean) => void;
  onGraph: (g: Graph) => void;
}) {
  const [chat, setChat] = useState<Chat | null>(null);
  const [open, setOpen] = useState(false);
  const [text, setText] = useState('');
  const [sending, setSending] = useState(false);
  const [ref, setRef] = useState<{ providerId?: string; model?: string }>({});
  const list = useRef<HTMLDivElement>(null);
  const ta = useRef<HTMLTextAreaElement>(null);
  const busy = sending || !!chat?.busy;

  const load = useCallback(() => api.get<Chat>(`/workflows/${workflowId}/chat`), [workflowId]);
  useEffect(() => {
    let gone = false;
    setChat(null);
    load().then((c) => {
      if (gone) return;
      setChat(c);
      setOpen(c.busy || c.messages.length > 0);
      setRef([...c.messages].reverse().find((m) => m.role === 'user')?.meta.ref || {});
    }).catch(() => {});
    return () => void (gone = true);
  }, [load]);
  useEffect(() => onBusy(busy), [busy]);

  // While it works: ask until it is done, then put the new workflow on the canvas.
  useEffect(() => {
    if (!chat?.busy) return;
    let gone = false;
    const t = setInterval(async () => {
      try {
        const c = await load();
        if (gone || c.busy) return;
        clearInterval(t);
        const last = c.messages.at(-1);
        if (last?.role === 'assistant' && last.meta.versionId) onGraph((await api.get<{ graph: Graph }>(`/workflows/${workflowId}`)).graph);
        if (!gone) setChat(c);
      } catch {
        /* the server is restarting: keep asking */
      }
    }, 1200);
    return () => { gone = true; clearInterval(t); };
  }, [chat?.busy, load]);
  useEffect(() => void list.current?.scrollTo({ top: list.current.scrollHeight }), [chat?.messages.length, open, busy]);
  useEffect(() => {
    const el = ta.current;
    if (!el) return;
    el.style.height = 'auto';
    el.style.height = `${Math.min(el.scrollHeight, 160)}px`;
  }, [text]);

  const send = async () => {
    const content = text.trim();
    if (!content || busy) return;
    setSending(true);
    try {
      await beforeSend();
      setChat(await api.post<Chat>(`/workflows/${workflowId}/chat`, { content, ...(ref.providerId && ref.model ? ref : {}) }));
      setText('');
      setOpen(true);
    } catch (e: any) {
      toast(e.message, 'error');
    }
    setSending(false);
  };
  const undo = async (versionId: string) => {
    try {
      onGraph((await api.post<{ graph: Graph }>(`/workflows/${workflowId}/versions/${versionId}/restore`)).graph);
      toast('Undone', 'ok');
    } catch (e: any) {
      toast(e.message, 'error');
    }
  };
  if (!chat) return null;
  const msgs = chat.messages;

  return (
    <div data-editor-chat className="absolute bottom-3 left-1/2 -translate-x-1/2 w-[min(680px,calc(100%-120px))] z-10 panel shadow-2xl shadow-black/60 flex flex-col">
      {(msgs.length > 0 || busy) && (
        <button type="button" onClick={() => setOpen(!open)} aria-expanded={open} className="h-8 shrink-0 px-3 flex items-center gap-2 text-[11.5px] text-ink-400 hover:text-ink-100">
          {busy ? <Loader2 className="size-3 animate-spin text-acc-400" /> : <Sparkles className="size-3 text-acc-400" />}
          <span className="flex-1 text-left truncate">{busy ? (blank ? 'Building the workflow…' : 'Changing the workflow…') : 'Workflow chat'}</span>
          {open ? <ChevronDown className="size-3.5" /> : <ChevronUp className="size-3.5" />}
        </button>
      )}
      {open && msgs.length > 0 && (
        <div ref={list} className="max-h-[24vh] overflow-auto px-3 pb-2 space-y-3 border-b border-white/[0.06]">
          {msgs.map((m) => m.role === 'user' ? (
            <div key={m.id} className="ml-auto w-fit max-w-[85%] rounded-xl bg-ink-700 px-3 py-2 text-[12.5px] text-ink-50 whitespace-pre-wrap break-words">{m.content}</div>
          ) : (
            <div key={m.id} className="space-y-2">
              <Markdown className={clsx('!text-[12.5px]', m.meta.error && 'text-bad')}>{m.content}</Markdown>
              {m.meta.scheduleOff && <div className="text-[11.5px] text-warn">The schedule is set but off. Turn it on in the Trigger when the workflow is ready.</div>}
              {m.meta.versionId && <ChangeSummary changes={m.meta.changes || { added: [], removed: [], changed: [], rewired: [] }} versionId={m === msgs.at(-1) && !busy ? m.meta.versionId : undefined} onUndo={undo} />}
              {m.meta.learned && <LessonNotice ids={[m.meta.learned]} learned />}
            </div>
          ))}
        </div>
      )}
      {!msgs.length && blank && !busy && (
        <div className="px-3 pt-3 flex flex-wrap gap-1.5">
          {IDEAS.map((i) => <button key={i} type="button" onClick={() => { setText(i); ta.current?.focus(); }} className="rounded-lg border border-white/[0.07] px-2.5 py-1 text-[11.5px] text-ink-300 hover:text-ink-50 hover:bg-white/[0.04] text-left">{i}</button>)}
        </div>
      )}
      <div className="p-2">
        <textarea
          ref={ta}
          rows={1}
          value={text}
          maxLength={50000}
          onChange={(e) => setText(e.target.value)}
          onKeyDown={(e) => {
            if (e.key !== 'Enter' || e.shiftKey || e.nativeEvent.isComposing) return;
            // The editor's own shortcut (run) must not fire from here.
            e.preventDefault();
            e.stopPropagation();
            void send();
          }}
          placeholder={blank ? 'Describe the workflow you want…' : 'What should change?'}
          aria-label="Message to the workflow builder"
          className="w-full resize-none bg-transparent outline-none text-[13px] text-ink-50 placeholder:text-ink-400 px-2 py-1.5"
        />
        <div className="flex items-center gap-2">
          <ModelPicker compact providerId={ref.providerId} model={ref.model} onChange={(providerId, model) => setRef({ providerId, model })} />
          <span className="flex-1" />
          {chat.busy ? (
            <button type="button" title="Stop" aria-label="Stop" onClick={() => api.post(`/workflows/${workflowId}/chat/stop`).catch(() => {})} className="size-8 grid place-items-center rounded-lg bg-white/[0.08] text-ink-50 hover:bg-white/[0.14]"><Square className="size-3 fill-current" /></button>
          ) : (
            <button type="button" title="Send" aria-label="Send" disabled={!text.trim() || busy} onClick={send} className="size-8 grid place-items-center rounded-lg bg-acc-400 text-ink-950 hover:bg-acc-300 disabled:opacity-30">{sending ? <Loader2 className="size-3.5 animate-spin" /> : <ArrowUp className="size-4" />}</button>
          )}
        </div>
      </div>
    </div>
  );
}
