import { LessonNotice } from '@/components/Lessons';
import { ChangeSummary } from '@/components/ChangeSummary';
import { EstimateLine } from '@/components/TrackRecord';
import { contractOf } from '@shared/contract.ts';
import { deepDepth } from '@shared/deep.ts';
import { ContractPreview } from '@/components/Contract';
import clsx from 'clsx';
import { AnimatePresence, motion } from 'motion/react';
import { Folder, File as FileIcon, ArrowUp, Bot, ExternalLink, Globe, Layers, MessageSquare, Plus, RotateCw, Shield, Sparkles, Trash2, Workflow, Radar, LayoutDashboard, Check, Loader2, Wrench, X, CalendarClock, Play, Pencil, PanelLeftClose, PanelLeftOpen, GripVertical, Zap } from 'lucide-react';
import { ShellOutput, SuggestedCommand } from '@/components/ShellOutput';
import { useCallback, useEffect, useMemo, useRef, useState, type PointerEvent as RPointerEvent } from 'react';
import { useLocation, useNavigate, useParams } from 'react-router-dom';
import { api, streamNdjson } from '@/lib/api';
import { useArsenal } from '@/lib/arsenal';
import { fmtDuration, fmtTokens, timeAgo } from '@/lib/format';
import { teamKey, useApp, useCan } from '@/lib/store';
import type { ChatMessage, Graph, ModelRef, Project, RunState, RunSummary, SessionSummary } from '@/lib/types';
import { SessionSidebar } from '@/components/SessionSidebar';
import { PermissionsDialog, type Access } from '@/components/PermissionsDialog';
import { accessArg, CHAT_COMMANDS, parseCommand } from '@/lib/commands';
import { alertUser } from '@/lib/alerts';
import { Composer, KIND_ICON, fmtSize } from '@/components/Composer';
import { fmtIn, fmtWhen } from '@/components/ScheduleEditor';
import { auth } from '@/lib/api';
import { announceRunRestarted, useRunStream } from '@/lib/useRunStream';
import { GraphView } from '@/canvas/GraphView';
import { NODE_META } from '@/canvas/meta';
import { ApprovalPrompt, RunHeader, RunPanel, useLiveHtml, useNow, type RunTab } from '@/components/RunPanel';
import { Button, IconButton, Markdown, StatusBadge, runStatus, TeamPicker, Toggle, TokenPill, UsageLimitNote, toast } from '@/components/ui';

interface SessionDetail extends Omit<SessionSummary, "runs"> {
  messages: ChatMessage[];
  runs: RunSummary[];
  /** Models this chat uses (null: never picked). */
  team?: { providerId: string; model: string }[] | null;
  /** The planner is still working on the last message (it keeps going when the page is closed). */
  planning?: boolean;
  /** Prompts waiting for the chat to be free (planner done and its run finished). */
  queue?: { id: string; content: string; createdAt: number }[];
}

// What this console is for, said in the four things an operator actually starts with. Each one names the
// scope, because a prompt that does not is a prompt the engagement check will stop anyway.
const SUGGESTIONS = [
  { icon: Radar, text: 'Map the surface of staging.example.com under engagement SOW-2026-114: DNS, TLS, ports, directories and parameters — recon only, nothing touched' },
  { icon: Shield, text: 'Test the authorization model of api.staging.example.com with /skill vulns: every object id, every role, and proof for anything you report' },
  { icon: Globe, text: 'Re-test the three confirmed findings from the last run and say plainly which are fixed, which are not, and what changed' },
  { icon: LayoutDashboard, text: 'Write the report for this engagement from the confirmed findings only: impact, evidence, remediation, and the attack path that chains them' },
];



export function ChatPage() {
  const canWork = useCan('member');
  const { sessionId: routeId } = useParams();
  const nav = useNavigate();
  const user = useApp((s) => s.user);

  const [sessions, setSessions] = useState<SessionSummary[]>([]);
  const [session, setSession] = useState<SessionDetail | null>(null);
  const [messages, setMessages] = useState<ChatMessage[]>([]);
  const [planning, setPlanning] = useState<{ text: string } | null>(null);
  const [input, setInput] = useState('');
  // A suggested prompt handed over from another page (e.g. Schedules examples).
  const location = useLocation();
  useEffect(() => {
    const p = (location.state as any)?.prompt;
    if (typeof p === 'string' && p) setInput(p);
  }, [location.state]);
  const [modelRef] = useState<ModelRef>(() => user?.settings.plannerModel || {});
  // New chats start with the models picked last; each chat then keeps its own.
  const lastTeam = (): { providerId: string; model: string }[] => {
    try {
      const saved = JSON.parse(localStorage.getItem(teamKey()) || 'null');
      if (Array.isArray(saved)) return saved;
    } catch {}
    const p = user?.settings.plannerModel;
    return p?.providerId && p.model ? [{ providerId: p.providerId, model: p.model }] : [];
  };
  const [team, setTeamState] = useState(lastTeam);
  const setTeam = (t: { providerId: string; model: string }[]) => {
    setTeamState(t);
    localStorage.setItem(teamKey(), JSON.stringify(t));
    if (session) api.patch(`/sessions/${session.id}`, { team: t }).catch((e) => toast(e.message, 'error'));
  };
  const [mode, setMode] = useState('build');
  const [verify, setVerify] = useState(false);
  const [chatWidth, setChatWidth] = useState(() => Number(localStorage.getItem('neurosploit.chatWidth')) || 440);
  const [chatCollapsed, setChatCollapsed] = useState(false);
  const onDividerPointerDown = useCallback((e: RPointerEvent) => {
    e.preventDefault();
    const startX = e.clientX;
    const startW = chatWidth;
    const onMove = (ev: globalThis.PointerEvent) => {
      const w = Math.max(320, Math.min(800, startW + ev.clientX - startX));
      setChatWidth(w);
    };
    const onUp = () => {
      document.removeEventListener('pointermove', onMove);
      document.removeEventListener('pointerup', onUp);
    };
    document.addEventListener('pointermove', onMove);
    document.addEventListener('pointerup', onUp);
  }, [chatWidth]);
  useEffect(() => { localStorage.setItem('neurosploit.chatWidth', String(chatWidth)); }, [chatWidth]);
  const [activeRunId, setActiveRunId] = useState<string | null>(null);
  const [revealKey, setRevealKey] = useState<string | undefined>();
  const [tab, setTab] = useState<'canvas' | RunTab>('canvas');
  const skipLoad = useRef<string | null>(null);
  const scroller = useRef<HTMLDivElement>(null);

  const [projects, setProjects] = useState<Project[]>([]);
  const [newProjectId, setNewProjectId] = useState<string | null>(null);
  const loadSessions = useCallback(() => {
    api.get<Project[]>('/projects').then(setProjects).catch(() => {});
    return api.get<SessionSummary[]>('/sessions').then(setSessions).catch(() => {});
  }, []);
  useEffect(() => {
    loadSessions();
  }, [loadSessions]);
  // Keep each chat's status (planning, running, needs you, completed…) fresh in the list.
  useEffect(() => {
    const t = window.setInterval(() => document.visibilityState === 'visible' && loadSessions(), 6000);
    return () => clearInterval(t);
  }, [loadSessions]);

  // Load the session in the URL.
  useEffect(() => {
    if (!routeId) {
      setSession(null);
      setMessages([]);
      setActiveRunId(null);
      setTeamState(lastTeam());
      return;
    }
    if (skipLoad.current === routeId) return;
    api
      .get<SessionDetail>(`/sessions/${routeId}`)
      .then((s) => {
        setSession(s);
        setTeamState(s.team ?? lastTeam());
        setMessages(s.messages);
        setQueue(s.queue || []);
        const lastRun = [...s.messages].reverse().find((m) => m.meta.runId)?.meta.runId || s.runs.at(-1)?.id || null;
        const latest = [...s.messages].reverse().find(m => m.meta.workflow || m.meta.runId);
        setActiveRunId(latest?.meta.workflow && !latest.meta.runId ? null : lastRun);
        setRevealKey(undefined);
        setTab('canvas');
        if (s.planning) reattach(s.id);
      })
      .catch(() => nav('/chat', { replace: true }));
  }, [routeId, nav]);

  // Came back while the planner was still working: follow it again, then reload the chat.
  const attached = useRef<AbortController | null>(null);
  const reattach = (sid: string) => {
    attached.current?.abort();
    const ctrl = new AbortController();
    attached.current = ctrl;
    setTab('canvas');
    setPlanning({ text: '' });
    streamNdjson(`/sessions/${sid}/planning`, { signal: ctrl.signal, onLine: onPlannerLine })
      .catch(() => {})
      .finally(() => {
        if (ctrl.signal.aborted) return;
        attached.current = null;
        setPlanning(null);
        loadSessions();
        api.get<SessionDetail>(`/sessions/${sid}`).then((s) => {
          setMessages(s.messages);
          const lastRun = [...s.messages].reverse().find((m) => m.meta.runId)?.meta.runId;
          if (lastRun) setActiveRunId(lastRun);
        }).catch(() => {});
      });
  };
  useEffect(() => () => attached.current?.abort(), [routeId]);

  useEffect(() => {
    scroller.current?.scrollTo({ top: scroller.current.scrollHeight, behavior: 'smooth' });
  }, [messages.length, planning?.text.length]);

  const live = useRunStream(activeRunId);
  // Sound + notification when the run in view asks for an approval or ends (not for what was already so).
  const seen = useRef<{ id: string | null; status?: string }>({ id: null });
  useEffect(() => {
    const st = live.state?.status;
    const prev = seen.current;
    if (prev.id !== activeRunId) {
      seen.current = { id: activeRunId, status: st };
      return;
    }
    if (st && st !== prev.status && prev.status) {
      const name = live.graph ? (session?.title || 'Workflow') : 'Workflow';
      if (st === 'waiting') alertUser('approval', 'NeuroSploit needs your approval', name);
      else if (st === 'completed') alertUser('done', 'Run finished', name);
      else if (st === 'failed') alertUser('failed', runStatus(st, live.state?.error) === 'paused' ? 'Run paused' : 'Run failed', live.state?.error || name);
    }
    seen.current = { id: activeRunId, status: st };
  }, [live.state?.status, activeRunId]);
  const latestWorkflow = useMemo(() => [...messages].reverse().find((m) => m.meta.workflow)?.meta.workflow || null, [messages]);
  const [editedGraph, setEditedGraph] = useState<Graph | null>(null);
  // Keep the pending plan editable until it starts.
  const latestWfMsg = useMemo(() => [...messages].reverse().find((m) => m.meta.workflow) || null, [messages]);
  useEffect(() => {
    if (latestWfMsg && !latestWfMsg.meta.schedule && !latestWfMsg.meta.runId && latestWorkflow?.graph) setEditedGraph(structuredClone(latestWorkflow.graph));
    else setEditedGraph(null);
  }, [latestWfMsg?.id]);
  const graph: Graph | null = live.graph || editedGraph || latestWorkflow?.graph || null;
  const canvasEditable = !!editedGraph && !activeRunId && !live.state;
  const updateCanvasNode = useCallback((nodeId: string, patch: Record<string, any>) => {
    setEditedGraph((g) => {
      if (!g) return g;
      return { ...g, nodes: g.nodes.map((n) => (n.id === nodeId ? { ...n, data: { ...n.data, ...patch } } : n)) };
    });
  }, []);
  const runEditedWorkflow = useCallback(async () => {
    if (!session || !editedGraph || !latestWorkflow) return;
    // Save the edited graph to the workflow, then start the run.
    try {
      if (!latestWfMsg?.meta.workflowId) throw new Error('Missing workflow');
      await api.put(`/workflows/${latestWfMsg.meta.workflowId}`, { graph: editedGraph });
      const r = await api.post<{ runId: string }>(`/sessions/${session.id}/run`, { messageId: latestWfMsg.id, verify, input: latestWorkflow.input || '' });
      setActiveRunId(r.runId);
      setMessages(items => items.map(m => m.id === latestWfMsg.id ? { ...m, meta: { ...m.meta, runId: r.runId } } : m));
      setEditedGraph(null);
      setTab('canvas');
    } catch (e: any) {
      toast(e.message, 'error');
    }
  }, [session, editedGraph, latestWorkflow, latestWfMsg, verify]);

  // Auto-open the browser when an agent starts writing HTML.
  const liveHtml = useLiveHtml(graph, live.state);
  const autoSwitched = useRef<string | null>(null);
  useEffect(() => {
    if (liveHtml.html && liveHtml.streaming && activeRunId && autoSwitched.current !== activeRunId) {
      autoSwitched.current = activeRunId;
      setTab('preview');
    }
  }, [liveHtml.html, liveHtml.streaming, activeRunId]);

  // Refresh session totals when a run finishes.
  const finished = live.state && !['running', 'waiting'].includes(live.state.status);
  useEffect(() => {
    if (finished && session) {
      loadSessions();
      api.get<SessionDetail>(`/sessions/${session.id}`).then((s) => setSession((cur) => (cur ? { ...cur, ...s, messages: cur.messages } : s))).catch(() => {});
    }
  }, [finished]);

  const currentProjectId = session ? session.projectId : newProjectId;
  const [paths, setPaths] = useState<string[]>([]);
  useEffect(() => {
    setPaths([]);
    const url = currentProjectId ? `/projects/${currentProjectId}/paths` : session?.id ? `/sessions/${session.id}/paths` : null;
    if (!url || live.state?.status === 'running') return;
    const ctrl = new AbortController();
    api.get<string[]>(url, ctrl.signal).then(p => { if (!ctrl.signal.aborted) setPaths(p); }).catch(() => {});
    return () => ctrl.abort();
  }, [currentProjectId, session?.id, live.state?.status, activeRunId]);
  const arsenal = useArsenal();
  const mentionable = useMemo(() => {
    const others = sessions.filter((x) => x.id !== session?.id && x.runs > 0);
    const inProject = currentProjectId ? others.filter((x) => x.projectId === currentProjectId) : [];
    const rest = others.filter((x) => !inProject.includes(x)).slice(0, 20);
    const pname = projects.find((p) => p.id === currentProjectId)?.name;
    return [
      // An artefact is inserted verbatim (`file: true`): a reference is a name the server resolves, not a
      // chat this message is attached to. Secrets are not here at all — they have their own `$` menu.
      ...arsenal.artefacts.map((a) => ({ id: `art:${a.id}`, title: a.name, file: true, sub: `Artefact · ${a.kind}${a.note ? ` · ${a.note}` : ''}` })),
      ...paths.map(title => ({ id: `file:${title}`, title, file: true, sub: 'File' })),
    ];
  }, [paths, arsenal]);

  /** Earlier chats, for the # menu: what they decided and produced can be carried into this one. */
  const chattable = useMemo(() => {
    const others = sessions.filter((x) => x.id !== session?.id && x.runs > 0);
    const inProject = currentProjectId ? others.filter((x) => x.projectId === currentProjectId) : [];
    const rest = others.filter((x) => !inProject.includes(x)).slice(0, 20);
    const pname = projects.find((p) => p.id === currentProjectId)?.name;
    return [
      ...inProject.map((x) => ({ id: x.id, title: x.title, sub: pname ? `in ${pname}` : undefined })),
      ...rest.map((x) => ({ id: x.id, title: x.title, sub: timeAgo(x.updatedAt) })),
    ];
  }, [sessions, session?.id, currentProjectId, projects]);

  /** Events of a planning job, from the POST that started it or from re-attaching after coming back. */
  const onPlannerLine = useCallback((o: any) => {
    if (o.type === 'planner:start' && o.userMeta) {
      // Swap the optimistic bubble for the server's (attachment chips, recognised skills).
      setMessages((m) => m.map((x) => (x.id.startsWith('tmp_') && x.role === 'user' ? { ...x, id: o.userMessageId, meta: o.userMeta } : x)));
    }
    if (o.type === 'planner:snapshot') setPlanning({ text: o.text || '' });
    if (o.type === 'planner:delta') setPlanning((p) => ({ text: (p?.text || '') + o.text }));
    if (o.type === 'planner:done') {
      const msg = o.message as ChatMessage;
      setMessages((m) => (m.some((x) => x.id === msg.id) ? m : [...m, msg]));
      if (msg.meta.workflow) setRevealKey(msg.id);
      if (msg.meta.workflow) setActiveRunId(msg.meta.runId || null);
    }
    if (o.type === 'error') {
      setMessages((m) => [...m, { id: `err_${Date.now()}`, role: 'assistant', content: `⚠️ ${o.error}`, meta: { error: true }, createdAt: Date.now() }]);
      setLiveCmd(null);
    }
    // Shell commands ("!cmd" or one the planner proposed): output streams in, then lands as a message.
    if (o.type === 'command:echo') setMessages((m) => [...m.filter((x) => !(x.id.startsWith('tmp_') && x.role === 'user')), o.message]);
    if (o.type === 'command:start') setLiveCmd({ command: o.command, cwd: o.cwd, output: '' });
    if (o.type === 'command:out') setLiveCmd((c) => (c ? { ...c, output: (c.output + o.text).slice(-200_000) } : c));
    if (o.type === 'command:done') {
      setLiveCmd(null);
      setMessages((m) => (m.some((x) => x.id === o.message.id) ? m : [...m, o.message]));
    }
  }, []);
  const [liveCmd, setLiveCmd] = useState<{ command: string; cwd?: string; output: string } | null>(null);

  const [queue, setQueue] = useState<{ id: string; content: string; createdAt: number }[]>([]);
  // While prompts wait, follow the chat: when the server starts the next one, attach to its planner and show it.
  // A change waiting for the current run to end: watch for the follow-up run that applies it.
  const lastFollowUp = [...messages].reverse().find((m) => m.meta.followUp);
  const waitingFollowUp = !!lastFollowUp?.meta.followUp?.later && !lastFollowUp.meta.followUp.runId;
  useEffect(() => {
    if (!session?.id || (!queue.length && !planning && !waitingFollowUp)) return;
    const sid = session.id;
    const t = window.setInterval(async () => {
      const s = await api.get<SessionDetail>(`/sessions/${sid}`).catch(() => null);
      if (!s) return;
      setQueue(s.queue || []);
      if (s.planning && !attached.current && !sendingRef.current) reattach(sid);
      if (!s.planning && !sendingRef.current && s.messages.length !== messagesLen.current) {
        setMessages(s.messages);
        const lastRun = [...s.messages].reverse().find((m) => m.meta.runId)?.meta.runId;
        if (lastRun) setActiveRunId(lastRun);
      }
    }, 4000);
    return () => clearInterval(t);
  }, [session?.id, queue.length, !!planning, waitingFollowUp]);
  const messagesLen = useRef(0);
  messagesLen.current = messages.length;
  const sendingRef = useRef(false);

  // ---- slash commands handled by NeuroSploit itself (/help, /permissions, /stop, /resume, /new, /btw)
  const [canFull, setCanFull] = useState(false);
  useEffect(() => { api.get<{ canFull: boolean }>('/permissions').then((r) => setCanFull(r.canFull)).catch(() => {}); }, []);
  // Chosen before the chat exists: applied when its first message creates the session.
  const [pendingAccess, setPendingAccess] = useState<Access>('project');
  const access: Access = session ? session.access || 'project' : pendingAccess;
  const [permOpen, setPermOpen] = useState<{ initial?: Access } | null>(null);
  const [pendingMode, setPendingMode] = useState<'auto' | 'manual'>('manual');
  const chatMode: 'auto' | 'manual' = session ? session.mode || 'manual' : pendingMode;
  const applyMode = async (next: 'auto' | 'manual') => {
    let approved = 0;
    let stillAsking = 0;
    if (session) {
      const r = await api.put<{ mode: 'auto' | 'manual'; approved: number; stillAsking: number }>(`/sessions/${session.id}/mode`, { mode: next });
      approved = r.approved;
      stillAsking = r.stillAsking;
      setSession((s) => (s ? { ...s, mode: r.mode } : s));
    } else setPendingMode(next);
    say(next === 'auto'
      ? `⚡ **Auto mode on**: approval steps in this chat approve themselves — runs keep going without you at the screen (schedules too). Sending, paying and deleting still ask you first.${approved ? ` Approved ${approved} step(s) that were waiting.` : ''}${stillAsking ? ` ${stillAsking} action(s) that cannot be taken back still need your answer.` : ''} \`/mode manual\` asks you again.`
      : '✋ **Manual mode**: approval steps wait for you again.');
  };
  const say = (content: string, user?: string) => setMessages((m) => [
    ...m,
    ...(user ? [{ id: `cmd_q_${Date.now()}`, role: 'user' as const, content: user, meta: {}, createdAt: Date.now() }] : []),
    { id: `cmd_a_${Date.now()}_${Math.random().toString(36).slice(2, 6)}`, role: 'assistant' as const, content, meta: {}, createdAt: Date.now() },
  ]);
  const applyAccess = async (next: Access) => {
    if (session) {
      const r = await api.put<{ access: Access }>(`/sessions/${session.id}/access`, { access: next });
      setSession((s) => (s ? { ...s, access: r.access } : s));
      setSessions((list) => list.map((x) => (x.id === session.id ? { ...x, access: r.access } : x)));
    } else setPendingAccess(next);
    const running = live.state && ['running', 'waiting'].includes(live.state.status);
    say(next === 'full'
      ? `🔓 **Full machine access is on** for this chat. Agents can run commands with no sandbox, in any folder, with network.${running ? ' The run in progress keeps its current access; it applies from the next run (or resume).' : ''} Use \`/permissions project\` to turn it off.`
      : `🔒 **Agents stay in the project** again: CLIs run sandboxed and commands run in Docker.${running ? ' The run in progress keeps its current access until it ends or resumes.' : ''}`);
  };
  const runCommand = async (content: string): Promise<boolean> => {
    const cmd = parseCommand(content);
    if (!cmd) return false;
    const runId = activeRunId;
    const status = live.state?.status;
    try {
      switch (cmd.name) {
        case 'help':
          say(['**Commands**', '', ...CHAT_COMMANDS.map((c) => `- \`${c.usage || '/' + c.name}\` — ${c.description}`), '', '- `!<command>` — run a shell command on this machine, in the chat\'s folder (`!ls`, `!npm test`)', '', `Permissions here: **${access === 'full' ? 'whole machine' : 'project'}**. Type \`/\` to see skills too.`, '', 'Full guide and tutorials: [NeuroSploit Docs](/docs/commands).'].join('\n'), content);
          return true;
        case 'permissions': {
          const want = cmd.arg ? accessArg(cmd.arg) : null;
          if (cmd.arg && !want) {
            say('Use `/permissions project` or `/permissions full`, or just `/permissions` to choose.', content);
            return true;
          }
          if (want === 'project') {
            if (access === 'project') say('Agents already stay in the project.', content);
            else await applyAccess('project');
            return true;
          }
          if (want === 'full' && access === 'full') {
            say('Full machine access is already on for this chat. `/permissions project` turns it off.', content);
            return true;
          }
          setPermOpen({ initial: want || undefined });
          return true;
        }
        case 'mode': {
          const a = cmd.arg.toLowerCase();
          const want = /^(auto|autonomo|autônomo|on|yolo)$/.test(a) ? 'auto' : /^(manual|off|ask|normal)$/.test(a) ? 'manual' : null;
          if (!want) {
            setMessages((m) => [...m, { id: `cmd_q_${Date.now()}`, role: 'user', content, meta: {}, createdAt: Date.now() }]);
            say(`Mode here: **${chatMode}**. Use \`/mode auto\` (approval steps approve themselves; sending, paying and deleting still ask) or \`/mode manual\`.`);
            return true;
          }
          setMessages((m) => [...m, { id: `cmd_q_${Date.now()}`, role: 'user', content, meta: {}, createdAt: Date.now() }]);
          if (want === chatMode) say(want === 'auto' ? 'Auto mode is already on.' : 'Already in manual mode.');
          else await applyMode(want);
          return true;
        }
        case 'deep': {
          // With a request it goes to the planner like any message; the planner knows /deep.
          if (cmd.arg) return false;
          const depth = deepDepth((user?.settings as any)?.deep);
          say(`Say what to dig into: \`/deep <what to do>\`. The step that investigates then works in rounds until ${depth.dry} of them bring nothing new, and an independent check looks at every finding.\n\nHere it goes up to **${depth.rounds} round(s)** and stops after **${depth.dry}** with nothing new — change both in [Settings](/settings) → Run limits.`, content);
          return true;
        }
        case 'stop':
          if (!runId || !status || !['running', 'waiting'].includes(status)) say('No run is going in this chat.', content);
          else {
            await api.post(`/runs/${runId}/cancel`, {});
            say('⏹ Stopping the run — finished steps are kept. `/resume` continues it.', content);
          }
          return true;
        case 'resume':
          if (!runId) say('There is no run in this chat to resume.', content);
          else if (status && ['running', 'waiting'].includes(status)) say('The run is still going.', content);
          else {
            await resumeRun(runId);
            say('▶ Resuming the run — finished steps are kept.', content);
          }
          return true;
        case 'new':
          setPendingAccess('project');
          setPendingMode('manual');
          nav('/chat');
          return true;
        case 'btw': {
          setMessages((m) => [...m, { id: `btw_q_${Date.now()}`, role: 'user', content, meta: {}, createdAt: Date.now() }]);
          const r = await api.post<{ answer: string | null; context: string }>('/btw', { question: cmd.arg });
          say(r.answer || r.context);
          return true;
        }
      }
    } catch (e: any) {
      say(`⚠️ ${e.message}`);
      return true;
    }
    return false;
  };

  const send = async (text?: string, attachments: string[] = [], refs: string[] = []) => {
    const content = (text ?? input).trim();
    if (!content) return;
    setInput('');

    if (await runCommand(content)) return;
    if (/^!\S/.test(content)) return runShell(content.slice(1).trim());
    let sid = session?.id;
    try {
      if (!sid) {
        const s = await api.post<SessionSummary>('/sessions', { title: content.slice(0, 60), projectId: newProjectId, access: pendingAccess, mode: pendingMode });
        sid = s.id;
        skipLoad.current = s.id;
        setSession({ ...s, messages: [], runs: [] });
        nav(`/chat/${s.id}`, { replace: true });
      }
      // Only the planner makes prompts wait: a run in progress takes changes as they are planned.
      const busy = !!planning || queue.length > 0;
      if (!busy) {
        setMessages((m) => [...m, { id: `tmp_${Date.now()}`, role: 'user', content, meta: { pendingAttachments: attachments.length }, createdAt: Date.now() }]);
        setPlanning({ text: '' });
        setTab('canvas');
      }
      let queued = false;
      sendingRef.current = !busy;
      await streamNdjson(`/sessions/${sid}/messages`, {
        method: 'POST',
        body: { content, providerId: team[0]?.providerId ?? modelRef.providerId, model: team[0]?.model ?? modelRef.model, mode, verify, autoRun: mode === 'build', attachments, refs, team: team.length > 1 ? team : [] },
        onLine: (o) => {
          if (o.type === 'queued') {
            queued = true;
            setQueue(o.queue || []);
            setMessages((m) => m.filter((x) => !(x.id.startsWith('tmp_') && x.role === 'user')));
            toast('Queued — it starts when the current work finishes', 'ok');
          } else onPlannerLine(o);
        },
      });
      if (!queued && busy) setPlanning(null);
    } catch (e: any) {
      toast(e.message, 'error');
    } finally {
      if (sendingRef.current) setPlanning(null);
      sendingRef.current = false;
      loadSessions();
    }
  };
  /** "!cmd": run a shell command in the chat's folder, output streaming into the chat. */
  const runShell = async (command: string, echo = true) => {
    let sid = session?.id;
    try {
      if (!sid) {
        const s = await api.post<SessionSummary>('/sessions', { title: `!${command}`.slice(0, 60), projectId: newProjectId, access: pendingAccess, mode: pendingMode });
        sid = s.id;
        skipLoad.current = s.id;
        setSession({ ...s, messages: [], runs: [] });
        nav(`/chat/${s.id}`, { replace: true });
      }
      if (echo) setMessages((m) => [...m, { id: `tmp_${Date.now()}`, role: 'user', content: `!${command}`, meta: { shell: true }, createdAt: Date.now() }]);
      await streamNdjson(`/sessions/${sid}/command`, { method: 'POST', body: { command, echo }, onLine: onPlannerLine });
    } catch (e: any) {
      setMessages((m) => [...m.filter((x) => !(x.id.startsWith('tmp_') && x.role === 'user')), ...(echo ? [{ id: `tmpu_${Date.now()}`, role: 'user' as const, content: `!${command}`, meta: { shell: true }, createdAt: Date.now() }] : []), { id: `err_${Date.now()}`, role: 'assistant', content: `⚠️ ${e.message}`, meta: { error: true }, createdAt: Date.now() }]);
      setLiveCmd(null);
    } finally {
      loadSessions();
    }
  };
  const stopShell = () => session && api.post(`/sessions/${session.id}/command/stop`, {}).catch(() => {});
  /** A queued prompt jumps ahead: the planner stops and answers the interrupted prompt together with this one. */
  const sendNow = async (qid: string) => {
    if (!session) return;
    try {
      const r = await api.post<{ queue: typeof queue; interrupted: boolean }>(`/sessions/${session.id}/queue/${qid}/now`, {});
      setQueue(r.queue);
      toast(r.interrupted ? 'Sending now — the previous prompt is answered together with it' : 'Sending now', 'ok');
    } catch (e: any) {
      toast(e.message, 'error');
    }
  };
  const applyNow = async () => {
    if (!session) return;
    try {
      await api.post(`/sessions/${session.id}/followup/now`, {});
      toast('Stopping the run and applying your changes now — finished steps are kept', 'ok');
    } catch (e: any) {
      toast(e.message, 'error');
    }
  };
  const unqueue = async (qid: string) => {
    if (!session) return;
    setQueue(await api.del(`/sessions/${session.id}/queue/${qid}`));
  };

  const rerun = async (message: ChatMessage) => {
    if (!session) return;
    try {
      const r = await api.post<{ runId: string }>(`/sessions/${session.id}/run`, { messageId: message.id, verify, input: message.meta.workflow?.input || '' });
      setActiveRunId(r.runId);
      setTab('canvas');
      setMessages((m) => [...m, { id: `run_${r.runId}`, role: 'assistant', content: 'Re-running the workflow.', meta: { runId: r.runId }, createdAt: Date.now() }]);
    } catch (e: any) {
      toast(e.message, 'error');
    }
  };

  // Redo a run from one of its steps (even a completed run whose later steps went wrong): earlier steps are kept.
  const redoFrom = async (runId: string, nodeId: string, guidance?: string) => {
    try {
      const r = await api.post<{ nodes: string[] }>(`/runs/${runId}/rerun`, { nodeIds: [nodeId], guidance });
      announceRunRestarted(runId);
      setActiveRunId(runId);
      setTab('canvas');
      toast(`Redoing ${r.nodes.length} step(s) from there — earlier steps are kept`, 'ok');
    } catch (e: any) {
      toast(e.message, 'error');
    }
  };

  /** Undo a workflow change from its message: back to the version saved before it. */
  const undoChange = async (versionId: string) => {
    if (!session) return;
    try {
      const r = await api.post<{ message: ChatMessage }>(`/sessions/${session.id}/workflow/restore`, { versionId });
      setMessages((m) => [...m, r.message]);
      if (r.message.meta.runId) setActiveRunId(r.message.meta.runId);
      loadSessions();
    } catch (e: any) {
      toast(e.message, 'error');
    }
  };

  const resumeRun = async (runId: string) => {
    try {
      await api.post(`/runs/${runId}/resume`);
      // Same run id: drop and re-select it so the live stream reconnects.
      setActiveRunId(null);
      setTimeout(() => setActiveRunId(runId), 50);
      setTab('canvas');
      toast('Resuming — finished steps are kept', 'ok');
    } catch (e: any) {
      toast(e.message, 'error');
    }
  };

  const approve = useCallback(
    (nodeId: string, approved: boolean, reply?: string) => {
      if (activeRunId) api.post(`/runs/${activeRunId}/approve`, { nodeId, approved, reply }).catch((e) => toast(e.message, 'error'));
    },
    [activeRunId],
  );

  const removeSession = async (id: string) => {
    await api.del(`/sessions/${id}`);
    if (id === session?.id) nav('/chat');
    loadSessions();
  };

  // Session totals are persisted when a run ends; add the live run's usage meanwhile.
  const liveExtra = live.state && live.live ? live.state.usage : { input: 0, output: 0 };
  const sessionTokens = { input: (session?.tokensIn || 0) + liveExtra.input, output: (session?.tokensOut || 0) + liveExtra.output };

  return (
    <div className="h-full flex">
      <SessionSidebar
        sessions={sessions}
        projects={projects}
        activeId={session?.id}
        activeProjectId={session ? session.projectId || null : newProjectId}
        onOpen={(id) => {
          skipLoad.current = null;
          nav(`/chat/${id}`);
        }}
        onNew={(pid) => {
          skipLoad.current = null;
          setNewProjectId(pid);
          nav('/chat');
        }}
        onDelete={removeSession}
        reload={loadSessions}
      />

      {/* conversation */}
      <div className={clsx('shrink-0 flex flex-col border-r border-edge/[0.05] transition-[width] duration-200', chatCollapsed && 'hidden')} style={{ width: chatWidth }}>
        <div className="h-12 shrink-0 flex items-center gap-3 px-4 border-b border-edge/[0.05]">
          {(() => {
            const pr = projects.find((x) => x.id === (session ? session.projectId : newProjectId));
            return pr ? (
              <button onClick={() => nav(`/projects/${pr.id}`)} title="Open the project: shared code, memory and timeline" className="inline-flex items-center gap-1.5 text-[12px] text-ink-300 hover:text-ink-50 shrink-0">
                <Folder className="size-3.5" style={{ color: pr.color }} /> {pr.name} <span className="text-ink-500">/</span>
              </button>
            ) : null;
          })()}
          <div className="text-[13.5px] font-medium text-ink-50 truncate flex-1">{session?.title || 'New session'}</div>
          {session && <TokenPill input={sessionTokens.input} output={sessionTokens.output} />}
        </div>
        <div ref={scroller} className="flex-1 overflow-auto px-4 py-5 space-y-5">
          {!messages.length && !planning && <EmptyChat onPick={(t) => send(t)} />}
          {messages.map((m) => (
            <Message key={m.id} m={m} active={m.meta.runId === activeRunId} liveState={m.meta.runId === activeRunId ? live.state : null} liveGraph={m.meta.runId === activeRunId ? live.graph : null} onRedo={redoFrom} runs={session?.runs || []} onSelectRun={(id) => { setActiveRunId(id); setTab('canvas'); }} onRerun={() => rerun(m)} onApprove={approve} onResend={() => send(m.content)} onEdit={() => setInput(m.content)} onResume={resumeRun} onUndo={undoChange} onRunCommand={(c) => runShell(c, false)} onApplyNow={m.id === lastFollowUp?.id && waitingFollowUp ? applyNow : undefined} />
          ))}
          {planning && !liveCmd && <PlanningBubble text={planning.text} />}
          {liveCmd && (
            <div className="ps-10">
              <ShellOutput live command={liveCmd.command} cwd={liveCmd.cwd} output={liveCmd.output} onStop={stopShell} />
            </div>
          )}
        </div>
        <div className="p-3 pt-0">
          {queue.length > 0 && (
            <div className="mb-2 rounded-xl border border-edge/[0.06] bg-ink-850 p-2 space-y-1">
              <div className="text-[10.5px] uppercase tracking-[0.12em] text-ink-400 px-1">Queue · waits for the current planning — or send now</div>
              {queue.map((q, i) => (
                <div key={q.id} className="flex items-center gap-2 rounded-lg bg-edge/[0.02] px-2 py-1.5">
                  <span className="text-[10.5px] font-mono text-ink-500">{i + 1}</span>
                  <span className="text-[12px] text-ink-200 truncate flex-1" title={q.content}>{q.content}</span>
                  <button title="Send now — don't wait: the current planning stops and both prompts are handled together" onClick={() => sendNow(q.id)} className="h-6 px-1.5 rounded-md text-[11px] text-acc-300 hover:text-acc-200 hover:bg-acc-400/10 inline-flex items-center gap-1">
                    <Zap className="size-3" /> Send now
                  </button>
                  <button title="Edit (remove from the queue and put it in the box)" onClick={() => (setInput(q.content), unqueue(q.id))} className="text-ink-400 hover:text-ink-100">
                    <Pencil className="size-3.5" />
                  </button>
                  <button title="Remove from the queue" onClick={() => unqueue(q.id)} className="text-ink-400 hover:text-bad">
                    <X className="size-3.5" />
                  </button>
                </div>
              ))}
            </div>
          )}
          {chatMode === 'auto' && (
            <button
              onClick={() => runCommand('/mode manual')}
              title="Approval steps approve themselves (/mode auto); sending, paying and deleting still ask. Click to go back to manual."
              className="mb-2 me-2 inline-flex items-center gap-1.5 rounded-full border border-amber-400/40 bg-amber-500/10 px-2.5 py-1 text-[11px] font-medium text-amber-200 hover:bg-amber-500/20"
            >
              ⚡ Auto mode
            </button>
          )}
          {access === 'full' && (
            <button
              onClick={() => setPermOpen({})}
              title="Agents in this chat can use the whole machine. Click to change (/permissions)."
              className="mb-2 inline-flex items-center gap-1.5 rounded-full border border-red-400/40 bg-red-500/10 px-2.5 py-1 text-[11px] font-medium text-red-200 hover:bg-red-500/20"
            >
              <span className="size-1.5 rounded-full bg-red-400" /> Full machine access
            </button>
          )}
          <PermissionsDialog open={!!permOpen} current={access} initial={permOpen?.initial} canFull={canFull} onClose={() => setPermOpen(null)} onSave={applyAccess} />
          {canWork && <Composer
            value={input}
            onChange={setInput}
            busy={false}
            onSend={(text, ids, refs) => send(text, ids, refs)}
            mentions={mentionable}
            secrets={arsenal.secrets.map((v) => ({ name: v.name, sub: [v.kind, v.username, v.scope].filter(Boolean).join(' · ') }))}
            chats={chattable}
            placeholder={latestWorkflow ? 'Ask for changes, or describe new work…  (/ playbooks · @ files · $ secrets · # chats)' : 'Name the target and what you want proved…  (/ playbooks · @ files · $ secrets · # chats · drop files)'}
            left={
              <>
                <div className="min-w-0 flex-1 flex items-center @max-[375px]:order-first @max-[375px]:flex-none @max-[375px]:w-full [&>div]:max-w-full">
                  <TeamPicker value={team} onChange={setTeam} />
                </div>
                <label className="flex shrink-0 items-center text-[11.5px] text-ink-300 cursor-pointer">
                  <select aria-label="Chat mode" className="rounded-md bg-ink-800 px-1.5 py-1 text-ink-100" value={mode} onChange={e => setMode(e.target.value)}>
                    <option value="ask">Ask</option>
                    <option value="plan">Plan</option>
                    <option value="build">Build</option>
                  </select>
                </label>
                {mode !== 'ask' && <label title="Run project scripts in Docker with network access. Up to two AI repairs. Requires Docker." className="flex shrink-0 items-center gap-1 text-[11px] text-ink-300">
                  <Toggle checked={verify} onChange={setVerify} /> Checks
                </label>}
              </>
            }
          />}
          {canWork && <div className="text-[10.5px] text-ink-500 text-center mt-2">{mode === 'ask' ? 'Discuss without running a workflow. Mention a file with @src/app.ts.' : mode === 'plan' ? 'Review the workflow before running. Schedules stay paused.' : 'Run automatically. Mention a project file with @src/app.ts.'}</div>}
        </div>
      </div>

      {/* resize divider */}
      {!chatCollapsed && (
        <div
          className="w-1 shrink-0 cursor-col-resize group relative hover:bg-acc-400/20 active:bg-acc-400/30 transition"
          onPointerDown={onDividerPointerDown}
        >
          <div className="absolute inset-y-0 -left-1 -right-1" />
        </div>
      )}

      {/* workspace */}
      <div className="flex-1 min-w-0 flex flex-col">
        <div className="h-12 shrink-0 flex items-center gap-1 px-3 border-b border-edge/[0.05]">
          <button
            title={chatCollapsed ? 'Show chat' : 'Hide chat'}
            onClick={() => setChatCollapsed((c) => !c)}
            className="size-8 grid place-items-center rounded-lg text-ink-300 hover:text-ink-50 hover:bg-edge/[0.06] me-1"
          >
            {chatCollapsed ? <PanelLeftOpen className="size-4" /> : <PanelLeftClose className="size-4" />}
          </button>
          <WsTab active={tab === 'canvas'} onClick={() => setTab('canvas')} icon={Workflow} label="Canvas" />
          <WsTab active={tab !== 'canvas'} onClick={() => setTab(tab === 'canvas' ? (liveHtml.html || liveHtml.streaming ? 'preview' : 'output') : tab)} icon={Layers} label="Results" dot={liveHtml.streaming} />
          <div className="flex-1 min-w-0 ms-3">{live.state && activeRunId && <RunHeader run={live.state} runId={activeRunId} />}</div>
          {session?.workflowId && (
            <Button size="sm" variant="ghost" icon={<ExternalLink className="size-3.5" />} onClick={() => nav(`/workflows/${session.workflowId}`)}>
              Editor
            </Button>
          )}
        </div>
        <div className="flex-1 min-h-0 relative">
          {tab === 'canvas' ? (
            graph ? (
              <div className="absolute inset-0 dots-bg">
                <GraphView graph={graph} run={live.state} runId={activeRunId} revealKey={revealKey} onApprove={approve} onOpenNode={() => setTab(liveHtml.html ? 'preview' : 'output')} onPreview={() => setTab('preview')} editable={canvasEditable} onUpdate={updateCanvasNode} onRun={runEditedWorkflow} />
                {live.state && <ProgressStrip run={live.state} graph={graph} />}
                {canvasEditable && (
                  <div className="absolute bottom-6 left-1/2 -translate-x-1/2 z-20 flex items-center gap-3">
                    <button onClick={runEditedWorkflow} className="inline-flex items-center gap-2 px-5 py-2.5 rounded-xl bg-acc-500 hover:bg-acc-400 text-white text-[13.5px] font-semibold shadow-lg shadow-acc-500/25 transition">
                      <Play className="size-4" /> Run workflow
                    </button>
                    <span className="text-[11.5px] text-ink-400">Edit models on the nodes above, then run</span>
                  </div>
                )}
              </div>
            ) : planning ? (
              <DesigningCanvas text={planning.text} />
            ) : (
              <IdleWorkspace />
            )
          ) : (
            <RunPanel run={live.state} graph={graph} runId={activeRunId} tab={tab} onTab={setTab} onApprove={approve} />
          )}
        </div>
      </div>
    </div>
  );
}

function WsTab({ active, onClick, icon: I, label, dot }: { active: boolean; onClick: () => void; icon: any; label: string; dot?: boolean }) {
  return (
    <button onClick={onClick} className={clsx('h-8 px-3 rounded-lg text-[12.5px] font-medium inline-flex items-center gap-1.5 transition', active ? 'bg-edge/[0.08] text-ink-50' : 'text-ink-300 hover:text-ink-100')}>
      <I className="size-3.5" />
      {label}
      {dot && <span className="size-1.5 rounded-full bg-acc-400 animate-pulse" />}
    </button>
  );
}

function EmptyChat({ onPick }: { onPick: (t: string) => void }) {
  if (!useCan('member')) return <div className="pt-8 text-[13px] text-ink-300">Choose a chat on the left to read it.</div>;
  return (
    <div className="pt-8">
      <div className="size-11 rounded-xl bg-gradient-to-br from-acc-300/20 to-acc-600/10 border border-acc-400/20 grid place-items-center mb-5">
        <Sparkles className="size-5 text-acc-300" />
      </div>
      <h2 className="text-[22px] font-semibold tracking-tight text-ink-50 leading-tight">What should your agents do?</h2>
      <p className="text-[13px] text-ink-300 mt-2 leading-relaxed">Name a target and what you want proved. NeuroSploit designs the workflow, picks playbooks from the library, and runs it inside the scope you authorized — type <span className="font-mono text-acc-300">/</span> to choose playbooks yourself.</p>
      <div className="mt-6 space-y-2">
        {SUGGESTIONS.map((s, i) => (
          <motion.button
            key={i}
            initial={{ opacity: 0, y: 6 }}
            animate={{ opacity: 1, y: 0 }}
            transition={{ delay: 0.06 * i }}
            onClick={() => onPick(s.text)}
            className="w-full text-start flex gap-3 rounded-xl border border-edge/[0.06] bg-ink-800/60 hover:bg-ink-750 hover:border-edge/10 px-3.5 py-3 transition"
          >
            <s.icon className="size-4 text-acc-300 shrink-0 mt-0.5" />
            <span className="text-[12.5px] text-ink-200 leading-snug">{s.text}</span>
          </motion.button>
        ))}
      </div>
    </div>
  );
}

function parsePlanningSteps(text: string) {
  const steps: { type: string; label: string }[] = [];
  const re = /"type"\s*:\s*"(trigger|agent|tool|condition|approval|output)"/g;
  let m: RegExpExecArray | null;
  while ((m = re.exec(text))) {
    const win = text.slice(Math.max(0, m.index - 300), m.index + 400);
    const lab = win.match(/"(?:agentName|label)"\s*:\s*"([^"]{1,60})"/);
    steps.push({ type: m[1], label: lab?.[1] || m[1] });
  }
  return steps;
}

function PlanningBubble({ text }: { text: string }) {
  const steps = parsePlanningSteps(text);
  return (
    <motion.div initial={{ opacity: 0, y: 6 }} animate={{ opacity: 1, y: 0 }} className="flex gap-3">
      <div className="size-7 rounded-lg bg-acc-400/15 grid place-items-center shrink-0">
        <Sparkles className="size-3.5 text-acc-300" />
      </div>
      <div className="flex-1 min-w-0">
        <div className="text-[13px] text-ink-100 flex items-center gap-2">
          Designing your workflow <Loader2 className="size-3 animate-spin text-acc-300" />
        </div>
        <div className="mt-2.5 flex flex-wrap gap-1.5">
          <AnimatePresence>
            {steps.map((s, i) => {
              const meta = NODE_META[s.type as keyof typeof NODE_META];
              return (
                <motion.span key={i} initial={{ opacity: 0, scale: 0.8, y: 4 }} animate={{ opacity: 1, scale: 1, y: 0 }} className="inline-flex items-center gap-1.5 rounded-lg border border-edge/[0.07] bg-ink-800 px-2 py-1 text-[11.5px] text-ink-100">
                  <meta.icon className="size-3" style={{ color: meta.color }} />
                  {s.label}
                </motion.span>
              );
            })}
          </AnimatePresence>
          {!steps.length && <span className="h-6 w-40 rounded-lg shimmer bg-edge/[0.03]" />}
        </div>
        <div className="mt-2 text-[10.5px] font-mono text-ink-500">{text.length ? `${text.length.toLocaleString()} chars streamed` : 'thinking…'}</div>
      </div>
    </motion.div>
  );
}

function Message({
  m,
  active,
  liveState,
  liveGraph,
  onRedo,
  runs,
  onSelectRun,
  onRerun,
  onApprove,
  onResend,
  onEdit,
  onResume,
  onUndo,
  onRunCommand,
  onApplyNow,
}: {
  onRunCommand: (command: string) => void;
  onApplyNow?: () => void;
  onResume: (runId: string) => void;
  onResend: () => void;
  onEdit: () => void;
  m: ChatMessage;
  active: boolean;
  liveState: RunState | null;
  liveGraph: Graph | null;
  onRedo: (runId: string, nodeId: string, guidance?: string) => void;
  runs: RunSummary[];
  onSelectRun: (id: string) => void;
  onRerun: () => void;
  onApprove: (nodeId: string, ok: boolean, reply?: string) => void;
  onUndo: (versionId: string) => void;
}) {
  const nav = useNavigate();
  if (m.role === 'user')
    return (
      <motion.div initial={{ opacity: 0, y: 6 }} animate={{ opacity: 1, y: 0 }} className="group flex justify-end">
        <div className="max-w-[88%] flex flex-col items-end gap-1.5">
          {((m.meta.attachments?.length ?? 0) > 0 || (m.meta.pendingAttachments ?? 0) > 0) && (
            <div className="flex flex-wrap justify-end gap-1.5">
              {(m.meta.attachments || []).map((a: any) => {
                const I = KIND_ICON[a.kind] || FileIcon;
                return (
                  <a
                    key={a.id}
                    href={`/api/uploads/${a.id}`}
                    onClick={(e) => {
                      e.preventDefault();
                      downloadUpload(a.id, a.name);
                    }}
                    title={a.note || `${a.chars.toLocaleString()} characters extracted`}
                    className="inline-flex items-center gap-2 rounded-xl border border-edge/[0.07] bg-ink-800 px-2.5 py-1.5 text-[11.5px] text-ink-100 hover:border-edge/[0.14] max-w-[240px]"
                  >
                    <I className="size-4 text-acc-300 shrink-0" />
                    <span className="min-w-0">
                      <span className="block truncate">{a.name}</span>
                      <span className="block text-[10px] text-ink-400">
                        {fmtSize(a.size)} · {a.chars ? `${a.chars.toLocaleString()} chars read` : a.kind}
                      </span>
                    </span>
                  </a>
                );
              })}
              {!m.meta.attachments && (m.meta.pendingAttachments ?? 0) > 0 && <span className="text-[11px] text-ink-400">{m.meta.pendingAttachments} file(s) attached</span>}
            </div>
          )}
          {(m.meta.refs?.length ?? 0) > 0 && (
            <div className="flex flex-wrap justify-end gap-1">
              {m.meta.refs!.map((r) => (
                <button key={r.id} onClick={() => nav(`/chat/${r.id}`)} title="Referenced chat: its memory and latest result were given to the planner and agents" className="inline-flex items-center gap-1 rounded-md bg-acc-400/12 px-1.5 py-0.5 text-[10.5px] text-acc-200 hover:bg-acc-400/20">
                  <MessageSquare className="size-2.5" /> {r.title}
                </button>
              ))}
            </div>
          )}
          {m.meta.author && <span className="text-[11px] text-ink-400">{m.meta.author.name}</span>}
          <div className="rounded-xl rounded-br-md bg-ink-700 border border-edge/[0.06] px-3.5 py-2.5 text-[13px] text-ink-50 whitespace-pre-wrap">
            <SkillText text={m.content} skills={m.meta.skills} />
          </div>
          {!m.id.startsWith('tmp_') && (
            <div className="flex gap-1 opacity-0 group-hover:opacity-100 transition">
              <button onClick={onResend} title="Send this prompt again (queued if the chat is busy)" className="h-6 px-2 rounded-md text-[11px] text-ink-400 hover:text-ink-100 hover:bg-edge/[0.05] inline-flex items-center gap-1">
                <RotateCw className="size-3" /> Send again
              </button>
              <button onClick={onEdit} title="Put it in the box to edit and send" className="h-6 px-2 rounded-md text-[11px] text-ink-400 hover:text-ink-100 hover:bg-edge/[0.05] inline-flex items-center gap-1">
                <Pencil className="size-3" /> Edit
              </button>
            </div>
          )}
        </div>
      </motion.div>
    );
  const wf = m.meta.workflow;
  return (
    <motion.div initial={{ opacity: 0, y: 6 }} animate={{ opacity: 1, y: 0 }} className="flex gap-3">
      <div className={clsx('size-7 rounded-lg grid place-items-center shrink-0', m.meta.error ? 'bg-bad/15' : 'bg-acc-400/15')}>
        <Bot className={clsx('size-3.5', m.meta.error ? 'text-bad' : 'text-acc-300')} />
      </div>
      <div className="flex-1 min-w-0 space-y-2.5">
        <Markdown className={clsx('!text-[13px]', m.meta.error && 'text-bad')}>{m.content}</Markdown>
        {m.meta.learned && <LessonNotice ids={[m.meta.learned]} learned />}
        {!!m.meta.lessons?.length && <LessonNotice ids={m.meta.lessons} />}
        {m.meta.command?.suggested && <SuggestedCommand command={m.meta.command.suggested} confirm={m.meta.command.confirm} onRun={() => onRunCommand(m.meta.command!.suggested!)} />}
        {m.meta.command && !m.meta.command.suggested && (
          <ShellOutput command={m.meta.command.command || ''} cwd={m.meta.command.cwd} output={m.meta.command.output || ''} code={m.meta.command.code} ms={m.meta.command.ms} stopped={m.meta.command.stopped} truncated={m.meta.command.truncated} onRunAgain={() => onRunCommand(m.meta.command!.command || '')} />
        )}
        {m.meta.changes && <ChangeSummary changes={m.meta.changes} followUp={m.meta.followUp} versionId={m.meta.versionId} undo={m.meta.undo} onUndo={onUndo} onApplyNow={onApplyNow} />}
        {wf && !m.meta.changes && (
          <div className="rounded-xl border border-edge/[0.07] bg-ink-800/70 p-3">
            <div className="flex items-center gap-2">
              {m.meta.patch ? <Wrench className="size-3.5 text-ok" /> : <Workflow className="size-3.5 text-acc-300" />}
              <span className="text-[13px] font-medium text-ink-50 truncate">{wf.name}</span>
              {m.meta.patch && (
                <span className="shrink-0 rounded-md bg-ok/10 border border-ok/20 px-1.5 py-px text-[10px] font-medium text-ok" title="Changes the existing project instead of rebuilding it">
                  Patch · {m.meta.patch.files} files
                </span>
              )}
              <span className="ms-auto text-[10.5px] text-ink-400">{wf.graph.nodes.length} steps</span>
            </div>
            <div className="flex flex-wrap gap-1 mt-2.5">
              {[...wf.graph.nodes]
                .sort((a, b) => a.position.x - b.position.x)
                .map((n) => {
                  const meta = NODE_META[n.type];
                  return (
                    <span key={n.id} className="inline-flex items-center gap-1 rounded-md bg-edge/[0.03] border border-edge/[0.05] px-1.5 py-0.5 text-[10.5px] text-ink-200">
                      <meta.icon className="size-2.5" style={{ color: meta.color }} />
                      {n.data.agentName || n.data.label}
                    </span>
                  );
                })}
            </div>
            <ContractPreview workflowId={m.meta.workflowId} initial={contractOf(wf.graph)} graph={wf.graph} items={active && m.meta.runId ? liveState?.contract : undefined} />
            {m.meta.workflowId && <EstimateLine workflowId={m.meta.workflowId} className="mt-2.5 block text-[11.5px] text-ink-400" />}
            {m.meta.schedule && (
              <div className="mt-3 flex items-center gap-2 rounded-lg border border-acc-400/20 bg-acc-400/[0.06] px-2.5 py-2">
                <CalendarClock className="size-3.5 text-acc-300 shrink-0" />
                <div className="min-w-0 text-[12px] leading-snug">
                  <div className="text-ink-50">{m.meta.schedule.describe}</div>
                  <div className="text-ink-400">
                    {m.meta.schedule.watching ? 'Starts looking within a minute; the first look only learns what is there' : m.meta.schedule.nextRun ? `Next run ${fmtWhen(m.meta.schedule.nextRun)} · ${fmtIn(m.meta.schedule.nextRun)}` : 'No future run'} · listed under Schedules
                  </div>
                </div>
              </div>
            )}
            <div className="flex gap-1.5 mt-3">
              {m.meta.workflowId && (
                <Button size="sm" variant="secondary" icon={<ExternalLink className="size-3" />} onClick={() => nav(`/workflows/${m.meta.workflowId}`)}>
                  Open in editor
                </Button>
              )}
              {!m.meta.patch && (m.meta.runId || m.meta.schedule) && (
                <Button size="sm" variant="ghost" icon={m.meta.schedule ? <Play className="size-3" /> : <RotateCw className="size-3" />} onClick={onRerun}>
                  {m.meta.schedule ? 'Run now' : m.meta.runId ? 'Run again' : 'Run plan'}
                </Button>
              )}
              {m.meta.schedule && (
                <Button size="sm" variant="ghost" icon={<CalendarClock className="size-3" />} onClick={() => nav('/schedules')}>
                  Schedules
                </Button>
              )}
            </div>
          </div>
        )}
        {m.meta.runId && <RunCard runId={m.meta.runId} active={active} state={liveState} summary={runs.find((r) => r.id === m.meta.runId)} onSelect={() => onSelectRun(m.meta.runId!)} onApprove={onApprove} onResume={() => onResume(m.meta.runId!)} graph={liveGraph} onRedo={(nodeId, guidance) => onRedo(m.meta.runId!, nodeId, guidance)} />}
        {m.meta.usage && (
          <div className="flex items-center gap-2 text-[10.5px] text-ink-500">
            <span className="font-mono">planner · {m.meta.model}</span>
            <TokenPill input={m.meta.usage.input} output={m.meta.usage.output} className="!text-ink-500 !text-[10.5px]" />
          </div>
        )}
      </div>
    </motion.div>
  );
}

function RunCard({ runId, active, state, summary, onSelect, onApprove, onResume, graph, onRedo }: { runId: string; active: boolean; state: RunState | null; summary?: RunSummary; onSelect: () => void; onApprove: (nodeId: string, ok: boolean, reply?: string) => void; onResume: () => void; graph: Graph | null; onRedo: (nodeId: string, guidance?: string) => void }) {
  const [guidance, setGuidance] = useState('');
  const [redoOpen, setRedoOpen] = useState(false);
  const status = state?.status || summary?.status || 'running';
  const shown = runStatus(status, state?.error || summary?.error);
  const isLive = status === 'running' || status === 'waiting';
  const now = useNow(isLive && active);
  const total = state ? Object.keys(state.nodes).length : 0;
  const done = state ? Object.values(state.nodes).filter((n) => ['done', 'skipped', 'error'].includes(n.status)).length : 0;
  // Every step ended, and the independent check of the deliverables is going on.
  const checking = isLive && total > 0 && done === total && !!state?.contract?.some((i) => i.status === 'checking' || i.status === 'pending');
  const waiting = state ? Object.entries(state.nodes).find(([, n]) => n.status === 'waiting') : undefined;
  const tin = state?.usage.input ?? summary?.tokensIn ?? 0;
  const tout = state?.usage.output ?? summary?.tokensOut ?? 0;
  const dur = state ? (state.finishedAt || now) - state.startedAt : summary?.finishedAt ? summary.finishedAt - summary.startedAt : undefined;
  // The live state carries it while the run is open; the summary carries it for a card scrolled back to later.
  const retryAt = state?.retryAt || summary?.retryAt;
  return (
    <div onClick={onSelect} className={clsx('rounded-xl border p-3 cursor-pointer transition', active ? 'border-acc-400/30 bg-acc-400/[0.04]' : 'border-edge/[0.06] bg-ink-800/40 hover:border-edge/10')}>
      <div className="flex items-center gap-2">
        <StatusBadge status={shown} />
        <span className="font-mono text-[10.5px] text-ink-400">{runId.slice(0, 12)}</span>
        <span className="ms-auto font-mono text-[10.5px] text-ink-400">{fmtDuration(dur)}</span>
      </div>
      {state && total > 0 && (
        <div className="mt-2.5 h-1 rounded-full bg-edge/[0.05] overflow-hidden">
          <motion.div className={clsx('h-full rounded-full', shown === 'failed' ? 'bg-bad' : 'bg-gradient-to-r from-acc-500 to-acc-300')} animate={{ width: `${(done / total) * 100}%` }} />
        </div>
      )}
      <div className="flex items-center justify-between mt-2 text-[11px] text-ink-400">
        <span>{state ? `${done}/${total} steps` : active ? '' : 'Click to view'}{state?.contract?.length ? ` · ${state.contract.filter((i) => i.status === 'met').length}/${state.contract.length} delivered` : ''}{checking && <span className="text-acc-300"> · checking what was delivered…</span>}</span>
        <TokenPill input={tin} output={tout} />
      </div>
      {waiting && active && (
        <div className="mt-2.5" onClick={(e) => e.stopPropagation()}>
          <ApprovalPrompt key={waiting[0] + (waiting[1].question || '')} compact question={waiting[1].question || ''} choices={waiting[1].choices} onDecide={(ok, reply) => onApprove(waiting[0], ok, reply)} />
        </div>
      )}
      {shown === 'paused' && retryAt && (
        <div className="mt-2.5" onClick={(e) => e.stopPropagation()}>
          <UsageLimitNote at={retryAt} />
        </div>
      )}
      {(status === 'failed' || status === 'cancelled') && (
        <div className="mt-2.5 flex items-center gap-2" onClick={(e) => e.stopPropagation()}>
          <Button size="sm" variant="accent" icon={<Play className="size-3" />} onClick={onResume}>
            Resume
          </Button>
          {/* The paused case says its own piece above; repeating the mechanics under it would bury the time. */}
          {shown !== 'paused' && (
            <span className="text-[11px] text-ink-400">Keeps the {state ? Object.values(state.nodes).filter((n) => n.status === 'done').length : ''} finished steps and runs the failed and skipped ones; an interrupted step continues from its checkpoint.</span>
          )}
        </div>
      )}
      {active && state && graph && !isLive && (
        <div className="mt-2.5" onClick={(e) => e.stopPropagation()}>
          <Button size="sm" variant="ghost" icon={<RotateCw className="size-3" />} onClick={() => setRedoOpen((o) => !o)}>
            Redo from a step…
          </Button>
          {redoOpen && (
            <div className="mt-1.5 rounded-lg border border-edge/[0.07] bg-ink-900/60 p-1 max-h-[260px] overflow-auto">
              <div className="px-2 py-1 text-[11px] text-ink-400">Choose a step to rerun it and its dependents.</div>
              <input className="w-full rounded bg-ink-800 px-2 py-1 text-xs" maxLength={2000} value={guidance} placeholder="Optional instructions for the selected agent" onChange={e => setGuidance(e.target.value)} />
              {[...graph.nodes]
                .filter((n) => n.type !== 'trigger' && ['done', 'error', 'skipped'].includes(state.nodes[n.id]?.status || ''))
                .sort((a, b) => a.position.x - b.position.x || a.position.y - b.position.y)
                .map((n) => {
                  const st = state.nodes[n.id]?.status;
                  const meta = NODE_META[n.type];
                  return (
                    <button
                      key={n.id}
                      onClick={() => {
                        setRedoOpen(false);
                        onRedo(n.id, guidance);
                        setGuidance('');
                      }}
                      className="w-full flex items-center gap-2 h-7 px-2 rounded-md text-[12px] text-ink-100 hover:bg-edge/[0.06] text-start"
                    >
                      <meta.icon className="size-3 shrink-0" style={{ color: meta.color }} />
                      <span className="truncate">{n.data.label}</span>
                      <span className={clsx('ml-auto text-[10.5px]', st === 'error' ? 'text-bad' : st === 'skipped' ? 'text-ink-500' : 'text-ok')}>{st}</span>
                    </button>
                  );
                })}
            </div>
          )}
        </div>
      )}
    </div>
  );
}

function ProgressStrip({ run, graph }: { run: RunState; graph: Graph }) {
  const nodes = [...graph.nodes].sort((a, b) => a.position.x - b.position.x || a.position.y - b.position.y);
  return (
    <div className="absolute top-3 left-1/2 -translate-x-1/2 panel !rounded-full px-2 py-1.5 flex items-center gap-1 shadow-2xl shadow-black/40 max-w-[90%] overflow-hidden">
      {nodes.map((n) => {
        const st = run.nodes[n.id]?.status || 'idle';
        const meta = NODE_META[n.type];
        return (
          <div
            key={n.id}
            title={`${n.data.label} — ${st}`}
            className={clsx(
              'size-6 rounded-full grid place-items-center border transition-all shrink-0',
              st === 'done' && 'bg-ok/15 border-ok/30',
              st === 'running' && 'bg-acc-400/20 border-acc-400/50 shadow-[0_0_12px_rgba(69,180,255,.5)]',
              st === 'waiting' && 'bg-warn/15 border-warn/40',
              st === 'error' && 'bg-bad/15 border-bad/40',
              (st === 'queued' || st === 'idle') && 'bg-edge/[0.03] border-edge/[0.07]',
              st === 'skipped' && 'opacity-30 border-edge/[0.05]',
            )}
          >
            {st === 'running' ? <Loader2 className="size-3 text-acc-300 animate-spin" /> : <meta.icon className="size-3" style={{ color: st === 'done' ? '#5ee08f' : meta.color }} />}
          </div>
        );
      })}
    </div>
  );
}

function DesigningCanvas({ text }: { text: string }) {
  const steps = parsePlanningSteps(text);
  return (
    <div className="absolute inset-0 dots-bg grid place-items-center overflow-hidden">
      <div className="absolute inset-0 bg-[radial-gradient(circle_at_50%_45%,rgba(69,180,255,.10),transparent_50%)]" />
      <div className="relative flex items-center gap-6">
        {steps.length === 0 && (
          <div className="flex flex-col items-center gap-4">
            <div className="relative size-16">
              <div className="absolute inset-0 rounded-xl border border-acc-400/30 animate-ping" />
              <div className="absolute inset-0 rounded-xl bg-ink-800 border border-acc-400/40 grid place-items-center">
                <Sparkles className="size-6 text-acc-300" />
              </div>
            </div>
            <div className="text-[13px] text-ink-300">Architecting agents…</div>
          </div>
        )}
        <AnimatePresence>
          {steps.map((s, i) => {
            const meta = NODE_META[s.type as keyof typeof NODE_META];
            return (
              <motion.div key={i} initial={{ opacity: 0, scale: 0.7, y: 20, filter: 'blur(8px)' }} animate={{ opacity: 1, scale: 1, y: 0, filter: 'blur(0px)' }} transition={{ type: 'spring', stiffness: 300, damping: 22 }} className="flex items-center gap-6">
                {i > 0 && <motion.div initial={{ width: 0 }} animate={{ width: 40 }} className="h-px bg-gradient-to-r from-acc-400/20 to-acc-400 -ms-6 -me-6" />}
                <div className="rounded-xl bg-ink-800 border border-edge/[0.08] px-4 py-3 min-w-[120px] shadow-2xl">
                  <div className="flex items-center gap-1.5 text-[10.5px] text-ink-400 mb-1">
                    <meta.icon className="size-3" style={{ color: meta.color }} /> {meta.label}
                  </div>
                  <div className="text-[12.5px] text-ink-50 font-medium max-w-[140px] truncate">{s.label}</div>
                </div>
              </motion.div>
            );
          })}
        </AnimatePresence>
      </div>
    </div>
  );
}

function IdleWorkspace() {
  return (
    <div className="absolute inset-0 dots-bg grid place-items-center">
      <div className="text-center max-w-sm">
        <div className="mx-auto size-14 rounded-xl bg-ink-800 border border-edge/[0.07] grid place-items-center mb-4">
          <Workflow className="size-6 text-ink-300" />
        </div>
        <div className="text-[15px] font-medium text-ink-50">Your workflow will appear here</div>
        <div className="text-[13px] text-ink-300 mt-1.5">Watch agents get wired together, then see each one think, call tools and hand off — live.</div>
      </div>
    </div>
  );
}

/** Highlight `/skill` tokens the server recognised. */
function SkillText({ text, skills }: { text: string; skills?: { name: string; color: string }[] }) {
  if (!skills?.length) return <>{text}</>;
  const by = new Map(skills.map((s) => [s.name, s.color]));
  return (
    <>
      {text.split(/(\/[a-z0-9][a-z0-9-]*)/g).map((part, i) =>
        part.startsWith('/') && by.has(part.slice(1)) ? (
          <span key={i} className="font-mono rounded px-1" style={{ color: by.get(part.slice(1)), background: by.get(part.slice(1)) + '1c' }}>
            {part}
          </span>
        ) : (
          <span key={i}>{part}</span>
        ),
      )}
    </>
  );
}

async function downloadUpload(id: string, name: string) {
  const res = await fetch(`/api/uploads/${id}`, { headers: auth.token ? { authorization: `Bearer ${auth.token}` } : {} });
  if (!res.ok) return toast('Download failed', 'error');
  const url = URL.createObjectURL(await res.blob());
  Object.assign(document.createElement('a'), { href: url, download: name }).click();
  URL.revokeObjectURL(url);
}
