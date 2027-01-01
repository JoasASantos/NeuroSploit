import { BudgetNotice } from '@/components/Budgets';
import clsx from 'clsx';
import { BarChart3, Blocks, Boxes, History, ScrollText, LogOut, MessageSquarePlus, Plug, Settings, Workflow, Sparkles, CalendarClock, BookOpen, ListChecks, Package, Wrench, X, ShieldAlert } from 'lucide-react';
import { useState, type ReactNode } from 'react';
import { NavLink, useNavigate } from 'react-router-dom';
import { useApp, useCan } from '@/lib/store';
import { api } from '@/lib/api';
import type { User } from '@/lib/types';
import { ChangePassword } from './ChangePassword';
import { Logo, Modal, toast } from './ui';
import { useT } from '@/lib/i18n';
import { SpaceSwitcher } from './SpaceSwitcher';
import { UpdateChecker } from './UpdateChecker';

const NAV = [
  { to: '/chat', label: 'Chat', icon: MessageSquarePlus },
  { to: '/workflows', label: 'Workflows', icon: Workflow },
  { to: '/engagements', label: 'Engagements', icon: ScrollText },
  { to: '/findings', label: 'Findings', icon: ShieldAlert },
  { to: '/runs', label: 'Runs', icon: History },
  { to: '/schedules', label: 'Schedules', icon: CalendarClock },
  { to: '/skills', label: 'Skills', icon: Sparkles },
  { to: '/arsenal', label: 'Arsenal', icon: Package },
  { to: '/toolbox', label: 'Toolbox', icon: Wrench },
  { to: '/activity', label: 'Activity', icon: ListChecks },
  { to: '/usage', label: 'Usage', icon: BarChart3 },
  { to: '/providers', label: 'Providers', icon: Plug },
  { to: '/mcp', label: 'MCP servers', icon: Blocks },
  { to: '/settings', label: 'Settings', icon: Settings },
  { to: '/docs', label: 'Docs', icon: BookOpen },
];

export function Shell({ children }: { children: ReactNode }) {
  // NAV's labels are the English strings, which are also the translation keys.
  const t = useT();
  const { user, setUser, logout, providers } = useApp();
  const [changing, setChanging] = useState(false);
  const settings = (user?.settings || {}) as any;
  const hideNotice = () =>
    api.patch<User>('/me', { settings: { passwordNoticeHidden: true } }).then(setUser).catch((e) => toast(e.message, 'error'));
  const nav = useNavigate();
  const canManage = useCan('admin');
  const viewer = !useCan('member');
  const connected = providers.filter((p) => !p.builtin).length;
  return (
    <div className="h-full flex">
      <aside className="w-[220px] shrink-0 h-full flex flex-col border-e border-edge/[0.05] bg-ink-900">
        <div className="h-14 flex items-center px-4">
          <Logo />
        </div>
        <SpaceSwitcher />
        <nav className="px-2.5 py-2 space-y-0.5 min-h-0 overflow-y-auto">
          {NAV.map((n) => (
            <NavLink
              key={n.to}
              to={n.to}
              className={({ isActive }) =>
                clsx(
                  'flex items-center gap-2.5 h-8.5 px-2.5 rounded-lg text-[13px] font-medium transition',
                  isActive ? 'bg-edge/[0.07] text-ink-50' : 'text-ink-300 hover:text-ink-100 hover:bg-edge/[0.03]',
                )
              }
            >
              <n.icon className="size-4" />
              {t(n.label)}
            </NavLink>
          ))}
        </nav>

        <div className="mt-auto p-3 space-y-2">
          {connected === 0 && canManage && (
            <button onClick={() => nav('/providers')} className="w-full text-start rounded-xl border border-acc-400/20 bg-acc-400/[0.06] p-3 hover:bg-acc-400/10 transition">
              <div className="flex items-center gap-2 text-[12.5px] font-medium text-acc-200">
                <Boxes className="size-3.5" /> Connect a model
              </div>
              <div className="text-[11.5px] text-ink-300 mt-1 leading-snug">You're on the simulated Sandbox. {user?.org ? 'Add a provider with an API key' : 'Connect a subscription (Claude Code, Codex, Gemini…) or an API key'} to run real agents.</div>
            </button>
          )}
          <div className="flex items-center gap-2.5 rounded-xl px-2 py-2 hover:bg-edge/[0.03] group">
            <button onClick={() => nav('/settings')} title="Profile & password" className="size-8 rounded-full bg-gradient-to-br from-acc-300 to-acc-600 grid place-items-center text-[12px] font-semibold text-ink-950 hover:ring-2 hover:ring-acc-300/40 transition">
              {user?.name?.[0]?.toUpperCase()}
            </button>
            <div className="min-w-0 flex-1 cursor-pointer" onClick={() => nav('/settings')}>
              <div className="text-[12.5px] font-medium text-ink-50 truncate">{user?.name}</div>
              <div className="text-[11px] text-ink-400 truncate">{user?.email}</div>
            </div>
            <button
              title="Sign out"
              onClick={() => {
                logout();
                nav('/login');
              }}
              className="text-ink-400 hover:text-ink-50 opacity-0 group-hover:opacity-100 transition"
            >
              <LogOut className="size-4" />
            </button>
          </div>
        </div>
      </aside>
      <main className="flex-1 min-w-0 h-full overflow-hidden flex flex-col">
        {settings.passwordGenerated && !settings.passwordNoticeHidden && (
          <div className="shrink-0 w-full flex items-center bg-warn/10 border-b border-warn/20 text-[12px] text-warn">
            <button onClick={() => setChanging(true)} className="flex-1 min-w-0 px-4 py-1.5 text-start hover:bg-warn/10">
              You are signed in with the password generated at setup. <span className="underline underline-offset-2">Change it now</span>
            </button>
            <button onClick={hideNotice} title="Don't show this again" aria-label="Don't show this again" className="px-3 py-1.5 opacity-70 hover:opacity-100">
              <X className="size-3.5" />
            </button>
          </div>
        )}
        {viewer && <div className="shrink-0 px-4 py-1.5 bg-edge/[0.04] border-b border-edge/[0.06] text-[12px] text-ink-300">You can view {user?.org?.name}, but not change it. An admin can give you the member role.</div>}
        <BudgetNotice />
        <Modal open={changing} onClose={() => setChanging(false)} title="Change password">
          <ChangePassword onDone={() => setChanging(false)} />
        </Modal>
        <div className="flex-1 min-h-0">{children}</div>
      </main>
      {!user?.org && <UpdateChecker />}
    </div>
  );
}

export function PageHeader({ title, sub, actions }: { title: ReactNode; sub?: ReactNode; actions?: ReactNode }) {
  return (
    <div className="flex items-end justify-between gap-4 mb-7">
      <div>
        <h1 className="text-[22px] font-semibold tracking-tight text-ink-50">{title}</h1>
        {sub && <p className="text-[13px] text-ink-300 mt-1">{sub}</p>}
      </div>
      {actions && <div className="flex items-center gap-2">{actions}</div>}
    </div>
  );
}
