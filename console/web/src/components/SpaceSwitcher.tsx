import clsx from 'clsx';
import { Building2, Check, ChevronsUpDown, Plus, Settings2, User as UserIcon } from 'lucide-react';
import { useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { api, auth } from '@/lib/api';
import { useApp } from '@/lib/store';
import { Button, Modal, Popover, toast } from './ui';

/** Opens another space. The page reloads: nothing on screen may belong to the space that was left. */
export async function enterSpace(orgId: string | null, to = '/chat') {
  try {
    auth.set((await api.post<{ token: string }>('/orgs/switch', { orgId })).token);
    location.assign(to);
  } catch (e: any) {
    toast(e.message, 'error');
  }
}

/** The space everything in the app belongs to: your own, or an organization. Hidden until there is a choice. */
export function SpaceSwitcher() {
  const { user, spaces } = useApp();
  const nav = useNavigate();
  const [creating, setCreating] = useState(false);
  const [name, setName] = useState('');
  const [busy, setBusy] = useState(false);
  if (!user || !(spaces.orgs.length || spaces.canCreate)) return null;
  const row = 'w-full flex items-center gap-2.5 px-2.5 h-9 rounded-md text-[12.5px] text-ink-100 hover:bg-white/5 text-left';
  return (
    <div className="px-2.5 pb-1">
      <Popover
        width={236}
        trigger={(open) => (
          <button aria-label="Switch space" className={clsx('w-[199px] flex items-center gap-2.5 h-10 px-2.5 rounded-lg border border-white/[0.07] text-left transition hover:bg-white/[0.04]', open && 'bg-white/[0.05]')}>
            {user.org ? <Building2 className="size-4 text-acc-300 shrink-0" /> : <UserIcon className="size-4 text-ink-300 shrink-0" />}
            <span className="min-w-0 flex-1">
              <span className="block truncate text-[12.5px] font-medium text-ink-50">{user.org?.name || 'Personal'}</span>
              {user.org && <span className="block text-[10.5px] text-ink-400 capitalize leading-tight">{user.org.role}</span>}
            </span>
            <ChevronsUpDown className="size-3.5 text-ink-400 shrink-0" />
          </button>
        )}
      >
        {(close) => (
          <div className="p-1">
            <button className={row} onClick={() => (user.org ? enterSpace(null) : close())}>
              <UserIcon className="size-3.5 text-ink-400" /> <span className="flex-1">Personal</span> {!user.org && <Check className="size-3.5 text-acc-300" />}
            </button>
            {spaces.orgs.map((o) => (
              <button key={o.id} className={row} onClick={() => (o.id === user.org?.id ? close() : enterSpace(o.id))}>
                <Building2 className="size-3.5 text-ink-400" /> <span className="flex-1 truncate">{o.name}</span> {o.id === user.org?.id && <Check className="size-3.5 text-acc-300" />}
              </button>
            ))}
            {(user.org || spaces.canCreate) && <div className="my-1 border-t border-white/[0.06]" />}
            {user.org && (
              <button className={row} onClick={() => { close(); nav('/organization'); }}>
                <Settings2 className="size-3.5 text-ink-400" /> Members and roles
              </button>
            )}
            {spaces.canCreate && (
              <button className={row} onClick={() => { close(); setCreating(true); }}>
                <Plus className="size-3.5 text-ink-400" /> New organization
              </button>
            )}
          </div>
        )}
      </Popover>
      <Modal open={creating} onClose={() => setCreating(false)} title="New organization">
        <form
          className="space-y-4"
          onSubmit={async (e) => {
            e.preventDefault();
            setBusy(true);
            try {
              const { id } = await api.post<{ id: string }>('/orgs', { name });
              await enterSpace(id, '/organization');
            } catch (err: any) {
              toast(err.message, 'error');
              setBusy(false);
            }
          }}
        >
          <p className="text-[12.5px] text-ink-300 leading-relaxed">A space people share: its own projects, chats, workflows, providers, budgets and API keys. Your personal space stays private.</p>
          <div>
            <label className="label" htmlFor="org-name">Name</label>
            <input id="org-name" autoFocus className="field mt-1.5" maxLength={80} value={name} onChange={(e) => setName(e.target.value)} />
          </div>
          <Button type="submit" variant="primary" loading={busy} disabled={!name.trim()}>Create</Button>
        </form>
      </Modal>
    </div>
  );
}

/** Menu entries that copy a workflow or a project to the person's other spaces. */
export function useCopyTargets() {
  const { user, spaces } = useApp();
  if (user?.org?.role === 'viewer') return [];
  return [
    ...(user?.org ? [{ id: null as string | null, name: 'Personal' }] : []),
    ...spaces.orgs.filter((o) => o.id !== user?.org?.id && o.role !== 'viewer').map((o) => ({ id: o.id as string | null, name: o.name })),
  ];
}
export async function copyToSpace(kind: 'workflow' | 'project', id: string, to: { id: string | null; name: string }) {
  try {
    const r = await api.post<{ notes: string[] }>('/orgs/copy', { kind, id, orgId: to.id });
    toast(`Copied to ${to.name}.${r.notes.length ? ` ${r.notes.join(' ')}` : ''}`, 'ok');
  } catch (e: any) {
    toast(e.message, 'error');
  }
}
