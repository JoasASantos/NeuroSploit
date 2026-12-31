import { Copy, Download, UserPlus } from 'lucide-react';
import { useEffect, useState } from 'react';
import { Navigate } from 'react-router-dom';
import { PageHeader } from '@/components/Shell';
import { enterSpace } from '@/components/SpaceSwitcher';
import { Button, Modal, Select, toast } from '@/components/ui';
import { api, auth } from '@/lib/api';
import { fmtDate } from '@/lib/format';
import { useApp } from '@/lib/store';
import type { Role } from '@/lib/types';

interface Org {
  id: string; name: string; role: Role;
  members: { id: string; name: string; email: string; role: Role; joinedAt: number; you: boolean }[];
  invites: { id: string; email: string; role: Role; expiresAt: number; expired: boolean }[];
}
interface Entry { id: string; actor: string; action: string; target: string; createdAt: number }

const ROLE_TEXT: [Role, string][] = [
  ['viewer', 'Sees everything in the organization except keys and connection addresses. Changes nothing.'],
  ['member', 'Works: chats, workflows, runs, approvals, projects and skills.'],
  ['admin', 'Also manages providers, API keys, budgets, MCP servers, notifications, settings and people.'],
  ['owner', 'Also chooses owners and can delete the organization.'],
];
const label = (r: Role) => r[0].toUpperCase() + r.slice(1);
const options = (roles: Role[]) => roles.map((value) => ({ value, label: label(value) }));

export function OrganizationPage() {
  const { user, setUser } = useApp();
  const id = user?.org?.id;
  const [org, setOrg] = useState<Org | null>(null);
  const [log, setLog] = useState<Entry[]>([]);
  const [more, setMore] = useState(false);
  const [name, setName] = useState('');
  const [email, setEmail] = useState('');
  const [role, setRole] = useState<Role>('member');
  const [link, setLink] = useState<{ url: string; email: string } | null>(null);
  const [asking, setAsking] = useState<null | { kind: 'remove'; id: string; name: string } | { kind: 'leave' } | { kind: 'delete' }>(null);
  const [typed, setTyped] = useState('');

  const load = async () => {
    const o = await api.get<Org>(`/orgs/${id}`);
    setOrg(o);
    setName(o.name);
    if (o.role === 'admin' || o.role === 'owner') {
      const l = await api.get<Entry[]>(`/orgs/${id}/audit?limit=50`);
      setLog(l);
      setMore(l.length === 50);
    }
  };
  useEffect(() => {
    if (id) load().catch((e) => toast(e.message, 'error'));
  }, [id]);
  if (!id) return <Navigate to="/chat" replace />;
  if (!org) return <div className="p-10 text-[13px] text-ink-400">Loading…</div>;

  const act = async (fn: () => Promise<unknown>, done?: string) => {
    try {
      await fn();
      if (done) toast(done, 'ok');
      await load();
      return true;
    } catch (e: any) {
      toast(e.message, 'error');
      return false;
    }
  };
  const admin = org.role === 'admin' || org.role === 'owner';
  const owner = org.role === 'owner';
  const you = org.members.find((m) => m.you)!;
  const lastOwner = owner && org.members.filter((m) => m.role === 'owner').length < 2;
  const downloadCsv = async () => {
    const r = await fetch(`/api/orgs/${id}/audit.csv`, { headers: { authorization: `Bearer ${auth.token}` } });
    if (!r.ok) return toast('Download failed', 'error');
    const url = URL.createObjectURL(await r.blob());
    Object.assign(document.createElement('a'), { href: url, download: 'organization-activity.csv' }).click();
    URL.revokeObjectURL(url);
  };
  const confirm = async () => {
    if (asking?.kind === 'remove') {
      await act(() => api.del(`/orgs/${id}/members/${asking.id}`), 'Removed');
      return setAsking(null);
    }
    try {
      if (asking?.kind === 'leave') await api.del(`/orgs/${id}/members/${you.id}`);
      else await api.post(`/orgs/${id}/delete`, { name: typed });
      // This space is gone for us: the next request brings a sign-in for the personal one.
      await api.get('/me').catch(() => {});
    } catch (e: any) {
      toast(e.message, 'error');
    }
  };

  return (
    <div className="h-full overflow-auto">
      <div className="max-w-[860px] mx-auto px-8 py-9 space-y-10">
        <PageHeader title={org.name} sub={`${org.members.length} ${org.members.length === 1 ? 'member' : 'members'} · you are ${/^[ao]/.test(org.role) ? 'an' : 'a'} ${org.role}`} />

        {admin && (
          <section>
            <h2 className="text-[15px] font-semibold text-ink-50">Invite someone</h2>
            <p className="text-[12px] text-ink-400 mt-1 mb-3">You get a link to send them. It works once, only for that email address, for 7 days. People without an account create one with it.</p>
            <form
              className="flex gap-2"
              onSubmit={async (e) => {
                e.preventDefault();
                await act(async () => {
                  const r = await api.post<{ token: string; email: string }>(`/orgs/${id}/invites`, { email, role });
                  setLink({ url: `${location.origin}/join#${r.token}`, email: r.email });
                  setEmail('');
                });
              }}
            >
              <input aria-label="Email" className="field flex-1" type="email" required placeholder="name@company.com" value={email} onChange={(e) => setEmail(e.target.value)} />
              <Select className="w-32" value={role} onChange={(v) => setRole(v as Role)} options={options(['viewer', 'member', 'admin'])} />
              <Button type="submit" variant="primary" icon={<UserPlus className="size-4" />}>Create link</Button>
            </form>
          </section>
        )}

        <section>
          <h2 className="text-[15px] font-semibold text-ink-50 mb-3">Members</h2>
          <div className="rounded-xl border border-white/[0.06] divide-y divide-white/[0.05]">
            {org.members.map((m) => {
              const editable = admin && (owner || m.role !== 'owner') && !(m.you && lastOwner);
              return (
                <div key={m.id} className="flex items-center gap-3 px-4 py-2.5">
                  <div className="min-w-0 flex-1">
                    <div className="text-[13px] text-ink-50 truncate">{m.name}{m.you && <span className="text-ink-400"> (you)</span>}</div>
                    <div className="text-[11.5px] text-ink-400 truncate">{m.email}</div>
                  </div>
                  {editable ? (
                    <Select className="w-32" value={m.role} onChange={(v) => act(() => api.patch(`/orgs/${id}/members/${m.id}`, { role: v }), `${m.name} is now ${v}`)} options={options(owner ? ['viewer', 'member', 'admin', 'owner'] : ['viewer', 'member', 'admin'])} />
                  ) : (
                    <span className="text-[12.5px] text-ink-300 w-32 px-3">{label(m.role)}</span>
                  )}
                  <div className="w-20 text-right">
                    {editable && !m.you && <Button size="sm" onClick={() => setAsking({ kind: 'remove', id: m.id, name: m.name })}>Remove</Button>}
                  </div>
                </div>
              );
            })}
            {org.invites.map((i) => (
              <div key={i.id} className="flex items-center gap-3 px-4 py-2.5">
                <div className="min-w-0 flex-1">
                  <div className="text-[13px] text-ink-200 truncate">{i.email}</div>
                  <div className="text-[11.5px] text-ink-400">{i.expired ? 'Invitation expired' : `Invited, until ${fmtDate(i.expiresAt)}`}</div>
                </div>
                <span className="text-[12.5px] text-ink-300 w-32 px-3">{label(i.role)}</span>
                <div className="w-20 text-right">
                  <Button size="sm" onClick={() => act(() => api.del(`/orgs/${id}/invites/${i.id}`), 'Invitation cancelled')}>Cancel</Button>
                </div>
              </div>
            ))}
          </div>
          <dl className="mt-4 grid grid-cols-[70px_1fr] gap-y-1 text-[12px]">
            {ROLE_TEXT.map(([r, text]) => (
              <div key={r} className="contents">
                <dt className="text-ink-200">{label(r)}</dt>
                <dd className="text-ink-400">{text}</dd>
              </div>
            ))}
          </dl>
        </section>

        {admin && (
          <section>
            <div className="flex items-end justify-between mb-3">
              <div>
                <h2 className="text-[15px] font-semibold text-ink-50">Activity</h2>
                <p className="text-[12px] text-ink-400 mt-1">Who changed what. It never holds messages or secrets.</p>
              </div>
              <Button size="sm" icon={<Download className="size-3.5" />} onClick={downloadCsv}>Export CSV</Button>
            </div>
            <div className="rounded-xl border border-white/[0.06] divide-y divide-white/[0.05] text-[12.5px]">
              {log.map((a) => (
                <div key={a.id} className="flex gap-3 px-4 py-2">
                  <span className="w-36 shrink-0 text-ink-400">{fmtDate(a.createdAt)}</span>
                  <span className="w-32 shrink-0 truncate text-ink-100">{a.actor}</span>
                  <span className="min-w-0 flex-1 text-ink-300 break-words">{a.action}{a.target && <span className="text-ink-100"> · {a.target}</span>}</span>
                </div>
              ))}
            </div>
            {more && (
              <Button
                size="sm"
                className="mt-3"
                onClick={async () => {
                  const l = await api.get<Entry[]>(`/orgs/${id}/audit?limit=50&before=${log[log.length - 1].createdAt}`).catch((e) => (toast(e.message, 'error'), []));
                  setLog([...log, ...l]);
                  setMore(l.length === 50);
                }}
              >
                Show older
              </Button>
            )}
          </section>
        )}

        <section className="space-y-4">
          <h2 className="text-[15px] font-semibold text-ink-50">Organization</h2>
          {admin && (
            <form
              className="flex gap-2"
              onSubmit={async (e) => {
                e.preventDefault();
                if (await act(() => api.patch(`/orgs/${id}`, { name }), 'Name saved')) setUser(await api.get('/me'));
              }}
            >
              <input aria-label="Organization name" className="field flex-1" maxLength={80} value={name} onChange={(e) => setName(e.target.value)} />
              <Button type="submit" disabled={!name.trim() || name === org.name}>Rename</Button>
            </form>
          )}
          <div className="flex gap-2">
            <Button disabled={lastOwner} onClick={() => setAsking({ kind: 'leave' })}>Leave</Button>
            {owner && <Button variant="danger" onClick={() => { setTyped(''); setAsking({ kind: 'delete' }); }}>Delete organization</Button>}
          </div>
          {lastOwner && <p className="text-[12px] text-ink-400">You are the only owner. To leave, make someone else an owner first.</p>}
        </section>
      </div>

      <Modal open={!!link} onClose={() => setLink(null)} title="Send this link">
        <p className="text-[12.5px] text-ink-300 mb-3">Send it to {link?.email}. It is shown only now; for another one, invite them again.</p>
        {/^(localhost|127\.|\[::1\])/.test(location.hostname) && <p className="text-[12.5px] text-warn mb-3">This address only opens on this computer. For someone elsewhere, open NeuroSploit by the address they use (your server's, or Remote Access) and invite them from there.</p>}
        <div className="flex gap-2">
          <input aria-label="Invitation link" readOnly className="field flex-1 font-mono text-[11.5px]" value={link?.url || ''} onFocus={(e) => e.target.select()} />
          <Button variant="primary" icon={<Copy className="size-3.5" />} onClick={() => navigator.clipboard.writeText(link!.url).then(() => toast('Copied', 'ok'), () => toast('Select the link and copy it', 'error'))}>Copy</Button>
        </div>
      </Modal>
      <Modal
        open={!!asking}
        onClose={() => setAsking(null)}
        title={asking?.kind === 'delete' ? 'Delete organization' : asking?.kind === 'leave' ? 'Leave organization' : 'Remove member'}
        footer={<><Button onClick={() => setAsking(null)}>Cancel</Button><Button variant="danger" disabled={asking?.kind === 'delete' && typed !== org.name} onClick={confirm}>{asking?.kind === 'delete' ? 'Delete for everyone' : asking?.kind === 'leave' ? 'Leave' : 'Remove'}</Button></>}
      >
        <div className="text-[13px] text-ink-200 leading-relaxed">
          {asking?.kind === 'remove' && <>{asking.name} loses access now. What they made stays in the organization, and API keys they created keep working until you revoke them.</>}
          {asking?.kind === 'leave' && <>You lose access now. What you made stays in the organization. To come back, an admin has to invite you.</>}
          {asking?.kind === 'delete' && (
            <>
              This deletes its projects, chats, workflows, runs, files, providers and keys for all members. It cannot be undone, except from a backup. People keep their accounts.
              <label className="label block mt-4" htmlFor="confirm-name">Type {org.name} to confirm</label>
              <input id="confirm-name" className="field mt-1.5" value={typed} onChange={(e) => setTyped(e.target.value)} />
            </>
          )}
        </div>
      </Modal>
    </div>
  );
}
