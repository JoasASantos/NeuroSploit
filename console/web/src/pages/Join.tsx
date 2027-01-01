import { useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import { Button, Logo } from '@/components/ui';
import { api, auth } from '@/lib/api';
import { useApp } from '@/lib/store';
import type { Role } from '@/lib/types';

/** Accepting an invitation. The token is after the # of the link, which browsers do not send to servers. */
export function JoinPage() {
  const { user, booted, logout } = useApp();
  const [token] = useState(() => location.hash.slice(1));
  const [inv, setInv] = useState<{ orgName: string; email: string; role: Role; hasAccount: boolean } | null>(null);
  const [name, setName] = useState('');
  const [password, setPassword] = useState('');
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);
  useEffect(() => {
    api.post<typeof inv>('/auth/invite', { token }).then(setInv).catch((e) => setError(token ? e.message : 'This link is incomplete. Open the whole link you were sent.'));
  }, [token]);
  const other = !!inv && !!user && user.email !== inv.email;
  const accept = async (e: React.FormEvent) => {
    e.preventDefault();
    setError('');
    setBusy(true);
    try {
      if (!user && inv!.hasAccount) auth.set((await api.post<{ token: string }>('/auth/login', { email: inv!.email, password })).token);
      const r = !user && !inv!.hasAccount
        ? await api.post<{ token: string }>('/auth/invite/register', { token, name, password })
        : await api.post<{ token: string }>('/orgs/accept', { token });
      auth.set(r.token);
      location.assign('/chat');
    } catch (err: any) {
      setError(err.message);
      setBusy(false);
    }
  };
  return (
    <div className="h-full grid place-items-center p-8 bg-ink-950">
      <form onSubmit={accept} className="w-full max-w-[360px]">
        <Logo className="mb-10" />
        {inv && booted && (
          <>
            <h1 className="text-[24px] font-semibold tracking-tight text-ink-50">Join {inv.orgName}</h1>
            <p className="text-[13.5px] text-ink-300 mt-1.5 mb-6">You are invited as {inv.role === 'admin' ? 'an' : 'a'} {inv.role}, with {inv.email}.</p>
            {other ? (
              <>
                <p className="text-[13px] text-ink-200 mb-4">You are signed in as {user!.email}. Sign out to accept it with the invited address.</p>
                <Button type="button" onClick={logout}>Sign out</Button>
              </>
            ) : (
              <div className="space-y-3">
                {!user && !inv.hasAccount && (
                  <div>
                    <label className="label" htmlFor="join-name">Name</label>
                    <input id="join-name" className="field mt-1.5 h-10" autoComplete="name" maxLength={80} required value={name} onChange={(e) => setName(e.target.value)} />
                  </div>
                )}
                {!user && (
                  <div>
                    <label className="label" htmlFor="join-password">{inv.hasAccount ? 'Password of your account' : 'Choose a password'}</label>
                    <input id="join-password" className="field mt-1.5 h-10" type="password" minLength={8} autoComplete={inv.hasAccount ? 'current-password' : 'new-password'} required value={password} onChange={(e) => setPassword(e.target.value)} />
                  </div>
                )}
                <Button type="submit" variant="primary" size="lg" className="w-full !mt-6" loading={busy}>{!user && !inv.hasAccount ? 'Create account and join' : 'Join'}</Button>
              </div>
            )}
          </>
        )}
        {error && <div role="alert" className="mt-4 text-[12.5px] text-bad bg-bad/10 border border-bad/20 rounded-lg px-3 py-2">{error}</div>}
        {!inv && error && <Link to="/login" className="inline-block mt-4 text-[13px] text-acc-300 hover:text-acc-200">Go to sign in</Link>}
      </form>
    </div>
  );
}
