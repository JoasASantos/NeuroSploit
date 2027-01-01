import { useState } from 'react';
import { api, auth } from '@/lib/api';
import { useApp } from '@/lib/store';
import type { User } from '@/lib/types';
import { Button, toast } from './ui';

/** The change-password form, used in Settings and in the dialog the first-run notice opens. */
export function ChangePassword({ onDone }: { onDone?: () => void }) {
  const { setUser } = useApp();
  const [cur, setCur] = useState('');
  const [next, setNext] = useState('');
  const [busy, setBusy] = useState(false);
  return (
    <form
      className="space-y-3"
      onSubmit={async (e) => {
        e.preventDefault();
        setBusy(true);
        try {
          const { token, ...user } = await api.patch<User & { token: string }>('/me', { currentPassword: cur, newPassword: next });
          auth.set(token);
          setUser(user);
          toast('Password changed. Other browsers were signed out.', 'ok');
          setCur('');
          setNext('');
          onDone?.();
        } catch (err: any) {
          toast(err.message, 'error');
        } finally {
          setBusy(false);
        }
      }}
    >
      <input className="field" type="password" autoComplete="current-password" placeholder="Current password" value={cur} onChange={(e) => setCur(e.target.value)} />
      <input className="field" type="password" autoComplete="new-password" placeholder="New password (min 8 chars)" value={next} onChange={(e) => setNext(e.target.value)} />
      <Button type="submit" variant="primary" disabled={busy || !cur || next.length < 8}>
        Change password
      </Button>
    </form>
  );
}
