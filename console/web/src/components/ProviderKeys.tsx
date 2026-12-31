import { useEffect, useState } from 'react';
import { KeyRound, Trash2 } from 'lucide-react';
import { api } from '@/lib/api';
import { fmtTokens } from '@/lib/format';
import type { Provider } from '@/lib/types';
import { Button, IconButton, toast } from '@/components/ui';

/** Several API keys of one provider: calls are spread over them, and one that hit its limit rests. */
export function ProviderKeys({ p, onChange }: { p: Provider; onChange: () => Promise<void> }) {
  const [use, setUse] = useState<Record<string, { calls: number; tokens: number; cost: number | null }>>({});
  const [adding, setAdding] = useState(false);
  const [label, setLabel] = useState('');
  const [key, setKey] = useState('');
  const [busy, setBusy] = useState(false);
  const keys = p.keys || [];
  useEffect(() => {
    api.get<typeof use>(`/providers/${p.id}/keys/usage`).then(setUse).catch(() => {});
  }, [p.id]);
  const add = async () => {
    if (!key.trim()) return;
    setBusy(true);
    try {
      await api.post(`/providers/${p.id}/keys`, { label: label.trim() || undefined, key: key.trim() });
      setKey('');
      setLabel('');
      setAdding(false);
      await onChange();
      toast('Key added. Calls are now spread over your keys', 'ok');
    } catch (e: any) {
      toast(e.message, 'error');
    } finally {
      setBusy(false);
    }
  };
  const remove = async (id: string) => {
    try {
      await api.del(`/providers/${p.id}/keys/${id}`);
      await onChange();
    } catch (e: any) {
      toast(e.message, 'error');
    }
  };
  return (
    <div className="rounded-lg border border-white/[0.06] bg-ink-800/50 px-3 py-2.5 mb-3">
      <div className="flex items-start gap-4">
        <div className="flex-1">
          <div className="text-[13px] text-ink-100">API keys</div>
          <div className="text-[11.5px] text-ink-400 mt-0.5">With more than one key, calls go to the one that is free. A key that hits its limit rests and the others carry on.</div>
        </div>
        {!adding && <Button size="sm" onClick={() => setAdding(true)}>Add key</Button>}
      </div>
      <div className="mt-2 divide-y divide-white/[0.04]">
        {keys.map((k) => (
          <div key={k.id} className="flex items-center gap-3 py-1.5 text-[12px]">
            <KeyRound className="size-3.5 text-ink-400 shrink-0" />
            <span className="text-ink-100 truncate">{k.label}</span>
            <span className="font-mono text-[11px] text-ink-400">{k.preview}</span>
            {k.restUntil && <span className="text-warn text-[11px]" title={k.why}>Resting until {new Date(k.restUntil).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })}</span>}
            <span className="ml-auto text-ink-400 tabular-nums" title="This month">
              {use[k.id] ? `${use[k.id].calls} calls · ${fmtTokens(use[k.id].tokens)} tokens${use[k.id].cost != null ? ` · $${use[k.id].cost!.toFixed(2)}` : ''}` : 'Not used this month'}
            </span>
            {k.id !== 'main' ? (
              <IconButton title="Remove this key" className="hover:!text-bad" onClick={() => remove(k.id)}>
                <Trash2 className="size-3.5" />
              </IconButton>
            ) : <span className="w-7" />}
          </div>
        ))}
      </div>
      {adding && (
        <form className="flex gap-2 mt-2" onSubmit={(e) => { e.preventDefault(); add(); }}>
          <input className="field !w-40" placeholder="Label" value={label} onChange={(e) => setLabel(e.target.value)} />
          <input className="field flex-1 font-mono !text-[12px]" type="password" autoComplete="off" autoFocus placeholder="API key" value={key} onChange={(e) => setKey(e.target.value)} />
          <Button variant="primary" loading={busy} onClick={add}>Add</Button>
          <Button onClick={() => setAdding(false)}>Cancel</Button>
        </form>
      )}
    </div>
  );
}
