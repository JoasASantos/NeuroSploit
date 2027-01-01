import { ConnectAgent, copyText } from './ConnectAgent';
import { Copy, KeyRound, Plus, Trash2 } from 'lucide-react';
import { useEffect, useState } from 'react';
import { api } from '@/lib/api';
import { timeAgo } from '@/lib/format';
import { Button, IconButton, Modal, Segmented, Select, toast } from './ui';

interface Key {
  id: string;
  name: string;
  hint: string;
  scopes: ('read' | 'run' | 'write')[];
  workflows: string[] | null;
  createdAt: number;
  expiresAt: number | null;
  lastUsedAt: number | null;
  expired: boolean;
}

/** Settings → API Keys: keys other programs use to read and run workflows. */
export function ApiKeys() {
  const [keys, setKeys] = useState<Key[] | null>(null);
  const [workflows, setWorkflows] = useState<{ id: string; name: string }[]>([]);
  const [making, setMaking] = useState(false);
  const [secret, setSecret] = useState('');
  const [revoking, setRevoking] = useState<Key | null>(null);
  const load = () => api.get<Key[]>('/keys').then(setKeys).catch((e) => toast(e.message, 'error'));
  useEffect(() => {
    load();
    api.get<{ id: string; name: string }[]>('/workflows').then(setWorkflows).catch(() => {});
  }, []);
  const nameOf = (id: string) => workflows.find((w) => w.id === id)?.name || 'deleted workflow';

  return (
    <div className="space-y-4">
      <div className="flex items-start gap-4">
        <div className="flex-1">
          <h2 className="text-[15px] font-medium text-ink-50">API Keys</h2>
          <p className="text-[12.5px] text-ink-400 mt-1">Let your own programs, and coding agents such as Claude Code and Codex, read and run workflows. A key works only on the public API (<a href="/docs/api" className="text-acc-300 hover:underline">docs</a>), never on your settings, providers or files. Anyone who has it can use it, so keep it like a password.</p>
        </div>
        <Button variant="primary" onClick={() => setMaking(true)}><Plus className="size-3.5" /> New key</Button>
      </div>

      {keys && !keys.length && <div className="text-[12.5px] text-ink-500 border-y border-white/[0.06] py-6">No keys yet.</div>}
      {!!keys?.length && (
        <div className="divide-y divide-white/[0.06] border-y border-white/[0.06]">
          {keys.map((k) => (
            <div key={k.id} className="py-3 flex items-center gap-3">
              <KeyRound className="size-4 text-ink-400 shrink-0" />
              <div className="min-w-0 flex-1">
                <div className="text-[13px] text-ink-100 truncate">{k.name} <span className="font-mono text-[11px] text-ink-500">{k.hint}</span></div>
                <div className="text-[11.5px] text-ink-400 truncate" title={k.workflows?.map(nameOf).join(', ')}>
                  {k.scopes.includes('write') ? 'Create and run' : k.scopes.includes('run') ? 'Read and run' : 'Read only'} · {k.workflows ? k.workflows.map(nameOf).join(', ') : 'all workflows'} · {k.lastUsedAt ? `used ${timeAgo(k.lastUsedAt)}` : 'never used'} ·{' '}
                  <span className={k.expired ? 'text-bad' : ''}>{k.expired ? 'expired' : k.expiresAt ? `expires ${new Date(k.expiresAt).toLocaleDateString()}` : 'no expiry'}</span>
                </div>
              </div>
              <IconButton title="Revoke" aria-label={`Revoke ${k.name}`} onClick={() => setRevoking(k)}><Trash2 className="size-3.5" /></IconButton>
            </div>
          ))}
        </div>
      )}

      {making && <NewKey workflows={workflows} onClose={() => setMaking(false)} onMade={(s) => (setMaking(false), setSecret(s), load())} />}

      <Modal open={!!secret} onClose={() => setSecret('')} title="Copy your key now" width={600}>
        <p className="text-[12.5px] text-ink-300 mb-3">This is the only time it is shown. If you lose it, revoke it and make another.</p>
        <div className="flex gap-2">
          <input readOnly className="field font-mono text-[12px]" value={secret} onFocus={(e) => e.target.select()} aria-label="API key" />
          <Button onClick={() => copyText(secret, 'Key copied')}><Copy className="size-3.5" /> Copy</Button>
        </div>
        <ConnectAgent secret={secret} />
      </Modal>

      <Modal open={!!revoking} onClose={() => setRevoking(null)} title={`Revoke "${revoking?.name || ''}"?`}>
        <p className="text-[12.5px] text-ink-300 mb-4">Programs using it stop working at once. This cannot be undone. Runs it already started go on.</p>
        <div className="flex justify-end gap-2">
          <Button onClick={() => setRevoking(null)}>Keep it</Button>
          <Button variant="danger" onClick={async () => {
            try {
              await api.del(`/keys/${revoking!.id}`);
              toast('Key revoked', 'ok');
            } catch (e: any) {
              toast(e.message, 'error');
            }
            setRevoking(null);
            load();
          }}>Revoke</Button>
        </div>
      </Modal>
    </div>
  );
}

function NewKey({ workflows, onClose, onMade }: { workflows: { id: string; name: string }[]; onClose: () => void; onMade: (secret: string) => void }) {
  const [name, setName] = useState('');
  const [can, setCan] = useState<'read' | 'run' | 'write'>('read');
  const [which, setWhich] = useState<'all' | 'some'>('all');
  const [picked, setPicked] = useState<string[]>([]);
  const [days, setDays] = useState('90');
  const [busy, setBusy] = useState(false);
  return (
    <Modal open onClose={onClose} title="New API key">
      <form
        className="space-y-4"
        onSubmit={async (e) => {
          e.preventDefault();
          setBusy(true);
          try {
            onMade((await api.post<{ secret: string }>('/keys', { name, scopes: can === 'write' ? ['read', 'run', 'write'] : can === 'run' ? ['read', 'run'] : ['read'], workflows: which === 'some' ? picked : null, expiresInDays: Number(days) || null })).secret);
          } catch (err: any) {
            toast(err.message, 'error');
            setBusy(false);
          }
        }}
      >
        <label className="block text-[12px] text-ink-400 space-y-1.5"><span>Name</span><input className="field" autoFocus maxLength={60} placeholder="Where it will be used" value={name} onChange={(e) => setName(e.target.value)} /></label>
        <div className="space-y-1.5"><div className="text-[12px] text-ink-400">Permission</div><Segmented value={can} onChange={setCan} options={[{ value: 'read', label: 'Read only' }, { value: 'run', label: 'Read and run' }, { value: 'write', label: 'Create and run' }]} /></div>
        <div className="space-y-1.5"><div className="text-[12px] text-ink-400">Workflows</div><Segmented value={which} onChange={setWhich} options={[{ value: 'all', label: 'All' }, { value: 'some', label: 'Only some' }]} /></div>
        {which === 'some' && (
          <div className="max-h-44 overflow-y-auto border border-white/[0.06] rounded-lg p-2 space-y-1">
            {workflows.map((w) => (
              <label key={w.id} className="flex items-center gap-2 text-[12.5px] text-ink-200 px-1 py-0.5 cursor-pointer">
                <input type="checkbox" checked={picked.includes(w.id)} onChange={(e) => setPicked((p) => (e.target.checked ? [...p, w.id] : p.filter((x) => x !== w.id)))} /> <span className="truncate">{w.name}</span>
              </label>
            ))}
            {!workflows.length && <div className="text-[12px] text-ink-500 px-1">No workflows yet.</div>}
          </div>
        )}
        <div className="space-y-1.5"><div className="text-[12px] text-ink-400">Expires</div><Select value={days} onChange={setDays} options={[{ value: '30', label: 'In 30 days' }, { value: '90', label: 'In 90 days' }, { value: '365', label: 'In 1 year' }, { value: '0', label: 'Never' }]} /></div>
        {can !== 'read' && <p className="text-[11.5px] text-ink-500">Runs use each workflow's own settings: its approval mode, its access to this machine and your models and limits.{can === 'write' && ' Workflows it creates can use your models, tools and connectors, but not the whole machine.'}</p>}
        <div className="flex justify-end"><Button type="submit" variant="primary" disabled={busy || !name.trim() || (which === 'some' && !picked.length)}>Create key</Button></div>
      </form>
    </Modal>
  );
}
