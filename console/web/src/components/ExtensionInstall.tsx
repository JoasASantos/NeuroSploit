import { Copy, FolderDown, FolderOpen, RefreshCw } from 'lucide-react';
import { useEffect, useState } from 'react';
import { api } from '@/lib/api';
import { Button, toast } from '@/components/ui';

/**
 * Install the browser extension into a folder the person picks, so it can be kept up to date:
 * - on the machine NeuroSploit runs on: type a path, NeuroSploit writes it and rewrites it on every new version;
 * - from any machine (Chrome/Edge): pick a folder with the system picker; the browser writes it, and a click
 *   here rewrites it when NeuroSploit ships a newer version.
 */
type Info = { suggested: string; folders: { folder: string; version: string | null; present: boolean }[]; canWrite: boolean };

// The picked folder's handle is kept in IndexedDB, to rewrite it on updates.
const DB = 'neurosploit-extension';
const idb = () => new Promise<IDBDatabase>((res, rej) => {
  const r = indexedDB.open(DB, 1);
  r.onupgradeneeded = () => r.result.createObjectStore('h');
  r.onsuccess = () => res(r.result);
  r.onerror = () => rej(r.error);
});
async function saveHandle(h: any, version: string) {
  const db = await idb();
  db.transaction('h', 'readwrite').objectStore('h').put({ h, version, name: h.name }, 'folder');
}
async function loadHandle(): Promise<{ h: any; version: string; name: string } | null> {
  const db = await idb();
  return new Promise((res) => {
    const q = db.transaction('h').objectStore('h').get('folder');
    q.onsuccess = () => res(q.result || null);
    q.onerror = () => res(null);
  });
}

async function writeFiles(dir: any) {
  const r = await api.get<{ version: string; files: { path: string; base64: string }[] }>('/browser/extension/files');
  // Keep config.json if the folder has one (the pairing may have been changed in the popup).
  let hasConfig = false;
  try { await dir.getFileHandle('config.json'); hasConfig = true; } catch {}
  for (const f of r.files) {
    if (f.path === 'config.json' && hasConfig) continue;
    const parts = f.path.split('/');
    let d = dir;
    for (const p of parts.slice(0, -1)) d = await d.getDirectoryHandle(p, { create: true });
    const fh = await d.getFileHandle(parts.at(-1)!, { create: true });
    const w = await fh.createWritable();
    await w.write(Uint8Array.from(atob(f.base64), (c) => c.charCodeAt(0)));
    await w.close();
  }
  return r.version;
}

export function ExtensionInstall({ shipped }: { shipped?: string }) {
  const [info, setInfo] = useState<Info | null>(null);
  const [folder, setFolder] = useState('');
  const [busy, setBusy] = useState<string | null>(null);
  const [picked, setPicked] = useState<{ name: string; version: string } | null>(null);
  const canPick = typeof (window as any).showDirectoryPicker === 'function';
  const load = () => api.get<Info>('/browser/extension/install').then((i) => { setInfo(i); setFolder((f) => f || i.suggested); }).catch(() => {});
  useEffect(() => {
    load();
    loadHandle().then((x) => x && setPicked({ name: x.name, version: x.version })).catch(() => {});
  }, []);

  const installHere = async () => {
    setBusy('path');
    try {
      const r = await api.post<{ folder: string; version: string }>('/browser/extension/install', { folder });
      toast(`Extension v${r.version} written to ${r.folder}`, 'ok');
      load();
    } catch (e: any) {
      toast(e.message, 'error');
    } finally {
      setBusy(null);
    }
  };
  const pick = async (again = false) => {
    setBusy('pick');
    try {
      let dir: any;
      if (again) {
        const saved = await loadHandle();
        dir = saved?.h;
        if (dir && (await dir.requestPermission({ mode: 'readwrite' })) !== 'granted') dir = null;
      }
      dir ||= await (window as any).showDirectoryPicker({ id: 'neurosploit-extension', mode: 'readwrite', startIn: 'documents' });
      const v = await writeFiles(dir);
      await saveHandle(dir, v);
      setPicked({ name: dir.name, version: v });
      toast(`Extension v${v} written to the folder “${dir.name}”`, 'ok');
    } catch (e: any) {
      if (e?.name !== 'AbortError') toast(e.message, 'error');
    } finally {
      setBusy(null);
    }
  };
  const copy = (t: string) => navigator.clipboard.writeText(t).then(() => toast('Copied', 'ok'));
  const installed = info?.folders.filter((f) => f.present) || [];

  return (
    <div className="rounded-xl border border-lav-400/25 bg-lav-400/[0.04] p-4 space-y-3">
      <div className="flex items-center gap-2.5">
        <div className="size-8 rounded-lg bg-lav-400/15 grid place-items-center"><FolderDown className="size-4 text-lav-300" /></div>
        <div>
          <div className="text-[13.5px] font-medium text-ink-50">Install into a folder (updates itself)</div>
          <div className="text-[11.5px] text-ink-400">NeuroSploit writes the extension — already paired — into the folder you choose and keeps it up to date. Load that folder once.</div>
        </div>
      </div>

      {info?.canWrite && (
        <div className="flex gap-2">
          <input className="field flex-1 font-mono !text-[12px]" value={folder} onChange={(e) => setFolder(e.target.value)} placeholder={info.suggested} />
          <Button variant="primary" loading={busy === 'path'} onClick={installHere}>Install here</Button>
        </div>
      )}
      {canPick && (
        <div className="flex items-center gap-2 flex-wrap">
          <Button size="sm" icon={<FolderOpen className="size-3.5" />} loading={busy === 'pick'} onClick={() => pick(false)}>{info?.canWrite ? 'Or choose a folder…' : 'Choose a folder…'}</Button>
          {picked && (
            <span className="text-[11.5px] text-ink-400">
              Written to “{picked.name}” (v{picked.version}).
              {shipped && picked.version !== shipped && (
                <Button size="sm" variant="secondary" className="ml-2" icon={<RefreshCw className="size-3" />} onClick={() => pick(true)}>Update it to v{shipped}</Button>
              )}
            </span>
          )}
        </div>
      )}
      {!info?.canWrite && !canPick && <div className="text-[12px] text-ink-400">Use Chrome or Edge to choose a folder, or download the .zip below.</div>}

      {!!installed.length && (
        <div className="space-y-1.5">
          {installed.map((f) => (
            <div key={f.folder} className="flex items-center gap-2 text-[12px]">
              <span className="font-mono text-ink-200 truncate flex-1" title={f.folder}>{f.folder}</span>
              <span className="text-ink-500">v{f.version}{shipped && f.version === shipped ? ' · up to date' : ''}</span>
              <button title="Copy path" onClick={() => copy(f.folder)} className="text-ink-400 hover:text-ink-100"><Copy className="size-3.5" /></button>
            </div>
          ))}
        </div>
      )}
      {(!!installed.length || picked) && (
        <ol className="text-[12px] text-ink-300 list-decimal list-inside space-y-0.5">
          <li>Open <span className="font-mono text-lav-200 select-all">chrome://extensions</span> and turn on <b>Developer mode</b></li>
          <li>Remove an older NeuroSploit Browser Control, if there is one</li>
          <li><b>Load unpacked</b> → select the folder above. It connects by itself and updates itself from now on.</li>
        </ol>
      )}
    </div>
  );
}
