/**
 * Arsenal: the operator's own files and credentials.
 *
 * Two lists that look alike and behave nothing alike, which is the point of putting them on one page side
 * by side. A file can be opened, hashed and named; a secret cannot be shown here at all, because no route
 * returns one — the value leaves the database only in the tool layer, when a command runs. The page says so
 * rather than offering a reveal button that would have to be explained away.
 */
import { useEffect, useMemo, useRef, useState } from 'react';
import clsx from 'clsx';
import { Binary, Copy, FileCode2, FileUp, KeyRound, Lock, Package, Pencil, Plus, Shield, Terminal, Trash2, Upload, Smartphone, Library, Network, Radio } from 'lucide-react';
import { api, auth } from '@/lib/api';
import { PageHeader } from '@/components/Shell';
import { Button, Modal, Select, toast } from '@/components/ui';
import { fmtDay } from '@/lib/format';

interface Artefact {
  id: string;
  name: string;
  kind: string;
  note: string;
  mime: string;
  size: number;
  sha256: string;
  createdAt: number;
  usedAt: number | null;
  path: string;
}

interface SecretRef {
  id: string;
  name: string;
  kind: string;
  note: string;
  username: string;
  scope: string;
  createdAt: number;
  usedAt: number | null;
}

const KIND_ICON: Record<string, typeof Binary> = {
  payload: Package,
  shellcode: Binary,
  binary: Binary,
  'mobile-app': Smartphone,
  library: Library,
  script: FileCode2,
  wordlist: FileCode2,
  certificate: Shield,
  'vpn-profile': Network,
  capture: Radio,
  other: Package,
};

/**
 * The kind a file looks like, offered as the default.
 *
 * The same guess the server makes, made here so the form is already right when the person looks at
 * it. They can change it, and what was chosen is visible — a dropdown that silently says "other"
 * every time is one nobody reads, and then every artefact is "other".
 */
function guessKind(filename: string): string {
  const n = filename.toLowerCase();
  const ext = n.slice(n.lastIndexOf('.') + 1);
  if (['apk', 'ipa', 'aab', 'xapk'].includes(ext)) return 'mobile-app';
  if (['dll', 'so', 'dylib', 'jar', 'aar'].includes(ext)) return 'library';
  if (['exe', 'elf', 'bin', 'msi', 'macho', 'o'].includes(ext)) return 'binary';
  if (['ovpn', 'wg', 'conf', 'mobileconfig', 'rdp', 'ica'].includes(ext)) return 'vpn-profile';
  if (['pcap', 'pcapng', 'har', 'saz'].includes(ext)) return 'capture';
  if (['pem', 'crt', 'cer', 'der', 'pfx', 'p12', 'jks', 'keystore'].includes(ext)) return 'certificate';
  if (['py', 'sh', 'ps1', 'rb', 'pl', 'js', 'php', 'bat', 'vbs'].includes(ext)) return 'script';
  if (['txt', 'lst', 'dic', 'wordlist'].includes(ext)) return 'wordlist';
  if (n.includes('shellcode') || ['sc', 'raw'].includes(ext)) return 'shellcode';
  return 'other';
}

/** What a kind is for, under the picker, so the choice is not a word with no meaning. */
const KIND_USE: Record<string, string> = {
  payload: 'Delivered to a target. Never opened here.',
  shellcode: 'Raw bytes for an exploit. Never executed on this machine.',
  binary: 'An executable to analyse, or to deliver.',
  'mobile-app': 'An APK, AAB or IPA — unpacked and read: manifest, endpoints, secrets.',
  library: 'A DLL, .so, .dylib or .jar — its exports and its strings.',
  script: 'Read, or run against the target where a step says so.',
  wordlist: 'Input for fuzzing or spraying.',
  certificate: 'A certificate or key store, for TLS or signing.',
  'vpn-profile': 'A network profile. An agent can raise it with vpn_connect, if you allow that in Settings → Local Toolbox — and you are asked each time, with the gateway and the routes shown.',
  capture: 'Recorded traffic to read: requests, responses, credentials in flight.',
  other: 'Say in the note what it is for, or an agent has to guess.',
};

const size = (n: number) => (n < 1024 ? `${n} B` : n < 1024 * 1024 ? `${(n / 1024).toFixed(1)} KB` : `${(n / 1024 / 1024).toFixed(1)} MB`);
const when = (t: number | null) => (t ? fmtDay(t, { year: 'numeric', month: 'short', day: 'numeric' }) : 'never');

function Ref({ text }: { text: string }) {
  return (
    <button
      onClick={() => {
        void navigator.clipboard.writeText(text);
        toast(`Copied ${text}`);
      }}
      className="inline-flex items-center gap-1.5 rounded-md bg-acc-400/10 px-2 py-0.5 font-mono text-[12px] text-acc-300 transition hover:bg-acc-400/20"
      title="Copy the reference"
    >
      <Copy className="size-3" /> {text}
    </button>
  );
}

/**
 * Change what an artefact is called, what it is, and the note.
 *
 * Not its bytes. The hash is what a report cites to say exactly which build was used, and letting
 * the file change under a stable `@name` would let a report that names a hash quietly stop being
 * true. Adding the file again replaces it and writes a new hash, which is a visible act; editing
 * would have been a silent one.
 *
 * Renaming is the reason this exists: `@art-3` tells an agent nothing, and the name is what a
 * person types in a chat.
 */
function EditModal({ artefact, onClose, onDone, kinds }: { artefact: Artefact | null; onClose: () => void; onDone: () => void; kinds: string[] }) {
  const [name, setName] = useState('');
  const [kind, setKind] = useState('other');
  const [note, setNote] = useState('');
  const [file, setFile] = useState<File | null>(null);
  const [busy, setBusy] = useState(false);
  const input = useRef<HTMLInputElement>(null);

  useEffect(() => {
    if (!artefact) return;
    setName(artefact.name);
    setKind(artefact.kind);
    setNote(artefact.note ?? '');
    setFile(null);
  }, [artefact]);

  if (!artefact) return null;

  /*
   * Rename first, then the bytes.
   *
   * Uploading replaces by name, so doing it the other way round with a new name would leave the
   * old artefact behind and create a second one — two entries where the person asked for one
   * change. Renaming first means the upload lands on the row they were editing.
   */
  const save = async () => {
    setBusy(true);
    try {
      await api.patch(`/arsenal/${artefact.id}`, { name, kind, note });
      if (file) {
        const q = new URLSearchParams({ name: cleanRef(name), kind, note, mime: file.type || 'application/octet-stream' });
        const res = await fetch(`/api/arsenal?${q}`, {
          method: 'POST',
          headers: { 'content-type': 'application/octet-stream', ...(auth.token ? { authorization: `Bearer ${auth.token}` } : {}) },
          body: file,
        });
        if (!res.ok) throw new Error((await res.json().catch(() => ({}))).error || `Upload failed (${res.status})`);
      }
      toast(file ? `@${cleanRef(name)} saved, with the new file` : `@${cleanRef(name)} saved`, 'ok');
      onDone();
      onClose();
    } catch (e: any) {
      toast(String(e.message || e), 'error');
    } finally {
      setBusy(false);
    }
  };

  return (
    <Modal
      open
      onClose={onClose}
      title="Edit the artefact"
      footer={
        <>
          <Button variant="ghost" onClick={onClose}>Cancel</Button>
          <Button onClick={save} disabled={busy || !name.trim()}>{busy ? 'Saving…' : 'Save'}</Button>
        </>
      }
    >
      <div className="space-y-4">
        <div>
          <div className="label mb-1">Reference</div>
          <input className="field w-full" value={name} onChange={(e) => setName(e.target.value)} />
          <p className="mt-1 text-[11px] text-ink-500">
            Agents reach it as <span className="font-mono text-ink-300">@{cleanRef(name)}</span>. Renaming it breaks a chat that already said the old name.
          </p>
        </div>
        <div>
          <div className="label mb-1">What it is</div>
          <Select value={kind} onChange={setKind} options={kinds.map((k) => ({ value: k, label: k }))} />
          {KIND_USE[kind] && <p className="mt-1 text-[11px] leading-snug text-ink-500">{KIND_USE[kind]}</p>}
        </div>
        <div>
          <div className="label mb-1">Note (optional)</div>
          <input className="field w-full" value={note} onChange={(e) => setNote(e.target.value)} placeholder="staged, sleeps 60s, for the Windows host" />
        </div>
        <div>
          <div className="label mb-1">The file</div>
          <input ref={input} type="file" hidden onChange={(e) => setFile(e.target.files?.[0] ?? null)} />
          <div className="flex items-center gap-2">
            <Button variant="ghost" size="sm" icon={<Upload className="size-3.5" />} onClick={() => input.current?.click()}>
              {file ? 'Choose another' : 'Replace the file'}
            </Button>
            {file && (
              <button className="text-[11px] text-ink-400 transition hover:text-ink-100" onClick={() => setFile(null)}>
                keep the current one
              </button>
            )}
          </div>
          {/*
            * The hash changes, and it is said here rather than after the fact.
            *
            * A report cites the hash to say exactly which build was used. Replacing the bytes under
            * the same @name is a reasonable thing to want — a lab reissues a profile, a payload is
            * rebuilt — but a report written before the swap now names bytes that are gone. Saying so
            * at the moment of choosing is the difference between a decision and a surprise.
            */}
          <div className="mt-2 rounded-md border border-edge/[0.07] bg-edge/[0.02] px-3 py-2.5 text-[11.5px] leading-snug text-ink-400">
            {file ? (
              <>
                <span className="text-warn">The hash changes.</span> Anything already written that cites the old one — a report, a note, an earlier run — refers to bytes this artefact no longer holds.
                <div className="mt-1.5 font-mono text-[10.5px] text-ink-500">
                  now: {size(artefact.size)} · sha256 {artefact.sha256.slice(0, 20)}…
                  <br />
                  new: {size(file.size)} · {file.name}
                </div>
              </>
            ) : (
              <>
                Replacing it keeps the same <span className="font-mono text-ink-300">@{cleanRef(name) || artefact.name}</span> and writes a new hash.
                <div className="mt-1.5 font-mono text-[10.5px] text-ink-500">{size(artefact.size)} · sha256 {artefact.sha256.slice(0, 24)}…</div>
              </>
            )}
          </div>
        </div>
      </div>
    </Modal>
  );
}

/** The name the server will store, shown while you type so a rename holds no surprise. */
const cleanRef = (s: string) => s.trim().toLowerCase().replace(/[^a-z0-9._-]+/g, '-').replace(/^-+|-+$/g, '').slice(0, 48);

function UploadModal({ open, onClose, onDone, kinds }: { open: boolean; onClose: () => void; onDone: () => void; kinds: string[] }) {
  const [file, setFile] = useState<File | null>(null);
  const [name, setName] = useState('');
  const [kind, setKind] = useState('payload');
  const [note, setNote] = useState('');
  const [busy, setBusy] = useState(false);
  const input = useRef<HTMLInputElement>(null);

  useEffect(() => {
    if (!open) {
      setFile(null);
      setName('');
      setNote('');
      setKind('payload');
    }
  }, [open]);

  const send = async () => {
    if (!file) return;
    setBusy(true);
    try {
      const q = new URLSearchParams({ name: name || file.name, kind, note, mime: file.type || 'application/octet-stream' });
      const res = await fetch(`/api/arsenal?${q}`, {
        method: 'POST',
        headers: { 'content-type': 'application/octet-stream', ...(auth.token ? { authorization: `Bearer ${auth.token}` } : {}) },
        body: file,
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) throw new Error(data.error || res.statusText);
      toast(`@${data.name} is in the arsenal`);
      onDone();
      onClose();
    } catch (e: any) {
      toast(String(e.message || e), 'error');
    } finally {
      setBusy(false);
    }
  };

  return (
    <Modal
      open={open}
      onClose={onClose}
      title="Add an artefact"
      width={560}
      footer={
        <>
          <Button onClick={onClose}>Cancel</Button>
          <Button variant="primary" disabled={!file || busy} onClick={send}>
            {busy ? 'Uploading…' : 'Add'}
          </Button>
        </>
      }
    >
      <div className="space-y-4">
        <input
          ref={input}
          type="file"
          hidden
          onChange={(e) => {
            const f = e.target.files?.[0] ?? null;
            setFile(f);
            if (f && !name) setName(f.name);
            if (f) setKind(guessKind(f.name));
          }}
        />
        <button
          onClick={() => input.current?.click()}
          className="grid w-full place-items-center rounded-lg border border-dashed border-edge/[0.12] bg-edge/[0.02] px-4 py-8 text-[13px] text-ink-300 transition hover:border-acc-400/40 hover:text-ink-50"
        >
          <Upload className="mb-2 size-5 text-ink-400" />
          {file ? `${file.name} — ${size(file.size)}` : 'Choose a file'}
        </button>
        <div>
          <div className="label mb-1.5">Reference</div>
          <input className="field" value={name} onChange={(e) => setName(e.target.value)} placeholder="beacon-x64" />
          <div className="mt-1 text-[11.5px] text-ink-400">
            Agents reach it as <span className="font-mono text-acc-300">@{(name || 'name').toLowerCase().replace(/[^a-z0-9._-]+/g, '-')}</span>. Letters, digits, dots and
            dashes; anything else is replaced.
          </div>
        </div>
        <div>
          <div className="label mb-1.5">What it is</div>
          <Select value={kind} onChange={setKind} options={kinds.map((k) => ({ value: k, label: k }))} />
          {KIND_USE[kind] && <p className="mt-1 text-[11px] leading-snug text-ink-500">{KIND_USE[kind]}</p>}
        </div>
        <div>
          <div className="label mb-1.5">Note (optional)</div>
          <input className="field" value={note} onChange={(e) => setNote(e.target.value)} placeholder="staged, sleeps 60s, for the Windows host" />
        </div>
        <div className="rounded-lg border border-edge/[0.07] bg-edge/[0.02] px-3 py-2.5 text-[12px] leading-relaxed text-ink-400">
          The file stays on this machine. An agent is given its path, its size and its hash — never its bytes — so a payload cannot end up in a transcript, and a report
          can say exactly which build was used.
        </div>
      </div>
    </Modal>
  );
}

/**
 * What each kind of secret actually needs.
 *
 * A password has a username; an API key has a header and no username; an SSH key is a block of text, not a
 * line; a hash has a format worth naming, because passing an NT hash where a password is expected is the
 * commonest way an operator loses an hour. One form that asked for all of it at once would be mostly blank
 * for every kind, so the form follows the kind.
 */
const SECRET_SHAPE: Record<
  string,
  {
    label: string;
    hint: string;
    /** What the identity field is called, or null when the kind has none. */
    who: string | null;
    whoPlaceholder?: string;
    /** The value field, and whether it is a line or a block. */
    value: string;
    valuePlaceholder?: string;
    multiline?: boolean;
    scopeLabel: string;
    scopePlaceholder: string;
    /** An extra field this kind alone needs. */
    extra?: { label: string; placeholder: string; options?: string[] };
  }
> = {
  password: {
    label: 'Password',
    hint: 'An account on a target. The username is part of it: a password with no user is half a credential.',
    who: 'Username',
    whoPlaceholder: 'svc_deploy',
    value: 'Password',
    scopeLabel: 'Where it may be used',
    scopePlaceholder: '*.staging.example.com',
  },
  'api-key': {
    label: 'API key',
    hint: 'A key the target API accepts. Name the header it goes in, so an agent does not have to guess.',
    who: null,
    value: 'Key',
    valuePlaceholder: 'sk_live_… / eyJhbGciOi…',
    scopeLabel: 'Which API',
    scopePlaceholder: 'api.staging.example.com',
    extra: { label: 'Header it goes in', placeholder: 'Authorization: Bearer $name' },
  },
  token: {
    label: 'Token',
    hint: 'A session, bearer or refresh token. These expire, so say when: a failed request then reads as expiry rather than as a fix.',
    who: 'Whose session',
    whoPlaceholder: 'admin@staging',
    value: 'Token',
    valuePlaceholder: 'eyJhbGciOiJIUzI1NiIs…',
    multiline: true,
    scopeLabel: 'Where it is accepted',
    scopePlaceholder: 'api.staging.example.com',
    extra: { label: 'Expires', placeholder: '2027-02-01, or “after 30 min idle”' },
  },
  'ssh-key': {
    label: 'SSH private key',
    hint: 'Paste the whole key, BEGIN and END lines included. If it has a passphrase, store that as its own password.',
    who: 'User it logs in as',
    whoPlaceholder: 'root',
    value: 'Private key',
    valuePlaceholder: '-----BEGIN OPENSSH PRIVATE KEY-----',
    multiline: true,
    scopeLabel: 'Hosts it opens',
    scopePlaceholder: '10.0.0.0/8',
  },
  hash: {
    label: 'Hash',
    hint: 'A captured hash. Say which format it is: passing an NT hash where a password is expected is the commonest hour lost.',
    who: 'Account',
    whoPlaceholder: 'CORP\\Administrator',
    value: 'Hash',
    valuePlaceholder: 'aad3b435b51404ee:31d6cfe0d16ae931…',
    scopeLabel: 'Domain or hosts',
    scopePlaceholder: 'corp.example.com',
    extra: { label: 'Format', placeholder: 'NTLM', options: ['NTLM', 'NetNTLMv2', 'Kerberos TGS', 'bcrypt', 'MD5', 'SHA-1', 'SHA-256', 'other'] },
  },
  other: {
    label: 'Secret',
    hint: 'Anything else the testing needs and nobody should read back.',
    who: 'Who or what it belongs to',
    value: 'Value',
    multiline: true,
    scopeLabel: 'Where it may be used',
    scopePlaceholder: '*.example.com',
  },
};

function SecretModal({ open, onClose, onDone, kinds }: { open: boolean; onClose: () => void; onDone: () => void; kinds: string[] }) {
  const [name, setName] = useState('');
  const [kind, setKind] = useState('password');
  const [username, setUsername] = useState('');
  const [secret, setSecret] = useState('');
  const [scope, setScope] = useState('');
  const [note, setNote] = useState('');
  const [extra, setExtra] = useState('');
  const [busy, setBusy] = useState(false);
  const shape = SECRET_SHAPE[kind] ?? SECRET_SHAPE.other;

  useEffect(() => {
    if (!open) {
      setName('');
      setKind('password');
      setUsername('');
      setSecret('');
      setScope('');
      setNote('');
      setExtra('');
    }
  }, [open]);

  // What a kind does not ask for, it does not carry: changing the kind drops that kind's own field, rather
  // than saving a header on an SSH key because the operator passed through "API key" on the way.
  useEffect(() => setExtra(''), [kind]);

  const send = async () => {
    setBusy(true);
    try {
      const ref = await api.post<SecretRef>('/vault', {
        name,
        kind,
        username: shape.who ? username : '',
        secret,
        scope,
        note: [shape.extra && extra ? shape.extra.label + ': ' + extra : '', note].filter(Boolean).join(' · '),
      });
      setSecret('');
      toast('$' + ref.name + ' is in the vault');
      onDone();
      onClose();
    } catch (e: any) {
      toast(String(e.message || e), 'error');
    } finally {
      setBusy(false);
    }
  };

  const shown = '$' + (name || 'name').toLowerCase().replace(/[^a-z0-9._-]+/g, '-');

  return (
    <Modal
      open={open}
      onClose={onClose}
      title="Add a secret"
      width={560}
      footer={
        <>
          <Button onClick={onClose}>Cancel</Button>
          <Button variant="primary" disabled={!name.trim() || !secret || busy} onClick={send}>
            {busy ? 'Saving…' : 'Add'}
          </Button>
        </>
      }
    >
      <div className="space-y-4">
        <div>
          <div className="label mb-1.5">Kind</div>
          <Select value={kind} onChange={setKind} options={kinds.map((k) => ({ value: k, label: SECRET_SHAPE[k]?.label ?? k }))} />
          <div className="mt-1.5 text-[11.5px] leading-snug text-ink-400">{shape.hint}</div>
        </div>

        <div>
          <div className="label mb-1.5">Reference</div>
          <input className="field" value={name} onChange={(e) => setName(e.target.value)} placeholder="staging-admin" />
          <div className="mt-1 text-[11.5px] leading-snug text-ink-400">
            Written in a command as <span className="font-mono text-acc-300">{shown}</span>, the way a shell variable already looks. A name the vault does not hold is
            left exactly as typed, so an ordinary $HOME is untouched.
          </div>
        </div>

        {shape.who && (
          <div>
            <div className="label mb-1.5">{shape.who}</div>
            <input className="field font-mono" value={username} onChange={(e) => setUsername(e.target.value)} placeholder={shape.whoPlaceholder} />
          </div>
        )}

        <div>
          <div className="label mb-1.5">{shape.value}</div>
          {shape.multiline ? (
            <textarea className="field font-mono min-h-[110px]" value={secret} onChange={(e) => setSecret(e.target.value)} placeholder={shape.valuePlaceholder} spellCheck={false} />
          ) : (
            <input className="field font-mono" type="password" autoComplete="new-password" value={secret} onChange={(e) => setSecret(e.target.value)} placeholder={shape.valuePlaceholder} />
          )}
        </div>

        {shape.extra && (
          <div>
            <div className="label mb-1.5">{shape.extra.label} (optional)</div>
            {shape.extra.options ? (
              <Select value={extra || shape.extra.options[0]} onChange={setExtra} options={shape.extra.options.map((o) => ({ value: o, label: o }))} />
            ) : (
              <input className="field font-mono" value={extra} onChange={(e) => setExtra(e.target.value)} placeholder={shape.extra.placeholder} />
            )}
          </div>
        )}

        <div>
          <div className="label mb-1.5">{shape.scopeLabel} (optional)</div>
          <input className="field font-mono" value={scope} onChange={(e) => setScope(e.target.value)} placeholder={shape.scopePlaceholder} />
        </div>

        <div>
          <div className="label mb-1.5">Note (optional)</div>
          <input className="field" value={note} onChange={(e) => setNote(e.target.value)} placeholder="rotates monthly" />
        </div>

        <div className="flex gap-2.5 rounded-lg border border-warn/20 bg-warn/[0.06] px-3 py-2.5 text-[12px] leading-relaxed text-ink-200">
          <Lock className="mt-0.5 size-4 shrink-0 text-warn" />
          <span>
            Once saved, nothing shows this value again — not this page, not an agent, not the API. An agent writes <span className="font-mono">{shown}</span> where the
            value belongs and the value is put in when the command runs, so an agent that never holds a secret cannot log one. To change it, add it again under the
            same name.
          </span>
        </div>
      </div>
    </Modal>
  );
}

export function ArsenalPage() {
  const [artefacts, setArtefacts] = useState<Artefact[]>([]);
  const [secrets, setSecrets] = useState<SecretRef[]>([]);
  const [kinds, setKinds] = useState<string[]>([]);
  const [secretKinds, setSecretKinds] = useState<string[]>([]);
  const [vaultDenied, setVaultDenied] = useState(false);
  const [pane, setPane] = useState<'files' | 'vault'>('files');
  const [adding, setAdding] = useState<'file' | 'secret' | null>(null);
  const [editing, setEditing] = useState<Artefact | null>(null);

  const loadFiles = () =>
    api
      .get<{ artefacts: Artefact[]; kinds: string[] }>('/arsenal')
      .then((d) => (setArtefacts(d.artefacts), setKinds(d.kinds)))
      .catch((e) => toast(String(e.message || e), 'error'));
  const loadVault = () =>
    api
      .get<{ secrets: SecretRef[]; kinds: string[] }>('/vault')
      .then((d) => (setSecrets(d.secrets), setSecretKinds(d.kinds), setVaultDenied(false)))
      .catch(() => setVaultDenied(true));

  useEffect(() => {
    void loadFiles();
    void loadVault();
  }, []);

  const del = async (what: 'arsenal' | 'vault', id: string, name: string) => {
    if (!confirm(`Remove ${what === 'vault' ? '$' : '@'}${name}? ${what === 'vault' ? 'The secret is gone; it cannot be read back.' : 'The file is deleted from this machine.'}`))
      return;
    try {
      await api.del(`/${what}/${id}`);
      await (what === 'vault' ? loadVault() : loadFiles());
    } catch (e: any) {
      toast(String(e.message || e), 'error');
    }
  };

  const total = useMemo(() => artefacts.reduce((n, a) => n + a.size, 0), [artefacts]);

  return (
    <div className="h-full overflow-auto">
      <div className="mx-auto max-w-[1040px] px-8 py-9">
        <PageHeader
          title="Arsenal"
          sub="Your own files and credentials, reachable from a chat. A file by @name, a secret by $name — and the secret's value never reaches the agent that uses it."
          actions={
            pane === 'files' ? (
              <Button variant="primary" icon={<FileUp className="size-4" />} onClick={() => setAdding('file')}>
                Add artefact
              </Button>
            ) : (
              <Button variant="primary" icon={<Plus className="size-4" />} disabled={vaultDenied} onClick={() => setAdding('secret')}>
                Add secret
              </Button>
            )
          }
        />

        <div className="mb-6 flex w-fit items-center gap-1 rounded-lg border border-edge/[0.06] bg-edge/[0.02] p-1">
          {([
            ['files', `Artefacts${artefacts.length ? ` (${artefacts.length})` : ''}`, Package],
            ['vault', `Vault${secrets.length ? ` (${secrets.length})` : ''}`, KeyRound],
          ] as const).map(([id, label, Icon]) => (
            <button
              key={id}
              onClick={() => setPane(id)}
              className={clsx('inline-flex h-8 items-center gap-2 rounded-md px-3 text-[12.5px] font-medium transition', pane === id ? 'bg-edge/[0.08] text-ink-50' : 'text-ink-400 hover:text-ink-100')}
            >
              <Icon className="size-3.5" />
              {label}
            </button>
          ))}
        </div>

        {pane === 'files' &&
          (artefacts.length ? (
            <>
              <div className="divide-y divide-edge/[0.05] overflow-hidden rounded-xl border border-edge/[0.06] bg-ink-850">
                {artefacts.map((a) => {
                  const Icon = KIND_ICON[a.kind] ?? Package;
                  return (
                    <div key={a.id} className="group flex items-center gap-3 px-4 py-3">
                      <div className="grid size-8 shrink-0 place-items-center rounded-lg bg-acc-400/10">
                        <Icon className="size-4 text-acc-300" />
                      </div>
                      <div className="min-w-0 flex-1">
                        <div className="flex flex-wrap items-center gap-2">
                          <Ref text={`@${a.name}`} />
                          <span className="label">{a.kind}</span>
                          {a.note && <span className="truncate text-[12px] text-ink-300">{a.note}</span>}
                        </div>
                        <div className="mt-1 truncate font-mono text-[11px] text-ink-500">
                          {a.path} · {size(a.size)} · sha256 {a.sha256.slice(0, 16)}…
                        </div>
                      </div>
                      <div className="hidden shrink-0 text-end text-[11px] text-ink-500 sm:block">used {when(a.usedAt)}</div>
                      <button onClick={() => setEditing(a)} title="Edit" className="shrink-0 rounded-md p-1.5 text-ink-500 opacity-0 transition hover:bg-edge/[0.06] hover:text-ink-100 group-hover:opacity-100">
                        <Pencil className="size-4" />
                      </button>
                      <button onClick={() => del('arsenal', a.id, a.name)} title="Remove" className="shrink-0 rounded-md p-1.5 text-ink-500 opacity-0 transition hover:bg-bad/10 hover:text-bad group-hover:opacity-100">
                        <Trash2 className="size-4" />
                      </button>
                    </div>
                  );
                })}
              </div>
              <div className="mt-3 text-[11.5px] text-ink-500">
                {artefacts.length} artefact{artefacts.length === 1 ? '' : 's'}, {size(total)} on this machine.
              </div>
            </>
          ) : (
            <div className="panel p-10 text-center">
              <div className="mx-auto mb-4 grid size-12 place-items-center rounded-xl bg-acc-400/10">
                <Package className="size-5 text-acc-300" />
              </div>
              <div className="text-[15px] font-medium text-ink-50">Nothing in the arsenal yet</div>
              <div className="mx-auto mt-1.5 max-w-[470px] text-[13px] text-ink-300">
                Your payloads, shellcode, implants, wordlists and scripts. Upload one and a chat can point at it with{' '}
                <span className="font-mono text-acc-300">@name</span>: the agent gets the path and the hash, never the bytes.
              </div>
              <div className="mt-5">
                <Button variant="primary" icon={<FileUp className="size-3.5" />} onClick={() => setAdding('file')}>
                  Add artefact
                </Button>
              </div>
            </div>
          ))}

        {pane === 'vault' &&
          (vaultDenied ? (
            <div className="panel p-8 text-center text-[13px] text-ink-300">
              The vault is for admins of this space. Credentials and the hosts they are for are themselves a map of the engagement.
            </div>
          ) : secrets.length ? (
            <>
              <div className="mb-4 flex gap-2.5 rounded-lg border border-edge/[0.07] bg-edge/[0.02] px-4 py-3 text-[12.5px] leading-relaxed text-ink-300">
                <Terminal className="mt-0.5 size-4 shrink-0 text-ink-400" />
                <span>
                  No value is shown here, by anyone, ever — there is no route that returns one. An agent writes{' '}
                  <span className="font-mono text-acc-300">$name</span> where the value belongs and the tool layer puts it in at the moment the command runs.
                </span>
              </div>
              <div className="divide-y divide-edge/[0.05] overflow-hidden rounded-xl border border-edge/[0.06] bg-ink-850">
                {secrets.map((s) => (
                  <div key={s.id} className="group flex items-center gap-3 px-4 py-3">
                    <div className="grid size-8 shrink-0 place-items-center rounded-lg bg-warn/10">
                      <KeyRound className="size-4 text-warn" />
                    </div>
                    <div className="min-w-0 flex-1">
                      <div className="flex flex-wrap items-center gap-2">
                        <Ref text={`$${s.name}`} />
                        <span className="label">{s.kind}</span>
                        {s.username && <span className="font-mono text-[11.5px] text-ink-300">{s.username}</span>}
                      </div>
                      <div className="mt-1 truncate text-[11.5px] text-ink-500">
                        {s.scope ? `for ${s.scope}` : 'anywhere this space may reach'}
                        {s.note ? ` · ${s.note}` : ''}
                      </div>
                    </div>
                    <div className="hidden shrink-0 text-end text-[11px] text-ink-500 sm:block">used {when(s.usedAt)}</div>
                    <button onClick={() => del('vault', s.id, s.name)} title="Remove" className="shrink-0 rounded-md p-1.5 text-ink-500 opacity-0 transition hover:bg-bad/10 hover:text-bad group-hover:opacity-100">
                      <Trash2 className="size-4" />
                    </button>
                  </div>
                ))}
              </div>
            </>
          ) : (
            <div className="panel p-10 text-center">
              <div className="mx-auto mb-4 grid size-12 place-items-center rounded-xl bg-warn/10">
                <KeyRound className="size-5 text-warn" />
              </div>
              <div className="text-[15px] font-medium text-ink-50">The vault is empty</div>
              <div className="mx-auto mt-1.5 max-w-[480px] text-[13px] text-ink-300">
                Passwords, API keys, tokens and hashes the testing needs. Nothing stored here is ever shown again — an agent writes{' '}
                <span className="font-mono text-acc-300">$name</span> and the value is put in when the command runs.
              </div>
              <div className="mt-5">
                <Button variant="primary" icon={<Plus className="size-3.5" />} onClick={() => setAdding('secret')}>
                  Add secret
                </Button>
              </div>
            </div>
          ))}
      </div>

      <UploadModal open={adding === 'file'} onClose={() => setAdding(null)} onDone={loadFiles} kinds={kinds} />
      <SecretModal open={adding === 'secret'} onClose={() => setAdding(null)} onDone={loadVault} kinds={secretKinds} />
      <EditModal artefact={editing} onClose={() => setEditing(null)} onDone={loadFiles} kinds={kinds} />
    </div>
  );
}
