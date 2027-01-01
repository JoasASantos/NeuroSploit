import clsx from 'clsx';
import { AlertTriangle, ArrowRight, Check, FileJson, Link2, Sparkles, Upload } from 'lucide-react';
import { useRef, useState } from 'react';
import { api, auth } from '@/lib/api';
import { Button, Modal, toast } from '@/components/ui';

interface ImportReport {
  name: string;
  steps: number;
  models: { step: string; wanted: string; got: string | null }[];
  missingSkills: string[];
  createdSkills: string[];
  missingTools: string[];
  missingMcp: string[];
  warnings: string[];
  access: 'project' | 'full';
  mode: 'manual' | 'auto';
}

async function fetchExport(id: string): Promise<{ text: string; filename: string }> {
  const r = await fetch(`/api/workflows/${id}/export`, { headers: auth.token ? { authorization: `Bearer ${auth.token}` } : {} });
  if (!r.ok) throw new Error((await r.json().catch(() => null))?.error || r.statusText);
  const filename = /filename="([^"]+)"/.exec(r.headers.get('content-disposition') || '')?.[1] || 'workflow.neurosploit.json';
  return { text: await r.text(), filename };
}

/** Download a workflow as a .neurosploit.json file. */
export async function exportWorkflowFile(id: string) {
  try {
    const { text, filename } = await fetchExport(id);
    const url = URL.createObjectURL(new Blob([text], { type: 'application/json' }));
    const a = Object.assign(document.createElement('a'), { href: url, download: filename });
    a.click();
    setTimeout(() => URL.revokeObjectURL(url), 2000);
    toast(`Exported ${filename}`, 'ok');
  } catch (e: any) {
    toast(e.message, 'error');
  }
}

/** Copy a workflow's file to the clipboard (to paste into another NeuroSploit, a gist or an AI chat). */
export async function copyWorkflowFile(id: string) {
  try {
    const { text } = await fetchExport(id);
    await navigator.clipboard.writeText(text);
    toast('Workflow JSON copied', 'ok');
  } catch (e: any) {
    toast(e.message, 'error');
  }
}

type Source = 'file' | 'paste' | 'url';

/** Import a workflow file: pick a file, paste JSON or give a link, see what will change, then import. */
export function WorkflowImportModal({ open, onClose, onImported }: { open: boolean; onClose: () => void; onImported: (id: string) => void }) {
  const [source, setSource] = useState<Source>('file');
  const [text, setText] = useState('');
  const [fileName, setFileName] = useState('');
  const [url, setUrl] = useState('');
  const [report, setReport] = useState<ImportReport | null>(null);
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);
  const [drag, setDrag] = useState(false);
  const input = useRef<HTMLInputElement>(null);

  const reset = () => {
    setText('');
    setFileName('');
    setUrl('');
    setReport(null);
    setError('');
  };
  const close = () => {
    reset();
    onClose();
  };
  const body = () => (source === 'url' ? { url } : { file: text });
  const preview = async (b = body()) => {
    setBusy(true);
    setError('');
    setReport(null);
    try {
      const r = await api.post<{ report: ImportReport }>('/workflows/import/preview', b);
      setReport(r.report);
    } catch (e: any) {
      setError(e.message);
    } finally {
      setBusy(false);
    }
  };
  const readFile = async (f?: File | null) => {
    if (!f) return;
    if (f.size > 5_000_000) return setError('The file is too large (5 MB at most)');
    const t = await f.text();
    setFileName(f.name);
    setText(t);
    preview({ file: t });
  };
  const doImport = async () => {
    setBusy(true);
    try {
      const r = await api.post<{ workflow: { id: string } }>('/workflows/import', body());
      toast(`Imported "${report?.name}"`, 'ok');
      reset();
      onImported(r.workflow.id);
    } catch (e: any) {
      setError(e.message);
    } finally {
      setBusy(false);
    }
  };
  const ready = source === 'url' ? /^https:\/\//.test(url.trim()) : !!text.trim();
  const remapped = report?.models.filter((m) => !m.got || /no match/.test(m.got)) || [];

  return (
    <Modal
      open={open}
      onClose={close}
      title="Import a workflow"
      width={620}
      footer={
        <div className="flex items-center gap-2 w-full">
          <a href="/docs/workflow-format" target="_blank" rel="noreferrer" className="text-[12px] text-ink-400 hover:text-ink-100 inline-flex items-center gap-1">
            <FileJson className="size-3.5" /> File format
          </a>
          <span className="flex-1" />
          <Button variant="ghost" onClick={close}>
            Cancel
          </Button>
          {report ? (
            <Button variant="primary" loading={busy} icon={<Check className="size-4" />} onClick={doImport}>
              Import workflow
            </Button>
          ) : (
            <Button variant="primary" loading={busy} disabled={!ready} icon={<ArrowRight className="size-4" />} onClick={() => preview()}>
              Check file
            </Button>
          )}
        </div>
      }
    >
      <div className="space-y-4">
        <div className="flex gap-1 rounded-lg bg-white/[0.03] p-1 w-fit">
          {(
            [
              ['file', 'File', Upload],
              ['paste', 'Paste JSON', FileJson],
              ['url', 'Link', Link2],
            ] as const
          ).map(([k, label, I]) => (
            <button
              key={k}
              onClick={() => {
                setSource(k);
                setReport(null);
                setError('');
              }}
              className={clsx('h-7 px-2.5 rounded-md text-[12px] inline-flex items-center gap-1.5', source === k ? 'bg-white/[0.08] text-ink-50' : 'text-ink-400 hover:text-ink-100')}
            >
              <I className="size-3.5" /> {label}
            </button>
          ))}
        </div>

        {source === 'file' && (
          <div
            onDragOver={(e) => (e.preventDefault(), setDrag(true))}
            onDragLeave={() => setDrag(false)}
            onDrop={(e) => {
              e.preventDefault();
              setDrag(false);
              readFile(e.dataTransfer.files[0]);
            }}
            onClick={() => input.current?.click()}
            className={clsx('rounded-xl border border-dashed p-6 text-center cursor-pointer transition', drag ? 'border-acc-400/60 bg-acc-400/[0.05]' : 'border-white/[0.1] hover:border-white/[0.2]')}
          >
            <Upload className="size-5 text-ink-400 mx-auto" />
            <div className="mt-2 text-[13px] text-ink-100">{fileName || 'Drop a .neurosploit.json file or click to choose'}</div>
            <div className="mt-1 text-[11.5px] text-ink-500">Exported from NeuroSploit, written by hand or generated by an AI</div>
            <input ref={input} type="file" accept=".json,application/json" className="hidden" onChange={(e) => readFile(e.target.files?.[0])} />
          </div>
        )}
        {source === 'paste' && (
          <textarea
            className="field font-mono text-[11.5px] min-h-[180px]"
            value={text}
            onChange={(e) => {
              setText(e.target.value);
              setReport(null);
            }}
            placeholder={'{\n  "format": "neurosploit.workflow",\n  "version": 1,\n  "name": "…",\n  "steps": [ … ]\n}'}
          />
        )}
        {source === 'url' && (
          <div>
            <input
              className="field font-mono text-[12px]"
              value={url}
              onChange={(e) => {
                setUrl(e.target.value);
                setReport(null);
              }}
              onKeyDown={(e) => e.key === 'Enter' && ready && preview()}
              placeholder="https://github.com/you/repo/blob/main/daily-brief.neurosploit.json"
            />
            <div className="mt-1.5 text-[11.5px] text-ink-500">Public https links. GitHub and gist pages are read as raw files.</div>
          </div>
        )}

        {error && (
          <div className="rounded-lg border border-bad/30 bg-bad/[0.06] px-3 py-2 text-[12.5px] text-bad flex gap-2">
            <AlertTriangle className="size-4 shrink-0 mt-px" /> {error}
          </div>
        )}

        {report && (
          <div className="rounded-xl border border-white/[0.07] bg-ink-800/60 p-3.5 space-y-3">
            <div className="flex items-center gap-2">
              <Sparkles className="size-4 text-acc-300" />
              <span className="text-[13.5px] font-medium text-ink-50 truncate flex-1">{report.name}</span>
              <span className="text-[11px] text-ink-400">
                {report.steps} steps · {report.mode === 'auto' ? 'auto mode' : 'manual approvals'} · {report.access === 'full' ? 'whole machine' : 'project'}
              </span>
            </div>
            {report.models.length > 0 && (
              <div>
                <div className="label mb-1.5">Models</div>
                <div className="space-y-1">
                  {report.models.map((m, i) => (
                    <div key={i} className="grid grid-cols-[1fr_auto_1fr] items-center gap-2 text-[11.5px]">
                      <span className="text-ink-300 truncate" title={`${m.step}: ${m.wanted}`}>
                        <span className="text-ink-100">{m.step}</span> · {m.wanted}
                      </span>
                      <ArrowRight className="size-3 text-ink-500" />
                      <span className={clsx('truncate', !m.got ? 'text-warn' : /no match/.test(m.got) ? 'text-warn' : 'text-ok')}>{m.got || 'your default model'}</span>
                    </div>
                  ))}
                </div>
                {remapped.length > 0 && <div className="mt-1.5 text-[11px] text-ink-500">Models you don't have use your default; change them in the editor.</div>}
              </div>
            )}
            {report.createdSkills.length > 0 && <Line ok label="Skills added to your library" items={report.createdSkills} />}
            {report.missingSkills.length > 0 && <Line label="Skills you don't have (steps run without them)" items={report.missingSkills} />}
            {report.missingTools.length > 0 && <Line label="Tools not available here (removed from the steps)" items={report.missingTools} />}
            {report.missingMcp.length > 0 && <Line label="MCP servers to connect (Settings → MCP)" items={report.missingMcp} />}
            {report.warnings.map((w, i) => (
              <div key={i} className="flex gap-2 text-[12px] text-warn">
                <AlertTriangle className="size-3.5 shrink-0 mt-0.5" /> {w}
              </div>
            ))}
            {!report.missingSkills.length && !report.missingTools.length && !report.missingMcp.length && !report.warnings.length && !remapped.length && (
              <div className="flex gap-2 text-[12px] text-ok">
                <Check className="size-3.5 shrink-0 mt-0.5" /> Everything this workflow needs is available.
              </div>
            )}
          </div>
        )}
      </div>
    </Modal>
  );
}

function Line({ label, items, ok }: { label: string; items: string[]; ok?: boolean }) {
  return (
    <div>
      <div className="label mb-1">{label}</div>
      <div className="flex flex-wrap gap-1">
        {items.map((x) => (
          <span key={x} className={clsx('rounded-md px-1.5 py-0.5 text-[11px] font-mono', ok ? 'bg-ok/10 text-ok' : 'bg-warn/10 text-warn')}>
            {x}
          </span>
        ))}
      </div>
    </div>
  );
}
