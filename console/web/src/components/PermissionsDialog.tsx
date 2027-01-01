import clsx from 'clsx';
import { FolderLock, MonitorCog, TriangleAlert } from 'lucide-react';
import { useEffect, useState } from 'react';
import { Button, Modal } from '@/components/ui';

export type Access = 'project' | 'full';

/** /permissions: keep agents in the project folder, or let them use the whole machine. */
export function PermissionsDialog({ open, current, initial, canFull, onClose, onSave }: {
  open: boolean;
  current: Access;
  initial?: Access;
  canFull: boolean;
  onClose: () => void;
  onSave: (access: Access) => Promise<void> | void;
}) {
  const [pick, setPick] = useState<Access>(current);
  const [ok, setOk] = useState(false);
  const [saving, setSaving] = useState(false);
  useEffect(() => {
    if (open) {
      setPick(initial || current);
      setOk(false);
    }
  }, [open, current, initial]);
  const needsOk = pick === 'full' && current !== 'full';
  const save = async () => {
    setSaving(true);
    try {
      await onSave(pick);
      onClose();
    } finally {
      setSaving(false);
    }
  };
  const Option = ({ value, icon: Icon, title, text, disabled }: { value: Access; icon: typeof FolderLock; title: string; text: string; disabled?: boolean }) => (
    <button
      type="button"
      disabled={disabled}
      onClick={() => setPick(value)}
      className={clsx(
        'w-full text-left rounded-lg border px-3.5 py-3 flex gap-3 transition-colors',
        pick === value ? (value === 'full' ? 'border-red-400/60 bg-red-500/[0.07]' : 'border-acc-400/60 bg-acc-400/[0.07]') : 'border-white/[0.07] hover:border-white/[0.14]',
        disabled && 'opacity-40 cursor-not-allowed',
      )}
    >
      <Icon className={clsx('size-5 mt-0.5 shrink-0', value === 'full' ? 'text-red-300' : 'text-acc-300')} />
      <div className="min-w-0">
        <div className="text-[13.5px] font-medium text-ink-50">{title}{current === value && <span className="ml-2 text-[11px] text-ink-400">current</span>}</div>
        <div className="text-[12px] text-ink-300 mt-0.5 leading-relaxed">{text}</div>
      </div>
    </button>
  );
  return (
    <Modal
      open={open}
      onClose={onClose}
      title="Permissions"
      width={520}
      footer={
        <div className="flex items-center justify-end gap-2">
          <Button variant="ghost" onClick={onClose}>Cancel</Button>
          <Button variant={pick === 'full' ? 'danger' : 'primary'} disabled={(needsOk && !ok) || saving || pick === current} onClick={save}>
            {pick === 'full' ? 'Give full machine access' : 'Keep agents in the project'}
          </Button>
        </div>
      }
    >
      <div className="space-y-2.5">
        <Option value="project" icon={FolderLock} title="Project" text="Agents stay inside the project: CLIs run sandboxed, commands run in a Docker container that only sees the project." />
        <Option
          value="full"
          icon={MonitorCog}
          title="Whole machine"
          disabled={!canFull}
          text={canFull
            ? 'Agents run commands straight on this Mac: their own shell with no sandbox, any folder, network, installed programs.'
            : 'Not available for this account: only accounts allowed to run programs on the NeuroSploit host can turn it on.'}
        />
        {needsOk && (
          <label className="flex gap-2.5 items-start rounded-lg bg-red-500/[0.08] border border-red-400/30 px-3 py-2.5 text-[12px] text-red-100 cursor-pointer">
            <input type="checkbox" className="mt-0.5" checked={ok} onChange={(e) => setOk(e.target.checked)} />
            <span>
              <TriangleAlert className="inline size-3.5 -mt-0.5 mr-1" />
              I understand the agents in this chat can read, change and delete any of my files and run any program, without asking. It applies to this chat's next runs, its schedule and resumes, until I set it back with /permissions project.
            </span>
          </label>
        )}
      </div>
    </Modal>
  );
}
