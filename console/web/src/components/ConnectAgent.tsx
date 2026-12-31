import { Copy } from 'lucide-react';
import { useState } from 'react';
import { IconButton, Segmented, toast } from './ui';

export const copyText = (text: string, done: string) => navigator.clipboard.writeText(text).then(() => toast(done, 'ok'), () => toast('Select the text and copy it', 'error'));

/** Commands that let a coding agent create and run workflows with this key. */
export function ConnectAgent({ secret }: { secret: string }) {
  const [app, setApp] = useState<'claude' | 'codex'>('claude');
  const url = `${location.origin}/api/mcp`;
  const command = app === 'claude'
    ? `claude mcp add --transport http workflows ${url} --header "Authorization: Bearer ${secret}"`
    : `export WORKFLOWS_KEY='${secret}'\ncodex mcp add workflows --url ${url} --bearer-token-env-var WORKFLOWS_KEY`;
  return (
    <div className="mt-5 pt-4 border-t border-white/[0.06] space-y-2">
      <div className="flex items-center justify-between gap-3">
        <div className="text-[12px] text-ink-400">Use it from a coding agent</div>
        <Segmented value={app} onChange={setApp} options={[{ value: 'claude', label: 'Claude Code' }, { value: 'codex', label: 'Codex' }]} />
      </div>
      <div className="relative">
        <pre className="rounded-lg border border-white/[0.06] bg-ink-900 p-3 pr-10 text-[11.5px] font-mono text-ink-200 whitespace-pre-wrap break-all">{command}</pre>
        <IconButton className="absolute top-1.5 right-1.5" title="Copy command" aria-label="Copy command" onClick={() => copyText(command, 'Command copied')}><Copy className="size-3.5" /></IconButton>
      </div>
      <p className="text-[11.5px] text-ink-500">Run it in a terminal on the machine where the agent runs. The command contains the key.</p>
    </div>
  );
}
