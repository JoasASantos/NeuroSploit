/**
 * The operator's artefacts and secrets, for the `@` menu.
 *
 * The vault is admin-only in an organization, so a refusal here is an ordinary answer, not an error: a
 * member simply gets no `$` names to choose from, and the chat works exactly as before.
 */
import { useEffect, useState } from 'react';
import { api } from '@/lib/api';

export interface ArtefactRef {
  id: string;
  name: string;
  kind: string;
  note: string;
  size: number;
}

export interface SecretRef {
  id: string;
  name: string;
  kind: string;
  username: string;
  scope: string;
}

export function useArsenal(): { artefacts: ArtefactRef[]; secrets: SecretRef[] } {
  const [state, setState] = useState<{ artefacts: ArtefactRef[]; secrets: SecretRef[] }>({ artefacts: [], secrets: [] });
  useEffect(() => {
    let live = true;
    void Promise.all([
      api.get<{ artefacts: ArtefactRef[] }>('/arsenal').catch(() => ({ artefacts: [] })),
      api.get<{ secrets: SecretRef[] }>('/vault').catch(() => ({ secrets: [] })),
    ]).then(([a, v]) => live && setState({ artefacts: a.artefacts ?? [], secrets: v.secrets ?? [] }));
    return () => {
      live = false;
    };
  }, []);
  return state;
}
