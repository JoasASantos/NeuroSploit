/**
 * The playbook catalogue, for the `/` menu.
 *
 * Five hundred names is a lot to fetch, so it is fetched once per page load and shared: the list carries no
 * methodology, only what the menu shows. A console with no library simply gets an empty list, and every
 * caller degrades to the operator's own skills without a special case.
 */
import { api } from '@/lib/api';
import { useEffect, useState } from 'react';

export interface PlaybookRef {
  name: string;
  title: string;
  category: string;
  triggers: string[];
  chains: string[];
  priority: number;
  size: number;
}

export interface Catalogue {
  playbooks: PlaybookRef[];
  categories: { name: string; count: number }[];
}

const EMPTY: Catalogue = { playbooks: [], categories: [] };
let pending: Promise<Catalogue> | null = null;

export function catalogue(): Promise<Catalogue> {
  pending ??= api.get<Catalogue>('/offensive/playbooks').catch(() => EMPTY);
  return pending;
}

export function usePlaybooks(): Catalogue {
  const [cat, setCat] = useState<Catalogue>(EMPTY);
  useEffect(() => {
    let live = true;
    void catalogue().then((c) => live && setCat(c));
    return () => {
      live = false;
    };
  }, []);
  return cat;
}
