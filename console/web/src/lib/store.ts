import { create } from 'zustand';
import { api, auth, currentSpace } from './api';
import type { ModelRef, Preset, Provider, Role, Skill, ToolInfo, User } from './types';

interface Spaces {
  orgs: { id: string; name: string; role: Role; members: number }[];
  canCreate: boolean;
}

interface AppState {
  user: User | null;
  /** The organizations this person is in, and whether they may make one. */
  spaces: Spaces;
  booted: boolean;
  providers: Provider[];
  presets: Preset[];
  tools: ToolInfo[];
  skills: Skill[];
  refreshSkills: () => Promise<void>;
  /** Reload the tool catalog (MCP servers or the media pipeline changed). */
  refreshTools: () => Promise<void>;
  boot: () => Promise<void>;
  setSession: (token: string, user: User) => Promise<void>;
  logout: () => void;
  refreshProviders: () => Promise<void>;
  setUser: (u: User) => void;
}

export const useApp = create<AppState>((set, get) => ({
  user: null,
  spaces: { orgs: [], canCreate: false },
  booted: false,
  providers: [],
  presets: [],
  tools: [],
  skills: [],
  async refreshSkills() {
    set({ skills: await api.get<Skill[]>('/skills').catch(() => get().skills) });
  },
  async refreshTools() {
    const meta = await api.get<{ presets: Preset[]; tools: ToolInfo[] }>('/meta').catch(() => null);
    if (meta) set({ tools: meta.tools });
  },
  async boot() {
    if (!auth.token) return set({ booted: true });
    const before = auth.token;
    try {
      const [user, meta, providers, skills, spaces] = await Promise.all([
        api.get<User>('/me'),
        api.get<{ presets: Preset[]; tools: ToolInfo[] }>('/meta'),
        api.get<Provider[]>('/providers'),
        api.get<Skill[]>('/skills').catch(() => []),
        api.get<Spaces>('/orgs'),
      ]);
      set({ user, presets: meta.presets, tools: meta.tools, providers, skills, spaces, booted: true });
    } catch {
      // Out of an organization: a personal sign-in is already in place and the page is reloading.
      if (auth.token && auth.token !== before) return;
      auth.set(null);
      set({ user: null, booted: true });
    }
  },
  async setSession(token, user) {
    auth.set(token);
    set({ user });
    await get().boot();
  },
  logout() {
    auth.set(null);
    set({ user: null, providers: [] });
  },
  async refreshProviders() {
    set({ providers: await api.get<Provider[]>('/providers') });
  },
  setUser(u) {
    set({ user: u });
  },
}));

const RANK: Role[] = ['viewer', 'member', 'admin', 'owner'];
/** Whether the person may do what a role may in this space. Always true in a personal space; the server checks again. */
export const useCan = (needed: Role) => {
  const role = useApp((s) => s.user?.org?.role);
  return !role || RANK.indexOf(role) >= RANK.indexOf(needed);
};

/** Flat list of every model across providers, for pickers. */
export function useModelOptions() {
  const providers = useApp((s) => s.providers);
  return providers.map((p) => ({ provider: p, models: p.models }));
}

/** Where the models picked in a chat are kept. Each space has its own providers, so each has its own key. */
export const teamKey = () => ['neurosploit.team', currentSpace()].filter(Boolean).join(':');

/**
 * The models this space is currently working with, as the composer last set them.
 *
 * Read here as well as in the chat so that a step which names no model of its own can say which model it
 * will actually run on. "Default model" was true and useless: it reads as "the one in Settings", when in
 * fact a step with no model follows the run, and the run follows what was picked in the composer.
 */
export function chatTeam(): ModelRef[] {
  try {
    const saved = JSON.parse(localStorage.getItem(teamKey()) || 'null');
    return Array.isArray(saved) ? saved : [];
  } catch {
    return [];
  }
}

export function modelLabel(providers: Provider[], providerId?: string, model?: string): { text: string; color: string; logo?: string } {
  if (!providerId) {
    // No model of its own: it runs on the one the run was started with, which is the composer's pick.
    const inherited = chatTeam()[0];
    if (inherited?.providerId) {
      const l = modelLabel(providers, inherited.providerId, inherited.model);
      return { ...l, text: l.text };
    }
    return { text: 'Default model', color: '#8d9cab' };
  }
  const p = providers.find((x) => x.id === providerId);
  if (!p) return { text: model || 'Unknown', color: '#8d9cab' };
  const m = p.models.find((x) => x.id === model);
  const text = m?.name || model || p.models[0]?.name || p.name;
  return { text: m?.id === 'default' ? `${p.name} · default` : text, color: p.color, logo: p.logo };
}
