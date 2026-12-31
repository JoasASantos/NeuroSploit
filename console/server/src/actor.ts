/**
 * Who is behind a request. In an organization, everything belongs to the organization (it is the owner stored in
 * user_id), so the person who asked is carried here: to name them in chats and runs, and to check their role deep in the code.
 */
import { AsyncLocalStorage } from 'node:async_hooks';

export const ROLES = ['viewer', 'member', 'admin', 'owner'] as const;
export type Role = (typeof ROLES)[number];
export const atLeast = (role: Role, needed: Role) => ROLES.indexOf(role) >= ROLES.indexOf(needed);

export interface Actor {
  id: string;
  name: string;
  /** Their role in the organization they are working in; null in their personal space. */
  role: Role | null;
}

const store = new AsyncLocalStorage<Actor | undefined>();
export const actingAs = <T>(a: Actor | undefined, fn: () => T): T => store.run(a, fn);

/** The person to show next to a message or a run: only in an organization (in a personal space it is always you). */
export const author = (): { id: string; name: string } | undefined => {
  const a = store.getStore();
  return a?.role ? { id: a.id, name: a.name } : undefined;
};
/** Whether the current request may do what `needed` may. Always true in a personal space and for work with no request behind it. */
export const roleAllows = (needed: Role) => {
  const role = store.getStore()?.role;
  return !role || atLeast(role, needed);
};
