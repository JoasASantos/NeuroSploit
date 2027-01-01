import type { ToolImage } from '../types.ts';

/** A tool result that carries a picture for the model. A symbol, so it never ends up in text, logs or saved state. */
export const IMAGE = Symbol('image');

export const imageOf = (v: unknown): ToolImage | undefined => (v && typeof v === 'object' ? (v as any)[IMAGE] : undefined);

/** Only the newest pictures are sent again: older ones show pages that have changed, and each costs tokens. */
export function recentImages<T extends { images?: ToolImage[] }>(messages: T[], keep = 2): T[] {
  let left = keep;
  return [...messages].reverse().map((m) => {
    if (!m.images?.length) return m;
    if (left > 0) return left--, m;
    const { images: _old, ...rest } = m;
    return rest as T;
  }).reverse();
}
