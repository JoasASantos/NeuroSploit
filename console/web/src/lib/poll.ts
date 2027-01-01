/**
 * Keep the old object when the new one says the same thing.
 *
 * A tab that polls every four seconds hands React a brand-new object each time, even on a run that
 * finished an hour ago and cannot change. Every consumer downstream sees a new reference and redoes
 * its work: the attack graph rebuilt its nodes and edges, React Flow re-measured and re-fitted, and
 * the picture blinked out and back four times a minute. Nothing was wrong with the data; the
 * identity of the object was the whole problem.
 *
 * So the fetched value is compared with what is already held, and the old one is kept when they
 * match. JSON.stringify is the comparison: these payloads are plain server JSON, in stable key
 * order because they come from the same code each time, and a few hundred findings is microseconds
 * against a network round trip. A structural compare would be more correct and buys nothing here.
 */
export function keepIfSame<T>(previous: T | null, next: T): T {
  if (previous === null) return next;
  try {
    return JSON.stringify(previous) === JSON.stringify(next) ? previous : next;
  } catch {
    // Something in it will not serialise. Take the new one; a redraw is better than a stale view.
    return next;
  }
}
