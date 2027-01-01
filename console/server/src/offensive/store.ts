/**
 * Where the two graphs live.
 *
 * The rest of the console is one SQLite file, which is right for it: an instance is one operator's machine,
 * a backup is a file copy, and nothing is shared. The graphs are not like that. Memory accumulates across
 * every run this instance ever does and is worth keeping when the machine is replaced; an attack path is
 * read by whoever writes the report, which on a real engagement is rarely the person who ran the scan. Both
 * want a database a team can point at, with the indexes and the concurrency that implies. So they go to
 * Postgres, which is what `NEUROSPLOIT_PG_URL` configures.
 *
 * Without it they fall back to the console's own SQLite file. That is not a second implementation: the SQL
 * is written once, in Postgres dialect, and the SQLite driver rewrites the placeholders and the few type
 * names that differ. An operator with no server gets the same behaviour on their laptop, and the tests run
 * against both. What the fallback does not give is the thing Postgres was chosen for — two people reading
 * the same graph at once — and it says so rather than pretending otherwise.
 *
 * One consequence is worth naming out loud: with Postgres configured, these tables sit in a different
 * database from `users`, `runs` and `engagements`, so `user_id`, `run_id` and `engagement_id` here are
 * opaque identifiers with no foreign key behind them. That is a real loss of integrity and a deliberate
 * one — the same trade the audit chain makes for its own reasons. What it buys is that neither database can
 * break the other, and that a memory graph survives a console rebuilt from scratch.
 */
import { db } from '../db.ts';

export type Kind = 'postgres' | 'sqlite';

const URL_ENV = process.env.NEUROSPLOIT_PG_URL || process.env.DATABASE_URL || '';

/** Which store this instance is using. Decided once, from the environment, and never switched at runtime. */
export const kind: Kind = URL_ENV ? 'postgres' : 'sqlite';
export const postgres = kind === 'postgres';

export interface Row {
  [column: string]: any;
}

// ---------------------------------------------------------------- dialect

/**
 * The same schema in both dialects.
 *
 * Only the type names differ, and only where the two genuinely disagree. Times are epoch milliseconds in a
 * 64-bit integer on both, rather than a timestamp type: the rest of the console already stores them that
 * way, and a graph whose timestamps mean something different from the run that produced them is worse than
 * one with no time zone support at all.
 */
export function dialect(ddl: string): string {
  if (postgres) return ddl;
  return ddl
    .replace(/\bJSONB\b/g, 'TEXT')
    .replace(/\bBOOLEAN\b/g, 'INTEGER')
    .replace(/\bBIGINT\b/g, 'INTEGER');
}

/** `$1 $2 $1` → `? ? ?`, with the arguments repeated to match. SQLite has no numbered placeholders. */
function forSqlite(sql: string, params: unknown[]): { sql: string; args: unknown[] } {
  const args: unknown[] = [];
  const text = sql.replace(/\$(\d+)/g, (_, n) => {
    args.push(params[Number(n) - 1]);
    return '?';
  });
  return {
    sql: text,
    // node:sqlite takes null, numbers, bigints, strings and bytes. Booleans and undefined are ours to map.
    args: args.map((v) => (typeof v === 'boolean' ? (v ? 1 : 0) : v === undefined ? null : v)),
  };
}

// ---------------------------------------------------------------- postgres

let pool: any = null;
let opening: Promise<void> | null = null;

async function openPostgres() {
  const pg = await import('pg');
  /*
   * A 64-bit integer comes back from Postgres as a string, because most of them do not fit a double. Ours
   * are epoch milliseconds and counts, which do, and code that compares `firstSeen` to a number must not
   * silently compare it to "1767225600000" instead.
   */
  pg.types.setTypeParser(20, (v: string) => Number(v));
  /*
   * A schema to live in, when one is named. Postgres, unlike the SQLite file, survives between runs, so a
   * test process that shared `public` with the last one would read rows nobody in this run wrote. Each
   * process that sets NEUROSPLOIT_PG_SCHEMA gets its own namespace, created here and dropped by whoever
   * set it; an ordinary install names none and uses `public`.
   */
  const schemaName = (process.env.NEUROSPLOIT_PG_SCHEMA || '').trim();
  if (schemaName && !/^[a-z_][a-z0-9_]{0,62}$/i.test(schemaName)) throw new Error(`NEUROSPLOIT_PG_SCHEMA is not a schema name: ${schemaName}`);

  pool = new pg.Pool({
    connectionString: URL_ENV,
    max: Number(process.env.NEUROSPLOIT_PG_POOL || 10),
    // A query that hangs must not hold a run open for ever.
    statement_timeout: 30_000,
    idleTimeoutMillis: 30_000,
  });
  if (schemaName) {
    // Every connection in the pool, not only the first: a pooled connection starts with the server's own
    // search_path, and one that missed this would quietly read and write `public`.
    pool.on('connect', (c: any) => c.query(`SET search_path TO "${schemaName}"`));
    const c = await pool.connect();
    try {
      await c.query(`CREATE SCHEMA IF NOT EXISTS "${schemaName}"`);
      await c.query(`SET search_path TO "${schemaName}"`);
      // Sweep what earlier runs left behind. A test process cannot drop its own schema on the way out —
      // exit handlers cannot await — so the next one that starts does it, which also cleans up after a
      // run that crashed. Only schemas of this shape, and only ones older than an hour, so a run that
      // is happening right now beside this one is never pulled out from under it.
      if (/^ns_test_/.test(schemaName)) {
        const stale = await c.query(`SELECT nspname FROM pg_namespace WHERE nspname LIKE 'ns\\_test\\_%' AND nspname <> $1`, [schemaName]);
        const hourAgo = Date.now() - 3_600_000;
        for (const row of stale.rows as { nspname: string }[]) {
          const at = Number.parseInt(row.nspname.split('_').pop() || '', 36);
          if (Number.isFinite(at) && at > hourAgo) continue;
          await c.query(`DROP SCHEMA IF EXISTS "${row.nspname}" CASCADE`).catch(() => {});
        }
      }
    } finally {
      c.release();
    }
    return;
  }
  // Fail loudly here rather than on the first query inside a run.
  const c = await pool.connect();
  c.release();
}

// ---------------------------------------------------------------- schema

const migrations: string[] = [];

/** Register DDL to be applied once the store is opened. Called at import time by each graph module. */
export function schema(ddl: string) {
  migrations.push(ddl);
}

/**
 * A column added to a table that already exists.
 *
 * CREATE TABLE IF NOT EXISTS does nothing for a store that is already there, so a field added after
 * the first release arrives this way. It is tried and the failure ignored: SQLite has no ADD COLUMN
 * IF NOT EXISTS, and reading the schema back to find out costs more than letting the attempt say so.
 *
 * Give the definition as SQL — `reproduction TEXT NOT NULL DEFAULT ''` — the same text the CREATE
 * carries, so the two cannot describe different things.
 */
export function column(table: string, definition: string) {
  added.push([table, definition]);
}

const added: [string, string][] = [];

let applied: Promise<void> | null = null;

/**
 * Open the store and put the schema in place.
 *
 * Every read and write goes through this first, so nothing has to remember to call it, and the cost after
 * the first time is one already-resolved promise.
 */
export function ready(): Promise<void> {
  applied ??= (async () => {
    if (postgres) {
      opening ??= openPostgres();
      await opening;
      for (const ddl of migrations) await pool.query(dialect(ddl));
      for (const [t, def] of added) await pool.query(`ALTER TABLE ${t} ADD COLUMN IF NOT EXISTS ${dialect(def)}`);
    } else {
      for (const ddl of migrations) db.exec(dialect(ddl));
      for (const [t, def] of added) {
        try {
          db.exec(`ALTER TABLE ${t} ADD COLUMN ${dialect(def)}`);
        } catch {
          // Already there.
        }
      }
    }
  })();
  return applied;
}

/** Only for tests: forget the open store so the next call builds it again. */
export async function reset() {
  applied = null;
  opening = null;
  if (pool) await pool.end().catch(() => {});
  pool = null;
}

// ---------------------------------------------------------------- queries

export async function all<T = Row>(sql: string, ...params: unknown[]): Promise<T[]> {
  await ready();
  if (postgres) return (await pool.query(sql, params)).rows as T[];
  const q = forSqlite(sql, params);
  return db.prepare(q.sql).all(...(q.args as any[])) as T[];
}

export async function one<T = Row>(sql: string, ...params: unknown[]): Promise<T | null> {
  const rows = await all<T>(sql, ...params);
  return rows[0] ?? null;
}

export async function run(sql: string, ...params: unknown[]): Promise<void> {
  await ready();
  if (postgres) {
    await pool.query(sql, params);
    return;
  }
  const q = forSqlite(sql, params);
  db.prepare(q.sql).run(...(q.args as any[]));
}

// ---------------------------------------------------------------- values

/**
 * A JSON column, whichever store it came from.
 *
 * Postgres hands back a parsed object from `jsonb`; SQLite hands back the text it was given. Callers should
 * not have to know which, and a graph that reads `props.waf` must not get a string on one and an object on
 * the other.
 */
export function props<T extends object = Record<string, unknown>>(v: unknown, fallback: T): T {
  if (v === null || v === undefined) return fallback;
  if (typeof v === 'object') return v as T;
  try {
    const parsed = JSON.parse(String(v));
    return parsed && typeof parsed === 'object' ? (parsed as T) : fallback;
  } catch {
    return fallback;
  }
}

/** A boolean column: `true`/`false` from Postgres, 1/0 from SQLite. */
export const bool = (v: unknown): boolean => v === true || v === 1 || v === '1' || v === 't';

/** A JSON value on its way into the database. Both stores take it as text. */
export const json = (v: unknown): string => JSON.stringify(v ?? {});
