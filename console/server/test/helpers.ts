// Point the server at a throwaway data folder before any module that opens the database is imported.
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

export const DATA = fs.mkdtempSync(path.join(os.tmpdir(), 'neurosploit-test-'));
process.env.NEUROSPLOIT_DATA_DIR = DATA;
process.on('exit', () => fs.rmSync(DATA, { recursive: true, force: true }));

/*
 * A Postgres schema of this process's own, when the graph store is pointed at Postgres.
 *
 * The SQLite path gets a fresh file per run from the temp folder above. Postgres does not: it survives
 * between runs, so without this a test would read rows the last run left behind and pass or fail on
 * somebody else's data. Dropping it is the next run's job, not this one's: an exit handler cannot await,
 * so the store sweeps stale ones when it opens — which also cleans up after a run that crashed.
 */
if (process.env.NEUROSPLOIT_PG_URL || process.env.DATABASE_URL) {
  process.env.NEUROSPLOIT_PG_SCHEMA = `ns_test_${process.pid}_${Date.now().toString(36)}`;
}
