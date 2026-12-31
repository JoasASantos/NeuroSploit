// Point the server at a throwaway data folder before any module that opens the database is imported.
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

export const DATA = fs.mkdtempSync(path.join(os.tmpdir(), 'neurosploit-test-'));
process.env.NEUROSPLOIT_DATA_DIR = DATA;
process.on('exit', () => fs.rmSync(DATA, { recursive: true, force: true }));
