# Backups

One command saves everything NeuroSploit keeps in a single file, and another puts it back.

## Make a backup

NeuroSploit can stay running:

```bash
npm run backup -w server
```

The file goes to `data/backups/neurosploit-<date>.tgz`. To choose the place, add it: `npm run backup -w server -- ~/Backups/neurosploit.tgz`.

With Docker:

```bash
docker compose exec neurosploit node server/src/admin.ts backup /data/backups/neurosploit.tgz
docker compose cp neurosploit:/data/backups/neurosploit.tgz .
```

**What is in it:** the database (accounts, workflows, chats, runs, projects), the encryption key, uploads, run files, project repositories and imported skills. **What is not:** sign-ins of the subscription CLIs, media made in your own folders, logs, and earlier backups.

The file holds the encryption key, so whoever has it can read your saved API keys. Keep it private, and on another disk. If you set `NEUROSPLOIT_SECRET`, the key is not in the file: keep that value too.

NeuroSploit does not make backups by itself. To have one every night, run the command from cron or your system's scheduler, and delete old files.

## Restore

1. Stop NeuroSploit. Restoring is refused while it runs.
2. Run `npm run restore -w server -- ~/Backups/neurosploit.tgz`.
3. Start NeuroSploit.

With Docker, with the file in the current folder:

```bash
docker compose stop
docker compose run --rm -v "$PWD/neurosploit.tgz:/backup.tgz:ro" neurosploit node server/src/admin.ts restore /backup.tgz
docker compose up -d
```

The file is unpacked and checked before anything is replaced. The data that was there is moved to `data/backups/before-restore-<date>`; delete it when you are sure.

Runs that were going when the backup was made are marked failed instead of resuming, so nothing is sent or paid twice. Schedules stay on: a time missed since the backup runs once when NeuroSploit starts. Pause them first if you restore a copy next to the original.

## Before an update

**Update Now** copies the database first. See [Updates](updates.md#update-now).
