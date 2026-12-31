# Updates

NeuroSploit checks GitHub for new releases, tells you when one is available, and can update itself in place.

## Versions and releases

The current version is the `version` field of the root `package.json` (for example `0.2.6`). Releases are published on GitHub (`JoasASantos/NeuroSploit`) with tags such as `v0.2.6` and release notes. `/btw` in the chat also reports the running version.

## The update notice

The web app asks the server for the latest release when it opens (if the last check was more than 6 hours ago) and then every 6 hours. The server caches GitHub's answer for an hour, and drops the cache as soon as the local copy changes.

An update counts as available when:

- the latest release has a higher version number than yours, or
- it has the same version number but commits your copy lacks. NeuroSploit compares your local commit with the release tag through GitHub, so a release whose tag was moved to a newer commit is still caught.

When one is available, a window shows the current and latest versions, **What's new** (a few readable lines from the release notes) and the release date, with three buttons:

| Button | Effect |
|---|---|
| **Update Now** | Installs the update. See below. |
| **Later** | Hides the notice for 3 days. Clicking outside the window does the same. |
| **Skip** | Hides the notice for this release. A newer release, or new commits under the same tag, shows it again. |

To check by hand, open **Settings → Updates** and click **Check for Updates**.

## Update Now

**Update Now** starts the update in a separate, detached process, so it is not cut short when the server restarts. The window follows its progress step by step:

1. **Checking for local changes.** Runs `git status`. If any tracked file of NeuroSploit has local changes, the update stops and lists them: "There are local changes in NeuroSploit's files, so the update was not applied (to keep your work)… Commit or stash them, then try again." Your changes are never overwritten.
2. **Downloading the new version.** Fetches the release's tag, not newer work on `main`. If you already have it, it reports "Already on the latest version."
3. **Saving a copy of the database** in `data/backups/before-update-….db`. The last three are kept. Then the release is applied.
4. **Installing dependencies.** Runs `npm install`.
5. **Building the web app.** Runs `npm run build`.
6. **Restarting NeuroSploit.**
   - In production (`npm start`), the updater stops the old server, waits for it to free the port, and starts the new one in the background and waits up to a minute for it to answer. Its output goes to `data/server.log`.
   - In development (`npm run dev`), the watcher reloads the server by itself.
7. The page reloads when the new server answers.

Progress is written to `data/update-status.json`, which survives the restart. If the update fails, the window shows the error.

**If something goes wrong.** When the new version does not install, build or start, NeuroSploit puts the previous version back and starts it again. In development mode the restart is not checked. Your data is not rolled back: the copy of the database is there if you need it.

Requirements:

- Your account must be allowed to run programs on the host ("Only an account that may run programs on this machine can update NeuroSploit."). See [Host access](permissions-and-security.md#host-access).
- NeuroSploit must be a git checkout. Otherwise: "This copy of NeuroSploit is not a git checkout, so it cannot update itself. Download the new release, or run setup.sh / setup.bat again."
- Only one update runs at a time.

Runs that were going when the server restarted resume automatically. See [Persistence and checkpoints](runs.md#persistence-and-checkpoints).

## Updating by hand

From the NeuroSploit folder:

```bash
git pull --ff-only origin main
npm install
npm run build
npm start
```

Or run the setup script again (`./setup.sh` or `setup.bat`): when it finds an existing copy, it offers to update it with `git pull`, then reinstalls the dependencies and rebuilds.

With Docker:

```bash
git pull
docker compose up -d --build
```

Your data lives in the `neurosploit-data` volume and is kept.

## Browser extension updates

An extension loaded unpacked from a folder updates itself when NeuroSploit ships a newer version. See [Automatic updates](browser-extension.md#automatic-updates).
