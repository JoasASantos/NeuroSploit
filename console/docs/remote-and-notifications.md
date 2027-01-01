# Remote access and notifications

Get told when scheduled runs finish, approve steps from your phone, and reach NeuroSploit from another network through a tunnel.

## Notification channels

Channels are set up in **Settings → Notifications**. Scheduled runs report to them, and [remote approvals](#remote-approvals) use them.

Click **Add channel** and choose **Where**:

| Channel | What to enter |
|---|---|
| **Slack (incoming webhook)** | The webhook URL. |
| **Discord (webhook)** | The webhook URL. |
| **Telegram (bot)** | The **Bot token** (from @BotFather) and the **Chat id** of your chat with the bot (send the bot a message, then ask @userinfobot). |
| **ntfy (topic URL)** | The topic URL, for example `https://ntfy.sh/your-private-topic`. |
| **Webhook (JSON POST)** | Any URL that accepts a JSON POST. |

An optional **Name** (for example "My phone") labels the channel. URLs and tokens are stored encrypted and never sent back to the browser.

Each channel has **Send test**, an on/off switch and **Remove**.

**Link address in notifications** sets the base address used for links in notifications and approval requests (it falls back to `NEUROSPLOIT_PUBLIC_URL`). Use an address reachable from where you read the notifications. While a [tunnel](#remote-access) is on, links use the tunnel's address.

When each schedule notifies (when the result changes, after every run, only on failure, never) is set per schedule. See [Notifications for scheduled runs](schedules.md#notifications-for-scheduled-runs).

The same page holds the per-browser **Sound and desktop alerts** switch. See [Sound and desktop alerts](runs.md#sound-and-desktop-alerts).

## Remote approvals

Turn on **Settings → Notifications → Remote approvals → Send approval requests to my channels**. When a run stops at an approval step, each enabled channel gets a message titled "*workflow* needs your approval" with the question.

### Telegram

The message carries a button for each choice of the step, then **Approve** and **Reject**. NeuroSploit long-polls the bot for button presses, so this works from anywhere with no public address and no tunnel. Once decided (on Telegram or in NeuroSploit), the message is updated to say it was approved or rejected.

### Slack, Discord, ntfy and webhooks

These channels get a link to a confirmation page. Opening the link decides nothing (so link previews cannot approve); the buttons on the page do. The page shows the workflow and the question, a button per choice, a box to type an answer, and **Approve** / **Reject**. After deciding, it says "Approved — the run continues." or "Rejected — the run takes the rejected branch." An approval that was already decided shows "This approval is no longer open."

For the link to open away from the NeuroSploit machine, the link address must be reachable from outside, for example through a tunnel. Without a link address, the message asks you to open NeuroSploit to decide.

If auto mode is on, approval steps never wait, so no request is sent for them. Actions that cannot be taken back (send, pay, delete) still wait and still send one. See [/mode](commands.md#mode).

## Remote access

**Settings → Remote Access** lets you open NeuroSploit (chats, runs, approvals) from your phone or another network through a tunnel. Sign-in is always required. Only accounts allowed to run programs on the host can manage tunnels.

| Tunnel | Who can reach it | Needs |
|---|---|---|
| **Tailscale** | Private: only devices signed in to your tailnet. Nothing is exposed to the internet. | The Tailscale app on the NeuroSploit machine and on the device you use. Uses `tailscale serve`, HTTPS on `*.ts.net`. |
| **Cloudflare Tunnel** | Public link. | `cloudflared`. Without a token, a quick random `*.trycloudflare.com` link. With a **Named tunnel token (optional)** and **Its hostname**, your own hostname. |
| **ngrok** | Public link. | `ngrok` and your **ngrok authtoken**. A **Reserved domain (optional)** keeps the same address. |

To start one:

1. On the NeuroSploit machine, open **Settings → Remote Access**. A tool that is not installed shows its install command (for example `brew install ngrok`).
2. Pick a tunnel and fill in its fields. Saved secrets show "Saved — leave empty to keep it".
3. Optionally turn on **Start it again whenever NeuroSploit starts**.
4. For a public link, tick the warning: "Anyone with the link can reach NeuroSploit's sign-in page. Use a strong password: a signed-in session can start runs — with full machine access, on this whole machine."
5. Click **Start tunnel**.

The status card shows the address with a copy button, the tunnel's log, and **Stop**.

### What stays local-only

Tunnels forward to a separate port: `PORT + 1` (8788 by default), or the next free one. Every request arriving on that port counts as remote, and so does any request that carries proxy headers or a public host name, even though tunnels connect from `127.0.0.1`. For safety these features work only for a browser on the NeuroSploit machine itself:

- starting a tunnel (from a remote session you can only stop it);
- the [Terminal tab](runs.md#terminal);
- **Open** / **Show in folder** for run files;
- **Install here** for the browser extension, and the browser extension's own connection;
- the local tool bridge used by Claude Code agents.

## Notification links without a tunnel

If NeuroSploit runs on a server with a public address, set **Link address in notifications** (or `NEUROSPLOIT_PUBLIC_URL`) to that address instead of using a tunnel. If you expose NeuroSploit on a network yourself, use HTTPS and keep [new accounts](getting-started.md#first-sign-in-and-accounts) closed.
