# Browser extension

The NeuroSploit Browser Control extension lets workflow agents navigate, read, click, type and take screenshots in your own Chrome, Edge, Brave or Firefox, and lets you start a NeuroSploit task from any page.

## Install into a folder (recommended)

Install into a folder keeps the extension up to date by itself.

1. Open **Settings → Browser Extension** and find **Install into a folder (updates itself)**.
2. Choose where NeuroSploit writes the extension, already paired with your account:
   - On the NeuroSploit machine, type a path (or keep the suggested one) and click **Install here**. The suggested folder is `~/Library/Application Support/NeuroSploit/browser-extension` on macOS, `%APPDATA%\NeuroSploit\browser-extension` on Windows and `~/.local/share/neurosploit/browser-extension` on Linux. This option needs an account with host access and a browser on the NeuroSploit machine.
   - From any Chrome or Edge, click **Choose a folder…** and pick a folder with the system folder picker.
3. Open `chrome://extensions` and turn on **Developer mode**.
4. Remove an older NeuroSploit Browser Control, if there is one.
5. Click **Load unpacked** and select the folder. The extension connects by itself.

NeuroSploit rewrites the folder on every new version. A folder chosen with the folder picker shows **Update it to v*x.y.z*** when it is behind; click it to rewrite the files.

## Other ways to install

- **Download Extension (.zip)**: extract it and load the folder with **Load unpacked**. The .zip is already paired and connects by itself, but it does not update itself. The same goes for a .zip dropped on `chrome://extensions`: Chrome keeps its own copy, which NeuroSploit cannot rewrite.
- **NeuroSploit's own extension folder**: the Installation steps on the settings page show the path of the `extension` folder inside NeuroSploit. Load it unpacked, then open the extension's popup, paste the pairing key and click **Connect**.
- **Firefox**: open `about:debugging#/runtime/this-firefox`, click **Load Temporary Add-on** and select `manifest.json` from the extracted folder. The downloaded copy connects by itself; otherwise paste your pairing key in the popup.

## Pairing key

The extension connects only with your pairing key, so a web page cannot pose as your browser. Find it in **Settings → Browser Extension → Pairing key**: **Show**, **Copy**, or **New key**. Making a new key disconnects the current extension until it gets the new key (a re-installed folder or .zip contains it; otherwise paste it in the popup).

The extension's popup has the **Server URL** (for example `ws://127.0.0.1:8787/ws/browser`), the **Pairing key**, and **Connect** / **Disconnect** buttons.

## Checking the connection

**Settings → Browser Extension** shows **Extension connected** or **Extension not connected**, with **Refresh**. Under Installation it also says which extension version this NeuroSploit ships and whether the connected one is up to date. `/btw` in the chat reports the connection too.

## Automatic updates

When the extension connects, NeuroSploit tells it which version it ships. If that version is newer:

- An extension loaded unpacked (Install into a folder, or NeuroSploit's own folder) reloads itself and picks up the new files. No reinstall.
- An extension installed another way shows that an update is available in its popup.

Versions before 0.3.0 cannot update themselves. Load the extension once from a folder with **Load unpacked**; it keeps itself up to date from then on.

## What agents can do

Agents with [browser_control](tools.md#browser_control) can open pages, read them, and act on them: list the buttons, links and fields of a page, click, type (also in rich editors such as mail and documents), choose options, press keys, scroll, wait for something to appear, take screenshots, run code in the page and read its console.

They find things by what they say on screen ("Sign in"), so they keep working when a site changes its code. Browser pages, the extension store and PDF viewers cannot be controlled.

They can also fill in a whole form at once, attach files the run made, read tables and lists as data, and work in forms embedded from other sites. See [browser_control](tools.md#browser_control).

Buttons that send, pay or delete follow your [action rules](permissions-and-security.md#actions-outside-neurosploit): by default NeuroSploit asks before pressing them, before typing in password or card fields, and before attaching a file.

The extension adds nothing to the sites you browse by yourself: its helper is loaded only in tabs a run works on.

### Per-run tab groups in the background

Each run works in its own background tabs, kept together in a tab group named "NeuroSploit · *workflow name*". Commands without a tab id use the run's current tab, never the tab you are using. Opening another tab adds it to the same group.

### Watching it work

While a run works in a page, the page shows a purple frame and the run's own mouse pointer, which moves to what it clicks or types in. Your mouse and your tab are not touched. Click the tab in the run's group to watch, or turn on **Show the tab while NeuroSploit works in it** in the extension's popup to have it brought to the front.

### Real mouse and keyboard

Agents click by name first. For things without a name (maps, canvas, sliders, custom widgets) they take a screenshot and use a real mouse by position: click, double-click, right-click, hover and drag. In Chrome, Edge and Brave this uses the browser's debugging interface, so the browser shows a bar saying that NeuroSploit Browser Control is debugging it. The bar goes away a few seconds after the last action; pressing **Cancel** on it only stops that action. In Firefox, or while DevTools is open on the tab, only clicks by name and simple drags work.

NeuroSploit asks before an agent clicks by position inside a frame that belongs to another site, such as an embedded payment form. Buttons and fields named inside a frame follow the same rules as the rest of the page. Agents do not solve CAPTCHAs: they ask you to.

### Using tabs you already have open

To work on a page you have open (for example a site you are signed in to), the agent finds it with `tabs_find` and adopts it with `use_tab`. The tab stays where it is, is not moved into the run's group, and the run may not close it. Navigating to a page that is already open uses that tab instead of opening another; if it is already on that page, it is not reloaded, so nothing you typed is lost.

While the extension is connected, every agent that reads the web can also use `browser_control`, and is pointed to it when a site refuses plain requests.

## The New task bar

You can start a NeuroSploit task about the page you are on:

1. Press **⌥⇧S** (Alt+Shift+S), or open the extension's popup and click **New task on this page**.
2. A compact bar opens, showing the current tab as a chip. Click the × on the chip if the task should not use this tab.
3. Type what NeuroSploit should do ("What should NeuroSploit do on this page?") and press Enter.

NeuroSploit plans and runs it as a chat about that tab. Progress appears in the bar, with **Open in NeuroSploit ↗** to open the chat. When a previous task exists, **Continue the last task's chat** (on by default) sends the new task to the same chat. The extension badge shows ✓ when the task is done and ! on an error.

### Record a task

Show NeuroSploit a task once and get a workflow that repeats it:

1. Open the bar on the page where the task starts and click **Record a task**.
2. Do the task in the page. The badge shows **REC** and the bar counts the steps.
3. Click **Done**. Say what the task is for and what changes each time (optional), and send.

NeuroSploit plans a workflow from the steps and does not run it, because you have just done the task. Open it to review it, run it or put it on a schedule.

Only the tab you chose, and tabs opened from it, are recorded: what you click, type and choose. Passwords and card numbers are never recorded; the workflow asks you for them. Other private text you type is recorded, so record with example data when that matters.

### Run a saved workflow

Choose it in **Run a saved workflow…**, type what it should work on (optional) and send. The page in the chip goes along as context.

The shortcut can be changed in the browser's extension shortcut settings.

While a task runs, the bar shows its progress. If a step needs you, the question appears there with **Approve**, **Reject** and a field for your answer (the badge shows **?**), and **Stop** ends the run.

## Troubleshooting

| Symptom | Meaning and fix |
|---|---|
| A bar says the extension "started debugging this browser" | Expected while an agent uses the real mouse, the keyboard or takes a screenshot. |
| Badge **KEY** (amber) | The pairing key is missing or wrong, or it was replaced with **New key**. Paste the current key from Settings in the popup and click **Connect**, or install the folder or .zip again. |
| Badge **REC** (red) | A task is being recorded. Open the bar and click **Done**. |
| Badge **OFF** (grey) | Not connected. The extension retries every few seconds. Check that NeuroSploit is running and that the **Server URL** in the popup points to it. |
| "Not connected to NeuroSploit" in the task bar | Same as OFF: connect first. |
| Settings says the connected version is older | Load the extension once from a folder (see above). |
| The extension is not connected through a tunnel | The extension socket is available only on the main port, from the NeuroSploit machine. Requests through a [tunnel](remote-and-notifications.md#remote-access) never count as local. |
