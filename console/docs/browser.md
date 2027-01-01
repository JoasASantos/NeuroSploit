# The browser

NeuroSploit drives a browser of its own: a headless Chrome, Chromium, Edge or Brave that is already installed on the machine the server runs on, started with an empty profile and killed when the run ends.

It is not your browser, and that is the point. A browser carrying your sign-ins, your cookies and your history, pointed at a target, sends whatever that profile happens to hold to that target. This one knows nothing, so it has nothing to leak — and what it does pick up, a session it was given or a cookie a target set, belongs to the engagement and dies with the run.

## How it is used

Agents reach it through the `browser_control` tool. Open a page with `navigate` and read it with `get_page_text`; list what can be used with `elements`, then `click`, `type`, `form_input`, `fill_form`, `press` or `scroll` by the ref, by the text a control shows, or by a selector. `screenshot` shows the page as a picture, and `click` with `x` and `y` uses the real mouse for anything without a name to click.

Clicks and keys are dispatched as real input events through the debugger rather than synthesised inside the page: closer to a person, and harder for a target to tell apart from one.

A page that asks a question — `confirm`, `alert`, `prompt` — is answered **no**, and the question is handed back to the agent. Saying yes takes a second call that quotes the question exactly. A model that clicks through a confirmation it never read is how a run deletes something.

## One browser per run

Each run gets its own, so two runs never share a cookie jar: a session taken on one engagement must not be sitting in the browser another engagement points at its own target. A chat with no run gets one of its own, by account, for the same reason.

A browser nobody has used for ten minutes is closed.

## It is inside the boundary

Reaching a target with the browser is an intrusive action, gated by the engagement's scope like any other. Opening a page on a host the engagement does not cover is refused, not asked about.

## Through a proxy

Set `NEUROSPLOIT_BROWSER_PROXY` where the server runs and everything the browser does goes through it — Burp, ZAP, mitmproxy, whatever you already have in the chain:

```
NEUROSPLOIT_BROWSER_PROXY=http://127.0.0.1:8080
```

## If no browser is found

`NEUROSPLOIT_CHROME` names the binary to use; `NEUROSPLOIT_CHROME=off` turns the browser off entirely. Without one of those, NeuroSploit looks for Chrome, Chromium, Edge and Brave in the usual places, and for a Playwright-managed Chromium if you have one.
