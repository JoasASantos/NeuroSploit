# MCP servers

This page is about tools NeuroSploit's agents use. To let Claude Code or Codex use NeuroSploit, see [Use it from Claude Code and Codex](mcp-server.md).

Model Context Protocol (MCP) servers give agents extra tools, such as generating avatar videos, reading Notion pages or controlling a headless browser.

## How it works

Add a server on the **MCP servers** page. NeuroSploit connects to it, lists its tools and caches the list. You then give agents the tools you want, one by one or the whole server.

- API models call MCP tools through native tool calling.
- Subscription CLIs call them through NeuroSploit's tool protocol.
- Claude Code runs them with its own MCP client (`--strict-mcp-config` with a generated config file, tools pre-allowed).

MCP output is labelled as untrusted data for the agent.

## Ready-made servers

**Ready-made servers** are services NeuroSploit already knows how to connect: pick one, then sign in or paste its key. Each shows its logo.

| Server | What it offers | How it connects |
|---|---|---|
| HeyGen | AI avatar videos, voices, translation and lip-sync | Streamable HTTP, sign in with OAuth |
| ElevenLabs | Text-to-speech, voice cloning, sound effects, transcription | Local program (`uvx elevenlabs-mcp`), needs an API key |
| GitHub | Repositories, issues, pull requests and Actions (GitHub's hosted server) | Streamable HTTP, personal access token |
| Notion | Search, read and write pages and databases | Streamable HTTP, sign in with OAuth |
| Linear | Issues, projects and cycles | Streamable HTTP, sign in with OAuth |
| Sentry | Errors, issues and releases | Streamable HTTP, sign in with OAuth |
| Atlassian | Jira issues and Confluence pages | Streamable HTTP, sign in with OAuth |
| Zapier | Gmail, Google Sheets, Calendar, Slack, Outlook and thousands of other apps, through the actions you enable in Zapier | Streamable HTTP, sign in with OAuth |
| Airtable, ClickUp, monday.com | Tables, tasks and boards | Streamable HTTP, sign in with OAuth |
| Intercom | Customer conversations and contacts | Streamable HTTP, sign in with OAuth |
| Stripe, PayPal | Payments, invoices, subscriptions | Streamable HTTP, sign in with OAuth |
| Vercel, Cloudflare | Deployments, Workers, DNS, logs | Streamable HTTP, sign in with OAuth |
| Supabase, Neon | Postgres databases and projects | Streamable HTTP, sign in with OAuth |
| PostHog | Product analytics, feature flags, errors | Streamable HTTP, sign in with OAuth |
| Canva | Create, find and export designs | Streamable HTTP, sign in with OAuth |
| Context7 | Up-to-date library documentation and code examples | Streamable HTTP, no auth |
| Playwright browser | A headless browser: navigate, click, fill forms, take screenshots | Local program |
| Filesystem | Read and write files in folders you choose | Local program |
| Fetch | Web pages as Markdown | Local program (`uvx`) |
| Memory | A persistent knowledge graph agents can read and add to | Local program |

The form of each preset asks only for what it needs (a key, a token or a folder) and links to its documentation.

## Adding your own server

**Add your own server** covers any other MCP server: paste its URL, or the command that starts it on this machine. Choices: **Custom (Streamable HTTP)**, **Custom (HTTP + SSE, legacy)** and **Custom (stdio command)**.

| Field | Meaning |
|---|---|
| **Name** | How the server appears in tool pickers. |
| **Logo** | Optional. **Upload image**, or paste an `https://` image URL. Without one, a letter in the server's color is shown. |
| **Transport** | **Streamable HTTP**, **HTTP + SSE (legacy)** or **stdio (local)**. |
| **Tool call timeout (seconds)** | Default 300, from 10 to 21,600. The timer restarts whenever the server reports progress. |

### Remote servers (HTTP)

| Field | Meaning |
|---|---|
| **Server URL** | For example `https://example.com/mcp` (or `/sse` for the legacy transport). |
| **Authentication** | **None**, **Bearer token** (sent as `Authorization: Bearer …`) or **OAuth (sign in)**. |
| **Extra headers** | `Name: value` per line. |

With OAuth, save the server, then click **Sign in**: NeuroSploit registers itself with the server (discovery, dynamic client registration, PKCE), you approve access in your browser, and the tokens are stored encrypted and refreshed automatically.

### Local servers (stdio)

| Field | Meaning |
|---|---|
| **Command** | `npx`, `uvx`, `docker` or the path to a binary. |
| **Working folder** | Default `~`. |
| **Arguments** | One per line. |
| **Environment** | `KEY=value` per line. |

A stdio server runs on the NeuroSploit host with your user's permissions whenever an agent uses one of its tools. Only add servers you trust. The stdio transport is offered only to accounts allowed to run programs on the host. See [Host access](permissions-and-security.md#host-access).

## Make a server from an API (beta)

**Make a server** turns an HTTP API into an MCP server with one tool per operation. Give it one of these:

| Source | How it is read |
|---|---|
| OpenAPI 3 or Swagger 2, JSON or YAML | Directly, without a model |
| Documentation, as an address or text | By your planner model |
| The code of a project | By your planner model, from the files that define routes |

What a model read is compared with the source: each operation has to quote the line it comes from. Operations whose line or path is not found are marked **Not found in the text** and not selected. Check the list yourself too, because a quoted line can still be misunderstood.

1. Choose the tools. Agents choose better from a short list, and one server holds at most 200.
2. NeuroSploit writes the server and tests it: it starts the finished file and calls every tool against a stand-in for the API, checking the address, parameters, data and sign-in of each request. A server that fails cannot be added.
3. **Try it** makes one call that only reads to the real API, with your sign-in.
4. **Add to NeuroSploit**, or **Download** the server to use it in Claude Code, Codex or another MCP client.

The tests show that requests match the description. They cannot show that the description matches the real API: that is what **Try it** is for.

The server is one file, `server.mjs`, that needs Node.js 18 or later and nothing else. Sign-ins are read from environment variables, hidden from answers, and never sent to another address. OAuth access tokens work but are not renewed. Operations that upload files are left out. Calls that delete, pay or send ask for your OK like those of any MCP server (see [Permissions and security](permissions-and-security.md)).

Adding and trying a server runs it on the NeuroSploit host, so both need an account allowed to run programs there. Others can download it.

## Managing a server

Each server card has:

- **Connect** (or **Reload** once it has tools) to fetch the tool list again.
- **Sign in** for OAuth servers that are not connected yet.
- **Edit** and **Remove**.
- The list of tools, with a **Filter tools** box and **All on** / **All off**. Turned-off tools are hidden from every agent; fewer tools also means smaller prompts.

## Giving MCP tools to agents

In an agent's **Tools** picker, MCP servers appear next to the built-in tools. Pick single tools, or the whole server (`mcp__<server>__*`), which also covers tools the server adds later. The planner can do the same when it designs a workflow.

Video, audio and images returned by MCP tools are recorded as run artifacts and shown under **Media** in the Code tab. For the same step, an identical MCP action that already succeeded can be reused on [Resume](workflows.md#resume) instead of running again.
