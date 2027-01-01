# Use it from Claude Code and Codex

NeuroSploit is also an MCP server: Claude Code, Codex and other MCP clients can create workflows, run them and read the results with proof. This page is about NeuroSploit serving others. To give outside tools to NeuroSploit's own agents, see [MCP servers](mcp.md).

## Connect

Create a key in **Settings → API Keys**. Pick **Create and run** to let the agent make workflows, or **Read and run** to let it use only the ones you made. After you create it, the window shows the command for Claude Code and for Codex, ready to copy.

The address is `/api/mcp` on your NeuroSploit address (streamable HTTP), with the key as a bearer token.

**Claude Code**

```bash
claude mcp add --transport http workflows http://127.0.0.1:8787/api/mcp \
  --header "Authorization: Bearer $KEY"
```

**Codex**

```bash
export WORKFLOWS_KEY='ak_…'
codex mcp add workflows --url http://127.0.0.1:8787/api/mcp --bearer-token-env-var WORKFLOWS_KEY
```

Codex reads the key from that variable each time it starts, so set it in your shell profile. Designing a workflow can take over a minute: if Codex gives up too early, add `tool_timeout_sec = 300` under `[mcp_servers.workflows]` in `~/.codex/config.toml`.

Then ask in your own words, for example: "Use workflows to compare these three proposals and tell me what was verified."

## Tools

| Tool | Permission | What it does |
|---|---|---|
| `list_workflows` | read | Workflows that already exist. |
| `create_workflow` | write | Creates one from a request or from a [workflow file](workflow-format.md). |
| `run_workflow` | run | Starts one and waits up to 50 seconds. |
| `get_run` | read | Status, steps, output and [deliverables with their proof](api.md#run-it-and-read-the-result). |
| `list_runs` | read | Past and current runs. |
| `list_run_files`, `read_run_file` | read | What a run produced. Text files only; download others with the [API](api.md). |
| `stop_run`, `resume_run` | run | Stop a run, or continue one keeping its finished steps. |

An agent only sees the tools its key allows. The same rules as in the [API](api.md#api-keys) apply: workflows it creates never get the whole machine, and it cannot approve anything for you. When a run needs your approval, the agent is told to ask you to answer it in NeuroSploit.

Runs use your models and limits. Answers longer than 40,000 characters are cut; the API gives them whole.

## Agents that NeuroSploit runs

NeuroSploit can itself run Claude Code, Codex and others as agents in a workflow. So that a workflow does not start workflows without end, those agents do not get this server: Claude Code is started without your own MCP servers, and API keys are taken out of the environment the others receive. If you write a key directly in the settings file of another program, such as Gemini CLI or OpenCode, that program can still use it when NeuroSploit runs it. Keep the key in an environment variable instead.
