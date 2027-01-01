# The toolbox

What the engine can run, and what this machine actually has. The **Toolbox** page lists all 240
catalogue tools by category and checks which are installed.

The built-in tools — `http_request`, `dns_lookup`, `tls_inspect`, `security_headers`, `browser_control`
— are a floor, not a ceiling. Real work needs real tools, and an agent that can only reach the built-ins
will tell you a target is unreachable when what it means is that it had nothing to reach it with.

## Running a tool

`run_tool` is the terminal. An agent writes the command as you would type it:

```
nmap -sV -p- --open 10.0.5.7
ffuf -u https://api.staging.example.com/FUZZ -w /usr/share/wordlists/common.txt
```

What makes this safe to hand an agent is not a judgement about the command — that cannot be read from
its text — but **where it goes**. Every host the command line names is checked against the engagement
before anything runs, and a host outside it refuses the whole command rather than running the
authorized half of it. The call is classed intrusive, so the gate asks and the ledger records it like
any other reach.

It needs host execution to be on: **Settings → Local Toolbox**, which is on by default for the instance
owner, or `NEUROSPLOIT_HOST_EXEC` on the server.

## Checking what is here

"Check these" asks the engine. One process answers for the whole list, and the answers are remembered
between page loads.

A card shows one of three states, and the third is the one that used to be missing:

- **here**, with its version;
- **not on this machine**, with how to install it;
- **the check could not be made** — a different thing entirely. Asking about a sandboxed tool with no
  container runtime fails the *check*, not the tool. "Docker is not installed" is not "ffuf is not
  installed", and the page no longer says the second when it means the first.

## Windows

On a stock Windows machine the catalogue used to report 0 of 240 installed: detection spawned `which`,
which Windows does not have, and a failed spawn was read as "missing". PATH and PATHEXT are read
directly now, which is correct everywhere and costs no process.

Install recipes are a separate matter. They are POSIX shell (`apt-get`, `pipx`, `go install`), so they
need a real shell — Git for Windows, MSYS2 or busybox all provide one. When there is none, the refusal
says so rather than returning an error that reads like a missing tool.

## The engine

The Toolbox needs the NeuroSploit engine. It is found on PATH, at `NEUROSPLOIT_BIN`, or in the
repository's own build. The page names the one it used, so there is never a question about which binary
answered.
