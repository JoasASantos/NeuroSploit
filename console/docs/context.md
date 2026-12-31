# Context and tokens

Every time an agent uses a tool, the whole conversation goes to the model again. On a large project that is where most tokens go. NeuroSploit keeps what each agent carries within a budget, and keeps everything it leaves out within reach.

## What an agent receives

- **A map of the project**, not its files: the folders, the files that matter most, what each one is for and what it defines. This repository, about 745,000 tokens, fits in a map of under 3,000.
- **Tools to go deeper**: `outline_file` lists what a long file defines with line numbers, `read_file` reads only the lines asked for, `search_files` finds text.
- **Results of earlier steps**, whole while they fit in a third of the budget. Past that, only the longest are shortened.

## The context budget

120,000 tokens per request by default. When a conversation passes it, the oldest tool results are shortened, in one go, down to 60% of the budget. The task, the agent's own words and the latest results are never touched.

Nothing is lost. Each shortened text says how much is missing and carries an id, and the agent reads it again in full with the `recall` tool. The run itself always keeps the full results.

Change it for everything in **Settings → Run Limits → Context per agent**, or for one step under **Advanced → Context budget**. It never goes over 70% of what the model can read, when the provider says how much that is.

## Prompt cache

Claude models, from Anthropic or from Amazon Bedrock, read what was already sent from a cache at a tenth of the price or thereabouts. NeuroSploit turns it on for every agent that has tools. Writing to the cache costs 25% more than normal input, and the estimated cost counts that. OpenAI, Gemini and the CLI agents manage their own caches.

## What you can see

The **Tokens** tab of a run shows the input, the part read from the cache, and **Not sent (shortened)**: an estimate of the tokens left out of all requests together.

## What to expect

- In our test, an agent that reads twelve long files with a small budget sent 34% less text in all, and its largest request was half the size. Short runs never reach the budget and do not change.
- Claude Code and Codex run their own conversation and shorten it themselves. For them, only the map and the results of earlier steps apply. In a small comparison (three questions about this repository), the map gave the right answers but no clear saving over a plain file list.
