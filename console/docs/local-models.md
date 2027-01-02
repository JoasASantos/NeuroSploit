# Local and offline models

Five local runtimes are presets under **Settings → Providers**: Ollama, LM Studio, vLLM,
llama.cpp server and a LiteLLM proxy. Each one is a base URL and nothing else — point the console at
a loopback port and the models it serves appear in the picker like any other.

| Runtime | Default the preset uses |
| --- | --- |
| Ollama | `http://localhost:11434/v1` |
| LM Studio | `http://localhost:1234/v1` |
| vLLM | `http://localhost:8000/v1` |
| llama.cpp server | `http://localhost:8080/v1` |
| LiteLLM proxy | `http://localhost:4000/v1` |

No key is needed. If the runtime wants one, put it in; the console sends it as a bearer token.

## What to expect of a local model here

This is worth saying plainly, because it decides whether the engagement goes anywhere.

A run is a tool loop: read a scope, call a tool, read its output, decide the next call, report a
finding in a fixed shape. That asks for reliable function calling over many turns, not fluent prose.
A 7–8B model quantised to 4 bits on a CPU will usually hold the first few turns and then drift —
inventing a tool that does not exist, returning a finding with no evidence, or answering the prompt
instead of calling anything. It is a fallback, not a substitute.

What local models are genuinely good for here:

- **The planner**, on a simple brief, where the graph is short and a human reads it before it runs.
- **Reporting and rewriting**, where the evidence is already gathered and the job is wording.
- **Air-gapped labs**, where no API is reachable and a weaker agent is the only agent.

For exploitation and chaining, prefer a hosted model, or a local one of 30B upwards on a GPU. The
console does not hide which model ran a step: the step carries it, so a run done on a small local
model is legible as one later.

## An offline run, start to finish

1. Install a runtime. Ollama and LM Studio both install in one step and manage their own model
   store; llama.cpp gives the most control and the least comfort.
2. Pull a model while you still have a network — for example `ollama pull qwen2.5:7b-instruct`. On a
   machine that will never have one, copy the model store across: `~/.ollama/models` for Ollama, a
   `.gguf` file for llama.cpp.
3. Start it bound to loopback. Do not expose it on `0.0.0.0` on an engagement network: an open
   inference port on a tester's laptop is a finding of its own.
4. In **Settings → Providers**, pick the preset, save, and select the model in the composer.
5. Tools still need to exist. The [toolbox](toolbox.md) provisions from the network, so on an
   air-gapped machine install what the engagement needs first, or run with `--sandbox` against a
   pre-pulled image.

## Why the console does not ship a runtime of its own

It was proposed ([#173](https://github.com/JoasASantos/NeuroSploit/issues/173)) that NeuroSploit
bundle `llama-server` and a catalogue of GGUF files with checksums, so a fresh install could run with
no key and no network.

It is not bundled, for two reasons. The runtimes above already install in one step and keep their own
model stores, so bundling a second one means four platform binaries, optional CUDA and Vulkan
variants, and a model catalogue with pinned checksums to maintain — duplicating work those projects
do better. And the model sizes that would fit such a bundle are the ones least able to hold a tool
loop, so the feature would mostly ship a path that fails partway through a run. A weak agent that
gives up is better than one that invents a finding.

If your case is an air-gapped lab, the steps above are the supported path, and a concrete failure on
them is worth an issue.
