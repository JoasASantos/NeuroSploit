# Traces and observability

## The Trace tab

Open a run and choose **Trace**. It shows when each step, model call and tool call ran and how long it took. Click a line for the details:

- **Model calls:** model, provider, what the call was for, tokens, estimated cost, time to the first token.
- **Tools:** what went in and came out, shortened.
- **Decisions:** retries, repairs, a change of model, approvals, a budget that ran out.

Use the filters to see only **Model calls**, **Tools**, **Problems** or **Decisions**. Traces are kept for 30 days. A resumed run adds a new attempt to the same trace.

## Send traces to your own system

In **Settings → Observability**, set an OTLP/HTTP address, add a sign-in header if you need one, press **Test connection** and turn on **Send traces**. Runs that start after that are sent, a few seconds after each part ends. If the other side is down, NeuroSploit keeps trying for a day, also after a restart.

| Backend | Address | Header |
| --- | --- | --- |
| OpenTelemetry Collector | `http://localhost:4318` | As you set it up |
| Elastic APM Server or managed endpoint | Your OTLP endpoint | `Authorization: ApiKey …` |
| Elasticsearch | `https://your-cluster/_otlp/v1/traces` | `Authorization: ApiKey …` |
| OpenSearch Data Prepper | `https://host:21890/ingest/your-pipeline/v1/traces`, with `unframed_requests: true` | As you set it up |

An address without a traces path gets `/v1/traces`. Plain `http://` works only inside your own network. NeuroSploit sends protobuf, and JSON if that is refused. We tested the format against our own receiver, not against each product above; tell us if yours refuses it.

## What is sent

- **Always:** names of workflows, steps, models and tools; times, tokens, costs, errors and decisions.
- **Only if you turn it on:** what tools were given and returned, shortened.
- **Never:** prompts and model answers.

Names follow OpenTelemetry's conventions for generative AI (`gen_ai.*`). Others start with `workflow.`, such as `workflow.run.id` and `workflow.cost.usd`.

## Secrets

Before a trace is saved or sent, NeuroSploit masks the keys you stored (providers, MCP servers, git) and text that looks like a key, token, password or private key. A secret with no recognisable shape that you never stored in NeuroSploit cannot be recognised, so keep that in mind before you send tool content elsewhere.
