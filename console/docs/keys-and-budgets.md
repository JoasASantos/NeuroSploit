# API keys and budgets

## Several keys for one provider

Open **Providers**, click a provider and choose **Add key**. NeuroSploit checks the key with the provider before saving it, encrypted. With more than one key:

- **Calls are spread.** Each goes to the key with the fewest calls in progress.
- **A conversation stays on its key**, so its prompt cache is reused.
- **A key at its limit rests** for as long as the provider says, and the next one takes the call. A refused key, or one without credit, rests for an hour.
- **When every key is out**, the step goes on to your fallback models, as with one key. See [Runs and results](runs.md).

The list shows what each key was used for this month. If a key hits its limit in the middle of an answer, the step is retried rather than the answer being written twice.

Many providers count limits per account or organization, not per key. Two keys of one account then share one limit. Follow your provider's terms: do not use keys of several accounts to get around limits.

Subscriptions (Claude Code, Codex and others) are one person's own login and cannot be pooled. Amazon Bedrock takes one key per provider; add the provider twice to use two regions.

## Budgets

In **Usage → Budgets → Add budget**, set a limit in dollars, in tokens, or both, per day or calendar month, for everything or for one project.

| Used | What happens |
| --- | --- |
| 80% | A line at the top of the app, and a message to your [notification channels](remote-and-notifications.md) |
| 100% | No new model calls. Runs stop and keep every finished step; the chat says why |

To go on, raise the budget and press **Resume**, or wait for the next day or month. Runs do not resume by themselves after a budget stop.

- **Everything counts:** agents, the chat, planning, checks, reviews and schedules. Only calls made since this version are counted.
- **Dollars are estimates** from list prices, with your own prices from **Settings → Run Limits**. A model without a price counts in tokens only, so add a token limit if you use one.
- **Tokens** leave out what came from the prompt cache.
- **Subscriptions** count only if you turn on **Count subscriptions too**, at what the same work costs through the API.
- **The total can end a little above the limit:** calls already in progress are not known until they finish.
- Images, voices and other paid services used by tools are not counted.

A budget is per person on this NeuroSploit. For a limit on a single run, see [Runs and results](runs.md).
