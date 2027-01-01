# Memory

Two graphs, deliberately separate, because they answer different questions.

**Memory** is what exists: hosts, services, endpoints, identities, credentials (by name, never a
value), technologies. It accumulates across runs for this account, so the next engagement against the
same estate opens knowing what the last one found.

**The attack path** is what was proved possible: from this, we reached that, by this technique. It
belongs to an engagement and is shown on the [findings](findings.md) page.

Keeping them apart is the point. A host existing and a host being reachable from somewhere are
different facts, and a graph that mixed them would let "we saw this" drift into "we got here".

## What an agent does with it

Every step is given what memory already knows about the targets in scope, before it starts. An agent
can also ask and write directly:

- `recall` — what is known about these hosts. Ask before looking: a port scan that repeats last week's
  is time the engagement does not have.
- `remember` — write down what you learned, optionally related to something already known.

Dates are part of the answer. Something last seen long ago may be gone, and a service that used to be
there and is not any more is itself worth reporting rather than quietly dropping.

## Where it is stored

SQLite by default, in the console's own database — nothing to install, and no Neo4j anywhere.

Point `NEUROSPLOIT_PG_URL` (or `DATABASE_URL`) at a Postgres server and the two graphs move there
instead, which is what you want when several people share one estate's knowledge. The SQL is written
once; the SQLite driver rewrites the placeholders.

One consequence worth knowing: with Postgres configured, the graph tables live in a different database
from users, runs and engagements, so `user_id`, `run_id` and `engagement_id` are plain ids with no
foreign key behind them. Deleting an account does not cascade into the graphs.

## What is never written

No password, token, cookie or response body becomes a graph property. A credential is remembered by
name and by where it works, never by value — the value lives in the [vault](arsenal.md), which has no
route that returns it.

## Forgetting

`forget` removes a host and everything beneath it: its services, its endpoints and every sighting. It
matches exactly what `recall` matches, so nothing can be remembered under a key it cannot be forgotten
by.
