# Findings, proof and the attack path

A report is only worth what its weakest claim is worth. NeuroSploit keeps "we think" and "we showed" apart at every level: in the store, in the API and on the page.

## A finding is a candidate until something proves it

Every finding arrives as a **candidate**, whatever the agent that reported it believed. It becomes **confirmed** only when something proves it, and where you have asked for evidence, a confirmation with nothing to show is refused rather than quietly accepted.

| State | What it means |
|---|---|
| **Candidate** | Found, not proved. It does not belong in a client's report as a finding. |
| **Confirmed** | Demonstrated, with the exchange that shows it. |
| **Dropped** | Looked at and not believed, with the reason kept. |

Dropped findings stay on the record. "We looked at this and it was not real" is worth keeping: the next run should not spend its budget finding it again, and a reviewer should be able to see what was considered and rejected.

Reporting the same finding twice is not a duplicate — it is a second agent agreeing, which is what a quorum counts. The vote goes up, severity can rise but never fall, and evidence is kept when the second report carries some and the first did not. A finding that was **dropped** and is reported again is a disagreement, not a vote: its count does not climb past a rejection.

A confirmed finding is never dropped. Losing access is a **retest**, and it belongs in the retest's report, not in a silent edit of the record.

## Your rules for what counts

**Settings → Proof.** Every rule here costs time and tokens and buys a report that holds up. None of them makes the work safer or less safe.

| Setting | What it does |
|---|---|
| **A finding carries the exchange that proves it** | The request, the response, the marker that was placed. A claim without one is reported as not demonstrated. With this on, a confirmation with no evidence is refused by the server. |
| **Re-prove independently** | A candidate is proved a second time, by different means, without reusing the first attempt's state. |
| **Run the skeptic** | An adversarial pass drops whatever it cannot see demonstrated. It errs towards dropping: a missed finding costs less than one that is not real. |
| **Agents that must agree** | Below the quorum the *disagreement* is reported, not the majority. One turns voting off. |
| **Most requests one run may send** | A ceiling on traffic to the targets, across the whole run. A courtesy to the target's operations team as much as a safeguard. |

These are written into the agents' instructions as rules, not as configuration, because that is what they are: an operator who asks for two agreeing agents is saying what counts as a finding in their report.

## The attack path

A finding is a paragraph. A **chain** is what a client acts on.

The attack path records steps: *from this thing we reached that thing, by this technique, and here is what proves it*. Either end is a thing the memory graph already knows about, which is what keeps the two graphs apart and useful — memory says `app.example.com` exists and runs nginx; the attack path says that from an anonymous position we reached another tenant's order, and names the exchange that shows it.

Three rules shape it:

1. **A step belongs to an engagement.** Memory outlives engagements; proven access does not, because the authorization it was obtained under does not.
2. **A step is proven or it is a candidate, and the two never blur.** A route with one unproven link is a hypothesis, and the page says so rather than presenting it as access. The summary an agent or a report reads contains proven routes only.
3. **A step is only ever promoted.** A candidate becomes proven when something proves it; a proven step is never quietly demoted by a later run that failed to reproduce it.

**Results → Attack path** shows proven routes and hypotheses in separate lists, then every step. **Results → Findings** shows the findings of that run, grouped by state, with the evidence under each one.

## The Findings page

A run's **Findings** tab answers "what did this piece of work turn up". **Findings** in the sidebar answers the other question — "what do we know about this target" — and that one cuts across runs: the same missing header found three times in three weeks is one fact, not three, and you only see it here.

Grouping is the feature, so it is a choice and it is remembered:

| Grouped | Reads as |
|---|---|
| **By site** (default) | One row per host. Open it and the endpoints are underneath, worst first, each with its findings. This is how you hand work to whoever owns that host. |
| **By test** | The class of problem — `bola`, `jwt-none`, `secret-exposure`. This is how a report is written. |
| **By day** | What changed since Tuesday. |
| **By run** | The piece of work that turned it up. |

The filter next to it shows everything, or only what is **validated**, **waiting on you** or **discarded**, and the counts at the right of the bar keep the three apart at all times. Search matches the title, the URL and the class.

Opening a site shows how bad it is before you read a word: the endpoint count, how many are validated, how many wait on you, and a badge per severity. Inside, endpoints are ordered worst-first — somebody opening a host wants the answer at the top, not whatever was reported last.

Every finding opens to the same card as in a run, with the evidence and the **Validate** and **Discard** buttons, so the page is somewhere you work rather than only read.

## The memory graph

Separate from all of the above, and deliberately so.

The memory graph holds **what exists**: hosts, services, endpoints, identities, technologies, and how they are attached to each other. It is cumulative, it is true whether or not anybody attacked anything, and a later run starts from it instead of rediscovering it.

Nodes are deduplicated by a canonical key, so the same host found by four runs is one node with four sightings — and each sighting names the run that saw it and when. That provenance is what makes the memory auditable.

Keys fold away what is the same thing written differently: a host drops its scheme and port, a service keeps its port, an endpoint keeps its path and drops the query (`?id=1` and `?id=2` are the same endpoint, and remembering both is how a graph fills with noise).

Mixing the two graphs is the usual mistake and it costs both. A memory graph with attacks in it cannot be kept after an engagement ends; an attack graph with every discovered host in it is unreadable, and says a path exists where only a hostname does.

## Where the graphs are stored

By default, in the console's own database file, which is right for one operator on one machine.

Set `NEUROSPLOIT_PG_URL` (or `DATABASE_URL`) to a PostgreSQL connection string and both graphs move there instead. That is what a team wants: memory accumulates across every run the instance ever does, and an attack path is usually read by whoever writes the report rather than by whoever ran the scan.

```
NEUROSPLOIT_PG_URL=postgres://neurosploit:…@db.internal:5432/neurosploit
```

The schema is created on first use. With Postgres configured these tables live in a different database from accounts, runs and engagements, so the identifiers that cross between them carry no foreign key — which is also why neither database can break the other, and why a memory graph survives a console rebuilt from scratch.
