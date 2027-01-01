# Pivots

A pivot is a host you already hold, running a tunnel, through which another network becomes reachable.
The engine stands the tunnel up; the console answers the question the engine does not: *may we*.

Open tunnels are shown on the **Attack path** tab of a run, with the chain, the proxy and whether
anything has actually gone through.

## Three rules

**Scope is checked on the far end, never on the pivot.** Reaching `10.0.5.7` through a tunnel is
touching `10.0.5.7`. A compromised host inside the engagement is not a licence to reach whatever that
host can see — the internal network a foothold opens onto routinely contains systems nobody authorized,
and sometimes a third party's.

**A chain is only as authorized as its weakest hop.** A two-hop route touches the middle host too: it
carries the traffic, so it is part of the action and is checked as well. A hop that falls out of scope
invalidates every route through it, not only its own.

**Reachability is a claim until something proves it.** A tunnel reports the ranges it can see — which
is what a machine under test believes about its own interfaces. A route nobody has pushed a packet
through is a plan, not a path, and the agent is told which it has. An agent that treats an unproved
range as reachable reports "host down" for something it never addressed.

## Chains

A tunnel built through another records what it went through, so a route is a chain and is shown as one:

```
dmz.example.com → 10.0.5.7    socks5://127.0.0.1:1091    reaches 10.0.6.0/24
```

Among the routes that are allowed, the shortest wins, and a proven one beats a claimed one of the same
length. Closing a tunnel closes everything built on top of it — a tunnel whose carrier is gone is not a
tunnel, and leaving it marked open would hand back a chain that cannot carry a packet.

No cycle can be built: a tunnel's carrier must already exist, so the graph is a forest by construction.

## What is recorded

Closing is recorded, never deleted. What was reached through a tunnel stays in the attack path after
the tunnel is gone, which is what a report needs: the route is part of how the finding was obtained.
