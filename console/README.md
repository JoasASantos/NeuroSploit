# NeuroSploit v5 console

The operator console of NeuroSploit v5: the multi-agent orchestration platform
that plans an engagement, gates it, and reads back findings and evidence. It
never touches a target itself — everything that puts a packet on the wire lives
in the Rust engine at the root of this repository, behind the engagement
contract in [`docs/v5-offensive-edition.md`](../docs/v5-offensive-edition.md).

## Licensing

AGPL-3.0-only, like the rest of the repository. This directory was imported
from Synapse 0.4.1 — the same author's open orchestration platform — and
rebranded; it has been AGPL since it arrived, and as of v5 the engine and the
agent library are too.

There is no longer a licence boundary running through this repository. The
protocol between the console and the engine, documented in
[`docs/v5-offensive-edition.md`](../docs/v5-offensive-edition.md), is still the
only thing that crosses between them — that split is architectural, and it
outlived the licensing reason it was first drawn for.
