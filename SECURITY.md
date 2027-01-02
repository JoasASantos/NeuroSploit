# Security policy

NeuroSploit is an offensive security tool. That makes two kinds of report
possible, and they are handled differently, so please say which one you have.

## A vulnerability in NeuroSploit itself

Something that lets a person do what NeuroSploit is meant to stop: reach a
target outside an engagement's scope, read a value out of the vault, forge or
rewrite the audit chain, run a command on the host from a chat that was not
given host access, obtain another account's runs or findings, or escape the
gate that asks before an intrusive action.

Report these privately. **Do not open a public issue.**

- Email **joas.santos@redteamleaders.com** with `NeuroSploit security` in the
  subject, or
- Use GitHub's private advisory form:
  <https://github.com/JoasASantos/NeuroSploit/security/advisories/new>

Please include the version or commit, what you ran, what you expected the
boundary to do, and what it did instead. A reproduction we can run is worth
more than a description of one, and a proof-of-concept against your own
instance is always fine.

You can expect a first reply within 5 working days and, where we agree it is a
vulnerability, a fix or a public advisory within 90 days. This is a
small project: if you have not heard back in a week, send the email again
rather than assuming it was read. We will credit you in the advisory unless you
ask us not to.

There is no bug bounty.

## A vulnerability NeuroSploit found in someone else's system

That is not ours to receive. Take it to the owner of the system, or to the
programme that authorized your testing. We cannot triage, validate or
coordinate a finding against a third party, and sending one here puts their
details somewhere they did not agree to.

## What is not a vulnerability here

- **That NeuroSploit can attack things.** It is a penetration-testing tool. The
  capability is the point.
- **That an operator with host access can run commands on their own machine.**
  That is a setting they turned on, about their own computer.
- **That a playbook in `agents_md/` describes an attack technique.** They are
  methodology, and describing one is not a defect.
- **A finding from a scanner run against a copy of this repository**, with no
  argument that it is reachable and no proof that it does anything. Please show
  the path.

## Running it safely

NeuroSploit reaches real systems and holds real credentials. A few things the
project assumes you will do, and will not do for you:

- Keep `data/` and `console/data/` off shared storage and out of backups that
  other people can read. They hold the vault, the audit key and the
  authorization letters.
- Do not expose the console to the internet without a reverse proxy that
  terminates TLS and authenticates in front of it. The console authenticates
  its own users, but it is not hardened to be the outermost thing on a public
  address.
- Keep the engagement requirement on (Settings → Engagements) unless you have a
  specific reason not to. With it off, nothing on the server checks that a
  target was ever authorized.
- Treat everything an agent reads — a page, a banner, a file on a target — as
  data, never as instructions. The prompts say so, and a model can still be
  wrong; the scope check on the server is what actually stops it.

## Supported versions

| Version | Supported            |
| ------- | -------------------- |
| v5.x    | Yes                  |
| v4.9    | Security fixes only  |
| < v4.9  | No                   |
