# Arsenal and vault

Two lists that look alike and behave nothing alike, which is why they sit side by side on one page.

## Artefacts — `@name`

Your own files: payloads, shellcode, implants, wordlists, scripts, certificates. Upload one on the
**Arsenal** page and a chat can point at it.

```
Drop @beacon-x64 on the host and catch it on the listener.
```

An agent is given the artefact's **path, size and sha256** — never its bytes. Two reasons:

- A 64 MB implant read into a model's context is a 64 MB implant in a transcript.
- A report can say exactly which build was used, months later, because the hash is in the record.

Reference a file with `@`. Names are cleaned to what can sit after one: letters, digits, dots and
dashes. The name is shown on the card, so what you type is never a guess.

## Secrets — `$name`

Passwords, API keys, tokens, SSH keys and hashes. Written in a command the way a shell variable already
looks:

```
curl -u svc_deploy:$staging-admin https://staging.example.com/admin
```

**No route returns a secret.** Not to you, not to an admin, not with a query string. The value leaves
the database in exactly one place — the tool layer, at the moment a command runs — and the agent that
wrote `$staging-admin` never held it. An agent that never holds a secret cannot log one, cannot paste
one into a report, and cannot be talked into revealing one by something it read on a target.

A name the vault does not hold is left exactly as you typed it, so `$HOME` and `$1` in a command pass
through untouched. `${name}` works too, for a name butted against other text.

The form changes with the kind, because the kinds need different things: a password has a username, an
API key has a header and no username, an SSH key is a block rather than a line, and a hash has a format
worth naming — passing an NT hash where a password is expected is the commonest hour an operator loses.

### Replacing and removing

One name, one secret: storing the same name again replaces it. Deleting is final and the value cannot
be read back, which is the same property that makes the vault worth having.

In an organization the vault is admin-only, including reading the list. The usernames and the hosts a
secret is for are themselves a map of the engagement.

## What is masked on the way out

A value that reaches a log, a report or a model is replaced by its name before it is stored. Very short
secrets are not masked — replacing every `a` in a transcript helps nobody.
