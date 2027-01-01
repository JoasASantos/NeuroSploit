# Pull requests

A project whose code lives on GitHub can send its changes as a pull request instead of pushing straight to a branch. Open the project and go to **Git**.

## Set it up

1. Under **Push to a remote**, set the repository (`https://github.com/owner/repo.git`) and the branch pull requests go into. Importing a repository fills these in.
2. Create a [fine-grained token](https://github.com/settings/personal-access-tokens) for that one repository, with **Contents** and **Pull requests** set to read and write. Add **Checks** and **Commit statuses** (read) to see the results of automatic checks. Paste it and press **Save**. It is stored encrypted.

GitHub Enterprise works when its address contains `github`. For another address, start NeuroSploit with `NEUROSPLOIT_GITHUB_API` set to the API address. GitLab and other servers support push only.

## Open one

Press **New pull request**. NeuroSploit compares the project with the repository as it is now and lists the files that would change. The title and the description come from what the runs did, with the [delivery check](quality.md) of the latest one: edit them as you like, because everyone who can see the repository will read them.

- **Only the project's changes are sent.** Files NeuroSploit did not import (images, large files, links) are left alone.
- **What others changed in the repository meanwhile is kept.** If they changed the same lines, the files are listed and nothing is sent until you choose to use the project's version.
- **Files that look like secrets** (`.env`, keys, `.npmrc`) are left out.
- **What you saw is what is sent.** If the project or the repository changes after the preview, you are asked to look again.

To add more changes later, press **New pull request** again and pick the open one under **Send to**. NeuroSploit never forces a push.

## Review

Open a pull request, by you or by someone else, and press **Review with AI**. Your default model reads the changes and lists what could go wrong, with file and line. It continues if you leave the page.

Nothing is posted by itself. Untick what you disagree with and press **Post on GitHub**: the comments appear under the account of the token, as a comment-only review that neither approves nor blocks. The review reads the changed lines, not the whole repository, and does not run the code. Files it could not read are listed.

## Merge or close

**Merge** asks for your confirmation, shows failed or running checks, and merges only the commit you were looking at. The rules of the repository (required reviews, protected branches) still apply.

Agents, schedules and API keys cannot open, comment on, merge or close pull requests through this page. An agent that you gave the GitHub [MCP server](mcp.md) or [full access](permissions-and-security.md) has its own way to GitHub, under the rules of those pages.
