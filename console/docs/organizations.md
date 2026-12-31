# Organizations and roles

An organization is a space people share. It has its own projects, chats, workflows, runs, skills, providers, MCP servers, budgets, API keys, notifications and settings. Your **personal** space stays private: nobody in an organization sees it, not even the owners.

The menu at the top left shows the space you are in and moves you between spaces. All your browser tabs move together.

## Create one

The owner of the NeuroSploit instance (the first account) creates organizations: open the menu at the top left and choose **New organization**. Admins of an organization can invite people who have no account yet, so creating one also decides who may bring in new accounts.

A new organization starts with no providers. Add one with an API key under **Providers**; everyone in the organization uses it. Subscriptions (Claude Code, Codex, Gemini CLI…) are one person's login and are not available in an organization.

## Roles

| Role | What they can do |
|---|---|
| **Viewer** | Read everything except API keys, webhook links and the addresses of MCP servers. Change nothing. |
| **Member** | Also work: chats, workflows, schedules, runs, approvals, projects, skills, pull requests. |
| **Admin** | Also manage providers, API keys, budgets, MCP servers, notifications, observability, settings, git connections and people; delete projects; give a chat [full machine access](permissions-and-security.md#project-access-and-full-machine-access) if the organization has host access. |
| **Owner** | Also choose owners and delete the organization. |

A changed role counts from the person's next request, without signing in again. There is always at least one owner.

## Invite people

1. Open the menu at the top left, then **Members and roles**.
2. Type the email, choose a role and press **Create link**.
3. Send the link yourself: NeuroSploit does not send emails.

A link works once, for 7 days, only for the account with that email. Someone without an account creates it with the link, also while sign-ups are closed. Inviting the same email again replaces the earlier link, and an invitation stops working if the person who sent it is no longer an admin.

The link uses the address you have open. If you opened NeuroSploit at `localhost`, it only works on that computer: open it by your server's address or [Remote Access](remote-and-notifications.md) first.

## When someone leaves

**Remove** ends their access at once and closes the runs and terminals they had open there. What they made stays, because it belongs to the organization. These also keep working, so review them:

- API keys they created (**Settings → API Keys**), and workflow webhook links they copied;
- provider keys they may have seen elsewhere. NeuroSploit never shows a saved key again.

## Copy work between spaces

- **Workflows → ⋯ → Copy to…** copies a workflow and the skills it uses. Models are matched to the providers of the other space, and schedules arrive paused.
- **Project → Copy to…** copies the files, guidelines and memory. Chats, runs, the linked folder and the git connection stay.

Both spaces need the member role or higher.

## Activity

Admins see who changed what under **Members and roles → Activity**, and can export all of it as CSV. Messages, file contents and secrets are never in it. Work started by an API key, a schedule or a webhook has no person and is not listed there: see **Runs**. In chats and runs, the name of whoever sent the message or started the run is shown.

## What is not in an organization

The browser extension, remote access and updates belong to a person or to the whole instance, so they are only in your personal space.

Agents in an organization run as they do for any account that is not the instance owner: commands in Docker, and no local (stdio) MCP servers. The instance owner can allow more in their personal space, under **Settings → Code Execution → Host access**. That lets every member run programs on the machine NeuroSploit runs on, so do it only for people you trust with that machine.

Organizations keep data apart inside NeuroSploit. They share one server, one database and one encryption key: for customers who must not share those, run one NeuroSploit for each.

## Delete one

Owners can delete an organization at the bottom of **Members and roles**, once no run is in progress. It deletes everything in it for all members; people keep their accounts. Only a [backup](backups.md) brings it back.
