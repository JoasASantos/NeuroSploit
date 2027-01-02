/**
 * Claude Code logins kept side by side. Claude Code stores its sign-in in its config folder, so one folder per
 * account under ~/.claude-profiles, chosen with CLAUDE_CONFIG_DIR, is one login per account. NeuroSploit only
 * picks the folder: it never reads, copies or changes the credentials inside.
 */
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

/** A folder name, never a path: the choice comes from the browser and must stay inside the profiles folder. */
const NAME = /^[A-Za-z0-9][\w.@+-]{0,63}$/;

export const claudeProfilesDir = () => process.env.NEUROSPLOIT_CLAUDE_PROFILES_DIR?.trim() || path.join(os.homedir(), '.claude-profiles');

const isDir = (p: string) => {
  try {
    return fs.statSync(p).isDirectory();
  } catch {
    return false;
  }
};

/** Names of the profiles on this machine (the default login is not one of them). */
export function listClaudeProfiles(): string[] {
  const root = claudeProfilesDir();
  try {
    return fs.readdirSync(root).filter((n) => NAME.test(n) && isDir(path.join(root, n))).sort();
  } catch {
    return [];
  }
}

/**
 * Environment that makes Claude Code use this profile; nothing for the default login. Throws when the profile is
 * gone: falling back to the default would quietly spend another account's plan.
 */
export function claudeProfileEnv(profile?: string): NodeJS.ProcessEnv {
  if (!profile) return {};
  const dir = path.join(claudeProfilesDir(), profile);
  if (!NAME.test(profile) || !isDir(dir)) throw new Error(`Claude profile "${profile}" was not found in ${claudeProfilesDir()}. Pick another one under Providers.`);
  // These win over the folder's own login, or would send that login to another server. undefined = not passed on.
  return { CLAUDE_CONFIG_DIR: dir, ANTHROPIC_API_KEY: undefined, ANTHROPIC_AUTH_TOKEN: undefined, ANTHROPIC_BASE_URL: undefined };
}
