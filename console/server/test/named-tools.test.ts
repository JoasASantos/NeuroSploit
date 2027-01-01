/**
 * A step's instructions name tools; the step was given none.
 *
 * This is the failure that stopped a whole Juice Shop engagement: the planner wrote "call
 * dns_lookup, security_headers, tls_inspect" into the step and left the step's tool list empty. The
 * agent tried those names, the environment answered "unavailable tool" for each, and it reported
 * that this environment has no network tools. It was right about what it could see.
 */
import assert from 'node:assert/strict';
import { test } from 'node:test';

import { userToolset } from '../src/tools/registry.ts';

const toolset = userToolset('u_named_test');

test('the names in a step’s instructions resolve to real tools', () => {
  const step = `Run reconnaissance against the target.
Use dns_lookup for the domain, then security_headers and tls_inspect on https://example.test/,
and http_request for anything else. Do not guess.`;

  const got = toolset.named(step).map((t) => t.def.name).sort();
  assert.deepEqual(got, ['dns_lookup', 'http_request', 'security_headers', 'tls_inspect']);
});

test('a name the instructions invent is not a tool, and is simply not there', () => {
  // `run_script` is what the planner asked for in the engagement that failed. No such tool exists;
  // the real one is run_tool. An invented name must not become anything.
  const got = toolset.named('Call run_script to fetch the page, then dns_lookup.').map((t) => t.def.name);
  assert.deepEqual(got, ['dns_lookup']);
  assert.ok(!toolset.byName.has('run_script'));
});

test('an English word that happens to be a tool name is not picked up', () => {
  // Only underscored names are read. A step that says "download the report" must not be handed the
  // download tool on the strength of the verb.
  const prose = 'Download the report and browse the findings, then write it up.';
  assert.deepEqual(toolset.named(prose), []);
});

test('a tool named twice is attached once', () => {
  const got = toolset.named('dns_lookup first. Then dns_lookup again for the second domain.');
  assert.equal(got.length, 1);
  assert.equal(got[0].def.name, 'dns_lookup');
});

test('the offensive tools are reachable by name', () => {
  // The step that should have written findings had none of these either.
  const got = toolset.named('Use run_tool for the scan, report_finding for each result, record_attack_step for the path.')
    .map((t) => t.def.name)
    .sort();
  assert.deepEqual(got, ['record_attack_step', 'report_finding', 'run_tool']);
});

test('a name inside a longer identifier is not a match', () => {
  // `my_dns_lookup_helper` is somebody's function, not a request for the tool.
  assert.deepEqual(toolset.named('See my_dns_lookup_helper in the repo.'), []);
  assert.deepEqual(toolset.named('The tool is dns_lookup-ish.'), []);
});

// ---------------------------------------------------------------------------------------------
// And the diagnosis, when it still happens.

const { diagnose } = await import('../src/engine/blockers.ts');

test('zero tools is diagnosed as zero tools, not as a tool that failed', async () => {
  const b = await diagnose({
    userId: 'u_named_test',
    why: 'I tried run_script, dns_lookup and security_headers; all returned "unavailable tool".',
    hadEngagement: true,
    providerKind: 'cli-opencode',
    toolCount: 0,
  });
  assert.ok(b, 'a blocked step with no tools should be diagnosed');
  assert.match(b.title, /had no tools/);
  // Sending somebody to the MCP servers page is the wrong answer here: nothing is wrong there.
  assert.ok(!/MCP servers/.test(b.where), `pointed at the wrong page: ${b.where}`);
  assert.equal(b.deliberate, false);
});

test('the same message with tools present keeps the old diagnosis', async () => {
  const b = await diagnose({
    userId: 'u_named_test',
    why: 'dns_lookup returned "unavailable tool".',
    hadEngagement: true,
    providerKind: 'cli-opencode',
    toolCount: 4,
  });
  assert.ok(b);
  assert.ok(!/had no tools/.test(b.title), 'a step that had tools is a different fault');
});

// ---------------------------------------------------------------------------------------------
// Reading back what was written.

test('findings and the attack path can be read, not only written', () => {
  // Without these a finding goes into the store and no agent sees it again. The report step looked
  // for results/findings.json in an empty workspace and reported it had nothing to write about.
  for (const name of ['list_findings', 'attack_path']) {
    assert.ok(toolset.byName.has(name), `${name} should exist`);
  }
  const write = ['report_finding', 'confirm_finding', 'drop_finding', 'record_attack_step'];
  for (const name of write) assert.ok(toolset.byName.has(name), `${name} should exist`);
});

test('list_findings defaults to confirmed, because a report may hold nothing else', () => {
  const def = toolset.byName.get('list_findings')!.def as any;
  assert.match(def.parameters.properties.status.description, /Defaults to confirmed/);
  // Status is optional: an agent that passes nothing gets the safe set.
  assert.ok(!def.parameters.required?.includes('status'));
});
