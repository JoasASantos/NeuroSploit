/**
 * The tunnel.
 *
 * The one capability here that changes the machine rather than a target. These tests are about the
 * four properties that make it safe to have at all: off unless switched on, never silent, one at a
 * time, and it comes down.
 */
import './helpers.ts';
import assert from 'node:assert/strict';
import { test } from 'node:test';

const { kindOfProfile, summarise, tunnel, lowerForRun } = await import('../src/offensive/tunnel.ts');
const { INTRUSIVE_TOOLS, guard } = await import('../src/offensive/gate.ts');
const { offensiveSettings, OFFENSIVE_DEFAULTS } = await import('../src/offensive/settings.ts');
const { mayStand } = await import('../src/engine/actions.ts');

const OVPN = `client
dev tun
proto udp
remote vpn.client.example 1194
route 10.0.0.0 255.0.0.0
route 192.168.40.0 255.255.255.0
<ca>
-----BEGIN CERTIFICATE-----
-----END CERTIFICATE-----
</ca>`;

const WG = `[Interface]
PrivateKey = aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa=
Address = 10.66.0.2/32

[Peer]
Endpoint = vpn.client.example:51820
AllowedIPs = 10.0.0.0/8, 192.168.40.0/24`;

test('a profile is recognised by how it reads, not by its extension', () => {
  assert.equal(kindOfProfile(OVPN, 'whatever.txt'), 'openvpn');
  assert.equal(kindOfProfile(WG, 'whatever.txt'), 'wireguard');
  // An extension is the fallback, not the answer: people rename these constantly.
  assert.equal(kindOfProfile('nothing useful here', 'client.ovpn'), 'openvpn');
  assert.equal(kindOfProfile('nothing useful here', 'notes.md'), null);
});

test('the person is shown what will be routed before they answer', () => {
  // "Connect to this VPN?" is not a question anybody can answer.
  const o = summarise(OVPN, 'openvpn');
  assert.equal(o.gateway, 'vpn.client.example:1194');
  assert.ok(o.routes.includes('10.0.0.0/255.0.0.0'));
  assert.equal(o.everything, false);

  const w = summarise(WG, 'wireguard');
  assert.equal(w.gateway, 'vpn.client.example:51820');
  assert.deepEqual(w.routes, ['10.0.0.0/8', '192.168.40.0/24']);
});

test('a profile that takes the default route says so loudly', () => {
  // This one sends everything through the tunnel, including traffic to things that are not the
  // client. Somebody approving it should not have to notice a missing line.
  assert.equal(summarise(`${OVPN}\nredirect-gateway def1`, 'openvpn').everything, true);
  assert.equal(summarise(WG.replace('10.0.0.0/8, 192.168.40.0/24', '0.0.0.0/0'), 'wireguard').everything, true);
});

test('it is off until somebody turns it on', () => {
  // Every other offensive setting defaults to on or to a number. This one does not, because it is
  // the only one that changes the machine rather than what is done to a target.
  assert.equal(OFFENSIVE_DEFAULTS.allowVpn, false);
  assert.equal(offensiveSettings('nobody').allowVpn, false);
});

test('raising a tunnel always reaches the person', () => {
  assert.ok(INTRUSIVE_TOOLS.has('vpn_connect'), 'it must go through the gate');
  const g = guard('eng_x', { name: 'vpn_connect', args: { profile: 'client' } } as any, { requireEngagement: false });
  assert.equal(g.intrusive, true);
  // Being intrusive is no longer enough on its own: "Reach a target" can be set to Allow, and then
  // the class goes through without asking. What keeps the tunnel asking is its own exception.
  assert.equal(mayStand('vpn_connect'), false, 'no rule and no "always allow" may cover it');
  assert.equal(mayStand('http_request'), true);
});

test('scope does not decide it, because it touches no host', () => {
  // Scope lists hosts that may be reached; a tunnel reaches none. Put through that check it would
  // be refused for "not saying what it would touch" — true, and not a reason.
  const g = guard('eng_x', { name: 'vpn_connect', args: { profile: 'client' } } as any, {});
  assert.equal(g.decision?.allowed, true);
  // A tool that does reach a host is still refused without a target.
  const other = guard('eng_x', { name: 'run_tool', args: { command: 'nmap' } } as any, {});
  assert.equal(other.decision?.allowed, false);
});

test('taking down a run that raised nothing is quiet and safe', async () => {
  assert.equal(tunnel(), null);
  assert.equal(await lowerForRun('run_that_never_raised_one'), false);
});
