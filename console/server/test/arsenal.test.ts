import './helpers.ts';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { test } from 'node:test';

const A = await import('../src/offensive/arsenal.ts');
const { run: q } = await import('../src/db.ts');

const U = 'u_ars';
q("INSERT INTO users (id,email,name,password_hash,created_at) VALUES (?,?,?,'x',0)", U, 'ars@example.com', 'Ars');

const bytes = (s: string) => Buffer.from(s, 'utf8');

test('a name is what can sit after an @, and nothing else', () => {
  assert.equal(A.cleanName('  Reverse Shell v2.elf '), 'reverse-shell-v2.elf');
  assert.equal(A.cleanName('payload!!'), 'payload');
  assert.equal(A.cleanName('***'), '');
  assert.ok(A.cleanName('x'.repeat(80)).length <= 48);
});

test('a file is stored once under its name, and re-uploading a rebuild keeps the name', () => {
  const first = A.addArtefact({ userId: U, name: 'implant.elf', kind: 'binary', bytes: bytes('ELF-v1'), note: 'linux x64' });
  assert.equal(first.name, 'implant.elf');
  assert.equal(first.size, 6);
  assert.ok(fs.existsSync(first.path));
  assert.match(first.sha256, /^[0-9a-f]{64}$/);

  const rebuilt = A.addArtefact({ userId: U, name: 'Implant.ELF', kind: 'binary', bytes: bytes('ELF-v2-longer') });
  assert.equal(rebuilt.id, first.id, 'one entry, not two');
  assert.notEqual(rebuilt.sha256, first.sha256);
  assert.equal(rebuilt.note, 'linux x64', 'what was said about it survives a rebuild');
  assert.equal(A.listArsenal(U).length, 1);
  assert.equal(fs.readFileSync(rebuilt.path, 'utf8'), 'ELF-v2-longer');
});

test('an artefact needs a usable name and a size somebody meant', () => {
  assert.throws(() => A.addArtefact({ userId: U, name: '***', kind: 'payload', bytes: bytes('x') }), /Give the artefact a name/);
  assert.throws(() => A.addArtefact({ userId: U, name: 'huge', kind: 'payload', bytes: Buffer.alloc(A.MAX_ARTEFACT + 1) }), /the limit is/);
});

test('removing one takes its file with it', () => {
  const a = A.addArtefact({ userId: U, name: 'temp.py', kind: 'script', bytes: bytes('print(1)') });
  assert.ok(fs.existsSync(a.path));
  assert.equal(A.removeArtefact(U, a.id), true);
  assert.equal(fs.existsSync(a.path), false);
  assert.equal(A.removeArtefact(U, a.id), false);
});

// ---------------------------------------------------------------- the vault

test('a secret goes in and never comes back out by the listing', () => {
  const s = A.addSecret({ userId: U, name: 'staging-admin', kind: 'password', username: 'svc_test', secret: 'Correct-Horse-Battery', note: 'test account', scope: 'staging.example.com' });
  assert.equal(s.name, 'staging-admin');
  assert.equal(s.username, 'svc_test');

  const listed = A.listVault(U);
  assert.equal(listed.length, 1);
  assert.equal(JSON.stringify(listed).includes('Correct-Horse-Battery'), false, 'the listing cannot leak a value, by its type');
});

test('it is stored encrypted, not as text', () => {
  const row = JSON.stringify(A.listVault(U));
  assert.ok(!row.includes('Correct-Horse'));
  assert.equal(A.revealSecret(U, 'staging-admin'), 'Correct-Horse-Battery', 'and exactly one call returns it');
  assert.equal(A.revealSecret(U, 'nope'), null);
});

test('a secret with no value, or no name, is refused', () => {
  assert.throws(() => A.addSecret({ userId: U, name: 'x', secret: '' }), /no secret to store/);
  assert.throws(() => A.addSecret({ userId: U, name: '!!', secret: 'v' }), /Give the secret a name/);
});

// ---------------------------------------------------------------- references

test('@name finds a file, $name finds a secret, and the two do not collide', () => {
  A.addSecret({ userId: U, name: 'api-key', secret: 'sk-live-aaaaaaaa', kind: 'api-key' });
  const r = A.referenced(U, 'run @implant.elf against it and use $api-key for the header');
  assert.deepEqual(r.artefacts.map((a) => a.name), ['implant.elf']);
  assert.deepEqual(r.secrets.map((s) => s.name), ['api-key']);

  const only = A.referenced(U, 'use $api-key');
  assert.deepEqual(only.artefacts, [], '$api-key is not also read as the file @api-key');
  assert.deepEqual(only.secrets.map((s) => s.name), ['api-key']);

  assert.deepEqual(A.referenced(U, 'nothing here').artefacts, []);
  assert.deepEqual(A.referenced(U, 'mail me at someone@example.com').artefacts, [], 'an email address is not a reference');
  assert.deepEqual(A.referenced(U, '@unknown-thing').artefacts, [], 'an unknown name is not a reference');
});

test('the agent is given a path for a file and no value at all for a secret', () => {
  const block = A.referenceBlock(A.referenced(U, '@implant.elf with $staging-admin'));
  assert.match(block, /ARTEFACTS/);
  assert.match(block, /implant\.elf/);
  assert.match(block, /sha256/, 'so a report can say which build was used');
  assert.match(block, /SECRETS/);
  assert.match(block, /\$staging-admin/);
  assert.match(block, /user svc_test/);
  assert.equal(block.includes('Correct-Horse-Battery'), false, 'the value is not in what the model reads');
  assert.match(block, /must not ask for them/);
});

test('values are put in when the command runs, and what is missing is named', () => {
  const r = A.fill(U, 'curl -u svc_test:$staging-admin https://staging.example.com');
  assert.match(r.text, /svc_test:Correct-Horse-Battery/);
  assert.deepEqual(r.used, ['staging-admin']);
  assert.deepEqual(r.missing, []);

  const gap = A.fill(U, 'curl -H "Key: $no-such-secret"');
  assert.match(gap.text, /\$no-such-secret/, 'a name the vault does not hold is left alone, not blanked');
  assert.deepEqual(gap.missing, ['no-such-secret']);
});

test('a value that reached a log on its way out is hidden again', () => {
  const masked = A.mask(U, 'login ok with Correct-Horse-Battery and sk-live-aaaaaaaa');
  assert.ok(!masked.includes('Correct-Horse-Battery'));
  assert.ok(!masked.includes('sk-live-aaaaaaaa'));
  assert.match(masked, /\$staging-admin/);
  assert.match(masked, /\$api-key/);

  A.addSecret({ userId: U, name: 'tiny', secret: 'abc' });
  assert.match(A.mask(U, 'the alphabet starts abc'), /starts abc/, 'a very short secret is not masked: it would redact prose');
});

test('an ordinary shell dollar is not a secret reference', () => {
  // `$` is what a command already looks like, so the rule has to be that a name the vault does not hold
  // is left exactly as written — otherwise putting a vault entry called `home` in would rewrite $HOME.
  const r = A.referenced(U, 'cd $HOME && echo "$1" > $TMPDIR/out');
  assert.deepEqual(r.secrets, []);
  const out = A.fill(U, 'cd $HOME && curl -u svc:$staging-admin $URL');
  assert.match(out.text, /cd \$HOME/, 'an environment variable is not touched');
  assert.match(out.text, /\$URL/);
  assert.ok(!out.text.includes('$staging-admin'), 'the one that is in the vault is filled in');
  assert.deepEqual(out.used, ['staging-admin']);
});

test('${name} is the same reference, for a name butted against other text', () => {
  const out = A.fill(U, 'Authorization: Bearer ${api-key}Z');
  assert.ok(!out.text.includes('${api-key}'));
  assert.deepEqual(out.used, ['api-key']);
});

// ---------------------------------------------------------------------------------------------
// The things an engagement actually carries.

test('a file is filed as what it is, from its name', async () => {
  const { kindOfFile } = await import('../src/offensive/arsenal.ts');
  const cases: [string, string][] = [
    ['com.acme.shop.apk', 'mobile-app'],
    ['Shop.ipa', 'mobile-app'],
    ['bundle.aab', 'mobile-app'],
    ['libnative.so', 'library'],
    ['Helper.dll', 'library'],
    ['agent.jar', 'library'],
    ['implant.exe', 'binary'],
    ['beacon.elf', 'binary'],
    ['client.ovpn', 'vpn-profile'],
    ['wg0.conf', 'vpn-profile'],
    ['profile.mobileconfig', 'vpn-profile'],
    ['session.pcapng', 'capture'],
    ['traffic.har', 'capture'],
    ['client.p12', 'certificate'],
    ['spray.py', 'script'],
    ['rockyou.txt', 'wordlist'],
    ['something.xyz', 'other'],
  ];
  for (const [file, want] of cases) assert.equal(kindOfFile(file), want, file);
});

test('every kind tells an agent what it is for', async () => {
  const { ARTEFACT_KINDS, KIND_USE } = await import('../src/offensive/arsenal.ts');
  for (const k of ARTEFACT_KINDS) {
    assert.ok(KIND_USE[k]?.length > 10, `${k} needs a line saying what it is for`);
  }
});

test('a VPN profile tells the agent how to raise it, and that a person decides', async () => {
  const { referenceBlock } = await import('../src/offensive/arsenal.ts');
  const block = referenceBlock({
    artefacts: [{
      id: 'a1', name: 'client', kind: 'vpn-profile', note: '', mime: 'text/plain',
      size: 1200, sha256: 'a'.repeat(64), path: '/tmp/client.ovpn', createdAt: 0, usedAt: null,
    } as any],
    secrets: [],
  });
  // Raising it is allowed now, and the agent is told the shape of it: ask once, wait, and do not
  // read a tunnel as permission.
  assert.match(block, /vpn_connect/);
  assert.match(block, /A person is asked every time/);
  assert.match(block, /ask once and wait rather than trying another way/);
  // The thing that must never drift: reachable is not the same as in scope.
  assert.match(block, /it does not make them in scope/);
});

test('a mobile app is described as something to unpack, not to run', async () => {
  const { KIND_USE } = await import('../src/offensive/arsenal.ts');
  assert.match(KIND_USE['mobile-app'], /unpack/i);
  assert.match(KIND_USE.shellcode, /never executed/i);
});

test('the size limit fits the artefacts engagements actually carry', async () => {
  const { MAX_ARTEFACT } = await import('../src/offensive/arsenal.ts');
  // A real product's IPA is routinely past 200 MB; a limit that rejects the thing the engagement is
  // about is the wrong limit.
  assert.ok(MAX_ARTEFACT >= 256 * 1024 * 1024);
});

// ---------------------------------------------------------------------------------------------
// Editing one.

q("INSERT INTO users (id,email,name,password_hash,created_at) VALUES (?,?,?,'x',0)", 'u_edit', 'edit@example.com', 'Edit');

test('the name, the kind and the note can change', async () => {
  const { addArtefact, editArtefact } = await import('../src/offensive/arsenal.ts');
  const a = addArtefact({ userId: 'u_edit', name: 'art-3', kind: 'other', bytes: Buffer.from('x'), note: '' });
  const b = editArtefact({ userId: 'u_edit', id: a.id, name: 'client vpn', kind: 'vpn-profile', note: 'lab' });
  // The name is cleaned the same way it is on the way in, so @client-vpn is what an agent types.
  assert.equal(b.name, 'client-vpn');
  assert.equal(b.kind, 'vpn-profile');
  assert.equal(b.note, 'lab');
});

test('the bytes and the hash do not change with an edit', async () => {
  const { addArtefact, editArtefact } = await import('../src/offensive/arsenal.ts');
  const a = addArtefact({ userId: 'u_edit', name: 'payload-a', kind: 'payload', bytes: Buffer.from('the real bytes') });
  const b = editArtefact({ userId: 'u_edit', id: a.id, name: 'payload-b' });
  // A report cites the hash to say which build was used. An edit that changed it under a stable
  // name would let that report quietly stop being true.
  assert.equal(b.sha256, a.sha256);
  assert.equal(b.size, a.size);
  assert.equal(b.path, a.path);
});

test('renaming onto a name already taken is refused, not merged', async () => {
  const { addArtefact, editArtefact } = await import('../src/offensive/arsenal.ts');
  addArtefact({ userId: 'u_edit', name: 'taken', kind: 'binary', bytes: Buffer.from('a') });
  const other = addArtefact({ userId: 'u_edit', name: 'mine', kind: 'binary', bytes: Buffer.from('b') });
  // Two artefacts quietly becoming one is how the wrong payload gets delivered.
  assert.throws(() => editArtefact({ userId: 'u_edit', id: other.id, name: 'taken' }), /already in the arsenal/);
});

test('an edit cannot invent a kind, and cannot touch somebody else’s artefact', async () => {
  const { addArtefact, editArtefact } = await import('../src/offensive/arsenal.ts');
  const a = addArtefact({ userId: 'u_edit', name: 'kinds', kind: 'binary', bytes: Buffer.from('a') });
  assert.throws(() => editArtefact({ userId: 'u_edit', id: a.id, kind: 'nonsense' as any }), /not a kind/);
  assert.throws(() => editArtefact({ userId: 'somebody_else', id: a.id, name: 'theirs' }), /No such artefact/);
});
