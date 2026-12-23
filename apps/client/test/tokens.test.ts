import assert from 'node:assert/strict';
import { test } from 'node:test';
import { createClient } from '../server/app.ts';
import { ALGORITHMS, TokenLab } from '../server/tokens.ts';

const claims = { subject: 'user-42', role: 'reader', audience: 'notes-app', expiresInSeconds: 60 };
const encode = (value: unknown) => Buffer.from(JSON.stringify(value)).toString('base64url');
const refused = async (lab: TokenLab, token: string, reason: RegExp) => {
  const verdict = await lab.check(token);
  assert.equal(verdict.ok, false);
  assert.match(verdict.reason, reason);
};

test('signed and encrypted tokens are accepted', async () => {
  const lab = await TokenLab.create();
  for (const algorithm of ALGORITHMS) assert.equal((await lab.check(await lab.sign(algorithm, claims))).ok, true);
  const encrypted = await lab.encrypt(claims);
  assert.equal(encrypted.split('.').length, 5);
  assert.equal((await lab.check(encrypted)).ok, true);
});

test('changed, unsigned, expired and misdirected tokens are refused with a reason', async () => {
  const lab = await TokenLab.create();
  const [header, payload, signature] = (await lab.sign('RS256', claims)).split('.');
  const edited = encode({ ...JSON.parse(Buffer.from(payload!, 'base64url').toString()), role: 'admin' });
  await refused(lab, `${header}.${edited}.${signature}`, /signature doesn’t match/);
  await refused(lab, `${encode({ alg: 'none' })}.${payload}.`, /algorithm this app doesn’t accept/);
  await refused(lab, await lab.sign('RS256', { ...claims, expiresInSeconds: -60 }), /expired/);
  await refused(lab, await lab.sign('RS256', { ...claims, audience: 'other-app' }), /different app/);
  await refused(lab, 'nonsense', /valid token/);
});

test('changed encrypted tokens are refused', async () => {
  const lab = await TokenLab.create();
  const parts = (await lab.encrypt(claims)).split('.');
  parts[3] = (parts[3]![0] === 'A' ? 'B' : 'A') + parts[3]!.slice(1);
  await refused(lab, parts.join('.'), /couldn’t be decrypted/);
});

test('old tokens survive key rotation until the old key is retired', async () => {
  const lab = await TokenLab.create();
  const token = await lab.sign('ES256', claims);
  await lab.rotate('ES256');
  assert.equal((await lab.check(token)).ok, true);
  lab.retireOldKeys();
  await refused(lab, token, /No published key/);
});

test('only public keys are published', async () => {
  const { keys } = (await TokenLab.create()).jwks();
  for (const key of keys) for (const secret of ['d', 'p', 'q', 'k']) assert.equal(secret in key, false);
});

test('the server refuses posts from other origins', async () => {
  const app = await createClient();
  const post = (origin: string) => app.request('http://localhost:4001/api/crypto/hash', { method: 'POST', headers: { origin }, body: '{"text":"hi"}' });
  assert.equal((await post('http://localhost:4001')).status, 200);
  assert.equal((await post('http://localhost:4000')).status, 403);
});
