import assert from 'node:assert/strict';
import { test } from 'node:test';
import * as crypto from '../server/crypto.ts';

test('one changed bit scrambles a hash', () => {
  const { differingBits } = crypto.hash('Hello');
  assert.ok(differingBits > 80 && differingBits < 176);
});

test('slow hashes are salted; plain SHA-256 is not', () => {
  const [sha, ...slow] = crypto.storePassword('made-up password');
  assert.equal(sha!.first, sha!.second);
  for (const method of slow) {
    assert.notEqual(method.first, method.second);
    assert.ok(method.milliseconds > sha!.milliseconds * 100);
  }
});

test('authenticated ciphers decrypt, and refuse changed data', () => {
  for (const cipher of ['aes-256-gcm', 'chacha20-poly1305'] as const) {
    assert.equal(crypto.encrypt('secret', cipher, false).decrypted, 'secret');
    assert.equal(crypto.encrypt('secret', cipher, true).decrypted, null);
  }
});

test('ECB repeats blocks and does not notice a change', () => {
  const { ciphertext } = crypto.encrypt('same 16 letters.'.repeat(2), 'aes-256-ecb', false);
  assert.equal(ciphertext.slice(0, 32), ciphertext.slice(32, 64));
  const changed = crypto.encrypt('same 16 letters.'.repeat(2), 'aes-256-ecb', true).decrypted;
  assert.ok(changed !== null && changed !== 'same 16 letters.'.repeat(2));
});

test('signatures verify, and fail when the message changes', () => {
  for (const algorithm of ['ed25519', 'ecdsa-p256', 'rsa-pss'] as const) {
    assert.equal(crypto.signText('hello', algorithm, false).valid, true);
    assert.equal(crypto.signText('hello', algorithm, true).valid, false);
  }
});

test('key agreement and key wrapping work, and fail when changed', () => {
  assert.equal(crypto.agreeOnKey(false).match, true);
  assert.equal(crypto.agreeOnKey(true).match, false);
  const wrapped = crypto.wrapKey(false);
  assert.equal(wrapped.unwrapped, wrapped.key);
  assert.equal(crypto.wrapKey(true).unwrapped, null);
});
