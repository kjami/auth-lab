import assert from 'node:assert/strict';
import { test } from 'node:test';
import { base32Decode, base32Encode, codeForStep, currentStep, matchingStep, newRecoveryCodes } from '../src/totp.ts';

const secret = base32Encode(Buffer.from('12345678901234567890'));

test('matches the published RFC 6238 examples', () => {
  const examples: Array<[number, string]> = [[59, '94287082'], [1111111109, '07081804'], [1111111111, '14050471'], [1234567890, '89005924'], [2000000000, '69279037'], [20000000000, '65353130']];
  for (const [seconds, code] of examples) assert.equal(codeForStep(secret, currentStep(seconds * 1000), 8), code);
});

test('base32 round-trips', () => assert.equal(base32Decode(secret).toString(), '12345678901234567890'));

test('allows one step of clock drift and no more', () => {
  const now = 1_800_000_000_000;
  const step = currentStep(now);
  for (const drift of [-1, 0, 1]) assert.equal(matchingStep(secret, codeForStep(secret, step + drift), now), step + drift);
  for (const drift of [-2, 2]) assert.equal(matchingStep(secret, codeForStep(secret, step + drift), now), undefined);
});

test('makes ten different recovery codes', () => {
  const codes = newRecoveryCodes();
  assert.equal(new Set(codes).size, 10);
  for (const code of codes) assert.match(code, /^[A-Z2-7]{5}-[A-Z2-7]{5}$/);
});
