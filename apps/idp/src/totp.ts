import { createHmac, randomBytes, timingSafeEqual } from 'node:crypto';

/**
 * TOTP (RFC 6238), written out by hand.
 * The server and the authenticator app share a secret. Both compute HMAC(secret, current 30-second step)
 * and shorten the result to 6 digits. No network is involved.
 */
const STEP_SECONDS = 30;
const ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

export const currentStep = (nowMs: number) => Math.floor(nowMs / 1000 / STEP_SECONDS);

/** Authenticator apps expect the secret as base32: 5 bits per letter. */
export function base32Encode(bytes: Uint8Array): string {
  const bits = [...bytes].map((byte) => byte.toString(2).padStart(8, '0')).join('');
  return (bits.match(/.{1,5}/g) ?? []).map((chunk) => ALPHABET[parseInt(chunk.padEnd(5, '0'), 2)]).join('');
}

export function base32Decode(text: string): Buffer {
  const bits = [...text].map((letter) => ALPHABET.indexOf(letter).toString(2).padStart(5, '0')).join('');
  return Buffer.from((bits.match(/.{8}/g) ?? []).map((byte) => parseInt(byte, 2)));
}

export const newTotpSecret = () => base32Encode(randomBytes(20));

export function codeForStep(secret: string, step: number, digits = 6): string {
  // 1. The step number, as 8 bytes, is the message.
  const message = Buffer.alloc(8);
  message.writeBigUInt64BE(BigInt(step));
  // 2. HMAC proves knowledge of the secret without revealing it. SHA-1 is still sound inside HMAC.
  const mac = createHmac('sha1', base32Decode(secret)).update(message).digest();
  // 3. The last 4 bits choose which 4 bytes to keep; dropping the top bit avoids sign confusion.
  const offset = mac[mac.length - 1]! & 0x0f;
  const number = mac.readUInt32BE(offset) & 0x7fffffff;
  // 4. Keep the last 6 decimal digits.
  return String(number % 10 ** digits).padStart(digits, '0');
}

/**
 * Returns the step a code belongs to, or undefined if it is wrong.
 * One step either side is allowed for clock drift. The caller must remember the step to refuse reuse.
 */
export function matchingStep(secret: string, code: string, nowMs: number): number | undefined {
  if (!/^\d{6}$/.test(code)) return undefined;
  const now = currentStep(nowMs);
  return [now, now - 1, now + 1].find((step) => timingSafeEqual(Buffer.from(codeForStep(secret, step)), Buffer.from(code)));
}

export function otpauthUri(secret: string, username: string): string {
  const issuer = 'Auth Lab';
  const query = `secret=${secret}&issuer=${encodeURIComponent(issuer)}&algorithm=SHA1&digits=6&period=${STEP_SECONDS}`;
  return `otpauth://totp/${encodeURIComponent(issuer)}:${encodeURIComponent(username)}?${query}`;
}

/** 50 random bits each. Shown once; only hashes are stored. */
export const newRecoveryCodes = () =>
  Array.from({ length: 10 }, () => base32Encode(randomBytes(7)).slice(0, 10).replace(/^(.{5})/, '$1-'));
export const normalizeRecoveryCode = (code: string) => code.toUpperCase().replace(/[^A-Z2-7]/g, '');
