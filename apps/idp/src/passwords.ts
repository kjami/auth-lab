import { argon2, randomBytes, timingSafeEqual } from 'node:crypto';
import { promisify } from 'node:util';

const argon2Async = promisify(argon2);

/** 19 MiB and 2 passes: slow and memory-hungry on purpose, which is what makes guessing expensive. */
const MEMORY = 19456;
const PASSES = 2;

async function derive(password: string, salt: Buffer, memory: number, passes: number): Promise<Buffer> {
  return argon2Async('argon2id', { message: password, nonce: salt, parallelism: 1, tagLength: 32, memory, passes });
}

/** The result stores its own settings and salt, so the cost can be raised later without breaking old hashes. */
export async function hashPassword(password: string): Promise<string> {
  const salt = randomBytes(16);
  const hash = await derive(password, salt, MEMORY, PASSES);
  return `$argon2id$v=19$m=${MEMORY},t=${PASSES},p=1$${b64(salt)}$${b64(hash)}`;
}

export async function verifyPassword(password: string, stored: string): Promise<boolean> {
  const match = /^\$argon2id\$v=19\$m=(\d+),t=(\d+),p=1\$([^$]+)\$([^$]+)$/.exec(stored);
  if (!match) return false;
  const [, memory, passes, salt, expected] = match;
  const expectedHash = Buffer.from(expected!, 'base64');
  const actual = await derive(password, Buffer.from(salt!, 'base64'), Number(memory), Number(passes));
  return actual.length === expectedHash.length && timingSafeEqual(actual, expectedHash);
}

const b64 = (bytes: Buffer) => bytes.toString('base64').replace(/=+$/, '');
