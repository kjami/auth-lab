import {
  argon2Sync, createCipheriv, createDecipheriv, createHash, createPublicKey, diffieHellman, generateKeyPairSync,
  constants, hkdfSync, privateDecrypt, publicEncrypt, randomBytes, scryptSync, sign, timingSafeEqual, verify,
} from 'node:crypto';

/** Every function returns plain values to show on screen. Keys are made fresh each time and thrown away. */
const hex = (bytes: Uint8Array) => Buffer.from(bytes).toString('hex');
const flipBit = (bytes: Buffer) => {
  const copy = Buffer.from(bytes);
  copy[0]! ^= 1;
  return copy;
};
const attempt = <T>(work: () => T): { ok: true; value: T } | { ok: false } => {
  try {
    return { ok: true, value: work() };
  } catch {
    return { ok: false };
  }
};

export function hash(text: string) {
  const original = createHash('sha256').update(text).digest();
  const bytes = Buffer.from(text);
  const changed = createHash('sha256').update(bytes.length ? flipBit(bytes) : Buffer.from('x')).digest();
  const differingBits = [...original].reduce((sum, byte, i) => sum + (byte ^ changed[i]!).toString(2).replaceAll('0', '').length, 0);
  return { original: hex(original), changed: hex(changed), differingBits };
}

const slowHashes = {
  Argon2id: (password: string, salt: Buffer) => argon2Sync('argon2id', { message: password, nonce: salt, parallelism: 1, tagLength: 32, memory: 19456, passes: 2 }),
  scrypt: (password: string, salt: Buffer) => scryptSync(password, salt, 32, { N: 2 ** 15, r: 8, p: 3, maxmem: 64 * 1024 * 1024 }),
};

/** Shows salts at work, and measures how long one hash takes on this machine. */
export function storePassword(password: string) {
  const time = (rounds: number, work: () => unknown) => {
    const start = performance.now();
    for (let i = 0; i < rounds; i++) work();
    return (performance.now() - start) / rounds;
  };
  const sha = () => createHash('sha256').update(password).digest();
  return [
    { name: 'SHA-256', first: hex(sha()), second: hex(sha()), milliseconds: time(20000, sha) },
    ...Object.entries(slowHashes).map(([name, derive]) => ({
      name,
      first: hex(derive(password, randomBytes(16))),
      second: hex(derive(password, randomBytes(16))),
      milliseconds: time(3, () => derive(password, randomBytes(16))),
    })),
  ];
}

export type Cipher = 'aes-256-gcm' | 'chacha20-poly1305' | 'aes-256-ecb';

export function encrypt(text: string, cipher: Cipher, tamper: boolean) {
  const key = randomBytes(32);
  if (cipher === 'aes-256-ecb') {
    const encryptor = createCipheriv(cipher, key, null);
    const ciphertext = Buffer.concat([encryptor.update(text, 'utf8'), encryptor.final()]);
    const received = tamper ? flipBit(ciphertext) : ciphertext;
    const opened = attempt(() => {
      const decryptor = createDecipheriv(cipher, key, null);
      return Buffer.concat([decryptor.update(received), decryptor.final()]).toString();
    });
    return { nonce: null, tag: null, ciphertext: hex(received), decrypted: opened.ok ? opened.value : null };
  }
  const nonce = randomBytes(12); // must never repeat with the same key
  const encryptor = createCipheriv(cipher as 'aes-256-gcm', key, nonce, { authTagLength: 16 });
  const ciphertext = Buffer.concat([encryptor.update(text, 'utf8'), encryptor.final()]);
  const tag = encryptor.getAuthTag();
  const received = tamper && ciphertext.length ? flipBit(ciphertext) : ciphertext;
  const opened = attempt(() => {
    const decryptor = createDecipheriv(cipher as 'aes-256-gcm', key, nonce, { authTagLength: 16 });
    decryptor.setAuthTag(tag);
    return Buffer.concat([decryptor.update(received), decryptor.final()]).toString();
  });
  return { nonce: hex(nonce), tag: hex(tag), ciphertext: hex(received), decrypted: opened.ok ? opened.value : null };
}

export type Signer = 'ed25519' | 'ecdsa-p256' | 'rsa-pss';

export function signText(text: string, algorithm: Signer, tamper: boolean) {
  const { privateKey, publicKey } =
    algorithm === 'ed25519' ? generateKeyPairSync('ed25519')
    : algorithm === 'ecdsa-p256' ? generateKeyPairSync('ec', { namedCurve: 'P-256' })
    : generateKeyPairSync('rsa', { modulusLength: 2048 });
  const digest = algorithm === 'ed25519' ? null : 'sha256';
  const padding = algorithm === 'rsa-pss' ? { padding: constants.RSA_PKCS1_PSS_PADDING, saltLength: 32 } : {};
  const signature = sign(digest, Buffer.from(text), { key: privateKey, ...padding });
  const received = tamper ? `${text}!` : text;
  return {
    publicKey: publicKey.export({ type: 'spki', format: 'pem' }).toString(),
    signature: hex(signature),
    signatureBytes: signature.length,
    received,
    valid: verify(digest, Buffer.from(received), { key: publicKey, ...padding }, signature),
  };
}

/** X25519: both sides send only a public key, and both compute the same secret. */
export function agreeOnKey(tamper: boolean) {
  const alice = generateKeyPairSync('x25519');
  const bob = generateKeyPairSync('x25519');
  const bobKeyReceived = tamper ? generateKeyPairSync('x25519').publicKey : bob.publicKey;
  // The raw result is not used directly: HKDF turns it into a proper encryption key.
  const derive = (privateKey: typeof alice.privateKey, publicKey: typeof alice.publicKey) =>
    Buffer.from(hkdfSync('sha256', diffieHellman({ privateKey, publicKey }), '', 'auth-lab demo', 32));
  const aliceKey = derive(alice.privateKey, bobKeyReceived);
  const bobKey = derive(bob.privateKey, alice.publicKey);
  const raw = (key: typeof alice.publicKey) => hex(createPublicKey(key.export({ type: 'spki', format: 'pem' })).export({ type: 'spki', format: 'der' }).subarray(-32));
  return { alicePublic: raw(alice.publicKey), bobPublic: raw(bobKeyReceived), aliceKey: hex(aliceKey), bobKey: hex(bobKey), match: timingSafeEqual(aliceKey, bobKey) };
}

/** RSA-OAEP: one side picks the key and sends it, encrypted, to the other. */
export function wrapKey(tamper: boolean) {
  const { privateKey, publicKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });
  const oaep = { padding: constants.RSA_PKCS1_OAEP_PADDING, oaepHash: 'sha256' };
  const key = randomBytes(32);
  const wrapped = publicEncrypt({ key: publicKey, ...oaep }, key);
  const received = tamper ? flipBit(wrapped) : wrapped;
  const opened = attempt(() => privateDecrypt({ key: privateKey, ...oaep }, received));
  return { key: hex(key), wrapped: hex(received), unwrapped: opened.ok ? hex(opened.value) : null };
}
