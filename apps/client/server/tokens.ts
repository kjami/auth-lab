import { randomUUID } from 'node:crypto';
import { createLocalJWKSet, EncryptJWT, errors, exportJWK, generateKeyPair, jwtDecrypt, jwtVerify, SignJWT, type CryptoKey, type JWK } from 'jose';

export const ISSUER = 'http://localhost:4001';
export const AUDIENCE = 'notes-app';
export const ALGORITHMS = ['RS256', 'ES256', 'EdDSA'] as const;
export type Algorithm = (typeof ALGORITHMS)[number];
export type Claims = { subject: string; role: string; audience: string; expiresInSeconds: number };

type SigningKey = { kid: string; alg: Algorithm; privateKey: CryptoKey; publicJwk: JWK; current: boolean };

export class TokenLab {
  #keys: SigningKey[] = [];
  #encryption = generateKeyPair('RSA-OAEP-256');

  static async create(): Promise<TokenLab> {
    const lab = new TokenLab();
    for (const alg of ALGORITHMS) await lab.rotate(alg);
    return lab;
  }

  /** What an app publishes so that others can check its tokens. Public keys only. */
  jwks(): { keys: JWK[] } {
    return { keys: this.#keys.map((key) => key.publicJwk) };
  }
  keys() {
    return this.#keys.map(({ kid, alg, current }) => ({ kid, alg, current }));
  }

  /** New tokens use the new key. The old one stays published so that tokens already issued keep working. */
  async rotate(alg: Algorithm): Promise<void> {
    const { privateKey, publicKey } = await generateKeyPair(alg);
    const kid = `${alg.toLowerCase()}-${randomUUID().slice(0, 8)}`;
    for (const key of this.#keys) if (key.alg === alg) key.current = false;
    this.#keys.push({ kid, alg, privateKey, publicJwk: { ...(await exportJWK(publicKey)), kid, alg, use: 'sig' }, current: true });
  }
  retireOldKeys(): void {
    this.#keys = this.#keys.filter((key) => key.current);
  }

  async sign(alg: Algorithm, claims: Claims): Promise<string> {
    const key = this.#keys.find((candidate) => candidate.alg === alg && candidate.current)!;
    return new SignJWT({ role: claims.role })
      .setProtectedHeader({ alg, kid: key.kid, typ: 'JWT' })
      .setIssuer(ISSUER).setSubject(claims.subject).setAudience(claims.audience)
      .setIssuedAt().setExpirationTime(new Date(Date.now() + claims.expiresInSeconds * 1000))
      .sign(key.privateKey);
  }

  async encrypt(claims: Claims): Promise<string> {
    const { publicKey } = await this.#encryption;
    return new EncryptJWT({ role: claims.role })
      .setProtectedHeader({ alg: 'RSA-OAEP-256', enc: 'A256GCM', typ: 'JWT' })
      .setIssuer(ISSUER).setSubject(claims.subject).setAudience(claims.audience)
      .setIssuedAt().setExpirationTime(new Date(Date.now() + claims.expiresInSeconds * 1000))
      .encrypt(publicKey);
  }

  /** The verifier decides which algorithms, issuer and audience it accepts. It never takes the token's word for it. */
  async check(token: string): Promise<{ ok: boolean; reason: string; claims?: unknown }> {
    const expected = { issuer: ISSUER, audience: AUDIENCE };
    try {
      if (token.split('.').length === 5) {
        const { privateKey } = await this.#encryption;
        const { payload } = await jwtDecrypt(token, privateKey, { ...expected, keyManagementAlgorithms: ['RSA-OAEP-256'], contentEncryptionAlgorithms: ['A256GCM'] });
        return { ok: true, reason: 'Decrypted with the private key, and every claim checks out.', claims: payload };
      }
      const { payload } = await jwtVerify(token, createLocalJWKSet(this.jwks()), { ...expected, algorithms: [...ALGORITHMS] });
      return { ok: true, reason: 'The signature is valid, and every claim checks out.', claims: payload };
    } catch (error) {
      return { ok: false, reason: explain(error) };
    }
  }
}

function explain(error: unknown): string {
  if (error instanceof errors.JWTExpired) return 'The token has expired.';
  if (error instanceof errors.JWTClaimValidationFailed) {
    if (error.claim === 'aud') return 'The token was made for a different app (the audience is wrong).';
    return `The "${error.claim}" claim is missing or wrong.`;
  }
  if (error instanceof errors.JWSSignatureVerificationFailed) return 'The signature doesn’t match. The token was changed after it was signed.';
  if (error instanceof errors.JWKSNoMatchingKey) return 'No published key matches this token. Its key may have been retired.';
  if (error instanceof errors.JOSEAlgNotAllowed) return 'The token’s header names an algorithm this app doesn’t accept.';
  if (error instanceof errors.JWEDecryptionFailed) return 'The token couldn’t be decrypted. It was changed, or it was made for another key.';
  if (error instanceof errors.JOSENotSupported) return 'The token’s header names an algorithm this app doesn’t support.';
  return 'This isn’t a valid token.';
}
