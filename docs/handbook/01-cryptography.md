# 1. Cryptography basics

Auth relies on four separate jobs. "Encryption" is only one of them.

| Job | Question | Use |
| --- | --- | --- |
| Hash | Is this the same data? | SHA-256; Argon2id or scrypt for passwords |
| Encrypt | Can I hide this? | AES-256-GCM, ChaCha20-Poly1305 |
| Sign | Who wrote this, and has it changed? | Ed25519, ECDSA P-256, RSA-PSS |
| Agree on or wrap a key | How do we share a secret? | X25519, RSA-OAEP |

## How they work together

HTTPS uses all four when your browser opens a site. Simplified:

```mermaid
sequenceDiagram
  participant B as Browser
  participant S as Website
  B->>S: My temporary public key
  S->>B: My temporary public key, certificate and signature
  Note over B: Check the signature and certificate
  Note over B,S: Both work out the same secret key
  B->>S: Encrypted request
  S->>B: Encrypted response
```

## What the exercises show

- **Hash:** one changed bit changes about half the result, so a hash works as a fingerprint.
- **Store a password:** a fast hash lets someone who steals the database test huge numbers of guesses. A slow one makes each guess expensive, and a random salt means equal passwords get different hashes.
- **Encrypt:** AES-GCM refuses changed data. ECB doesn't notice, and also shows which blocks repeat.
- **Sign:** the private key signs and the public key checks. The message itself stays readable.
- **Agree on a key:** if someone swaps a public key on the way, the two sides end up with different keys. Certificates and signatures exist to catch that.

## In a real system

- Use a well-known library and its defaults. Don't design your own scheme.
- Never reuse a nonce with the same AES-GCM key.
- RSA needs at least 2048 bits. MD5, SHA-1 signatures, DES and ECB shouldn't be used.
- A large quantum computer would break today's RSA and elliptic curves. ML-KEM and ML-DSA are the replacements now being adopted.

Code: `apps/client/server/crypto.ts`
