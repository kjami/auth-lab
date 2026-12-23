# 4. Tokens: JWT, JWS and JWE

A session ID means nothing without the server's database. A token carries its facts with it, so another app can check it without asking.

| Name | Meaning |
| --- | --- |
| JWT | A set of claims, such as who the user is and when it expires |
| JWS | A signed token: 3 parts, readable by anyone, changes are detected |
| JWE | An encrypted token: 5 parts, readable only with the private key |
| JWKS | The list of public keys an app publishes so others can check its tokens |

```mermaid
sequenceDiagram
  participant I as Issuer
  participant U as User's app
  participant A as API
  I->>U: Signed token
  U->>A: Request with the token
  A->>I: Get public keys (JWKS), then keep them
  Note over A: Check algorithm, signature, issuer, audience and expiry
  A->>U: Data, or a refusal
```

## What the exercises show

- **Anyone can read a signed token.** Never put secrets in one.
- **Changing a claim breaks the signature.**
- **`alg: none` is refused** because the app has its own list of accepted algorithms. Some early libraries trusted the token's header instead.
- **A valid signature isn't enough.** A real token made for another app must be refused too, which is what the audience is for.
- **Key rotation:** the old key stays published until its tokens expire. Retire it early and those tokens stop working.

## Session or token?

| | Session ID | Signed token |
| --- | --- | --- |
| Where the facts live | On the server | In the token |
| Cancel immediately | Easy: delete the record | Hard: wait for expiry or keep a block list |
| Checked by other apps | They must ask the server | They only need the public key |

For one website, sessions are usually simpler. Tokens suit many services, and are kept short-lived because they're hard to cancel. A cookie can carry either.

Code: `apps/client/server/tokens.ts`
