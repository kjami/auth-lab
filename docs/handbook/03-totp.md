# 3. TOTP and recovery codes

A password is something you know. TOTP adds something you have: a secret stored in your authenticator app. The app and the server each work out the same 6-digit code from that secret and the current time.

```mermaid
sequenceDiagram
  participant A as Authenticator app
  participant U as You
  participant S as Identity provider
  Note over S,A: Setup: the QR code shares a secret once
  U->>S: Username and password
  S->>U: Ask for a code
  Note over A: HMAC(secret, current 30 seconds)
  A->>U: 6 digits
  U->>S: 6 digits
  Note over S: Same calculation, then compare
  S->>U: Signed in
```

The app needs no network connection, because time is the only thing that changes.

## The protections

- **Each code works once.** The server remembers the last 30-second step it accepted.
- **Five wrong codes lock the account for 5 minutes.** Six digits is only a million possibilities, so unlimited guessing would eventually work.
- **A password alone gets you nowhere.** Until the code is right, the session can only reach the code page.
- **Recovery codes work once** and are stored only as hashes.

## What TOTP doesn't stop

A convincing fake login page can ask for your password and code, then use them straight away. TOTP can't tell which site you typed the code into. Passkeys can, because the browser ties each one to a site. That's milestone 9.

## In a real system

- The server must be able to read TOTP secrets, so encrypt them with a key kept outside the database. The lab stores them unencrypted.
- Prefer passkeys where you can, and keep TOTP as a fallback.

Code: `apps/idp/src/totp.ts`, which is written by hand and short enough to read in full
