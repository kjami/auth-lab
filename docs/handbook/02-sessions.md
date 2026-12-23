# 2. Passwords, cookies and sessions

HTTP doesn't remember who you are between requests. After you sign in, the server gives your browser a random ID, and the browser sends it back every time.

```mermaid
sequenceDiagram
  participant B as Browser
  participant S as Identity provider
  participant D as Database
  B->>S: Username and password
  S->>D: Get the password hash
  Note over S: Argon2id check
  S->>D: Save the hash of a new session ID
  S->>B: Set-Cookie: idp_session=random ID
  B->>S: GET /account, cookie sent automatically
  S->>D: Look up the session
  S->>B: Your account page
```

## The protections

| Protection | What it stops |
| --- | --- |
| Argon2id password hash | A stolen database being turned back into passwords cheaply |
| Random session ID, stored hashed | Guessing an ID, or using one from a stolen database |
| New ID at each sign-in step | Someone planting an ID before you sign in |
| `HttpOnly` cookie | Scripts reading the session ID |
| Escaped output and Content Security Policy | **XSS:** someone's text running as code in your page |
| `SameSite=Lax`, origin check and hidden form token | **CSRF:** another site using your cookie to submit a form as you |
| Lockout after 10 wrong passwords | Fast guessing |

Several protections overlap on purpose, so one mistake isn't enough to cause harm. `HttpOnly`, for example, doesn't prevent XSS; it only limits what a script could take.

## In a real system

- Use HTTPS, add `Secure`, and name the cookie with the `__Host-` prefix. The lab leaves these out because it runs over plain HTTP on your own machine.
- Keep login errors vague, as the lab does, so they don't confirm which usernames exist. The sign-up page still reveals taken usernames; real sites often confirm by email instead.
- Locking an account also lets someone lock out its owner. Larger sites combine limits by account, device and network.

Code: `apps/idp/src/app.ts`, `sessions.ts`, `passwords.ts`
