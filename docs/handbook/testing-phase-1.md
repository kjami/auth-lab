# Test Phase 1 yourself

Each check says what to do and what you should see. Use Chrome if you can, since the DevTools steps are written for it. Use made-up details only.

## Start

Run `pnpm start` in the project folder, then open `http://localhost:4001`. Press Ctrl+C to stop.

To run every automated check at once, run `pnpm test`.

## 1. Cryptography

Open **Crypto** and try each card twice: once as it is, and once with its checkbox ticked.

| Do this | Expect |
| --- | --- |
| Run **Hash** | About 128 of 256 bits change |
| Run **Store a password** | SHA-256 matches both times; Argon2id and scrypt don't, and are far slower |
| **Encrypt** with AES-256-GCM and flip one bit | Refused |
| **Encrypt** with ECB | Highlighted repeating lines. Flip one bit and you get garbled text, not a refusal |
| **Sign**, then add a character | Refused |
| **Agree on a key**, then swap Bob's key | The two keys differ |

## 2. Passwords, cookies and sessions

Create an account at `http://localhost:4000/signup`.

**Scripts can't read the cookie**

1. On your account page, open DevTools with Option+Command+I.
2. Under **Application → Cookies → http://localhost:4000**, find `idp_session`. **HttpOnly** is ticked and **SameSite** is `Lax`.
3. In **Console**, run `document.cookie`. `idp_session` isn't in the result.

**Text stays text**

1. Set your bio to `<b>bold</b>` and save.
2. You see the tags themselves, not bold text.

**A form without the right token is refused**

1. In DevTools, open **Elements** and find `<input type="hidden" name="csrf">` inside the profile form.
2. Double-click its value, change it, and save your profile.
3. You see "Request refused", and nothing changed.

**A post from another origin is refused**

```bash
curl -i -X POST http://localhost:4000/account/profile -H 'Origin: http://other.example'
```

Expect `403 Forbidden`.

**Signing out really ends the session**

1. Copy the `idp_session` value from DevTools.
2. Run this with your value. It prints `Hello,` and your username.

```bash
curl -s http://localhost:4000/account -H 'Cookie: idp_session=PASTE_HERE' | grep Hello
```

3. Sign out in the browser and run it again. It prints nothing.

**Passwords aren't stored**

```bash
sqlite3 apps/idp/data/idp.db 'SELECT username, password_hash FROM users'
```

Expect a value starting with `$argon2id$`.

**Guessing gets locked out:** enter a wrong password 11 times. The last attempt tells you how long to wait. The lock lasts 5 minutes, or until you restart the app.

## 3. TOTP and recovery codes

1. On your account page, choose **Set up an authenticator**. Scan the QR code with an authenticator app, or type in the key.
2. Enter the code, then save the recovery codes.
3. Sign out and sign in straight away with **the same code**. It says the code was already used.
4. Wait for the next code. It works.
5. Sign out and sign in with a recovery code. It works, and your account page shows 9 left.
6. Try that recovery code again. It's refused.
7. Enter wrong codes until the account locks. Use up to five in a row; the next attempt is refused even if it's correct.

## 4. Tokens

Open **Tokens** and make a signed token before each check.

| Do this | Expect |
| --- | --- |
| **Check token** | Accepted |
| **Change the role to admin**, then check | Refused: the signature doesn't match |
| **Remove the signature**, then check | Refused: algorithm not accepted |
| Make one that expired a minute ago, then check | Refused: expired |
| Set **Meant for** to `other-app`, sign, then check | Refused: made for a different app |
| Choose **Encrypt (JWE)** | Only the header is readable, but checking it succeeds |
| Sign one, add a **New key**, then check | Still accepted |
| **Retire old keys**, then check it again | Refused: no matching key |

## Start again

To delete your test accounts, stop the app and delete the `apps/idp/data` folder.
