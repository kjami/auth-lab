import type { DatabaseSync } from 'node:sqlite';
import { Hono, type Context } from 'hono';
import { deleteCookie, getCookie, setCookie } from 'hono/cookie';
import QRCode from 'qrcode';
import { IDP_ORIGIN, labCss, onlyHost, sameOriginPosts } from '@auth-lab/shared';
import type { User } from './db.ts';
import { FailureLimiter } from './limiter.ts';
import * as pages from './pages.ts';
import { hashPassword, verifyPassword } from './passwords.ts';
import { Sessions, sha256, type Session } from './sessions.ts';
import { matchingStep, newRecoveryCodes, newTotpSecret, normalizeRecoveryCode, otpauthUri } from './totp.ts';

const COOKIE = 'idp_session';
const LOCK_MS = 5 * 60 * 1000;
const WRONG_LOGIN = 'That username and password don’t match.';

export function createIdp(db: DatabaseSync, now: () => number = Date.now) {
  const app = new Hono();
  const sessions = new Sessions(db, now);
  const passwordLimiter = new FailureLimiter(10, LOCK_MS, now);
  const codeLimiter = new FailureLimiter(5, LOCK_MS, now);
  // Checked when the username is unknown, so that both cases take the same time.
  const decoyHash = hashPassword('no account has this password');

  const userByName = (name: string) => db.prepare('SELECT * FROM users WHERE username = ?').get(name) as User | undefined;
  const userById = (id: number) => db.prepare('SELECT * FROM users WHERE id = ?').get(id) as User;

  const field = async (c: Context, name: string) => {
    const value = (await c.req.parseBody())[name];
    return typeof value === 'string' ? value : '';
  };
  const current = (c: Context, stage: Session['stage']) => {
    const session = sessions.find(getCookie(c, COOKIE));
    return session?.stage === stage ? session : undefined;
  };
  /** Every sign-in step gets a brand new ID, so an ID planted or seen earlier is worthless afterwards. */
  const startSession = (c: Context, userId: number, stage: Session['stage']) => {
    const old = sessions.find(getCookie(c, COOKIE));
    if (old) sessions.revoke(old);
    setCookie(c, COOKIE, sessions.create(userId, stage), {
      httpOnly: true, // scripts cannot read it
      sameSite: 'Lax', // not sent with form posts from other sites
      path: '/',
      // A real HTTPS site also sets `secure: true` and names the cookie `__Host-...`.
    });
  };
  /** The second CSRF defence: a value from our own page that another site cannot read. */
  const csrfOk = async (c: Context, session: Session) => (await field(c, 'csrf')) === session.csrf_token;
  const csrfRefused = (c: Context) =>
    c.html(pages.messagePage('Request refused', 'The form’s hidden CSRF token was missing or wrong. Nothing was changed.'), 403);

  app.use(onlyHost(IDP_ORIGIN));
  app.use(async (c, next) => {
    await next();
    // Even if some markup slipped through, the browser would refuse to run scripts on these pages.
    c.header('Content-Security-Policy', "default-src 'none'; style-src 'self'; img-src data:; form-action 'self'; base-uri 'none'; frame-ancestors 'none'");
    c.header('X-Content-Type-Options', 'nosniff');
    c.header('Referrer-Policy', 'same-origin');
    c.header('Cache-Control', 'no-store');
  });
  app.use(sameOriginPosts(IDP_ORIGIN));

  app.get('/lab.css', (c) => c.body(labCss, 200, { 'Content-Type': 'text/css' }));
  app.get('/', (c) => c.redirect('/account'));

  app.get('/signup', (c) => c.html(pages.signupPage()));
  app.post('/signup', async (c) => {
    const username = (await field(c, 'username')).trim().toLowerCase();
    const email = (await field(c, 'email')).trim();
    const password = await field(c, 'password');
    const refuse = (message: string) => c.html(pages.signupPage(message, username, email), 400);
    if (!/^[a-z0-9_-]{3,30}$/.test(username)) return refuse('Use 3 to 30 letters, numbers, dashes or underscores for the username.');
    if (!/^\S+@\S+$/.test(email)) return refuse('Enter an email address, such as sam@example.com.');
    if (password.length < 8 || password.length > 128) return refuse('Use 8 to 128 characters for the password.');
    const hash = await hashPassword(password);
    if (userByName(username)) return refuse('That username is taken.');
    const { lastInsertRowid } = db.prepare('INSERT INTO users (username, password_hash, email) VALUES (?, ?, ?)').run(username, hash, email);
    startSession(c, Number(lastInsertRowid), 'signed_in');
    return c.redirect('/account', 303);
  });

  app.get('/login', (c) => c.html(pages.loginPage()));
  app.post('/login', async (c) => {
    const username = (await field(c, 'username')).trim().toLowerCase();
    const password = await field(c, 'password');
    const wait = passwordLimiter.lockedFor(username);
    if (wait) return c.html(pages.loginPage(`Too many wrong passwords. Try again in ${wait} seconds.`, username), 429);
    passwordLimiter.fail(username); // counted before the slow check, so parallel attempts can't slip past
    const user = userByName(username);
    const correct = await verifyPassword(password, user?.password_hash ?? (await decoyHash));
    if (!user || !correct) return c.html(pages.loginPage(WRONG_LOGIN, username), 401);
    passwordLimiter.clear(username);
    startSession(c, user.id, user.totp_secret ? 'needs_code' : 'signed_in');
    return c.redirect(user.totp_secret ? '/login/code' : '/account', 303);
  });

  app.get('/login/code', (c) => {
    const session = current(c, 'needs_code');
    return session ? c.html(pages.codePage(session.csrf_token)) : c.redirect('/login');
  });
  app.post('/login/code', async (c) => {
    const session = current(c, 'needs_code');
    if (!session) return c.redirect('/login', 303);
    if (!(await csrfOk(c, session))) return csrfRefused(c);
    const code = (await field(c, 'code')).trim();
    const user = userById(session.user_id);
    const key = String(user.id);
    const wait = codeLimiter.lockedFor(key);
    if (wait) return c.html(pages.codePage(session.csrf_token, `Too many wrong codes. Try again in ${wait} seconds.`), 429);

    const step = matchingStep(user.totp_secret!, code, now());
    if (step !== undefined && step <= user.totp_last_step) {
      codeLimiter.fail(key);
      return c.html(pages.codePage(session.csrf_token, 'That code was already used. Wait for the next one.'), 401);
    }
    if (step !== undefined) {
      db.prepare('UPDATE users SET totp_last_step = ? WHERE id = ?').run(step, user.id);
    } else {
      // Deleting the recovery code is what makes it single-use.
      const { changes } = db.prepare('DELETE FROM recovery_codes WHERE user_id = ? AND code_hash = ?').run(user.id, sha256(normalizeRecoveryCode(code)));
      if (!changes) {
        codeLimiter.fail(key);
        return c.html(pages.codePage(session.csrf_token, 'That code isn’t right.'), 401);
      }
    }
    codeLimiter.clear(key);
    startSession(c, user.id, 'signed_in');
    return c.redirect('/account', 303);
  });

  const showAccount = (c: Context, session: Session, notice?: string) => {
    const user = userById(session.user_id);
    const { left } = db.prepare('SELECT count(*) AS left FROM recovery_codes WHERE user_id = ?').get(user.id) as { left: number };
    return c.html(pages.accountPage({ username: user.username, email: user.email, bio: user.bio, twoFactor: user.totp_secret !== null, recoveryLeft: left, csrf: session.csrf_token, expiresAt: new Date(session.expires_at), notice }));
  };

  app.get('/account', (c) => {
    const session = current(c, 'signed_in');
    return session ? showAccount(c, session) : c.redirect('/login');
  });

  /** Registers a form post that needs a signed-in session and a valid CSRF token. */
  const signedInPost = (path: string, handler: (c: Context, session: Session) => Promise<Response> | Response) =>
    app.post(path, async (c) => {
      const session = current(c, 'signed_in');
      if (!session) return c.html(pages.messagePage('Not signed in', 'No valid session cookie arrived with this request.'), 401);
      if (!(await csrfOk(c, session))) return csrfRefused(c);
      return handler(c, session);
    });

  signedInPost('/account/profile', async (c, session) => {
    const email = (await field(c, 'email')).trim();
    const bio = (await field(c, 'bio')).slice(0, 500);
    if (!/^\S+@\S+$/.test(email)) return c.html(pages.messagePage('Profile not saved', 'Enter an email address, such as sam@example.com.'), 400);
    db.prepare('UPDATE users SET email = ?, bio = ? WHERE id = ?').run(email, bio, session.user_id);
    return showAccount(c, session, 'Profile saved.');
  });

  const showEnrolment = async (c: Context, session: Session, secret: string, error?: string) => {
    const svg = await QRCode.toString(otpauthUri(secret, userById(session.user_id).username), { type: 'svg', margin: 1 });
    const image = `data:image/svg+xml;base64,${Buffer.from(svg).toString('base64')}`;
    return c.html(pages.enrolPage(session.csrf_token, image, secret, error), error ? 400 : 200);
  };
  signedInPost('/account/two-factor', (c, session) => {
    if (userById(session.user_id).totp_secret) return c.redirect('/account', 303);
    const secret = newTotpSecret();
    sessions.setPendingTotp(session, secret);
    return showEnrolment(c, session, secret);
  });
  // The secret takes effect only after one correct code, so a failed scan can't lock anyone out.
  signedInPost('/account/two-factor/confirm', async (c, session) => {
    const secret = session.pending_totp_secret;
    if (!secret) return c.redirect('/account', 303);
    const step = matchingStep(secret, (await field(c, 'code')).trim(), now());
    if (step === undefined) return showEnrolment(c, session, secret, 'That code isn’t right. Check your device’s clock and try the newest code.');
    const codes = newRecoveryCodes();
    db.prepare('UPDATE users SET totp_secret = ?, totp_last_step = ? WHERE id = ?').run(secret, step, session.user_id);
    const insert = db.prepare('INSERT INTO recovery_codes (user_id, code_hash) VALUES (?, ?)');
    for (const code of codes) insert.run(session.user_id, sha256(normalizeRecoveryCode(code)));
    sessions.setPendingTotp(session, null);
    return c.html(pages.recoveryPage(codes));
  });
  signedInPost('/account/two-factor/off', async (c, session) => {
    const user = userById(session.user_id);
    const wait = passwordLimiter.lockedFor(user.username);
    if (wait) return c.html(pages.messagePage('Too many wrong passwords', `Try again in ${wait} seconds.`), 429);
    passwordLimiter.fail(user.username);
    if (!(await verifyPassword(await field(c, 'password'), user.password_hash))) return c.html(pages.messagePage('Still on', 'That password isn’t right, so two-factor sign-in is still on.'), 401);
    passwordLimiter.clear(user.username);
    db.prepare('UPDATE users SET totp_secret = NULL, totp_last_step = 0 WHERE id = ?').run(user.id);
    db.prepare('DELETE FROM recovery_codes WHERE user_id = ?').run(user.id);
    return showAccount(c, session, 'Two-factor sign-in is off.');
  });

  signedInPost('/logout', (c, session) => {
    sessions.revoke(session);
    deleteCookie(c, COOKIE, { path: '/' });
    return c.redirect('/login', 303);
  });

  return app;
}
