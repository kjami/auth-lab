import assert from 'node:assert/strict';
import { test } from 'node:test';
import { IDP_ORIGIN } from '@auth-lab/shared';
import { createIdp } from '../src/app.ts';
import { openDatabase } from '../src/db.ts';
import { codeForStep, currentStep } from '../src/totp.ts';

const PASSWORD = 'made-up test password';

/** A tiny browser: remembers one cookie, sends the right Origin, and copies hidden tokens out of forms. */
function lab() {
  const db = openDatabase(':memory:');
  const clock = { now: 1_800_000_000_000 };
  const app = createIdp(db, () => clock.now);
  let cookie = '';
  let csrf = '';
  const send = async (path: string, init: RequestInit = {}, headers: Record<string, string> = {}) => {
    const response = await app.request(IDP_ORIGIN + path, { ...init, headers: { ...(cookie && { cookie }), ...headers } });
    const setCookie = response.headers.get('set-cookie');
    if (setCookie) cookie = setCookie.split(';')[0]!;
    const body = await response.text();
    csrf = /name="csrf" value="([^"]+)"/.exec(body)?.[1] ?? csrf;
    return { status: response.status, headers: response.headers, location: response.headers.get('location'), setCookie, body };
  };
  const browser = {
    db, clock,
    get cookie() { return cookie; },
    set cookie(value: string) { cookie = value; },
    get: (path: string) => send(path),
    post: (path: string, fields: Record<string, string> = {}, headers: Record<string, string> = {}) =>
      send(path, { method: 'POST', body: new URLSearchParams({ csrf, ...fields }) }, { origin: IDP_ORIGIN, ...headers }),
    async signUp() {
      const response = await browser.post('/signup', { username: 'sam', email: 'sam@example.com', password: PASSWORD });
      await browser.get('/account');
      return response;
    },
    login: (password = PASSWORD) => browser.post('/login', { username: 'sam', password }),
    async enrol() {
      const page = await browser.post('/account/two-factor');
      const secret = /<code>([A-Z2-7]{32})<\/code>/.exec(page.body)![1]!;
      const code = () => codeForStep(secret, currentStep(clock.now));
      const used = code();
      const done = await browser.post('/account/two-factor/confirm', { code: used });
      return { code, used, recovery: done.body.match(/[A-Z2-7]{5}-[A-Z2-7]{5}/g)! };
    },
    async signOut() {
      await browser.get('/account');
      return browser.post('/logout');
    },
  };
  return browser;
}

test('sign up, refresh, sign out and sign in again', async () => {
  const browser = lab();
  assert.equal((await browser.signUp()).location, '/account');
  assert.match((await browser.get('/account')).body, /Hello, sam/);
  await browser.signOut();
  assert.equal((await browser.get('/account')).location, '/login');
  assert.equal((await browser.login()).location, '/account');
});

test('the password and session ID are never stored as they are', async () => {
  const browser = lab();
  await browser.signUp();
  const stored = JSON.stringify([browser.db.prepare('SELECT * FROM users').all(), browser.db.prepare('SELECT * FROM sessions').all()]);
  assert.match(stored, /\$argon2id\$/);
  assert.ok(!stored.includes(PASSWORD));
  assert.ok(!stored.includes(browser.cookie.split('=')[1]!));
});

test('the session cookie is hidden from scripts and limited to this site', async () => {
  const { setCookie } = await lab().signUp();
  assert.match(setCookie!, /HttpOnly/);
  assert.match(setCookie!, /SameSite=Lax/);
});

test('a copied session stops working after sign out', async () => {
  const browser = lab();
  await browser.signUp();
  const copy = browser.cookie;
  await browser.signOut();
  browser.cookie = copy;
  assert.equal((await browser.get('/account')).location, '/login');
});

test('a session expires after 8 hours', async () => {
  const browser = lab();
  await browser.signUp();
  browser.clock.now += 8 * 60 * 60 * 1000;
  assert.equal((await browser.get('/account')).location, '/login');
});

test('signing in replaces the session ID', async () => {
  const browser = lab();
  await browser.signUp();
  const before = browser.cookie;
  await browser.login();
  assert.notEqual(browser.cookie, before);
  browser.cookie = before;
  assert.equal((await browser.get('/account')).location, '/login');
});

test('markup in a bio is shown as text, and scripts are blocked by policy', async () => {
  const browser = lab();
  await browser.signUp();
  const page = await browser.post('/account/profile', { email: 'sam@example.com', bio: '<b>bold</b>' });
  assert.ok(page.body.includes('&lt;b&gt;bold&lt;/b&gt;'));
  assert.ok(!page.body.includes('<b>bold</b>'));
  assert.match(page.headers.get('content-security-policy')!, /default-src 'none'/);
});

test('posts from another origin, or without the hidden token, change nothing', async () => {
  const browser = lab();
  await browser.signUp();
  const fields = { email: 'changed@example.com', bio: '' };
  assert.equal((await browser.post('/account/profile', fields, { origin: 'http://other.example' })).status, 403);
  assert.equal((await browser.post('/account/profile', { ...fields, csrf: 'wrong' })).status, 403);
  assert.ok(!(await browser.get('/account')).body.includes('changed@example.com'));
});

test('unknown host names are refused', async () => {
  const app = createIdp(openDatabase(':memory:'));
  assert.equal((await app.request('http://other.example/login')).status, 421);
});

test('wrong passwords give one message and lock after ten', async () => {
  const browser = lab();
  await browser.signUp();
  const unknown = await browser.post('/login', { username: 'nobody', password: 'wrong password' });
  const wrong = await browser.login('wrong password');
  const message = /role="alert">([^<]+)</;
  assert.equal(message.exec(unknown.body)![1], message.exec(wrong.body)![1]);
  for (let i = 0; i < 9; i++) await browser.login('wrong password');
  assert.equal((await browser.login()).status, 429);
  browser.clock.now += 5 * 60 * 1000;
  assert.equal((await browser.login()).location, '/account');
});

test('two-factor sign-in needs a code, and each code works once', async () => {
  const browser = lab();
  await browser.signUp();
  const { code, used } = await browser.enrol();
  await browser.signOut();
  assert.equal((await browser.login()).location, '/login/code');
  assert.equal((await browser.get('/account')).location, '/login', 'a password alone is not enough');
  await browser.get('/login/code');
  assert.match((await browser.post('/login/code', { code: used })).body, /already used/);
  browser.clock.now += 30_000;
  assert.equal((await browser.post('/login/code', { code: code() })).location, '/account');
});

test('wrong codes lock the account, even for a correct code or a fresh login', async () => {
  const browser = lab();
  await browser.signUp();
  const { code } = await browser.enrol();
  await browser.signOut();
  await browser.login();
  await browser.get('/login/code');
  for (let i = 0; i < 5; i++) assert.equal((await browser.post('/login/code', { code: 'wrong' })).status, 401);
  browser.clock.now += 30_000;
  assert.equal((await browser.post('/login/code', { code: code() })).status, 429);
  await browser.login();
  await browser.get('/login/code');
  assert.equal((await browser.post('/login/code', { code: code() })).status, 429);
});

test('a recovery code works once', async () => {
  const browser = lab();
  await browser.signUp();
  const { recovery } = await browser.enrol();
  assert.equal(recovery.length, 10);
  for (const expected of [303, 401]) {
    await browser.signOut();
    await browser.login();
    await browser.get('/login/code');
    assert.equal((await browser.post('/login/code', { code: recovery[0]!.toLowerCase() })).status, expected);
  }
});

test('turning two-factor off needs the password', async () => {
  const browser = lab();
  await browser.signUp();
  await browser.enrol();
  await browser.get('/account');
  assert.equal((await browser.post('/account/two-factor/off', { password: 'wrong password' })).status, 401);
  assert.match((await browser.post('/account/two-factor/off', { password: PASSWORD })).body, /Two-factor sign-in is off/);
});
