import { html } from 'hono/html';

/** The html helper escapes every inserted value, so user text can never become markup. */
export type Page = ReturnType<typeof html>;

export const layout = (title: string, body: Page) => html`<!doctype html>
<html lang="en">
  <head>
    <meta charset="utf-8" /><meta name="viewport" content="width=device-width, initial-scale=1" />
    <title>${title} · Lab Identity</title><link rel="stylesheet" href="/lab.css" />
  </head>
  <body>
    <header class="bar"><strong>Lab Identity</strong><a href="/account">Account</a><a href="http://localhost:4001">Learning labs</a><span class="where">localhost:4000</span></header>
    <main>${body}</main>
  </body>
</html>`;

const problem = (error?: string) => (error ? html`<p class="bad" role="alert">${error}</p>` : '');

export const signupPage = (error?: string, username = '', email = '') => layout('Create an account', html`
  <h1>Create an account</h1>
  <p class="lead">Use made-up details. This is a learning project, so don't reuse a real password.</p>
  <form class="card" method="post">
    ${problem(error)}
    <label for="username">Username</label><input id="username" name="username" value="${username}" autocomplete="username" required />
    <label for="email">Email</label><input id="email" name="email" type="email" value="${email}" autocomplete="email" required />
    <label for="password">Password (at least 8 characters)</label><input id="password" name="password" type="password" minlength="8" maxlength="128" autocomplete="new-password" required />
    <button>Create account</button>
  </form>
  <p>Already have one? <a href="/login">Sign in</a></p>`);

export const loginPage = (error?: string, username = '') => layout('Sign in', html`
  <h1>Sign in</h1>
  <form class="card" method="post">
    ${problem(error)}
    <label for="username">Username</label><input id="username" name="username" value="${username}" autocomplete="username" required />
    <label for="password">Password</label><input id="password" name="password" type="password" autocomplete="current-password" required />
    <button>Sign in</button>
  </form>
  <p>New here? <a href="/signup">Create an account</a></p>`);

export const codePage = (csrf: string, error?: string) => layout('Enter your code', html`
  <h1>Enter your code</h1>
  <p class="lead">Your password was correct. Now prove you have your authenticator.</p>
  <form class="card" method="post">
    ${problem(error)}
    <input type="hidden" name="csrf" value="${csrf}" />
    <label for="code">6-digit code or a recovery code</label><input id="code" name="code" autocomplete="one-time-code" required autofocus />
    <button>Continue</button>
  </form>
  <p class="quiet">Each code works once. If you just used one, wait for the next.</p>`);

export type AccountView = { username: string; email: string; bio: string; twoFactor: boolean; recoveryLeft: number; csrf: string; expiresAt: Date; notice?: string };

export const accountPage = (view: AccountView) => layout('Account', html`
  <h1>Hello, ${view.username}</h1>
  ${view.notice ? html`<p class="good" role="status">${view.notice}</p>` : ''}
  <section class="card"><h2>Profile</h2>
    <p>Bio: ${view.bio || 'Nothing yet'}</p>
    <form method="post" action="/account/profile">
      <input type="hidden" name="csrf" value="${view.csrf}" />
      <label for="email">Email</label><input id="email" name="email" type="email" value="${view.email}" required />
      <label for="bio">Bio</label><textarea id="bio" name="bio" maxlength="500">${view.bio}</textarea>
      <button>Save profile</button>
    </form>
  </section>
  <section class="card"><h2>Two-factor sign-in</h2>
    ${view.twoFactor
      ? html`<p><span class="good">On.</span> ${view.recoveryLeft} recovery codes left.</p>
        <form method="post" action="/account/two-factor/off"><input type="hidden" name="csrf" value="${view.csrf}" />
          <label for="password">Password, to turn it off</label><input id="password" name="password" type="password" autocomplete="current-password" required />
          <button class="plain">Turn off</button></form>`
      : html`<p>Off. Your password is the only thing protecting this account.</p>
        <form method="post" action="/account/two-factor"><input type="hidden" name="csrf" value="${view.csrf}" /><button>Set up an authenticator</button></form>`}
  </section>
  <section class="card"><h2>This session</h2>
    <p>The browser holds a random ID in the <code>idp_session</code> cookie. The server holds everything else, until ${view.expiresAt.toLocaleTimeString()}.</p>
    <form method="post" action="/logout"><input type="hidden" name="csrf" value="${view.csrf}" /><button class="plain">Sign out</button></form>
  </section>`);

export const enrolPage = (csrf: string, qr: string, secret: string, error?: string) => layout('Set up an authenticator', html`
  <h1>Set up an authenticator</h1>
  <section class="card">
    <p>Scan this with an authenticator app, then enter the code it shows.</p>
    <img class="qr" src="${qr}" alt="QR code containing the setup key shown below" />
    <p>Can't scan it? Type this key: <code>${secret}</code></p>
    <form method="post" action="/account/two-factor/confirm">
      ${problem(error)}
      <input type="hidden" name="csrf" value="${csrf}" />
      <label for="code">6-digit code</label><input id="code" name="code" inputmode="numeric" autocomplete="one-time-code" required />
      <button>Turn on</button>
    </form>
  </section>`);

export const recoveryPage = (codes: string[]) => layout('Recovery codes', html`
  <h1>Two-factor sign-in is on</h1>
  <section class="card"><h2>Save your recovery codes</h2>
    <p>Each one works once if you lose your authenticator. They won't be shown again, because the server keeps only their hashes.</p>
    <pre>${codes.join('\n')}</pre>
    <a class="button" href="/account">I've saved them</a>
  </section>`);

export const messagePage = (title: string, message: string) => layout(title, html`<h1>${title}</h1><p>${message}</p><p><a href="/account">Back to your account</a></p>`);
