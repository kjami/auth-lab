import { readdirSync, readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { Hono, type Context } from 'hono';
import { bodyLimit } from 'hono/body-limit';
import { CLIENT_ORIGIN, onlyHost, sameOriginPosts, serveStatic } from '@auth-lab/shared';
import * as crypto from './crypto.ts';
import { ALGORITHMS, TokenLab, type Algorithm, type Claims } from './tokens.ts';

const handbook = fileURLToPath(new URL('../../../docs/handbook/', import.meta.url));
const dist = fileURLToPath(new URL('../dist/', import.meta.url));

export async function createClient() {
  const app = new Hono();
  const lab = await TokenLab.create();

  app.use(onlyHost(CLIENT_ORIGIN));
  app.use(async (c, next) => {
    await next();
    c.header('Content-Security-Policy', "default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; base-uri 'none'; frame-ancestors 'none'");
    c.header('X-Content-Type-Options', 'nosniff');
  });
  app.use(sameOriginPosts(CLIENT_ORIGIN));
  app.use('/api/*', bodyLimit({ maxSize: 32 * 1024 }));

  const input = async (c: Context) => (await c.req.json().catch(() => ({}))) as Record<string, unknown>;
  const text = (value: unknown) => (typeof value === 'string' ? value.slice(0, 5000) : '');
  const oneOf = <T extends string>(value: unknown, options: readonly T[]): T => options.find((option) => option === value) ?? options[0]!;
  const claimsFrom = (body: Record<string, unknown>): Claims => ({
    subject: text(body.subject), role: text(body.role), audience: text(body.audience),
    expiresInSeconds: Math.min(Math.max(Number(body.expiresInSeconds) || 0, -3600), 3600),
  });

  app.post('/api/crypto/hash', async (c) => c.json(crypto.hash(text((await input(c)).text))));
  app.post('/api/crypto/password', async (c) => c.json(crypto.storePassword(text((await input(c)).text))));
  app.post('/api/crypto/encrypt', async (c) => {
    const body = await input(c);
    return c.json(crypto.encrypt(text(body.text), oneOf(body.algorithm, ['aes-256-gcm', 'chacha20-poly1305', 'aes-256-ecb']), body.tamper === true));
  });
  app.post('/api/crypto/sign', async (c) => {
    const body = await input(c);
    return c.json(crypto.signText(text(body.text), oneOf(body.algorithm, ['ed25519', 'ecdsa-p256', 'rsa-pss']), body.tamper === true));
  });
  app.post('/api/crypto/agree', async (c) => c.json(crypto.agreeOnKey((await input(c)).tamper === true)));
  app.post('/api/crypto/wrap', async (c) => c.json(crypto.wrapKey((await input(c)).tamper === true)));

  app.get('/api/tokens/keys', (c) => c.json(lab.keys()));
  app.get('/.well-known/jwks.json', (c) => c.json(lab.jwks()));
  app.post('/api/tokens/sign', async (c) => {
    const body = await input(c);
    return c.json({ token: await lab.sign(oneOf<Algorithm>(body.algorithm, ALGORITHMS), claimsFrom(body)) });
  });
  app.post('/api/tokens/encrypt', async (c) => c.json({ token: await lab.encrypt(claimsFrom(await input(c))) }));
  app.post('/api/tokens/check', async (c) => c.json(await lab.check(text((await input(c)).token).trim())));
  app.post('/api/tokens/rotate', async (c) => {
    await lab.rotate(oneOf<Algorithm>((await input(c)).algorithm, ALGORITHMS));
    return c.json(lab.keys());
  });
  app.post('/api/tokens/retire', (c) => {
    lab.retireOldKeys();
    return c.json(lab.keys());
  });

  app.get('/api/handbook', (c) =>
    c.json(readdirSync(handbook).filter((file) => file.endsWith('.md')).sort().map((file) => ({
      slug: file.slice(0, -3),
      title: /^# (.+)$/m.exec(readFileSync(handbook + file, 'utf8'))?.[1] ?? file,
    }))));
  app.get('/api/handbook/:slug{[a-z0-9-]+}', (c) => {
    const file = `${c.req.param('slug')}.md`;
    return readdirSync(handbook).includes(file) ? c.text(readFileSync(handbook + file, 'utf8')) : c.text('No such page', 404);
  });

  app.use('/*', serveStatic({ root: dist }));
  return app;
}
