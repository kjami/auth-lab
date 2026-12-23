import { readFileSync } from 'node:fs';
import { serve } from '@hono/node-server';
import type { Hono, MiddlewareHandler } from 'hono';

export const labCss = readFileSync(new URL('./lab.css', import.meta.url), 'utf8');

/** Listens on a loopback address only, so nothing else on the network can reach the lab. */
export function listen(app: Hono<any>, origin: string, name: string): void {
  const { hostname, port } = new URL(origin);
  if (hostname !== 'localhost' && hostname !== '127.0.0.1') throw new Error(`Refusing to listen on ${hostname}`);
  serve({ fetch: app.fetch, hostname, port: Number(port) }, () => console.log(`${name.padEnd(18)} ${origin}`));
}

/** Rejects requests addressed to any other host name. This also blocks DNS rebinding attacks. */
export function onlyHost(origin: string): MiddlewareHandler {
  const expected = new URL(origin).host;
  return async (c, next) => {
    const host = c.req.header('host') ?? new URL(c.req.url).host;
    if (host !== expected) return c.text(`This app only answers at ${origin}`, 421);
    await next();
  };
}

/**
 * Browsers attach an Origin header to every form post and script-made post, and pages cannot forge it.
 * Refusing any other origin is the first CSRF defence.
 */
export function sameOriginPosts(origin: string): MiddlewareHandler {
  return async (c, next) => {
    if (c.req.method === 'POST' && c.req.header('origin') !== origin) {
      return c.text(`Refused: this request came from ${c.req.header('origin') ?? 'an unknown origin'}, not ${origin}`, 403);
    }
    await next();
  };
}

export { serveStatic } from '@hono/node-server/serve-static';
