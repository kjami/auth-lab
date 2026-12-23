# Auth Lab

A local TypeScript web app for learning how authentication and authorization work, by running each flow, watching it, and then breaking it.

It will cover cryptography basics, cookies and sessions, TOTP, JWTs, OAuth 2.0 with PKCE, OIDC, SAML, permissions, passkeys with Touch ID, device sign-in and mutual TLS.

## Run it

You need Node 24.7 or later and pnpm.

```bash
pnpm install
```

```bash
pnpm start
```

Then open `http://localhost:4001`. To check it yourself, follow [Test Phase 1 yourself](docs/handbook/testing-phase-1.md).

**Status:** Phase 1 (Foundations) is built: crypto playground, login with sessions, TOTP and token lab. OAuth 2.0 with PKCE is next.

## Learn more


- [Design Doc](https://claude.ai/artifact/AkVTKBBjYhrSxgwsHK8fwh): the full plan (private to its owner)
- [AGENTS.md](AGENTS.md): instructions for coding agents
- [CHANGELOG.md](CHANGELOG.md): what has changed

This is a learning project. Don't use it in production or expose it to a network.
