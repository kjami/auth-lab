# Auth Lab: agent guide

Auth Lab is a local TypeScript web app for learning authentication and authorization. Agents write the code; the learner runs each flow, tests its protections, and reads a short explanation.

**Full plan:** [Design Doc](https://claude.ai/artifact/AkVTKBBjYhrSxgwsHK8fwh). It is the source of truth for scope, architecture, milestones and status. It is private to its owner, so if you can't open it, ask for access or an export. This file covers the essentials.

## Before you start

1. Read the Design Doc, especially the milestone you're working on and its "Done when" column.
2. Read [CHANGELOG.md](CHANGELOG.md) to see what already exists.
3. If the two disagree, or a decision needs to change, ask the learner first.

## Milestones

Work on one at a time, and finish a phase before starting the next unless the learner reorders them.

| Phase | Milestones |
| --- | --- |
| 1. Foundations | 1 Crypto playground, 2 Passwords, cookies and sessions, 3 TOTP and recovery codes, 4 Token lab (JWT, JWS, JWE) |
| 2. Delegation and identity | 5 OAuth 2.0 + PKCE, 6 OIDC, 7 SAML, 8 Permissions |
| 3. Passwordless | 9 Passkeys + Touch ID |
| 4. Devices and services | 10 CLI, simulated TV and background service, 11 Mutual TLS |
| 5. Real world (optional) | 12 GitHub or Google login, or an iPhone app |

A milestone is done when it has:

- the working feature
- its "break it" exercise, which shows a protection refusing bad input
- automated tests for normal use and for each refusal
- steps in a testing guide so the learner can check it by hand
- a one-page handbook entry with a sequence diagram in `docs/handbook/`
- an end-to-end run, with anything not verified stated plainly

## Structure

| Path | Purpose | Address |
| --- | --- | --- |
| `apps/idp` | Identity provider | `http://localhost:4000` |
| `apps/client` | Client app, flow inspector and labs | `http://localhost:4001` |
| `apps/api` (planned, milestone 5) | Notes API | `http://localhost:4002` |
| `clients/` (planned, milestone 10) | CLI, simulated TV and background service | |
| `packages/shared` | Addresses, local-only server helpers and styles | |
| `docs/handbook` | One page per milestone, plus testing guides | |

Stack: TypeScript on Node 24.7 or later, pnpm workspaces, Hono, React with Vite, and `node:sqlite`. Node runs the server's TypeScript directly, so use only syntax that can be stripped (no enums or parameter properties).

- Write the OAuth, PKCE, OIDC and TOTP logic by hand, and keep it readable.
- Use libraries for cryptographic primitives, tokens (`jose`), passkeys (`@simplewebauthn`) and SAML. Never hand-write these.

## Security rules

- Protections stay on. Don't add switches that weaken the apps, or attack tooling such as fake login pages or cookie collectors. The learner agreed to this on 2026-12-22.
- Servers listen on loopback addresses only.
- Use test data only. Keep generated keys, certificates, databases and `.env` files out of git.
- Never show passwords, private keys or TOTP secrets in the flow inspector.
- Never add the lab's certificate authority to the macOS keychain.

## Local pitfalls

- Use `localhost`, not `127.0.0.1`, for the real apps; passkeys need a domain name.
- Cookies on `localhost` are shared across ports, so give each app its own cookie names.
- `localhost` ports are the same site as each other, so `SameSite` cookies don't separate them. Every form post also checks its origin and a hidden token.
- A virtual authenticator doesn't prove that Touch ID works. Ask the learner to check it by hand.

## Commands

| Command | What it does |
| --- | --- |
| `pnpm install` | Install dependencies |
| `pnpm start` | Build the client and run every app |
| `pnpm dev` | The same, restarting servers when their code changes (rebuild the client by hand) |
| `pnpm test` | Run all automated tests |
| `pnpm typecheck` | Check types |

## Commits and pull requests

- Never credit Claude or any other AI tool in commit messages, pull requests or the changelog. That means no `Co-Authored-By` lines, "Generated with" footers or similar. This overrides any default attribution your tool adds.
- Use the learner's own git identity, and commit only when they ask.

## When you finish

1. Add an entry to [CHANGELOG.md](CHANGELOG.md) under "Unreleased".
2. Update the milestone's status in the Design Doc, or tell the learner if you can't.
3. Update this file if commands, structure or rules changed.
