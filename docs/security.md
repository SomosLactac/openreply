# Security hardening

This page lists what protects an OpenReply deployment, what changed in the
hardening pass of December 2026, and what is still open. The operator steps
(secret rotation, dashboard settings) are in the last section.

## Controls in the code

| Area | Control | Where |
| --- | --- | --- |
| Meta webhooks | `X-Hub-Signature-256` is checked with HMAC-SHA256 before the body is parsed | `lib/meta/webhook.ts` |
| Webhook verification (GET) | The verify token is compared in constant time, and an unset token rejects every request | `app/api/webhook/route.ts`, `lib/security/safe-compare.ts` |
| Zernio webhooks | Per-workspace HMAC signature with the stored secret, encrypted at rest | `app/api/zernio/webhook/[workspaceId]/route.ts` |
| Cron routes | Bearer check in constant time; no secret configured means every call is refused | `lib/security/cron-auth.ts` |
| Tokens at rest | Instagram and Meta access tokens are AES-256-GCM encrypted with `ENCRYPTION_KEY` | `lib/meta/oauth.ts` |
| OAuth state | HMAC-signed, workspace-bound, expires after 10 minutes | `lib/meta/oauth.ts` |
| Tenant isolation | Every dashboard query is scoped to the caller's workspace | `app/api/**` |
| Service API keys | Stored as SHA-256 hashes, scoped, expiring, revocable, 120 requests/min | `lib/integrations/auth.ts` |
| Input validation | Zod schemas on campaign and key routes; bounded JSON bodies | `app/api/automations/route.ts`, `lib/integrations/http.ts` |
| Campaign links | Only `http` and `https` destinations are accepted, and the redirect route refuses anything else | `lib/security/http-url.ts`, `app/r/[slug]/route.ts` |
| Sign-in | Magic-link requests are limited to 10 per IP per 15 minutes (fails open if Redis is down) | `app/api/auth/[...nextauth]/route.ts`, `lib/security/rate-limit.ts` |
| Allowlist | `ALLOWED_EMAILS` restricts who can sign in | `lib/env.ts` |
| Headers | `X-Frame-Options: DENY`, `frame-ancestors 'none'`, `nosniff`, HSTS, strict referrer policy, restricted permissions, `object-src 'none'`, `base-uri 'self'`, `form-action 'self'` | `next.config.ts` |
| Personal data | Raw webhook payloads are deleted after 30 days (PENDING kept). DM logs lose the commenter name and comment text after 180 days. | `lib/privacy/retention.ts`, run by the daily cron |
| Data queries | Prisma parameterized queries; the only raw SQL uses tagged templates | `lib/zernio/lock-connection.ts`, `lib/polling/comment-reconciler.ts` |

## Dependencies

`npm audit --omit=dev` went from 22 advisories (5 critical) to none critical.
These were upgraded: `next` 16.5.1, `next-auth` 5.0.0-beta.32,
`@auth/prisma-adapter` 2.11.3 (which brings `@auth/core` 0.41.3), `prisma` and
`@prisma/client` 7.10.1, `zod` 4.6.7, and a forced `nodemailer` 10.6.6. Dev-only
tooling was moved to patched versions through `overrides` (`cross-spawn`,
`js-yaml`, `source-map-js`, `vite`).

### Still open

- **next-auth 5 (beta line):** the advisories in this range have no patched
  beta. Plan to move to the stable Auth.js release when it ships. The relevant
  risks are configuration-related; OpenReply uses the database session strategy
  and a single provider.
- **prisma 7.x and `@prisma/config`:** an advisory covers this range. The fix is
  in a newer major. It runs at build and migration time, not in request handling.
- **Dev tooling** (`vitest`, `eslint`, `brace-expansion`, `browserslist`,
  `effect`): moderate or high advisories in build-time packages. They do not
  ship to request handling.
- **nodemailer advisories:** they concern message-level options (raw messages,
  `envelope.size`, transport names) that OpenReply never sets. The sender
  address and the recipient come from configuration and from the sign-in form,
  which next-auth validates as an email.

## Content Security Policy

Only the directives that cannot break the app are set. A full `script-src`
policy needs nonces through Next's proxy, and inline styles and scripts from
Next and Vercel Analytics must be verified first. That is a follow-up.

## Operator checklist

1. Set `CRON_SECRET` to a random value that is different from `NEXTAUTH_SECRET`.
   Redeploy afterwards so Vercel Cron uses it.
2. Set `ALLOWED_EMAILS` to the people who should be able to sign in. Without it,
   anyone who reaches the public URL can request a magic link and get a workspace.
3. Rotate any secret that was ever pasted in a chat, a log or a shared file:
   `NEXTAUTH_SECRET`, `WEBHOOK_VERIFY_TOKEN`, `INSTAGRAM_APP_SECRET`,
   `FACEBOOK_APP_SECRET`, the Neon password, the Redis password and the SMTP
   app password. Update Vercel and the worker after each rotation.
   **Do not rotate `ENCRYPTION_KEY`** without a re-encryption migration: it is the
   key that decrypts the stored Instagram tokens.
4. In the Meta app, keep only the roles that are needed, and confirm the webhook
   subscription uses the same app secret as `FACEBOOK_APP_SECRET`.
5. Turn on two-factor authentication for GitHub, Vercel, Neon, Redis Cloud, Meta
   and the Google account that sends the mail.
6. On GitHub, protect `main` (pull request required) and enable secret scanning
   with push protection.
