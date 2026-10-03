# 0005 — Authentication and session design

- Status: accepted (2026-10-03)
- Context: SPEC §12 requires passwordless login, mandatory TOTP or passkey for owners/admins, `__Host-` cookies, CSRF tokens and 7/30-day session limits. Better Auth 1.7.7 provides the primitives but has gaps for a passwordless product.

## Decisions

1. **Step-up MFA gate (our code).** Better Auth's two-factor plugin only challenges password sign-ins (`/sign-in/email|username|phone-number`), so magic-link and OAuth logins would skip TOTP entirely. Sessions carry `mfa_verified_at`. It is set on passkey sign-in (database hook) and after a successful TOTP, backup-code or passkey-registration call on the current session (the API wrapper, which also follows session rotation). Any user with a strong factor whose session is unverified gets `403 mfa_required` everywhere except `/api/session`.
2. **Privileged roles need a factor.** Owners and admins with no TOTP or passkey get `403 mfa_setup_required` on every org route.
3. **Re-auth for weakening actions.** Disabling 2FA, regenerating backup codes and deleting a passkey need a second factor within the last 15 minutes. Better Auth's `allowPasswordless` would otherwise let any session holder disable 2FA.
4. **`__Host-` cookie shim.** Better Auth only prefixes `__Secure-`. The API renames outgoing auth cookies to `__Host-sa.*` (no Domain, Path=/) and, on the way in, drops any `__Secure-sa.*` cookie the browser sent before mapping names back. A sibling subdomain therefore cannot toss a session cookie in.
5. **CSRF.** Every state-changing request needs an exact `Origin` match (or `Sec-Fetch-Site: same-origin`). App routes also need `X-CSRF-Token = HMAC(secret, session id)`, served by `/api/session`.
6. **Sessions.** 7-day idle (Better Auth `expiresIn` with a daily `updateAge`) plus a 30-day absolute cap checked by our middleware, which revokes the session.
7. **Rate limits in Durable Objects.** Better Auth's limiter is turned off: it is per-isolate in memory, so it would give false confidence. Our `RateLimiter` DO keeps sliding windows in memory (no storage writes) for magic links (per IP and per email hash), link verification, 2FA, passkeys, org creation and site verification.
8. **Own organisation model** instead of Better Auth's organisation plugin, so all tenant data stays behind the scoped data layer (ADR 0002).
9. **Turnstile** via Better Auth's captcha plugin on magic-link send. Hostname pinning applies only when deployed, because Turnstile's test keys report a fixed hostname.

## Test seams (local only)

`TURNSTILE_VERIFY_URL`, `DOH_URL` and `EMAIL_TRANSPORT=sink` let the E2E suite run offline. `apps/api/src/env.ts` refuses all three when `ENVIRONMENT` is `staging` or `production`. The dashboard build refuses `VITE_TURNSTILE_MODE=off` in production mode.

## Deferred

New-device login email and member invitations move to M4, which brings the email and alerting work.
