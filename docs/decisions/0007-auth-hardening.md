# 0007 — Auth hardening: passkey-first, OAuth linking, own backup codes

- Status: accepted (2026-10-03). Extends ADR 0005; replaces its use of Better Auth's backup codes.
- Context: MVP sprint Step 0 (M1 hardening). A review of Better Auth 1.7.7 internals during this work also found an MFA bypass in the shipped M1 build (below).

## MFA bypass fixed

With `allowPasswordless: true`, Better Auth's `POST /two-factor/get-totp-uri` returns the TOTP secret to any session. A person with only email access could sign in by magic link (MFA pending), read the secret, generate a code and pass step-up. Likewise, an MFA-pending session could enrol a new passkey or TOTP and be marked verified.

Fix (`apps/api/src/routes/auth.ts`):

1. `get-totp-uri`, Better Auth's backup-code endpoints and the unused OTP endpoints return 404.
2. An **allowlist** for MFA-pending sessions: only `get-session`, `sign-out`, `two-factor/verify-totp`, passkey authentication and new sign-ins. Every other Better Auth endpoint returns `403 mfa_required`. New Better Auth endpoints are therefore closed by default.
3. Session rotation (2FA enable/disable/verify, passkey registration) carries the original MFA time and prompt state to the new session, instead of losing or refreshing them.

Regression tests: `apps/api/test/auth.test.ts` and `account.test.ts` ("MFA-pending sessions").

## Passkey first

- The sign-in page offers passkeys first: a primary button, plus browser autofill (`autocomplete="username webauthn"` and conditional mediation) on the email field. Google/GitHub and the email link follow.
- After any sign-in that did not use a passkey, a one-time, skippable "Add a passkey so you don't need email next time" page appears once per session. State lives on the session row (`sessions.passkey_prompt_at`): set on passkey sign-in, on passkey registration and on skip. Browsers without WebAuthn never see it.
- Each login page view fetches one passkey challenge for autofill (a D1 verification row). Small next to magic links, but noted for the budget.

## OAuth

- Buttons come from `GET /api/session/providers`, so the dashboard never shows a provider the API has no keys for.
- `user.validateUserInfo` refuses any OAuth create, link or sign-in when the provider has not verified the email. Without this, someone could create a GitHub account with an unverified copy of a victim's address, sign up here first, and later share the victim's account ("pre-hijacking").
- Implicit linking by email only when the provider says the email is verified: no provider is trusted by name, `requireLocalEmailVerified`, no different-email links.
- OAuth sessions start MFA-pending like magic-link sessions, so the step-up gate (ADR 0005) applies unchanged.
- Errors return to `/login?error=<code>` with plain-English text. Unknown codes get a generic message; the code is never echoed.

## Our own backup codes

- 10 codes per set, 10 Crockford base32 symbols each (50 bits). Look-alikes (I, L, O) and case are forgiven on entry.
- Stored as `SHA-256("backup:v1:" + userId + ":" + code)` in `backup_codes` (primary key user + hash). Never stored or logged in clear. Making a new set deletes the old set in the same batch.
- Issued when the first strong factor is added (TOTP or passkey) and after recovery. Making a set needs a second factor in the last 15 minutes.
- Better Auth's own codes are switched off (`customBackupCodesGenerate: () => []`) and its endpoints blocked.
- Trade-off: 50 bits hashed with unsalted-by-secret SHA-256 can be brute-forced offline in about a day on a GPU **if the database leaks**. The attacker would still need the user's email or OAuth account. A server-side pepper (HMAC with a Worker secret) would remove this; not done because the brief specified SHA-256.

## Recovery

`POST /api/account/recover` (CSRF, rate limited 5 per user and 10 per IP per 15 min), only for MFA-pending sessions of users with a factor:

1. Consumes one unused code atomically (`UPDATE … WHERE used_at IS NULL`).
2. Marks the session MFA-verified.
3. Writes `account.recovery.backup_code` to the audit log of every workspace the user belongs to (org ids from the user's own memberships, one D1 batch).
4. Emails every other owner of those workspaces, deduplicated and capped at 20; if there are none, emails the user. Mail failures are logged, not shown.
5. The dashboard sends the user to "Set up a new second step": add a passkey, or replace the authenticator app (disable old, enrol new), then shows a fresh set of codes.
