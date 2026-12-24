import { Hono } from "hono";
import {
  allowedWhileMfaPending,
  BLOCKED_PATHS,
  MFA_PROOF_PATHS,
  REAUTH_PATHS,
  ROTATING_PATHS,
  type AuthSession,
} from "../auth.ts";
import { clientNetwork, type AppContext, type AppEnv } from "../context.ts";
import { sha256Hex } from "../lib/crypto.ts";
import { toAuthRequest, toHostCookies, withResponseCookies } from "../lib/cookies.ts";
import { checkLimits, type LimitRule } from "../rate-limiter.ts";

const MIN = 60_000;
export const REAUTH_WINDOW_MS = 15 * MIN;
const PASSKEY_REGISTRATION = "/api/auth/passkey/verify-registration";

async function limitsFor(c: AppContext, path: string): Promise<LimitRule[]> {
  const ip = clientNetwork(c);
  if (path === "/api/auth/sign-in/magic-link") {
    const body: unknown = await c.req.raw
      .clone()
      .json()
      .catch(() => null);
    const email =
      typeof body === "object" && body !== null && "email" in body && typeof body.email === "string"
        ? body.email.trim().toLowerCase()
        : "";
    return [
      { key: `ml:ip:${ip}`, limit: 10, windowMs: 15 * MIN },
      { key: `ml:email:${await sha256Hex(email)}`, limit: 5, windowMs: 15 * MIN },
    ];
  }
  if (path.startsWith("/api/auth/magic-link/"))
    return [{ key: `mlv:ip:${ip}`, limit: 30, windowMs: 15 * MIN }];
  if (path.startsWith("/api/auth/two-factor/"))
    return [{ key: `2fa:ip:${ip}`, limit: 20, windowMs: 15 * MIN }];
  if (path.startsWith("/api/auth/passkey/"))
    return [{ key: `pk:ip:${ip}`, limit: 30, windowMs: 15 * MIN }];
  if (path.startsWith("/api/auth/sign-in/") || path.startsWith("/api/auth/callback/")) {
    return [{ key: `si:ip:${ip}`, limit: 30, windowMs: 15 * MIN }];
  }
  return [];
}

/**
 * Second-factor calls are also counted per person. Whoever holds a stolen
 * sign-in link can come from any number of addresses, and a 6-digit code
 * falls quickly to unlimited guesses.
 */
const factorLimits = (userId: string): LimitRule[] => [
  { key: `2fa:user:${userId}`, limit: 10, windowMs: 15 * MIN, durable: true },
  { key: `2fa:user:day:${userId}`, limit: 40, windowMs: 24 * 60 * MIN, durable: true },
];
const factorCall = (path: string) =>
  path.startsWith("/api/auth/two-factor/") || path === "/api/auth/passkey/verify-authentication";

const tooMany = (c: AppContext, retryAfterS: number) =>
  c.json({ error: "Too many attempts. Please wait and try again.", code: "rate_limited" }, 429, {
    "Retry-After": String(retryAfterS),
  });

function mfaTime(s: AuthSession | null): number {
  return s?.session.mfaVerifiedAt ? new Date(s.session.mfaVerifiedAt).getTime() : 0;
}

/** True when the user has a strong factor that this session has not yet proven. */
async function mfaPending(c: AppContext, s: AuthSession): Promise<boolean> {
  return !s.session.mfaVerifiedAt && (await c.var.db.users.hasStrongFactor(s.user.id));
}

/**
 * After a successful call, keep the client's (possibly rotated) session in
 * step: carry MFA and prompt state across rotation, stamp fresh proofs.
 */
async function syncSession(
  c: AppContext,
  path: string,
  req: Request,
  res: Response,
  before: AuthSession,
): Promise<void> {
  const proof = MFA_PROOF_PATHS.has(path);
  if (!proof && !ROTATING_PATHS.has(path)) return;
  const after = await c.var.auth.api.getSession({ headers: withResponseCookies(req.headers, res) });
  if (!after || after.user.id !== before.user.id) return;
  const users = c.var.db.users;
  const rotated = after.session.id !== before.session.id;
  if (proof) await users.markSessionMfaVerified(after.session.id);
  else if (rotated && before.session.mfaVerifiedAt)
    await users.markSessionMfaVerified(after.session.id, new Date(before.session.mfaVerifiedAt));
  if (path === PASSKEY_REGISTRATION) await users.markPasskeyPrompted(after.session.id);
  else if (rotated && before.session.passkeyPromptAt)
    await users.markPasskeyPrompted(after.session.id, new Date(before.session.passkeyPromptAt));
}

/**
 * Better Auth behind our rate limits, blocked endpoints, MFA-pending
 * allowlist, re-auth rules, MFA marking and __Host- cookie shim (ADR 0005, 0007).
 */
export const authRoutes = new Hono<AppEnv>().all("/*", async (c) => {
  const path = c.req.path;
  if (BLOCKED_PATHS.has(path)) return c.json({ error: "Not found" }, 404);

  const limited = await checkLimits(c.env.RATE_LIMITER, await limitsFor(c, path));
  if (!limited.ok) return tooMany(c, limited.retryAfterS);

  const req = toAuthRequest(c.req.raw);
  const current = req.headers.has("cookie")
    ? await c.var.auth.api.getSession({ headers: req.headers })
    : null;

  if (current && factorCall(path)) {
    const perUser = await checkLimits(c.env.RATE_LIMITER, factorLimits(current.user.id));
    if (!perUser.ok) return tooMany(c, perUser.retryAfterS);
  }

  if (current && !allowedWhileMfaPending(path) && (await mfaPending(c, current))) {
    return c.json({ error: "Confirm it's you with your second factor", code: "mfa_required" }, 403);
  }
  if (REAUTH_PATHS.has(path) && Date.now() - mfaTime(current) > REAUTH_WINDOW_MS) {
    return c.json(
      { error: "Confirm it's you with your second factor first", code: "reauth_required" },
      403,
    );
  }

  const res = await c.var.auth.handler(req);
  if (res.ok && current) await syncSession(c, path, req, res, current);
  return toHostCookies(res);
});
