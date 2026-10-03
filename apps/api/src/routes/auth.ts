import { Hono } from "hono";
import { MFA_PROOF_PATHS, REAUTH_PATHS } from "../auth.ts";
import { clientIp, type AppContext, type AppEnv } from "../context.ts";
import { sha256Hex } from "../lib/crypto.ts";
import { toAuthRequest, toHostCookies, withResponseCookies } from "../lib/cookies.ts";
import { checkLimits, type LimitRule } from "../rate-limiter.ts";

const MIN = 60_000;
const REAUTH_WINDOW_MS = 15 * MIN;

async function limitsFor(c: AppContext, path: string): Promise<LimitRule[]> {
  const ip = clientIp(c);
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

/** Better Auth behind our rate limits, re-auth rules, MFA marking and __Host- cookie shim. */
export const authRoutes = new Hono<AppEnv>().all("/*", async (c) => {
  const path = c.req.path;
  const limited = await checkLimits(c.env.RATE_LIMITER, await limitsFor(c, path));
  if (!limited.ok) {
    return c.json(
      { error: "Too many attempts. Please wait and try again.", code: "rate_limited" },
      429,
      {
        "Retry-After": String(limited.retryAfterS),
      },
    );
  }

  const req = toAuthRequest(c.req.raw);
  const needsSession = MFA_PROOF_PATHS.has(path) || REAUTH_PATHS.has(path);
  const current = needsSession ? await c.var.auth.api.getSession({ headers: req.headers }) : null;

  if (REAUTH_PATHS.has(path)) {
    const at = current?.session.mfaVerifiedAt
      ? new Date(current.session.mfaVerifiedAt).getTime()
      : 0;
    if (Date.now() - at > REAUTH_WINDOW_MS) {
      return c.json(
        { error: "Confirm it's you with your second factor first", code: "reauth_required" },
        403,
      );
    }
  }

  const res = await c.var.auth.handler(req);
  if (res.ok && current && MFA_PROOF_PATHS.has(path)) {
    // Enrolment can rotate the session; mark whichever session the client now holds.
    const after = await c.var.auth.api.getSession({
      headers: withResponseCookies(req.headers, res),
    });
    if (after && after.user.id === current.user.id) {
      await c.var.db.users.markSessionMfaVerified(after.session.id);
    }
  }
  return toHostCookies(res);
});
