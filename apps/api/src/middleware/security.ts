import type { MiddlewareHandler } from "hono";
import { securityHeaders } from "@soc/shared";
import type { AppEnv } from "../context.ts";
import { hmacBase64Url, safeEqual } from "../lib/crypto.ts";

const UNSAFE_METHODS = new Set(["POST", "PUT", "PATCH", "DELETE"]);

export const headers: MiddlewareHandler<AppEnv> = async (c, next) => {
  await next();
  for (const [k, v] of Object.entries(securityHeaders("api"))) c.res.headers.set(k, v);
  c.res.headers.set("Cache-Control", "no-store");
};

/**
 * Same-origin check on every state-changing request (SPEC §12). Accepts an
 * exact Origin match; with no Origin, requires Sec-Fetch-Site: same-origin.
 * The marketing site may call the cookie-less free tools.
 */
export const sameOrigin: MiddlewareHandler<AppEnv> = async (c, next) => {
  if (!UNSAFE_METHODS.has(c.req.method)) return next();
  const origin = c.req.header("origin");
  const fetchSite = c.req.header("sec-fetch-site");
  // The free tools take no cookies and answer only the marketing site.
  const tool = c.req.path.startsWith("/api/tools/") && origin === c.var.config.SITE_ORIGIN;
  const ok = tool || (origin ? origin === c.var.config.APP_ORIGIN : fetchSite === "same-origin");
  if (!ok) return c.json({ error: "Cross-site request refused", code: "bad_origin" }, 403);
  return next();
};

export function csrfTokenFor(secret: string, sessionId: string): Promise<string> {
  return hmacBase64Url(secret, `csrf:v1:${sessionId}`);
}

/** Per-session CSRF token on state-changing app routes. Requires the session middleware first. */
export const csrf: MiddlewareHandler<AppEnv> = async (c, next) => {
  if (!UNSAFE_METHODS.has(c.req.method)) return next();
  const sent = c.req.header("x-csrf-token") ?? "";
  const expected = await csrfTokenFor(c.var.config.BETTER_AUTH_SECRET, c.var.session.session.id);
  if (!(await safeEqual(sent, expected))) {
    return c.json(
      { error: "Your session token is out of date. Refresh and try again.", code: "bad_csrf" },
      403,
    );
  }
  return next();
};
