import { Hono } from "hono";
import type { AppEnv } from "../context.ts";
import { csrfTokenFor } from "../middleware/security.ts";
import { mfaSatisfied, requireSession, strongFactor } from "../middleware/session.ts";

/** Who am I, what is my MFA state, and my CSRF token. Works while MFA is pending. */
export const sessionRoutes = new Hono<AppEnv>().get("/", requireSession, async (c) => {
  const { user, session } = c.var.session;
  const enrolled = await strongFactor(c);
  const verified = mfaSatisfied(c, enrolled);
  return c.json({
    user: {
      id: user.id,
      email: user.email,
      name: user.name,
      twoFactorEnabled: Boolean(user.twoFactorEnabled),
    },
    mfa: { enrolled, verified },
    csrfToken: await csrfTokenFor(c.var.config.BETTER_AUTH_SECRET, session.id),
    memberships: verified ? await c.var.db.users.memberships(user.id) : [],
  });
});
