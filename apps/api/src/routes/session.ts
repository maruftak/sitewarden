import { Hono } from "hono";
import { oauthProviders } from "../auth.ts";
import type { AppEnv } from "../context.ts";
import { csrf, csrfTokenFor } from "../middleware/security.ts";
import { mfaSatisfied, requireSession, strongFactor } from "../middleware/session.ts";

export const sessionRoutes = new Hono<AppEnv>()
  /** Public: which sign-in buttons the dashboard should show. */
  .get("/providers", (c) => c.json({ oauth: oauthProviders(c.var.config) }))
  /** Who am I, what is my MFA state, and my CSRF token. Works while MFA is pending. */
  .get("/", requireSession, async (c) => {
    const { user, session } = c.var.session;
    const enrolled = await strongFactor(c);
    const verified = mfaSatisfied(c, enrolled);
    const factors = await c.var.db.users.factors(user.id);
    return c.json({
      user: {
        id: user.id,
        email: user.email,
        name: user.name,
        twoFactorEnabled: Boolean(user.twoFactorEnabled),
      },
      mfa: { enrolled, verified, ...factors },
      // Offer "add a passkey" once per session, after any sign-in that didn't use one.
      passkeyPrompt: verified && !session.passkeyPromptAt,
      csrfToken: await csrfTokenFor(c.var.config.BETTER_AUTH_SECRET, session.id),
      memberships: verified ? await c.var.db.users.memberships(user.id) : [],
    });
  })
  /** The prompt was shown and skipped: don't show it again on this session. */
  .post("/passkey-prompt", requireSession, csrf, async (c) => {
    await c.var.db.users.markPasskeyPrompted(c.var.session.session.id);
    return c.body(null, 204);
  });
