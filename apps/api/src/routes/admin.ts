import { Hono } from "hono";
import { fetchUsage, usageLines, usageWarning } from "@soc/shared";
import type { AppEnv } from "../context.ts";
import { requireMfa, requireSession } from "../middleware/session.ts";

/**
 * The platform operator's free-tier usage page (SPEC §16). Only emails in
 * OPERATOR_EMAILS see it; everyone else gets a plain 404.
 */
export const adminRoutes = new Hono<AppEnv>()
  .use("*", requireSession, requireMfa, async (c, next) => {
    const email = c.var.session.user.email.toLowerCase();
    if (!c.var.config.OPERATOR_EMAILS.includes(email)) return c.json({ error: "Not found" }, 404);
    return next();
  })
  .get("/usage", async (c) => {
    const day = new Date().toISOString().slice(0, 10);
    const cfg = c.var.config;
    const budget = await c.env.INTEL.get(`budget:${day}`);
    if (!cfg.CF_ACCOUNT_ID || !cfg.CF_API_TOKEN) {
      return c.json({ day, configured: false, lines: [], warning: null, budgetGuard: budget });
    }
    try {
      const lines = usageLines(
        await fetchUsage({ accountId: cfg.CF_ACCOUNT_ID, apiToken: cfg.CF_API_TOKEN }, day),
      );
      return c.json({
        day,
        configured: true,
        lines,
        warning: usageWarning(lines),
        budgetGuard: budget,
      });
    } catch {
      return c.json({ error: "Cloudflare's usage API didn't answer", code: "unavailable" }, 502);
    }
  });
