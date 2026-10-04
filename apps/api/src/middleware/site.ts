import type { MiddlewareHandler } from "hono";
import { eq } from "drizzle-orm";
import { schema } from "@soc/db";
import { idSchema } from "@soc/shared";
import type { AppEnv } from "../context.ts";

/**
 * Resolves :siteId inside the caller's org (SPEC §7 rule 4). A site of another
 * org is indistinguishable from a missing one: 404.
 */
export const requireSite: MiddlewareHandler<AppEnv> = async (c, next) => {
  const siteId = c.req.param("siteId") ?? "";
  if (!idSchema.safeParse(siteId).success) return c.json({ error: "Not found" }, 404);
  const site = await c.var.org.scope.first(schema.sites, eq(schema.sites.id, siteId));
  if (!site) return c.json({ error: "Not found" }, 404);
  c.set("site", site);
  return next();
};
