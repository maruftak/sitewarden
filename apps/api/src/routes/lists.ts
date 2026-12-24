import { Hono } from "hono";
import { and, desc, eq, gt, isNull, or } from "drizzle-orm";
import { z } from "zod";
import { schema } from "@soc/db";
import { cleanListValue, matchesEntry } from "@soc/detections";
import { idSchema, newId } from "@soc/shared";
import { clientIp, type AppContext, type AppEnv } from "../context.ts";
import { audit } from "../lib/audit.ts";
import { validate } from "../lib/validate.ts";
import { requireRole } from "../middleware/session.ts";
import { requireSite } from "../middleware/site.ts";

const EXPIRY_MS = { "1h": 3_600_000, "24h": 86_400_000, "7d": 7 * 86_400_000, never: 0 } as const;
const MAX_ENTRIES = 500;

const addBody = z
  .object({
    kind: z.enum(["allow", "block"]),
    match: z.enum(["ip", "cidr", "asn", "country", "user_agent"]),
    value: z.string().trim().min(1).max(200),
    reason: z.string().trim().max(200).optional(),
    expires: z.enum(["1h", "24h", "7d", "never"]).default("never"),
  })
  .strict();

/** The caller's own network, as Cloudflare sees it. */
function caller(c: AppContext) {
  const cf = (c.req.raw as { cf?: { asn?: number; country?: string } }).cf;
  return { ip: clientIp(c), asn: cf?.asn, country: cf?.country };
}

/** Allow and block lists per site (SPEC §7, §9.5, §11). */
export const listRoutes = new Hono<AppEnv>()
  .use("*", requireSite)
  .get("/", async (c) => {
    const scope = await c.var.org.scope.forSite(c.var.site.id);
    const rows = await scope.select(schema.lists, {
      orderBy: desc(schema.lists.createdAt),
      limit: MAX_ENTRIES,
    });
    const now = Date.now();
    return c.json({
      entries: rows
        .filter((r) => !r.expiresAt || r.expiresAt > now)
        .map((r) => ({
          id: r.id,
          kind: r.kind,
          match: r.match,
          value: r.value,
          reason: r.reason,
          expiresAt: r.expiresAt,
          createdAt: r.createdAt,
        })),
    });
  })
  .post("/", requireRole("admin"), validate("json", addBody), async (c) => {
    const body = c.req.valid("json");
    const value = cleanListValue(body.match, body.value);
    if (!value)
      return c.json(
        { error: `That isn't a valid ${body.match.replace("_", " ")}`, code: "invalid_input" },
        400,
      );
    // Blocking yourself would lock you out of your own website.
    if (body.kind === "block" && matchesEntry(caller(c), { match: body.match, value })) {
      return c.json(
        {
          error: "That would block you too: it matches the network you're using right now.",
          code: "self_block",
        },
        409,
      );
    }
    const scope = await c.var.org.scope.forSite(c.var.site.id);
    // The same entry twice wastes a slot and clutters the list. An expired one
    // can still be re-added, which refreshes it.
    const duplicate = await scope.first(
      schema.lists,
      and(
        eq(schema.lists.kind, body.kind),
        eq(schema.lists.match, body.match),
        eq(schema.lists.value, value),
        or(isNull(schema.lists.expiresAt), gt(schema.lists.expiresAt, Date.now())),
      ),
    );
    if (duplicate) {
      return c.json(
        {
          error: `That ${body.match.replace("_", " ")} is already on your ${body.kind} list`,
          code: "duplicate",
        },
        409,
      );
    }
    if ((await scope.count(schema.lists)) >= MAX_ENTRIES) {
      return c.json(
        { error: `A site can have up to ${MAX_ENTRIES} entries`, code: "limit_reached" },
        409,
      );
    }
    const id = newId();
    const ms = EXPIRY_MS[body.expires];
    await scope.insert(schema.lists, {
      id,
      kind: body.kind,
      match: body.match,
      value,
      reason: body.reason ?? null,
      expiresAt: ms ? Date.now() + ms : null,
    });
    await audit(c, `list.${body.kind}.add`, `${body.match}:${value}`);
    return c.json({ entry: { id, kind: body.kind, match: body.match, value } }, 201);
  })
  .delete(
    "/:entryId",
    requireRole("admin"),
    validate("param", z.object({ entryId: idSchema })),
    async (c) => {
      const scope = await c.var.org.scope.forSite(c.var.site.id);
      const { entryId } = c.req.valid("param");
      const entry = await scope.first(schema.lists, eq(schema.lists.id, entryId));
      if (!entry) return c.json({ error: "Not found" }, 404);
      await scope.delete(schema.lists, eq(schema.lists.id, entryId));
      await audit(c, `list.${entry.kind}.remove`, `${entry.match}:${entry.value}`);
      return c.body(null, 204);
    },
  );
