import { domainToUnicode } from "node:url";
import { Hono } from "hono";
import { desc, eq } from "drizzle-orm";
import { z } from "zod";
import { schema, type Site } from "@soc/db";
import { expectedMeta, expectedTxt, VERIFY_METHODS, verifyAnyWay } from "@soc/net";
import { domainSchema, idSchema, newId, VERIFY_PATH } from "@soc/shared";
import type { AppContext, AppEnv } from "../context.ts";
import { audit } from "../lib/audit.ts";
import { hashSecretKey, newPublicKey, newSecretKey, newVerifyToken } from "../lib/keys.ts";
import { validate } from "../lib/validate.ts";
import { requireRole } from "../middleware/session.ts";
import { checkLimits } from "../rate-limiter.ts";
import { siteIncidentRoutes } from "./incidents.ts";
import { listRoutes } from "./lists.ts";
import { loginRoutes } from "./logins.ts";
import { scanRoutes, uptimeRoutes } from "./health.ts";
import { ruleRoutes } from "./rules.ts";
import { trafficRoutes } from "./traffic.ts";

const MAX_SITES_PER_ORG = 50;
const HOUR_MS = 3_600_000;

const createSiteSchema = z.object({ domain: domainSchema }).strict();
/** Without a method we look everywhere. */
const verifySchema = z.object({ method: z.enum(VERIFY_METHODS).optional() }).strict();
const siteParam = z.object({ siteId: idSchema });

/** Public shape of a site. Never includes the secret key hash. */
export function siteDto(site: Site) {
  return {
    id: site.id,
    domain: site.domainDisplay,
    domainAscii: site.domainAscii,
    publicKey: site.publicKey,
    verifiedAt: site.verifiedAt,
    verifyMethod: site.verifyMethod,
    timezone: site.timezone,
    methods: site.methods,
    createdAt: site.createdAt,
    /** Today's stored-event quota was reached; extra events are sampled (SPEC §4). */
    sampling: site.settings.samplingDay === new Date().toISOString().slice(0, 10),
    verification: {
      dnsTxt: expectedTxt(site.verifyToken),
      metaTag: expectedMeta(site.verifyToken),
      filePath: VERIFY_PATH,
      fileContent: site.verifyToken,
    },
  };
}

async function loadSite(c: AppContext, siteId: string): Promise<Site | null> {
  return c.var.org.scope.first(schema.sites, eq(schema.sites.id, siteId));
}

export const siteRoutes = new Hono<AppEnv>()
  .get("/", async (c) => {
    const rows = await c.var.org.scope.select(schema.sites, {
      orderBy: desc(schema.sites.createdAt),
    });
    return c.json({ sites: rows.map(siteDto) });
  })
  .post("/", requireRole("admin"), validate("json", createSiteSchema), async (c) => {
    const { domain } = c.req.valid("json");
    if ((await c.var.org.scope.count(schema.sites)) >= MAX_SITES_PER_ORG) {
      return c.json(
        { error: `You can add up to ${MAX_SITES_PER_ORG} sites`, code: "limit_reached" },
        409,
      );
    }
    if (await c.var.org.scope.first(schema.sites, eq(schema.sites.domainAscii, domain))) {
      return c.json({ error: "This site is already added", code: "duplicate" }, 409);
    }
    const secretKey = newSecretKey();
    const id = newId();
    await c.var.org.scope.insert(schema.sites, {
      id,
      domainAscii: domain,
      domainDisplay: domainToUnicode(domain) || domain,
      publicKey: newPublicKey(),
      secretKeyHash: await hashSecretKey(secretKey),
      verifyToken: newVerifyToken(),
    });
    await audit(c, "site.create", id);
    const site = await loadSite(c, id);
    if (!site) throw new Error("site vanished after insert");
    // The secret key is returned exactly once (SPEC §7).
    return c.json({ site: siteDto(site), secretKey }, 201);
  })
  .get("/:siteId", validate("param", siteParam), async (c) => {
    const site = await loadSite(c, c.req.valid("param").siteId);
    return site ? c.json({ site: siteDto(site) }) : c.json({ error: "Not found" }, 404);
  })
  .post(
    "/:siteId/verify",
    requireRole("admin"),
    validate("param", siteParam),
    validate("json", verifySchema),
    async (c) => {
      const { siteId } = c.req.valid("param");
      const { method } = c.req.valid("json");
      const site = await loadSite(c, siteId);
      if (!site) return c.json({ error: "Not found" }, 404);
      const limited = await checkLimits(c.env.RATE_LIMITER, [
        { key: `verify:${siteId}`, limit: 20, windowMs: HOUR_MS },
      ]);
      if (!limited.ok) {
        return c.json(
          { error: "Too many checks. Try again in a few minutes.", code: "rate_limited" },
          429,
          {
            "Retry-After": String(limited.retryAfterS),
          },
        );
      }
      const result = await verifyAnyWay(
        site.domainAscii,
        site.verifyToken,
        { dohUrl: c.var.config.DOH_URL },
        method ? [method] : undefined,
      );
      if (!result.ok || !result.method) {
        const [only] = result.tried;
        return c.json({
          verified: false,
          reason: method && only ? only.reason : result.reason,
          tried: result.tried,
        });
      }
      const now = Date.now();
      await c.var.org.scope.update(
        schema.sites,
        { verifiedAt: now, verifyMethod: result.method, verifyCheckedAt: now, verifyFailures: 0 },
        eq(schema.sites.id, siteId),
      );
      await audit(c, `site.verify.${result.method}`, siteId);
      return c.json({ verified: true });
    },
  )
  .post("/:siteId/rotate-secret", requireRole("admin"), validate("param", siteParam), async (c) => {
    const { siteId } = c.req.valid("param");
    const secretKey = newSecretKey();
    const changed = await c.var.org.scope.update(
      schema.sites,
      { secretKeyHash: await hashSecretKey(secretKey) },
      eq(schema.sites.id, siteId),
    );
    if (changed === 0) return c.json({ error: "Not found" }, 404);
    await audit(c, "site.secret.rotate", siteId);
    return c.json({ secretKey });
  })
  .delete("/:siteId", requireRole("admin"), validate("param", siteParam), async (c) => {
    const { siteId } = c.req.valid("param");
    if (!(await loadSite(c, siteId))) return c.json({ error: "Not found" }, 404);
    const siteScope = await c.var.org.scope.forSite(siteId);
    for (const table of Object.values(schema.SITE_TABLES)) await siteScope.delete(table);
    await c.var.org.scope.delete(schema.sites, eq(schema.sites.id, siteId));
    await audit(c, "site.delete", siteId);
    return c.body(null, 204);
  })
  .route("/:siteId/traffic", trafficRoutes)
  .route("/:siteId/incidents", siteIncidentRoutes)
  .route("/:siteId/logins", loginRoutes)
  .route("/:siteId/lists", listRoutes)
  .route("/:siteId/rules", ruleRoutes)
  .route("/:siteId/uptime", uptimeRoutes)
  .route("/:siteId/scans", scanRoutes);
