import { Hono } from "hono";
import { and, eq } from "drizzle-orm";
import { z } from "zod";
import { schema } from "@soc/db";
import { RULE_BY_ID, RULES } from "@soc/detections";
import type { AppEnv } from "../context.ts";
import { audit } from "../lib/audit.ts";
import { validate } from "../lib/validate.ts";
import { requireRole } from "../middleware/session.ts";
import { requireSite } from "../middleware/site.ts";

const putBody = z
  .object({
    enabled: z.boolean(),
    params: z.record(z.string(), z.number().int().min(0).max(100_000)).default({}),
  })
  .strict();

/** The rule catalogue with this site's overrides (SPEC §9.2: tune or disable per site). */
export const ruleRoutes = new Hono<AppEnv>()
  .use("*", requireSite)
  .get("/", async (c) => {
    const scope = await c.var.org.scope.forSite(c.var.site.id);
    const overrides = new Map(
      (await scope.select(schema.ruleOverrides, { limit: 100 })).map((o) => [o.ruleId, o]),
    );
    return c.json({
      rules: RULES.map((r) => {
        const o = overrides.get(r.id);
        return {
          id: r.id,
          name: r.name,
          kind: r.kind,
          severity: r.severity,
          explain: r.explain.simple,
          mitre: r.mitre,
          owasp: r.owasp,
          defaults: r.params,
          enabled: o?.enabled ?? true,
          params: { ...r.params, ...(o?.params as Record<string, number> | undefined) },
        };
      }),
    });
  })
  .put("/:ruleId", requireRole("admin"), validate("json", putBody), async (c) => {
    const ruleId = c.req.param("ruleId");
    const meta = RULE_BY_ID.get(ruleId);
    if (!meta || meta.kind === "modifier") return c.json({ error: "Not found" }, 404);
    const { enabled, params } = c.req.valid("json");
    const unknown = Object.keys(params).filter((k) => !(k in meta.params));
    const zero = Object.entries(params).find(([k, v]) => v === 0 && k !== "autoBlockHours");
    if (zero) return c.json({ error: `${zero[0]} must be at least 1`, code: "invalid_input" }, 400);
    if ((params.autoBlockHours ?? 0) > 24 * 30) {
      return c.json({ error: "Auto-block for at most 30 days", code: "invalid_input" }, 400);
    }
    if (unknown.length) {
      return c.json(
        { error: `${meta.id} has no setting called ${unknown[0]}`, code: "invalid_input" },
        400,
      );
    }
    const scope = await c.var.org.scope.forSite(c.var.site.id);
    const where = and(eq(schema.ruleOverrides.ruleId, ruleId));
    const exists = await scope.first(schema.ruleOverrides, where);
    if (exists) await scope.update(schema.ruleOverrides, { enabled, params }, where);
    else await scope.insert(schema.ruleOverrides, { ruleId, enabled, params });
    await audit(c, enabled ? "rule.tune" : "rule.disable", ruleId);
    return c.json({ rule: { id: ruleId, enabled, params: { ...meta.params, ...params } } });
  });
