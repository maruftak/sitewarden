import { Hono } from "hono";
import { asc, eq } from "drizzle-orm";
import { z } from "zod";
import { schema } from "@soc/db";
import {
  channelAad,
  channelInput,
  CHANNEL_TYPES,
  deliver,
  describeTarget,
  open,
  seal,
  type Alert,
  type ChannelConfig,
} from "@soc/notify";
import { idSchema, newId, SEVERITIES } from "@soc/shared";
import type { AppContext, AppEnv } from "../context.ts";
import { audit } from "../lib/audit.ts";
import { randomBytes, safeEqual, sha256Hex, toBase64Url } from "../lib/crypto.ts";
import { mailConfig } from "../lib/mail.ts";
import { validate } from "../lib/validate.ts";
import { requireRole } from "../middleware/session.ts";
import { checkLimits, type LimitRule } from "../rate-limiter.ts";

const MAX_CHANNELS = 10;
const CODE_TTL_MS = 30 * 60_000;
const HOUR_MS = 3_600_000;
const DAY_MS = 24 * HOUR_MS;

type ChannelRow = typeof schema.notificationChannels.$inferSelect;

const timezone = z
  .string()
  .max(64)
  .refine((tz) => {
    try {
      new Intl.DateTimeFormat("en-GB", { timeZone: tz });
      return true;
    } catch {
      return false;
    }
  }, "Unknown time zone");
const minuteOfDay = z
  .number()
  .int()
  .min(0)
  .max(24 * 60 - 1)
  .nullable();
const routing = {
  name: z.string().trim().max(60).optional(),
  minSeverity: z.enum(SEVERITIES).optional(),
  digest: z.boolean().optional(),
  quietStart: minuteOfDay.optional(),
  quietEnd: minuteOfDay.optional(),
  timezone: timezone.optional(),
};
/** Quiet hours are set as a pair: both times, or both cleared. */
const quietPair = (b: { quietStart?: number | null; quietEnd?: number | null }) =>
  b.quietStart === undefined
    ? b.quietEnd === undefined
    : b.quietEnd !== undefined && (b.quietStart === null) === (b.quietEnd === null);
const QUIET_PAIR = "Set both quiet-hours times, or neither";

const createBody = z
  .object({ type: z.enum(CHANNEL_TYPES), config: z.record(z.string(), z.unknown()), ...routing })
  .strict()
  .refine(quietPair, QUIET_PAIR);
const patchBody = z
  .object({ ...routing, enabled: z.boolean().optional() })
  .strict()
  .refine(quietPair, QUIET_PAIR);
const verifyBody = z
  .object({
    code: z
      .string()
      .trim()
      .regex(/^\d{6}$/, "Enter the 6-digit code"),
  })
  .strict();
const channelParam = z.object({ channelId: idSchema });

function newCode(): string {
  const n = new DataView(randomBytes(4).buffer).getUint32(0) % 1_000_000;
  return String(n).padStart(6, "0");
}

const codeHash = (channelId: string, code: string) =>
  sha256Hex(`channel-verify:${channelId}:${code}`);

function dto(row: ChannelRow, config: ChannelConfig | null) {
  return {
    id: row.id,
    type: row.type,
    name: row.name,
    target: config ? describeTarget(config) : "unreadable",
    minSeverity: row.minSeverity,
    digest: row.digest,
    quietStart: row.quietStart,
    quietEnd: row.quietEnd,
    timezone: row.timezone,
    enabled: row.enabled,
    verified: row.verifiedAt !== null,
    createdAt: row.createdAt,
  };
}

async function openConfig(c: AppContext, row: ChannelRow): Promise<ChannelConfig | null> {
  try {
    const plain = await open(
      c.var.config.ENCRYPTION_KEY,
      channelAad(row.orgId, row.id),
      row.configEncrypted,
    );
    return { type: row.type, ...JSON.parse(plain) } as ChannelConfig;
  } catch {
    return null;
  }
}

/** Verification and test messages carry no incident data. */
async function sendControl(
  c: AppContext,
  config: ChannelConfig,
  kind: "verify" | "test",
  code?: string,
): Promise<boolean> {
  const alert: Alert = {
    kind,
    title: "",
    severity: "low",
    summary: "",
    site: "",
    url: c.var.config.APP_ORIGIN,
    code,
  };
  try {
    await deliver(config, alert, {
      mail: mailConfig(c.var.config),
      telegramToken: c.var.config.TELEGRAM_BOT_TOKEN,
      telegramApi: c.var.config.TELEGRAM_API_URL,
      dohUrl: c.var.config.DOH_URL,
    });
    return true;
  } catch {
    // No error detail goes back: it would turn this endpoint into a probe of
    // what the fetcher can reach.
    return false;
  }
}

async function rateLimited(c: AppContext, rules: LimitRule[]) {
  const r = await checkLimits(c.env.RATE_LIMITER, rules);
  return r.ok
    ? null
    : c.json({ error: "Too many attempts. Please wait and try again.", code: "rate_limited" }, 429);
}

const loadChannel = (c: AppContext, channelId: string) =>
  c.var.org.scope.first(schema.notificationChannels, eq(schema.notificationChannels.id, channelId));

const unreachable = (c: AppContext, type: string) =>
  c.json(
    {
      error: `We couldn't reach that ${type === "email" ? "address" : "channel"}. Check it and try again.`,
      code: "unreachable",
    },
    400,
  );

/**
 * Where alerts go (SPEC §11). Owners and admins manage channels. A new channel
 * proves it reaches the right place with a 6-digit code before any alert is
 * sent to it, so this can't be used to send mail or requests to strangers.
 */
export const channelRoutes = new Hono<AppEnv>()
  .use("*", requireRole("admin"))
  .get("/", async (c) => {
    const rows = await c.var.org.scope.select(schema.notificationChannels, {
      orderBy: asc(schema.notificationChannels.createdAt),
      limit: MAX_CHANNELS * 2,
    });
    const channels = await Promise.all(rows.map(async (r) => dto(r, await openConfig(c, r))));
    return c.json({ channels, telegram: Boolean(c.var.config.TELEGRAM_BOT_TOKEN) });
  })
  .post("/", validate("json", createBody), async (c) => {
    const tooMany = await rateLimited(c, [
      { key: `channel:create:${c.var.org.id}`, limit: 20, windowMs: DAY_MS },
      { key: `channel:create:user:${c.var.session.user.id}`, limit: 20, windowMs: DAY_MS },
    ]);
    if (tooMany) return tooMany;
    const body = c.req.valid("json");
    if ((await c.var.org.scope.count(schema.notificationChannels)) >= MAX_CHANNELS) {
      return c.json(
        { error: `A workspace can have up to ${MAX_CHANNELS} channels`, code: "limit_reached" },
        409,
      );
    }
    if (body.type === "telegram" && !c.var.config.TELEGRAM_BOT_TOKEN) {
      return c.json(
        { error: "Telegram alerts aren't set up on this server", code: "unavailable" },
        400,
      );
    }
    const parsed = channelInput[body.type].safeParse(body.config);
    if (!parsed.success) {
      return c.json(
        { error: parsed.error.issues[0]?.message ?? "Check the details", code: "invalid_input" },
        400,
      );
    }
    const id = newId();
    // Webhooks get a signing secret, shown once (like a site's secret key).
    const secret = body.type === "webhook" ? `whsec_${toBase64Url(randomBytes(32))}` : undefined;
    const stored = { ...parsed.data, ...(secret ? { secret } : {}) };
    const config = { type: body.type, ...stored } as ChannelConfig;
    const code = newCode();
    if (!(await sendControl(c, config, "verify", code))) return unreachable(c, body.type);
    await c.var.org.scope.insert(schema.notificationChannels, {
      id,
      type: body.type,
      name: body.name ?? "",
      configEncrypted: await seal(
        c.var.config.ENCRYPTION_KEY,
        channelAad(c.var.org.id, id),
        JSON.stringify(stored),
      ),
      minSeverity: body.minSeverity ?? "high",
      digest: body.digest ?? true,
      quietStart: body.quietStart ?? null,
      quietEnd: body.quietEnd ?? null,
      timezone: body.timezone ?? "UTC",
      verifyCodeHash: await codeHash(id, code),
      verifyExpiresAt: Date.now() + CODE_TTL_MS,
    });
    await audit(c, "channel.create", id);
    const row = await loadChannel(c, id);
    return c.json({ channel: row ? dto(row, config) : null, webhookSecret: secret }, 201);
  })
  .post(
    "/:channelId/verify",
    validate("param", channelParam),
    validate("json", verifyBody),
    async (c) => {
      const { channelId } = c.req.valid("param");
      const tooMany = await rateLimited(c, [
        { key: `channel:verify:${channelId}`, limit: 5, windowMs: 15 * 60_000 },
      ]);
      if (tooMany) return tooMany;
      const row = await loadChannel(c, channelId);
      if (!row) return c.json({ error: "Not found" }, 404);
      if (row.verifiedAt) return c.json({ verified: true });
      const live = row.verifyCodeHash !== null && (row.verifyExpiresAt ?? 0) > Date.now();
      const given = await codeHash(row.id, c.req.valid("json").code);
      if (!live || !(await safeEqual(given, row.verifyCodeHash ?? ""))) {
        return c.json(
          { error: "That code didn't match or has expired", code: "invalid_code" },
          400,
        );
      }
      await c.var.org.scope.update(
        schema.notificationChannels,
        { verifiedAt: Date.now(), verifyCodeHash: null, verifyExpiresAt: null },
        eq(schema.notificationChannels.id, channelId),
      );
      await audit(c, "channel.verify", channelId);
      return c.json({ verified: true });
    },
  )
  .post("/:channelId/resend", validate("param", channelParam), async (c) => {
    const { channelId } = c.req.valid("param");
    const tooMany = await rateLimited(c, [
      { key: `channel:resend:${channelId}`, limit: 5, windowMs: HOUR_MS },
    ]);
    if (tooMany) return tooMany;
    const row = await loadChannel(c, channelId);
    if (!row) return c.json({ error: "Not found" }, 404);
    if (row.verifiedAt) return c.json({ error: "Already verified", code: "verified" }, 409);
    const config = await openConfig(c, row);
    if (!config) {
      return c.json(
        {
          error: "This channel's settings can't be read. Remove it and add it again.",
          code: "unreadable",
        },
        409,
      );
    }
    const code = newCode();
    if (!(await sendControl(c, config, "verify", code))) return unreachable(c, row.type);
    await c.var.org.scope.update(
      schema.notificationChannels,
      { verifyCodeHash: await codeHash(row.id, code), verifyExpiresAt: Date.now() + CODE_TTL_MS },
      eq(schema.notificationChannels.id, channelId),
    );
    return c.json({ sent: true });
  })
  .post("/:channelId/test", validate("param", channelParam), async (c) => {
    const { channelId } = c.req.valid("param");
    const tooMany = await rateLimited(c, [
      { key: `channel:test:${channelId}`, limit: 10, windowMs: HOUR_MS },
    ]);
    if (tooMany) return tooMany;
    const row = await loadChannel(c, channelId);
    if (!row) return c.json({ error: "Not found" }, 404);
    if (!row.verifiedAt) {
      return c.json({ error: "Verify this channel first", code: "unverified" }, 409);
    }
    const config = await openConfig(c, row);
    if (!config) {
      return c.json(
        {
          error: "This channel's settings can't be read. Remove it and add it again.",
          code: "unreadable",
        },
        409,
      );
    }
    if (!(await sendControl(c, config, "test"))) {
      return c.json({ error: "The test didn't get through", code: "unreachable" }, 502);
    }
    await audit(c, "channel.test", channelId);
    return c.json({ sent: true });
  })
  .patch("/:channelId", validate("param", channelParam), validate("json", patchBody), async (c) => {
    const { channelId } = c.req.valid("param");
    const existing = await loadChannel(c, channelId);
    if (!existing) return c.json({ error: "Not found" }, 404);
    await c.var.org.scope.update(
      schema.notificationChannels,
      c.req.valid("json"),
      eq(schema.notificationChannels.id, channelId),
    );
    await audit(c, "channel.update", channelId);
    const row = (await loadChannel(c, channelId)) ?? existing;
    return c.json({ channel: dto(row, await openConfig(c, row)) });
  })
  .delete("/:channelId", validate("param", channelParam), async (c) => {
    const { channelId } = c.req.valid("param");
    const removed = await c.var.org.scope.delete(
      schema.notificationChannels,
      eq(schema.notificationChannels.id, channelId),
    );
    if (!removed) return c.json({ error: "Not found" }, 404);
    await audit(c, "channel.delete", channelId);
    return c.body(null, 204);
  });
