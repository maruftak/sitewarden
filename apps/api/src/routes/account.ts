import { Hono } from "hono";
import { eq } from "drizzle-orm";
import { z } from "zod";
import { schema } from "@soc/db";
import { PRODUCT_SLUG } from "@soc/shared";
import { clientIp, clientNetwork, type AppContext, type AppEnv } from "../context.ts";
import { generateBackupCodes, hashBackupCode, normalizeBackupCode } from "../lib/backup-codes.ts";
import { sendMail } from "../lib/mail.ts";
import { validate } from "../lib/validate.ts";
import { csrf } from "../middleware/security.ts";
import { requireMfa, requireSession, strongFactor } from "../middleware/session.ts";
import { checkLimits } from "../rate-limiter.ts";
import { REAUTH_WINDOW_MS } from "./auth.ts";
import { reauthRequired, recentlyAuthenticated } from "./workspace.ts";

const MIN = 60_000;
const recoverSchema = z.object({ code: z.string().trim().min(1).max(40) }).strict();
const deleteAccountSchema = z.object({ confirm: z.literal("delete my account") }).strict();

/**
 * What deleting this account means for each workspace: workspaces where the
 * user is the only member go with the account; ones where they're the only
 * owner of others block it (someone has to be left in charge).
 */
async function deletionPlan(c: AppContext, userId: string) {
  const blocked: string[] = [];
  const deleteOrgs: string[] = [];
  for (const m of await c.var.db.users.memberships(userId)) {
    if (m.role !== "owner") continue;
    const scope = c.var.db.forOrg(m.orgId);
    const [owners, members] = await Promise.all([
      scope.count(schema.memberships, eq(schema.memberships.role, "owner")),
      scope.count(schema.memberships),
    ]);
    if (members === 1) deleteOrgs.push(m.orgId);
    else if (owners === 1) blocked.push(m.orgName);
  }
  return { blocked, deleteOrgs };
}

function recentlyVerified(c: AppContext): boolean {
  const at = c.var.session.session.mfaVerifiedAt;
  return Boolean(at) && Date.now() - new Date(at ?? 0).getTime() <= REAUTH_WINDOW_MS;
}

/**
 * Tells other owners (or the user, when alone) that a backup code was used.
 * Delivery failures are logged, never shown: the recovery itself already happened.
 */
async function notifyRecovery(c: AppContext): Promise<void> {
  const { user } = c.var.session;
  const others = await c.var.db.users.otherOwnerEmails(user.id);
  const when = new Date().toISOString().replace("T", " ").slice(0, 16);
  const mails = others.length
    ? others.map((to) => ({
        to,
        subject: `A teammate used a backup code to sign in`,
        text: [
          `${user.email} signed in to ${PRODUCT_SLUG} with a one-time backup code at ${when} UTC.`,
          "They share a workspace that you own. People use backup codes when they lose their phone.",
          "",
          "If you weren't expecting this, contact them another way and, if needed, remove them from the workspace.",
        ].join("\n"),
      }))
    : [
        {
          to: user.email,
          subject: "You used a backup code to sign in",
          text: [
            `Your ${PRODUCT_SLUG} account signed in with a one-time backup code at ${when} UTC.`,
            "",
            "If this wasn't you, someone has your email and a backup code. Sign in, remove any",
            "passkeys and authenticator apps you don't recognise, and make new backup codes.",
          ].join("\n"),
        },
      ];
  const results = await Promise.allSettled(mails.map((m) => sendMail(c.var.config, m)));
  const failed = results.filter((r) => r.status === "rejected").length;
  if (failed) console.error("recovery notice failed", failed, "of", mails.length);
}

/**
 * Account-level security routes (ADR 0007): our own hashed backup codes, and
 * recovery with one of them when the second factor is lost.
 */
export const accountRoutes = new Hono<AppEnv>()
  .use("*", requireSession, csrf)
  .post("/backup-codes", requireMfa, async (c) => {
    if (!(await strongFactor(c))) {
      return c.json(
        { error: "Turn on two-factor sign-in before making backup codes", code: "no_factor" },
        400,
      );
    }
    if (!recentlyVerified(c)) {
      return c.json(
        { error: "Confirm it's you with your second factor first", code: "reauth_required" },
        403,
      );
    }
    const userId = c.var.session.user.id;
    const secret = c.var.config.BETTER_AUTH_SECRET;
    const codes = generateBackupCodes();
    const hashes = await Promise.all(
      codes.map((code) => hashBackupCode(secret, userId, normalizeBackupCode(code) ?? code)),
    );
    await c.var.db.users.replaceBackupCodes(userId, hashes);
    await c.var.db.users.auditAccountEvent(userId, {
      action: "account.backup_codes.generate",
      ip: clientIp(c),
    });
    return c.json({ codes });
  })
  .get("/export", requireMfa, async (c) => {
    const data = await c.var.db.users.exportData(c.var.session.user.id);
    c.header("content-disposition", 'attachment; filename="my-account.json"');
    c.header("cache-control", "no-store");
    return c.json({ exportedAt: new Date().toISOString(), ...data });
  })
  .delete("/", requireMfa, validate("json", deleteAccountSchema), async (c) => {
    if (!(await recentlyAuthenticated(c))) return reauthRequired(c);
    const { user } = c.var.session;
    const plan = await deletionPlan(c, user.id);
    if (plan.blocked.length) {
      return c.json(
        {
          error: `Make someone else an owner of ${plan.blocked.join(", ")} first, or remove its other members.`,
          code: "sole_owner",
          workspaces: plan.blocked,
        },
        409,
      );
    }
    await c.var.db.users.auditAccountEvent(user.id, { action: "account.delete", ip: clientIp(c) });
    const now = Date.now();
    for (const orgId of plan.deleteOrgs) await c.var.db.organizations.markDeleted(orgId, now);
    await c.var.db.users.deleteAccount(user.id);
    return c.body(null, 204);
  })
  .post("/recover", validate("json", recoverSchema), async (c) => {
    const { user, session } = c.var.session;
    const limited = await checkLimits(c.env.RATE_LIMITER, [
      { key: `rec:user:${user.id}`, limit: 5, windowMs: 15 * MIN, durable: true },
      { key: `rec:ip:${clientNetwork(c)}`, limit: 10, windowMs: 15 * MIN },
    ]);
    if (!limited.ok) {
      return c.json(
        { error: "Too many attempts. Please wait and try again.", code: "rate_limited" },
        429,
        { "Retry-After": String(limited.retryAfterS) },
      );
    }
    if (session.mfaVerifiedAt || !(await strongFactor(c))) {
      return c.json({ error: "No second factor is waiting here", code: "not_pending" }, 400);
    }
    const normalized = normalizeBackupCode(c.req.valid("json").code);
    const used =
      normalized !== null &&
      (await c.var.db.users.consumeBackupCode(
        user.id,
        await hashBackupCode(c.var.config.BETTER_AUTH_SECRET, user.id, normalized),
      ));
    if (!used) {
      return c.json({ error: "That backup code didn't work", code: "invalid_code" }, 400);
    }
    await c.var.db.users.markSessionMfaVerified(session.id);
    await c.var.db.users.auditAccountEvent(user.id, {
      action: "account.recovery.backup_code",
      ip: clientIp(c),
    });
    await notifyRecovery(c);
    const { backupCodesLeft } = await c.var.db.users.factors(user.id);
    return c.json({ ok: true, backupCodesLeft, next: "/recover/new-factor" });
  });
