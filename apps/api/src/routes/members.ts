import { Hono } from "hono";
import { and, asc, desc, eq, gt, isNull } from "drizzle-orm";
import { z } from "zod";
import { schema, type Invitation } from "@soc/db";
import { idSchema, newId, PRODUCT_SLUG, ROLES, type Role } from "@soc/shared";
import type { AppContext, AppEnv } from "../context.ts";
import { audit } from "../lib/audit.ts";
import { randomBytes, sha256Hex, toBase64Url } from "../lib/crypto.ts";
import { sendMail } from "../lib/mail.ts";
import { validate } from "../lib/validate.ts";
import { csrf } from "../middleware/security.ts";
import { requireMfa, requireRole, requireSession } from "../middleware/session.ts";
import { checkLimits, type LimitRule } from "../rate-limiter.ts";

const HOUR_MS = 3_600_000;
const DAY_MS = 24 * HOUR_MS;
const INVITE_TTL_MS = 7 * DAY_MS;
const MAX_PENDING = 50;
const MAX_MEMBERS = 200;
const PRIVILEGED: ReadonlySet<Role> = new Set(["owner", "admin"]);

const userParam = z.object({ userId: z.string().regex(/^[A-Za-z0-9_-]{1,64}$/) });
const invitationParam = z.object({ invitationId: idSchema });
const roleBody = z.object({ role: z.enum(ROLES) }).strict();
const inviteBody = z
  .object({ email: z.email().max(254).trim().toLowerCase(), role: z.enum(ROLES) })
  .strict();
const tokenBody = z
  .object({ token: z.string().regex(/^[A-Za-z0-9_-]{43}$/, "This invitation link isn't valid") })
  .strict();

const sameEmail = (a: string, b: string) => a.trim().toLowerCase() === b.trim().toLowerCase();

/** Org names are typed by customers: keep links out of the mail we send for them. */
const plainName = (name: string) =>
  name.replace(/(https?:\/\/|www\.)\S*/gi, "[link removed]").slice(0, 80);

async function rateLimited(c: AppContext, rules: LimitRule[]) {
  const r = await checkLimits(c.env.RATE_LIMITER, rules);
  return r.ok
    ? null
    : c.json({ error: "Too many attempts. Please wait and try again.", code: "rate_limited" }, 429);
}

const ownerCount = (c: AppContext) =>
  c.var.org.scope.count(schema.memberships, eq(schema.memberships.role, "owner"));

const lastOwner = (c: AppContext) =>
  c.json(
    {
      error: "Every workspace needs an owner. Make someone else an owner first.",
      code: "last_owner",
    },
    409,
  );

/**
 * The team (SPEC §10 Settings). Everyone can see who is in the workspace;
 * only owners change roles. Owners remove anyone, admins remove analysts and
 * viewers, and anyone can leave. A workspace never loses its last owner.
 */
export const memberRoutes = new Hono<AppEnv>()
  .get("/", async (c) => {
    const rows = await c.var.org.scope.select(schema.memberships, {
      orderBy: asc(schema.memberships.createdAt),
      limit: MAX_MEMBERS,
    });
    const emails = await c.var.db.users.emailsFor(rows.map((r) => r.userId));
    return c.json({
      members: rows.map((r) => ({
        userId: r.userId,
        email: emails.get(r.userId) ?? "",
        role: r.role,
        joinedAt: r.createdAt,
        you: r.userId === c.var.session.user.id,
      })),
    });
  })
  .patch(
    "/:userId",
    requireRole("owner"),
    validate("param", userParam),
    validate("json", roleBody),
    async (c) => {
      const { userId } = c.req.valid("param");
      const { role } = c.req.valid("json");
      const where = eq(schema.memberships.userId, userId);
      const target = await c.var.org.scope.first(schema.memberships, where);
      if (!target) return c.json({ error: "Not found" }, 404);
      if (target.role === role) return c.json({ member: { userId, role } });
      await c.var.org.scope.update(schema.memberships, { role }, where);
      // Two owners demoting each other at once must not leave nobody in charge.
      if (target.role === "owner" && (await ownerCount(c)) === 0) {
        await c.var.org.scope.update(schema.memberships, { role: "owner" }, where);
        return lastOwner(c);
      }
      await audit(c, `member.role.${role}`, userId);
      return c.json({ member: { userId, role } });
    },
  )
  .delete("/:userId", validate("param", userParam), async (c) => {
    const { userId } = c.req.valid("param");
    const where = eq(schema.memberships.userId, userId);
    const target = await c.var.org.scope.first(schema.memberships, where);
    if (!target) return c.json({ error: "Not found" }, 404);
    const self = userId === c.var.session.user.id;
    const actor = c.var.org.role;
    const allowed =
      self || actor === "owner" || (actor === "admin" && !PRIVILEGED.has(target.role));
    if (!allowed) {
      return c.json({ error: "You don't have permission to do that", code: "forbidden" }, 403);
    }
    if (target.role === "owner" && (await ownerCount(c)) <= 1) return lastOwner(c);
    await c.var.org.scope.delete(schema.memberships, where);
    if (target.role === "owner" && (await ownerCount(c)) === 0) {
      await c.var.org.scope.insert(schema.memberships, {
        userId,
        role: "owner",
        createdAt: target.createdAt,
      });
      return lastOwner(c);
    }
    await audit(c, self ? "member.leave" : "member.remove", userId);
    return c.body(null, 204);
  });

function invitationDto(r: Invitation) {
  return { id: r.id, email: r.email, role: r.role, expiresAt: r.expiresAt, createdAt: r.createdAt };
}

const pending = (now: number) =>
  and(isNull(schema.invitations.acceptedAt), gt(schema.invitations.expiresAt, now));

/** Invitations are links mailed once; only their SHA-256 is stored. */
export const invitationRoutes = new Hono<AppEnv>()
  .use("*", requireRole("admin"))
  .get("/", async (c) => {
    const rows = await c.var.org.scope.select(schema.invitations, {
      where: pending(Date.now()),
      orderBy: desc(schema.invitations.createdAt),
      limit: MAX_PENDING,
    });
    return c.json({ invitations: rows.map(invitationDto) });
  })
  .post("/", validate("json", inviteBody), async (c) => {
    const tooMany = await rateLimited(c, [
      { key: `invite:create:${c.var.org.id}`, limit: 20, windowMs: DAY_MS },
      { key: `invite:create:user:${c.var.session.user.id}`, limit: 30, windowMs: DAY_MS },
    ]);
    if (tooMany) return tooMany;
    const { email, role } = c.req.valid("json");
    if (PRIVILEGED.has(role) && c.var.org.role !== "owner") {
      return c.json({ error: "Only owners can invite owners and admins", code: "forbidden" }, 403);
    }
    const now = Date.now();
    const scope = c.var.org.scope;
    if ((await scope.count(schema.invitations, pending(now))) >= MAX_PENDING) {
      return c.json({ error: "Too many open invitations", code: "limit_reached" }, 409);
    }
    const members = await scope.select(schema.memberships, { limit: MAX_MEMBERS });
    if (members.length >= MAX_MEMBERS) {
      return c.json({ error: "This workspace is full", code: "limit_reached" }, 409);
    }
    const emails = await c.var.db.users.emailsFor(members.map((m) => m.userId));
    if ([...emails.values()].some((e) => sameEmail(e, email))) {
      return c.json({ error: "They're already in this workspace", code: "already_member" }, 409);
    }
    // A new invitation replaces any open one for the same address.
    await scope.delete(
      schema.invitations,
      and(eq(schema.invitations.email, email), isNull(schema.invitations.acceptedAt)),
    );
    const token = toBase64Url(randomBytes(32));
    const id = newId();
    await scope.insert(schema.invitations, {
      id,
      email,
      role,
      tokenHash: await sha256Hex(token),
      invitedBy: c.var.session.user.id,
      expiresAt: now + INVITE_TTL_MS,
    });
    const org = await c.var.db.organizations.get(c.var.org.id);
    try {
      await sendMail(c.var.config, {
        to: email,
        subject: `You're invited to a workspace on ${PRODUCT_SLUG}`,
        text: [
          `${c.var.session.user.email} invited you to join "${plainName(org?.name ?? "")}" as ${/^[aeiou]/.test(role) ? "an" : "a"} ${role}.`,
          "",
          "Accept the invitation here. The link works once and expires in 7 days:",
          `${c.var.config.APP_ORIGIN}/invite/${token}`,
          "",
          "If you weren't expecting this, you can ignore this email.",
        ].join("\n"),
      });
    } catch {
      await scope.delete(schema.invitations, eq(schema.invitations.id, id));
      return c.json(
        { error: "We couldn't send the invitation email. Try again.", code: "unreachable" },
        502,
      );
    }
    await audit(c, "invite.create", id);
    return c.json(
      {
        invitation: invitationDto({
          id,
          orgId: c.var.org.id,
          email,
          role,
          tokenHash: "",
          invitedBy: c.var.session.user.id,
          expiresAt: now + INVITE_TTL_MS,
          acceptedAt: null,
          createdAt: now,
        }),
      },
      201,
    );
  })
  .delete("/:invitationId", validate("param", invitationParam), async (c) => {
    const { invitationId } = c.req.valid("param");
    const removed = await c.var.org.scope.delete(
      schema.invitations,
      and(eq(schema.invitations.id, invitationId), isNull(schema.invitations.acceptedAt)),
    );
    if (!removed) return c.json({ error: "Not found" }, 404);
    await audit(c, "invite.revoke", invitationId);
    return c.body(null, 204);
  });

async function usableInvitation(c: AppContext, token: string): Promise<Invitation | null> {
  const inv = await c.var.db.invitations.byTokenHash(await sha256Hex(token));
  if (!inv || inv.acceptedAt !== null || inv.expiresAt <= Date.now()) return null;
  return inv;
}

const invalidInvitation = (c: AppContext) =>
  c.json(
    { error: "This invitation has expired or was already used", code: "invalid_invitation" },
    404,
  );

/**
 * Accepting an invitation: the token selects the workspace, and the signed-in
 * account's verified email must be the one it was sent to.
 */
export const acceptInvitationRoutes = new Hono<AppEnv>()
  .use("*", requireSession, requireMfa, csrf)
  .post("/lookup", validate("json", tokenBody), async (c) => {
    const tooMany = await rateLimited(c, [
      { key: `invite:lookup:${c.var.session.user.id}`, limit: 30, windowMs: HOUR_MS },
    ]);
    if (tooMany) return tooMany;
    const inv = await usableInvitation(c, c.req.valid("json").token);
    if (!inv) return invalidInvitation(c);
    const org = await c.var.db.organizations.get(inv.orgId);
    return c.json({
      invitation: {
        orgName: org?.name ?? "",
        role: inv.role,
        email: inv.email,
        emailMatches: sameEmail(inv.email, c.var.session.user.email),
      },
    });
  })
  .post("/accept", validate("json", tokenBody), async (c) => {
    const tooMany = await rateLimited(c, [
      { key: `invite:accept:${c.var.session.user.id}`, limit: 10, windowMs: HOUR_MS },
    ]);
    if (tooMany) return tooMany;
    const inv = await usableInvitation(c, c.req.valid("json").token);
    if (!inv) return invalidInvitation(c);
    const { user } = c.var.session;
    if (!user.emailVerified || !sameEmail(inv.email, user.email)) {
      return c.json(
        {
          error: `This invitation is for ${inv.email}. Sign in with that address to accept it.`,
          code: "wrong_account",
        },
        403,
      );
    }
    const scope = c.var.db.forOrg(inv.orgId);
    const existing = await scope.first(schema.memberships, eq(schema.memberships.userId, user.id));
    if (!existing) {
      await scope.insert(
        schema.memberships,
        { userId: user.id, role: inv.role },
        { ignoreExisting: true },
      );
    }
    await scope.update(
      schema.invitations,
      { acceptedAt: Date.now() },
      and(eq(schema.invitations.id, inv.id), isNull(schema.invitations.acceptedAt)),
    );
    const role = existing?.role ?? inv.role;
    c.set("org", { id: inv.orgId, role, scope });
    await audit(c, "invite.accept", inv.id);
    return c.json({ org: { id: inv.orgId, role } });
  });
