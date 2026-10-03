import type { MiddlewareHandler } from "hono";
import { eq } from "drizzle-orm";
import { schema } from "@soc/db";
import { idSchema, ROLES, type Role } from "@soc/shared";
import { SESSION_ABSOLUTE_MS } from "../auth.ts";
import type { AppContext, AppEnv } from "../context.ts";
import { toAuthHeaders } from "../lib/cookies.ts";

export const requireSession: MiddlewareHandler<AppEnv> = async (c, next) => {
  const headers = toAuthHeaders(c.req.raw.headers);
  const session = await c.var.auth.api.getSession({ headers });
  if (!session) return c.json({ error: "Please sign in", code: "unauthenticated" }, 401);
  if (Date.now() - new Date(session.session.createdAt).getTime() > SESSION_ABSOLUTE_MS) {
    await c.var.auth.api.revokeSession({ headers, body: { token: session.session.token } });
    return c.json(
      { error: "Your session expired. Please sign in again.", code: "session_expired" },
      401,
    );
  }
  c.set("session", session);
  return next();
};

export async function strongFactor(c: AppContext): Promise<boolean> {
  const cached = c.get("strongFactor");
  if (cached !== undefined) return cached;
  const value = await c.var.db.users.hasStrongFactor(c.var.session.user.id);
  c.set("strongFactor", value);
  return value;
}

export function mfaSatisfied(c: AppContext, enrolled: boolean): boolean {
  return !enrolled || Boolean(c.var.session.session.mfaVerifiedAt);
}

/** Users with TOTP or a passkey must have proven it on this session (SPEC §12). */
export const requireMfa: MiddlewareHandler<AppEnv> = async (c, next) => {
  if (!mfaSatisfied(c, await strongFactor(c))) {
    return c.json({ error: "Confirm it's you with your second factor", code: "mfa_required" }, 403);
  }
  return next();
};

const RANK: Record<Role, number> = Object.fromEntries(
  ROLES.map((r, i) => [r, ROLES.length - i]),
) as Record<Role, number>;

const PRIVILEGED: ReadonlySet<Role> = new Set(["owner", "admin"]);

/**
 * Resolves :orgId and the caller's membership (SPEC §7 rule 4). Non-members
 * get 404 so org ids cannot be probed. Owners and admins must have a strong
 * factor enrolled before they can act.
 */
export const requireOrg: MiddlewareHandler<AppEnv> = async (c, next) => {
  const orgId = c.req.param("orgId") ?? "";
  if (!idSchema.safeParse(orgId).success) return c.json({ error: "Not found" }, 404);
  const scope = c.var.db.forOrg(orgId);
  const member = await scope.first(
    schema.memberships,
    eq(schema.memberships.userId, c.var.session.user.id),
  );
  if (!member) return c.json({ error: "Not found" }, 404);
  if (PRIVILEGED.has(member.role) && !(await strongFactor(c))) {
    return c.json(
      {
        error: "Owners and admins must turn on two-factor sign-in first",
        code: "mfa_setup_required",
      },
      403,
    );
  }
  c.set("org", { id: orgId, role: member.role, scope });
  return next();
};

export function requireRole(min: Role): MiddlewareHandler<AppEnv> {
  return async (c, next) => {
    if (RANK[c.var.org.role] < RANK[min]) {
      return c.json({ error: "You don't have permission to do that", code: "forbidden" }, 403);
    }
    return next();
  };
}
