import type { Context } from "hono";
import type { Database, OrgScope, Site } from "@soc/db";
import { limitAddress, type Role } from "@soc/shared";
import type { Auth, AuthSession } from "./auth.ts";
import type { Config, Env } from "./env.ts";

export interface OrgContext {
  id: string;
  role: Role;
  scope: OrgScope;
}

export interface AppEnv {
  Bindings: Env;
  Variables: {
    config: Config;
    db: Database;
    auth: Auth;
    session: AuthSession;
    org: OrgContext;
    site: Site;
    strongFactor: boolean;
  };
}

export type AppContext = Context<AppEnv>;

export interface ApiError {
  error: string;
  code?: string;
}

export function clientIp(c: AppContext): string {
  return c.req.header("cf-connecting-ip") ?? "unknown";
}

/**
 * Who a per-address limit counts. One IPv6 customer holds at least a /64
 * (18 quintillion addresses), so those count together.
 */
export const clientNetwork = (c: AppContext): string => limitAddress(clientIp(c));
