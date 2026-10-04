import type { Context } from "hono";
import type { Database, OrgScope, Site } from "@soc/db";
import type { Role } from "@soc/shared";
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
