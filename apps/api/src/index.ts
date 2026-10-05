import { Hono } from "hono";
import { createDb } from "@soc/db";
import { getAuth } from "./auth.ts";
import type { AppEnv } from "./context.ts";
import { getConfig } from "./env.ts";
import { headers, sameOrigin } from "./middleware/security.ts";
import { accountRoutes } from "./routes/account.ts";
import { authRoutes } from "./routes/auth.ts";
import { adminRoutes } from "./routes/admin.ts";
import { acceptInvitationRoutes } from "./routes/members.ts";
import { toolRoutes } from "./routes/tools.ts";
import { orgRoutes } from "./routes/orgs.ts";
import { sessionRoutes } from "./routes/session.ts";

export { RateLimiter } from "./rate-limiter.ts";

/** Served at app.{{DOMAIN}}/api/* (same origin as the dashboard, SPEC §5). */
const app = new Hono<AppEnv>().basePath("/api");

app.use("*", headers);
app.get("/health", (c) => c.json({ ok: true }));

app.use("*", async (c, next) => {
  const config = getConfig(c.env);
  c.set("config", config);
  c.set("db", createDb(c.env));
  c.set("auth", getAuth(c.env, config));
  return next();
});
app.use("*", sameOrigin);

app.route("/auth", authRoutes);
app.route("/session", sessionRoutes);
app.route("/account", accountRoutes);
app.route("/orgs", orgRoutes);
app.route("/invitations", acceptInvitationRoutes);
app.route("/admin", adminRoutes);
app.route("/tools", toolRoutes);

app.notFound((c) => c.json({ error: "Not found" }, 404));

app.onError((err, c) => {
  // Never log request data: it may hold customer or attacker content (SPEC §12).
  console.error("api error", err.name, err.message.slice(0, 200));
  return c.json({ error: "Something went wrong" }, 500);
});

export default app;
