import { Hono } from "hono";
import { bodyLimit } from "hono/body-limit";
import { createDb } from "@soc/db";
import { getAuth } from "./auth.ts";
import type { AppEnv } from "./context.ts";
import { getConfig } from "./env.ts";
import { onApiError } from "./lib/errors.ts";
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

/** Nothing the API accepts comes near this; parsing more would only burn CPU. */
const MAX_BODY_BYTES = 64 * 1024;

app.use("*", headers);
app.use(
  "*",
  bodyLimit({
    maxSize: MAX_BODY_BYTES,
    onError: (c) => c.json({ error: "That's too much data", code: "too_large" }, 413),
  }),
);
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

app.onError(onApiError);

export default app;
