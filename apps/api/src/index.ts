import { Hono } from "hono";
import { securityHeaders } from "@soc/shared";

export interface Env {
  DB: D1Database;
}

/** Served at app.{{DOMAIN}}/api/* (same origin as the dashboard, SPEC §5). */
const app = new Hono<{ Bindings: Env }>().basePath("/api");

app.use("*", async (c, next) => {
  await next();
  for (const [k, v] of Object.entries(securityHeaders("api"))) c.res.headers.set(k, v);
});

app.get("/health", (c) => c.json({ ok: true }));

app.notFound((c) => c.json({ error: "Not found" }, 404));

app.onError((err, c) => {
  console.error("api error", err.name);
  return c.json({ error: "Something went wrong" }, 500);
});

export default app;
