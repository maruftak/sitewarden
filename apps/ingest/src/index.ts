import { Hono, type ErrorHandler } from "hono";
import { securityHeaders } from "@soc/shared";

/** Served at in.{{DOMAIN}}. Collector endpoints arrive in M2 (SPEC §8). */
const app = new Hono();

app.use("*", async (c, next) => {
  await next();
  for (const [k, v] of Object.entries(securityHeaders("ingest"))) c.res.headers.set(k, v);
});

app.get("/health", (c) => c.json({ ok: true }));

app.notFound((c) => c.json({ error: "Not found" }, 404));

/** Never echoes request data: it is attacker-controlled (SPEC §12). */
export const onError: ErrorHandler = (err, c) => {
  console.error("ingest error", err.name);
  return c.json({ error: "Something went wrong" }, 500);
};

app.onError(onError);

export default app;
