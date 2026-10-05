import type { ErrorHandler } from "hono";
import type { AppEnv } from "../context.ts";

/**
 * Last-resort handler. Only the error's name is logged: messages can quote
 * request data (JSON parse errors, failed queries with their parameters),
 * which may hold customer or attacker content (SPEC §12).
 */
export const onApiError: ErrorHandler<AppEnv> = (err, c) => {
  console.error("api error", err.name);
  return c.json({ error: "Something went wrong" }, 500);
};
