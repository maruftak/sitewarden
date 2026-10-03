import { zValidator } from "@hono/zod-validator";
import type { ZodType } from "zod";

/** zod validation with a plain-English 400 (SPEC §12: validate every input). */
export function validate<T extends ZodType, Target extends "json" | "param" | "query">(
  target: Target,
  schema: T,
) {
  return zValidator(target, schema, (result, c) => {
    if (!result.success) {
      const first = result.error.issues[0];
      return c.json({ error: first?.message ?? "Invalid request", code: "invalid_input" }, 400);
    }
  });
}
