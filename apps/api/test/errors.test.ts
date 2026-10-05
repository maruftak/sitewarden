import { Hono } from "hono";
import { expect, test, vi } from "vitest";
import type { AppEnv } from "../src/context.ts";
import { onApiError } from "../src/lib/errors.ts";

test("unexpected errors log their name only, never what the request carried", async () => {
  const log = vi.spyOn(console, "error").mockImplementation(() => {});
  const app = new Hono<AppEnv>()
    .get("/", () => {
      throw new SyntaxError(`Unexpected token 'v', "victim@example.com" is not valid JSON`);
    })
    .onError(onApiError);

  const res = await app.request("/");

  expect(res.status).toBe(500);
  expect(await res.json()).toEqual({ error: "Something went wrong" });
  expect(log).toHaveBeenCalledWith("api error", "SyntaxError");
  expect(JSON.stringify(log.mock.calls)).not.toContain("victim@example.com");
  log.mockRestore();
});
