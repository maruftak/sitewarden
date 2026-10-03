import { applyD1Migrations, env } from "cloudflare:test";
import { afterEach, beforeEach, vi } from "vitest";
import { installFakeNet } from "./harness.ts";

await applyD1Migrations(env.DB, env.TEST_MIGRATIONS);

beforeEach(() => installFakeNet());
afterEach(() => vi.restoreAllMocks());
