import { describe, expect, test } from "vitest";
import { idSchema, newId } from "../src/ids.ts";

describe("newId", () => {
  test("produces valid UUIDv7 strings", () => {
    for (let i = 0; i < 100; i++) expect(idSchema.safeParse(newId()).success).toBe(true);
  });

  test("encodes the timestamp so ids sort by creation time", () => {
    const a = newId(1_700_000_000_000);
    const b = newId(1_700_000_000_001);
    expect(a < b).toBe(true);
  });

  test("ids created in the same millisecond are not sequential", () => {
    const ids = new Set(Array.from({ length: 1000 }, () => newId(1_700_000_000_000)));
    expect(ids.size).toBe(1000);
  });

  test("rejects non-v7 ids", () => {
    expect(idSchema.safeParse("1").success).toBe(false);
    expect(idSchema.safeParse("123e4567-e89b-42d3-a456-426614174000").success).toBe(false);
  });
});
