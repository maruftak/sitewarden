import { describe, expect, test } from "vitest";
import { connectionCode, readConnectionCode } from "../src/connection-code.ts";
import vectors from "./vectors/connection-code.json" with { type: "json" };

const site = {
  endpoint: "https://in.example.com",
  siteKey: `pk_live_${"0123456789ab".repeat(2)}`,
  secretKey: `sk_live_${"Ab-_".repeat(10)}x`,
};

describe("connection codes", () => {
  test("survive being copied, with the odd line break", () => {
    const code = connectionCode(site);
    expect(code).toMatch(/^sw1\.[\w-]+\.[0-9a-f]{8}$/);
    expect(readConnectionCode(code)).toEqual(site);
    expect(readConnectionCode(` ${code.slice(0, 40)}\n${code.slice(40)} `)).toEqual(site);
  });

  test("the vectors every connector language is tested with", () => {
    for (const v of vectors.valid) {
      expect(readConnectionCode(v.code)).toEqual(v.connection);
      expect(connectionCode(v.connection)).toBe(v.code);
    }
    for (const v of vectors.invalid) expect(readConnectionCode(v.code), v.why).toBeNull();
    const { code, connection, why } = vectors.tokenIgnored;
    expect(readConnectionCode(code), why).toEqual(connection);
  });
});
