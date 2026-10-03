import { describe, expect, test } from "vitest";
import { domainSchema, normaliseDomain } from "../src/domain.ts";

describe("normaliseDomain", () => {
  test.each([
    ["example.com", "example.com"],
    ["  Example.COM  ", "example.com"],
    ["https://www.example.com/path?q=1", "www.example.com"],
    ["example.com.", "example.com"],
    ["letsgotürkiye.com", "xn--letsgotrkiye-jlb.com"],
    ["menubangla.com", "menubangla.com"],
  ])("%s -> %s", (input, expected) => {
    expect(normaliseDomain(input)).toBe(expected);
  });

  test.each([
    "",
    "localhost",
    "intranet",
    "127.0.0.1",
    "printer.local",
    "ftp://example.com",
    "javascript:alert(1)",
    "user:pass@example.com",
    "example.com:8080",
    "-bad.com",
    "a".repeat(64) + ".com",
  ])("rejects %s", (input) => {
    expect(normaliseDomain(input)).toBeNull();
  });
});

describe("domainSchema", () => {
  test("transforms to ascii", () => {
    expect(domainSchema.parse("letsgotürkiye.com")).toBe("xn--letsgotrkiye-jlb.com");
  });
  test("gives a plain-English error", () => {
    const r = domainSchema.safeParse("not a domain");
    expect(r.success).toBe(false);
    expect(r.error?.issues[0]?.message).toMatch(/valid public domain/);
  });
});
