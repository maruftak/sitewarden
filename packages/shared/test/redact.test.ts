import { expect, test } from "vitest";
import { redactQuery, truncateUtf8 } from "../src/redact.ts";
import vectors from "./vectors/redact.json" with { type: "json" };

test.each(vectors.cases as [string, string][])("redacts %s", (input, expected) => {
  expect(redactQuery(input)).toBe(expected);
});

test("redacting twice changes nothing (connector, then ingest)", () => {
  for (const [input] of vectors.cases as [string, string][]) {
    const once = redactQuery(input);
    expect(redactQuery(once)).toBe(once);
  }
});

test("a hostile query costs no more than a long one", () => {
  const hostile = ["a@", "4 ", "eyJaaaaa.", "a.", "&", "%40a."].map((x) => x.repeat(200_000));
  const start = performance.now();
  for (const q of hostile) redactQuery(q);
  expect(performance.now() - start).toBeLessThan(500);
});

test("keeps attack payloads in ordinary parameters", () => {
  const q = "id=1%27%20UNION%20SELECT%20password%20FROM%20users--";
  expect(redactQuery(q)).toBe(q);
});

test("caps the result at 1 KB", () => {
  expect(new TextEncoder().encode(redactQuery(`q=${"a".repeat(5000)}`)).length).toBe(1024);
});

test("truncation never splits a character", () => {
  expect(truncateUtf8("ééé", 3)).toBe("é");
  expect(truncateUtf8("abc", 10)).toBe("abc");
});
