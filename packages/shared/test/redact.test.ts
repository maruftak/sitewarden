import { expect, test } from "vitest";
import { REDACTED, redactQuery, truncateUtf8 } from "../src/redact.ts";

test.each([
  ["?password=hunter2&q=shoes", `password=${REDACTED}&q=shoes`],
  ["access_token=abc&page=2", `access_token=${REDACTED}&page=2`],
  ["Email=a%40b.com", `Email=${REDACTED}`],
  ["card%5Fnumber=4111", `card%5Fnumber=${REDACTED}`],
  ["flag&x=1", "flag&x=1"],
  ["", ""],
  ["?", ""],
  ["%E0%A4%A=1", "%E0%A4%A=1"],
])("redacts sensitive values: %s", (input, expected) => {
  expect(redactQuery(input)).toBe(expected);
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
