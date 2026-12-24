import { expect, test } from "vitest";
import { limitAddress } from "../src/address.ts";

test.each([
  ["203.0.113.7", "203.0.113.7"],
  ["2001:db8:1:2:3:4:5:6", "2001:db8:1:2::/64"],
  ["2001:0db8:0001:0002::1", "2001:db8:1:2::/64"],
  ["2001:db8::1", "2001:db8:0:0::/64"],
  ["2001:DB8::FFFF:1", "2001:db8:0:0::/64"],
  ["::1", "0:0:0:0::/64"],
  ["fe80::1%eth0", "fe80:0:0:0::/64"],
  ["::ffff:203.0.113.7", "::ffff:203.0.113.7"],
  ["unknown", "unknown"],
])("%s counts as %s", (ip, expected) => {
  expect(limitAddress(ip)).toBe(expected);
});

test("one customer's addresses count together, two customers' apart", () => {
  const many = Array.from({ length: 50 }, (_, i) =>
    limitAddress(`2a00:23c5:1:2::${i.toString(16)}`),
  );
  expect(new Set(many).size).toBe(1);
  expect(limitAddress("2a00:23c5:1:3::1")).not.toBe(many[0]);
});
