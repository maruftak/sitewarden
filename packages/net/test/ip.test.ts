import { expect, test } from "vitest";
import { isPublicIp, reverseDnsName } from "../src/ip.ts";

test.each(["1.1.1.1", "8.8.8.8", "104.16.0.1", "2606:4700:4700::1111", "2a00:1450:4009:81f::200e"])(
  "public: %s",
  (ip) => expect(isPublicIp(ip)).toBe(true),
);

test.each([
  "0.0.0.0",
  "10.0.0.1",
  "100.64.0.1",
  "127.0.0.1",
  "169.254.169.254",
  "172.16.0.1",
  "172.31.255.255",
  "192.168.1.1",
  "192.0.2.1",
  "198.18.0.1",
  "203.0.113.7",
  "224.0.0.1",
  "255.255.255.255",
  "::",
  "::1",
  "fc00::1",
  "fd12:3456::1",
  "fe80::1%eth0",
  "ff02::1",
  "::ffff:127.0.0.1",
  "::ffff:7f00:1",
  "::ffff:169.254.169.254",
  "64:ff9b::a9fe:a9fe",
  "2002:7f00:0001::1",
  "2001:db8::1",
  "::127.0.0.1",
])("blocked: %s", (ip) => expect(isPublicIp(ip)).toBe(false));

test.each(["", "localhost", "1.2.3", "1.2.3.256", "01.2.3.4.5", "gggg::1", "1::2::3"])(
  "malformed is never public: %j",
  (ip) => expect(isPublicIp(ip)).toBe(false),
);

test("172.15 and 172.32 are outside the private /12", () => {
  expect(isPublicIp("172.15.0.1")).toBe(true);
  expect(isPublicIp("172.32.0.1")).toBe(true);
});

test.each([
  "1:2:3:4:5:6:7",
  "1:2:3:4:5:6:7:8:9",
  "1:2:3:4:5:6:7:8::",
  "::ffff:999.1.1.1",
  "::ffff:1.2.3",
  "12345::1",
  ":::",
])("malformed IPv6 is never public: %j", (ip) => expect(isPublicIp(ip)).toBe(false));

test.each([
  ["::ffff:8.8.8.8", true],
  ["64:ff9b::808:808", true],
  ["64:ff9b::0a00:0001", false],
  ["2002:0808:0808::1", true],
  ["2002:c0a8:0101::1", false],
  ["100::1", false],
  ["100:0:0:1::1", true],
  ["2001:db9::1", true],
  ["FE80::1", false],
  ["1:2:3:4:5:6:1.1.1.1", true],
])("IPv6 forms of IPv4 and special ranges: %s -> %s", (ip, expected) => {
  expect(isPublicIp(ip)).toBe(expected);
});

test("reverse DNS names", () => {
  expect(reverseDnsName("66.249.66.1")).toBe("1.66.249.66.in-addr.arpa");
  expect(reverseDnsName("2001:4860:4801:10::1")).toBe(
    "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.1.0.0.1.0.8.4.0.6.8.4.1.0.0.2.ip6.arpa",
  );
  expect(reverseDnsName("not-an-ip")).toBeNull();
});
