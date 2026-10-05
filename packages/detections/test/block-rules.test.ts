import { describe, expect, test } from "vitest";
import { blockRules } from "../src/block-rules.ts";

describe("blockRules", () => {
  test("one IPv4 address", () => {
    const rules = blockRules(" 203.0.113.5 ");
    expect(rules?.map((r) => [r.id, r.text])).toEqual([
      ["cloudflare", "(ip.src eq 203.0.113.5)"],
      ["nginx", "deny 203.0.113.5;"],
      [
        "apache",
        "<RequireAll>\n  Require all granted\n  Require not ip 203.0.113.5\n</RequireAll>",
      ],
      ["fail2ban", "sudo fail2ban-client set recidive banip 203.0.113.5"],
      ["ufw", "sudo ufw insert 1 deny from 203.0.113.5"],
      ["iptables", "sudo iptables -I INPUT -s 203.0.113.5 -j DROP"],
    ]);
  });

  test("ranges and IPv6", () => {
    const range = blockRules("2001:DB8::/32");
    expect(range?.find((r) => r.id === "cloudflare")?.text).toBe("(ip.src in {2001:db8::/32})");
    expect(range?.find((r) => r.id === "iptables")?.text).toBe(
      "sudo ip6tables -I INPUT -s 2001:db8::/32 -j DROP",
    );
    // fail2ban bans single addresses only.
    expect(range?.some((r) => r.id === "fail2ban")).toBe(false);
    expect(blockRules("2001:db8::1")?.find((r) => r.id === "fail2ban")?.text).toBe(
      "sudo fail2ban-client set recidive banip 2001:db8::1",
    );
  });

  test("anything that isn't an address or range gives no rules", () => {
    for (const bad of ["site", "account:abc", "1.2.3.4; rm -rf /", "10.0.0.0/33", ""]) {
      expect(blockRules(bad)).toBeNull();
    }
  });
});
