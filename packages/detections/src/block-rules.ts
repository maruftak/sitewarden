import { cleanListValue } from "./lists.ts";

export interface BlockRule {
  id: "cloudflare" | "nginx" | "apache" | "ufw" | "iptables";
  /** Where it goes, in plain words. */
  label: string;
  text: string;
}

/**
 * Copy-paste rules that block one address or range in common places
 * (SPEC §11). Only validated IPs and CIDR ranges ever reach the text, so
 * nothing an attacker sent can end up in someone's server config.
 */
export function blockRules(raw: string): BlockRule[] | null {
  const value = cleanListValue(raw.includes("/") ? "cidr" : "ip", raw);
  if (!value) return null;
  const range = value.includes("/");
  const v6 = value.includes(":");
  return [
    {
      id: "cloudflare",
      label: "Cloudflare: Security → WAF → Custom rule, action Block",
      text: range ? `(ip.src in {${value}})` : `(ip.src eq ${value})`,
    },
    { id: "nginx", label: "Nginx: inside the server block", text: `deny ${value};` },
    {
      id: "apache",
      label: "Apache 2.4: in the site's config or .htaccess",
      text: [
        "<RequireAll>",
        "  Require all granted",
        `  Require not ip ${value}`,
        "</RequireAll>",
      ].join("\n"),
    },
    { id: "ufw", label: "Linux server with ufw", text: `sudo ufw insert 1 deny from ${value}` },
    {
      id: "iptables",
      label: "Linux server with iptables",
      text: `sudo ${v6 ? "ip6tables" : "iptables"} -I INPUT -s ${value} -j DROP`,
    },
  ];
}
