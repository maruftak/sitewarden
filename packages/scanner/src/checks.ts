/**
 * Security scan findings (SPEC §10): headers, HTTPS, exposed files, cookie
 * flags, version disclosure and email security. Pure functions over what the
 * scanner fetched, so each rule is tested on its own. Everything the scanner
 * reads is attacker-influenced text; it only ever ends up in findings as
 * plain strings, and only short excerpts.
 */
import { scanGrade, type ScanGrade } from "@soc/shared";
export type FindingSeverity = "critical" | "high" | "medium" | "low" | "info";

export interface Finding {
  id: string;
  severity: FindingSeverity;
  title: string;
  /** What we saw (plain text). */
  detail: string;
  /** What to do about it. */
  fix: string;
}

export type Grade = ScanGrade;

const PENALTY: Record<FindingSeverity, number> = {
  critical: 40,
  high: 20,
  medium: 8,
  low: 3,
  info: 0,
};

const excerpt = (s: string, n = 120) => (s.length > n ? `${s.slice(0, n)}…` : s);

export function score(findings: readonly Finding[]): number {
  return Math.max(0, 100 - findings.reduce((sum, f) => sum + PENALTY[f.severity], 0));
}

export const grade = scanGrade;

/** Plain http should send visitors to https. */
export function httpsRedirect(
  status: number | null,
  location: string | null,
  domain: string,
): Finding[] {
  if (status === null) return [];
  const target = location ? new URL(location, `http://${domain}/`) : null;
  if (status >= 300 && status < 400 && target?.protocol === "https:") return [];
  return [
    {
      id: "https-redirect",
      severity: "high",
      title: "Plain http doesn't redirect to https",
      detail:
        status >= 300 && status < 400
          ? `http:// redirects to ${excerpt(String(target))}`
          : `http:// answered ${status} instead of redirecting`,
      fix: "Redirect every http:// request to https:// (in Cloudflare: SSL/TLS → Edge Certificates → Always Use HTTPS).",
    },
  ];
}

const HSTS_MIN_S = 15_552_000;

export function securityHeaders(h: Headers): Finding[] {
  const out: Finding[] = [];
  const hsts = h.get("strict-transport-security");
  const maxAge = Number(/max-age=(\d+)/i.exec(hsts ?? "")?.[1] ?? 0);
  if (!hsts || maxAge < HSTS_MIN_S) {
    out.push({
      id: "hsts",
      severity: "medium",
      title: hsts ? "HSTS is set for too short a time" : "No HSTS header",
      detail: hsts ? excerpt(hsts) : "Strict-Transport-Security is missing.",
      fix: "Send Strict-Transport-Security: max-age=31536000; includeSubDomains once the whole site works over https.",
    });
  }
  const csp = h.get("content-security-policy");
  if (!csp) {
    out.push({
      id: "csp",
      severity: "medium",
      title: "No Content Security Policy",
      detail: "Content-Security-Policy is missing, so injected scripts run freely.",
      fix: "Start with a report-only policy, then enforce one that lists only your own and trusted script sources.",
    });
  }
  if ((h.get("x-content-type-options") ?? "").toLowerCase() !== "nosniff") {
    out.push({
      id: "nosniff",
      severity: "low",
      title: "Browsers may guess file types",
      detail: "X-Content-Type-Options: nosniff is missing.",
      fix: "Send X-Content-Type-Options: nosniff.",
    });
  }
  if (!h.get("x-frame-options") && !/frame-ancestors/i.test(csp ?? "")) {
    out.push({
      id: "framing",
      severity: "medium",
      title: "Other sites can frame your pages",
      detail: "Neither X-Frame-Options nor a frame-ancestors policy is set (clickjacking).",
      fix: "Send X-Frame-Options: SAMEORIGIN, or Content-Security-Policy: frame-ancestors 'self'.",
    });
  }
  if (!h.get("referrer-policy")) {
    out.push({
      id: "referrer",
      severity: "low",
      title: "No Referrer-Policy",
      detail: "Full addresses of your pages may leak to other sites.",
      fix: "Send Referrer-Policy: strict-origin-when-cross-origin.",
    });
  }
  if (!h.get("permissions-policy")) {
    out.push({
      id: "permissions",
      severity: "info",
      title: "No Permissions-Policy",
      detail: "Pages don't say which browser features (camera, location) they never use.",
      fix: "Send Permissions-Policy: camera=(), microphone=(), geolocation=().",
    });
  }
  return out;
}

/** Session-like cookies without Secure, HttpOnly or SameSite. */
export function cookieFlags(setCookies: readonly string[]): Finding[] {
  const weak: string[] = [];
  for (const c of setCookies.slice(0, 20)) {
    const [pair = "", ...attrs] = c.split(";").map((p) => p.trim());
    const name = pair.split("=")[0] ?? "";
    const lower = attrs.map((a) => a.toLowerCase());
    const missing = [
      lower.includes("secure") ? null : "Secure",
      lower.includes("httponly") ? null : "HttpOnly",
      lower.some((a) => a.startsWith("samesite")) ? null : "SameSite",
    ].filter(Boolean);
    if (missing.length) weak.push(`${excerpt(name, 40)} (no ${missing.join(", ")})`);
  }
  if (!weak.length) return [];
  return [
    {
      id: "cookies",
      severity: "medium",
      title: "Cookies without safety flags",
      detail: weak.join("; "),
      fix: "Set cookies with Secure, HttpOnly (unless scripts must read them) and SameSite=Lax.",
    },
  ];
}

/** Software versions in headers or the page help attackers pick exploits. */
export function versionDisclosure(h: Headers, html: string): Finding[] {
  const seen: string[] = [];
  const server = h.get("server") ?? "";
  if (/\d+\.\d+/.test(server)) seen.push(`Server: ${excerpt(server, 60)}`);
  for (const name of ["x-powered-by", "x-aspnet-version", "x-generator"]) {
    const v = h.get(name);
    if (v) seen.push(`${name}: ${excerpt(v, 60)}`);
  }
  const generator = /<meta[^>]+name=["']generator["'][^>]*content=["']([^"']*\d[^"']*)["']/i.exec(
    html,
  )?.[1];
  if (generator) seen.push(`generator: ${excerpt(generator, 60)}`);
  if (!seen.length) return [];
  return [
    {
      id: "versions",
      severity: "low",
      title: "Software versions are visible",
      detail: seen.join("; "),
      fix: "Hide version numbers (server_tokens off in Nginx, ServerTokens Prod in Apache, remove X-Powered-By and the generator tag).",
    },
  ];
}

export interface ExposedFile {
  path: string;
  /** Proves the real file, not a friendly 404 page. */
  signature: RegExp;
  title: string;
}

export const EXPOSED_FILES: readonly ExposedFile[] = [
  { path: "/.env", signature: /^[A-Z][A-Z0-9_]{2,}=/m, title: "Your .env file is public" },
  { path: "/.git/HEAD", signature: /^ref: refs\/heads\//, title: "Your .git folder is public" },
  {
    path: "/wp-config.php.bak",
    signature: /DB_PASSWORD|DB_NAME/,
    title: "A WordPress config backup is public",
  },
  { path: "/phpinfo.php", signature: /phpinfo\(\)|PHP Version \d/, title: "phpinfo() is public" },
  {
    path: "/server-status",
    signature: /Apache Server Status|Server uptime/,
    title: "Apache's server status page is public",
  },
  { path: "/.DS_Store", signature: /Bud1/, title: "A .DS_Store file lists your folders" },
];

export function exposedFile(
  file: ExposedFile,
  status: number | null,
  body: string,
): Finding | null {
  if (status !== 200 || !file.signature.test(body)) return null;
  const secretish =
    file.path === "/.env" || file.path.startsWith("/.git") || file.path.includes("config");
  return {
    id: `exposed:${file.path}`,
    severity: secretish ? "critical" : "high",
    title: file.title,
    detail: `${file.path} is readable by anyone.`,
    fix: secretish
      ? "Block it on the server now, then change every password and key it contains: assume they're known."
      : "Block it on the server or delete it.",
  };
}

/** A page that doesn't exist should say so: status 404, not 200. */
export function missingPages(status: number | null): Finding[] {
  if (status !== 200) return [];
  return [
    {
      id: "soft-404",
      severity: "info",
      title: "Pages that don't exist answer as if they did",
      detail:
        "An address we made up answered 200 (OK). Search engines may index broken links, and attack tools keep trying.",
      fix: "Answer 404 for unknown addresses. In a single-page app, list the real routes in the host's rewrite rules instead of sending everything to the home page.",
    },
  ];
}

export interface EmailRecords {
  spf: string | null;
  dmarc: string | null;
  /** DKIM selectors we found among the common ones. */
  dkim: string[];
}

export function emailSecurity(r: EmailRecords): Finding[] {
  const out: Finding[] = [];
  if (!r.spf) {
    out.push({
      id: "spf",
      severity: "medium",
      title: "No SPF record",
      detail: "Anyone can send email that claims to come from your domain.",
      fix: "Add a TXT record like v=spf1 include:<your mail provider> -all.",
    });
  } else if (/[+?]all\b/.test(r.spf)) {
    out.push({
      id: "spf-weak",
      severity: "medium",
      title: "SPF allows any sender",
      detail: excerpt(r.spf),
      fix: "End the SPF record with -all (or ~all while testing).",
    });
  }
  const policy = /\bp=(none|quarantine|reject)/i.exec(r.dmarc ?? "")?.[1]?.toLowerCase();
  if (!r.dmarc || !policy) {
    out.push({
      id: "dmarc",
      severity: "medium",
      title: "No DMARC policy",
      detail: "Receivers aren't told what to do with mail that fails SPF and DKIM.",
      fix: "Add a TXT record at _dmarc with v=DMARC1; p=quarantine; rua=mailto:<you>.",
    });
  } else if (policy === "none") {
    out.push({
      id: "dmarc-none",
      severity: "low",
      title: "DMARC only monitors",
      detail: excerpt(r.dmarc),
      fix: "Once reports look clean, move to p=quarantine, then p=reject.",
    });
  }
  if (!r.dkim.length) {
    out.push({
      id: "dkim",
      severity: "info",
      title: "No DKIM key found under common names",
      detail: "We checked the usual selectors; your provider may use another.",
      fix: "Turn on DKIM signing with your mail provider and publish its key.",
    });
  }
  return out;
}

export function certificate(tlsExpiresAt: number | null, now: number): Finding[] {
  if (tlsExpiresAt === null) return [];
  const days = Math.floor((tlsExpiresAt - now) / 86_400_000);
  if (days > 14) return [];
  return [
    {
      id: "certificate",
      severity: days < 0 ? "critical" : "high",
      title:
        days < 0
          ? "The HTTPS certificate has expired"
          : `The HTTPS certificate expires in ${days} days`,
      detail: `Expiry: ${new Date(tlsExpiresAt).toISOString().slice(0, 10)}.`,
      fix: "Renew it, and check that automatic renewal is on.",
    },
  ];
}
