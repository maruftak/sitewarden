// After `astro build`: Cloudflare Pages headers, security.txt and the
// IndexNow key file, which depend on deployment settings (SPEC §12, §13).
import { mkdirSync, writeFileSync } from "node:fs";

const site = process.env.SITE_URL ?? "https://soc-platform.pages.dev";
const app = process.env.PUBLIC_APP_ORIGIN ?? "https://app.soc-platform.pages.dev";
const contact = process.env.PUBLIC_SECURITY_EMAIL ?? "security@example.com";
const dist = new URL("../dist/", import.meta.url);

const csp = [
  "default-src 'self'",
  "script-src 'self' https://challenges.cloudflare.com",
  "frame-src https://challenges.cloudflare.com",
  "style-src 'self'",
  "img-src 'self' data:",
  "font-src 'self'",
  `connect-src 'self' ${new URL(app).origin}`,
  "form-action 'self'",
  "base-uri 'none'",
  "object-src 'none'",
  "frame-ancestors 'none'",
  "upgrade-insecure-requests",
].join("; ");

writeFileSync(
  new URL("_headers", dist),
  `/*
  Content-Security-Policy: ${csp}
  Strict-Transport-Security: max-age=63072000; includeSubDomains; preload
  X-Content-Type-Options: nosniff
  Referrer-Policy: strict-origin-when-cross-origin
  Permissions-Policy: camera=(), microphone=(), geolocation=(), payment=(), usb=()
  Cross-Origin-Opener-Policy: same-origin
  X-Frame-Options: DENY

/_astro/*
  Cache-Control: public, max-age=31536000, immutable
`,
);

mkdirSync(new URL(".well-known/", dist), { recursive: true });
const expires = new Date(Date.now() + 180 * 86_400_000).toISOString();
writeFileSync(
  new URL(".well-known/security.txt", dist),
  `Contact: mailto:${contact}
Expires: ${expires}
Preferred-Languages: en
Canonical: ${new URL("/.well-known/security.txt", site)}
Policy: ${new URL("/disclosure", site)}
`,
);

const key = process.env.INDEXNOW_KEY;
if (key) {
  if (!/^[a-zA-Z0-9-]{8,128}$/.test(key))
    throw new Error("INDEXNOW_KEY must be 8-128 letters, digits or dashes");
  writeFileSync(new URL(`${key}.txt`, dist), key);
}

writeFileSync(
  new URL("robots.txt", dist),
  `User-agent: *\nAllow: /\n\nSitemap: ${new URL("/sitemap-index.xml", site)}\n`,
);
