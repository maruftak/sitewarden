/**
 * Security headers for every Worker response (SPEC §12). Framework-agnostic so
 * api, ingest and jobs share one source of truth.
 *
 * - "api": same-origin JSON API behind app.{{DOMAIN}}/api/*.
 * - "ingest": cross-origin collector; s.js must be loadable by customer sites.
 */
export type HeaderProfile = "api" | "ingest";

const COMMON: Readonly<Record<string, string>> = {
  "Strict-Transport-Security": "max-age=63072000; includeSubDomains; preload",
  "X-Content-Type-Options": "nosniff",
  "Referrer-Policy": "strict-origin-when-cross-origin",
  "Permissions-Policy": "camera=(), microphone=(), geolocation=(), payment=(), usb=()",
  "X-Robots-Tag": "noindex, nofollow",
  "Content-Security-Policy": "default-src 'none'; frame-ancestors 'none'; base-uri 'none'",
  "X-Frame-Options": "DENY",
};

export function securityHeaders(profile: HeaderProfile): Readonly<Record<string, string>> {
  return {
    ...COMMON,
    "Cross-Origin-Opener-Policy": "same-origin",
    "Cross-Origin-Resource-Policy": profile === "ingest" ? "cross-origin" : "same-origin",
  };
}
