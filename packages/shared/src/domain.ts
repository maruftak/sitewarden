import { z } from "zod";

const LABEL_RE = /^(?!-)[a-z0-9-]{1,63}(?<!-)$/;

/**
 * Normalise a user-entered domain to its ASCII (Punycode) form, as stored in
 * sites.domain_ascii (SPEC §6). Uses WHATWG URL parsing, which applies IDNA.
 * Returns null when the input is not a public hostname.
 */
export function normaliseDomain(input: string): string | null {
  const trimmed = input.trim().toLowerCase();
  if (trimmed.length === 0 || trimmed.length > 253) return null;
  const withScheme = /^[a-z][a-z0-9+.-]*:\/\//.test(trimmed) ? trimmed : `https://${trimmed}`;
  let host: string;
  try {
    const url = new URL(withScheme);
    if (url.protocol !== "https:" && url.protocol !== "http:") return null;
    if (url.username || url.password || url.port) return null;
    host = url.hostname.replace(/\.$/, "");
  } catch {
    return null;
  }
  const labels = host.split(".");
  if (labels.length < 2) return null;
  if (!labels.every((l) => LABEL_RE.test(l))) return null;
  if (/^\d+$/.test(labels.at(-1) ?? "")) return null; // IPv4 literal
  if (host === "localhost" || host.endsWith(".localhost") || host.endsWith(".local")) return null;
  return host;
}

export const domainSchema = z
  .string()
  .max(253)
  .transform((v, ctx) => {
    const ascii = normaliseDomain(v);
    if (!ascii) {
      ctx.addIssue({ code: "custom", message: "Enter a valid public domain, e.g. example.com" });
      return z.NEVER;
    }
    return ascii;
  });
