/**
 * Our weekly scan asks a site for /.env and other files that must not be
 * public. The site's own connector sees those requests like anyone else's,
 * so without a mark we would report ourselves as an attacker every week.
 * The mark is a keyed hash of the site and day: it can't be made up, and one
 * read from a server's logs works only for that site, for two days.
 */
export const SCAN_PARAM = "sitewarden-scan";
const DAY_MS = 86_400_000;
const enc = new TextEncoder();

export async function scanToken(secret: string, siteId: string, now: number): Promise<string> {
  const key = await crypto.subtle.importKey(
    "raw",
    enc.encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
  const mac = await crypto.subtle.sign(
    "HMAC",
    key,
    enc.encode(`own-scan:v1:${siteId}:${Math.floor(now / DAY_MS)}`),
  );
  return Array.from(new Uint8Array(mac).subarray(0, 12), (b) =>
    b.toString(16).padStart(2, "0"),
  ).join("");
}

/** True when a request's query carries today's or yesterday's mark for this site. */
export async function isOwnScan(
  secret: string,
  siteId: string,
  query: string | undefined,
  now: number,
): Promise<boolean> {
  const sent =
    query && new RegExp(`(?:^|[?&])${SCAN_PARAM}=([0-9a-f]{24})(?:&|$)`).exec(query)?.[1];
  if (!sent) return false;
  for (const at of [now, now - DAY_MS]) {
    if (sent === (await scanToken(secret, siteId, at))) return true;
  }
  return false;
}
