/**
 * Domain ownership verification (SPEC §6). Three methods, all passive:
 * DNS TXT on the domain, a <meta> tag on the homepage, or a well-known file.
 */
import { VERIFY_NAME, VERIFY_PATH } from "@soc/shared";
import { DnsError, resolve } from "./doh.ts";
import { safeFetch, UnsafeTargetError } from "./safe-fetch.ts";

export const VERIFY_METHODS = ["dns", "meta", "file"] as const;
export type VerifyMethod = (typeof VERIFY_METHODS)[number];

export interface VerifyResult {
  ok: boolean;
  /** Plain-English reason shown to the user when ok is false. */
  reason?: string;
  /** The check could not run because of a platform-side fault; try again later. */
  transient?: boolean;
}

/** The result of looking everywhere: which way worked, or what each one said. */
export interface AnyWayResult extends VerifyResult {
  method?: VerifyMethod;
  tried: { method: VerifyMethod; reason: string }[];
}

export interface VerifyOptions {
  dohUrl?: string;
}

export function expectedTxt(token: string): string {
  return `${VERIFY_NAME}=${token}`;
}

export function expectedMeta(token: string): string {
  return `<meta name="${VERIFY_NAME}" content="${token}">`;
}

/** Reads the content of every <meta name=VERIFY_NAME> tag using the Workers HTML parser. */
async function metaContents(html: string): Promise<string[]> {
  const found: string[] = [];
  const rewriter = new HTMLRewriter().on(`meta[name="${VERIFY_NAME}"]`, {
    element(el) {
      const content = el.getAttribute("content");
      if (content) found.push(content.trim());
    },
  });
  await rewriter.transform(new Response(html)).text();
  return found;
}

function describe(err: unknown): string {
  if (err instanceof UnsafeTargetError || err instanceof DnsError) return err.message;
  if (err instanceof Error && err.name === "TimeoutError")
    return "The site took too long to respond";
  return "Could not reach the site";
}

export async function verifyDomain(
  domain: string,
  token: string,
  method: VerifyMethod,
  opts: VerifyOptions = {},
): Promise<VerifyResult> {
  try {
    if (method === "dns") {
      const records = await resolve(domain, "TXT", opts.dohUrl);
      return records.some((r) => r.trim() === expectedTxt(token))
        ? { ok: true }
        : {
            ok: false,
            reason: "The TXT record was not found yet. DNS changes can take up to an hour.",
          };
    }
    if (method === "meta") {
      const res = await safeFetch(`https://${domain}/`, { dohUrl: opts.dohUrl });
      if (res.status !== 200)
        return { ok: false, reason: `Your homepage returned status ${res.status}` };
      const contents = await metaContents(res.body);
      return contents.includes(token)
        ? { ok: true }
        : { ok: false, reason: "The meta tag was not found on your homepage" };
    }
    const res = await safeFetch(`https://${domain}${VERIFY_PATH}`, {
      dohUrl: opts.dohUrl,
      maxBytes: 1024,
    });
    if (res.status !== 200) return { ok: false, reason: `The file returned status ${res.status}` };
    const body = res.body.trim();
    return body === token || body === expectedTxt(token)
      ? { ok: true }
      : { ok: false, reason: "The file was found but its content does not match" };
  } catch (err) {
    return err instanceof DnsError && err.transient
      ? { ok: false, reason: describe(err), transient: true }
      : { ok: false, reason: describe(err) };
  }
}

/**
 * Looks for proof everywhere at once, so people don't have to say how they
 * did it: a connector answers the file by itself, and builders paste the tag.
 */
export async function verifyAnyWay(
  domain: string,
  token: string,
  opts: VerifyOptions = {},
  methods: readonly VerifyMethod[] = ["file", "meta", "dns"],
): Promise<AnyWayResult> {
  const results = await Promise.all(
    methods.map(async (method) => ({
      method,
      ...(await verifyDomain(domain, token, method, opts)),
    })),
  );
  const found = results.find((r) => r.ok);
  if (found) return { ok: true, method: found.method, tried: [] };
  const tried = results.map((r) => ({ method: r.method, reason: r.reason ?? "" }));
  // The website itself didn't answer: say that instead of three times "not found".
  const web = results.filter((r) => r.method !== "dns");
  const unreachable =
    web.length > 1 && web.every((r) => r.reason === web[0]?.reason) ? web[0]?.reason : undefined;
  return {
    ok: false,
    transient: results.every((r) => r.transient),
    reason:
      unreachable ??
      "We didn't find any proof yet. New DNS records can take up to an hour to show.",
    tried,
  };
}
