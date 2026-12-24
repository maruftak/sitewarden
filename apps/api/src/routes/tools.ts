import { Hono, type MiddlewareHandler } from "hono";
import { z } from "zod";
import { botName, crawlerDomains, deviceClass, AI_CRAWLERS } from "@soc/detections";
import { joinTxt, resolve, safeFetch } from "@soc/net";
import {
  aiCrawlerVerdicts,
  cookieFlags,
  emailSecurity,
  grade,
  httpsRedirect,
  lookupCertificate,
  score,
  securityHeaders,
  versionDisclosure,
} from "@soc/scanner";
import { normaliseDomain } from "@soc/shared";
import { clientIp, clientNetwork, type AppContext, type AppEnv } from "../context.ts";
import { validate } from "../lib/validate.ts";
import { checkLimits } from "../rate-limiter.ts";

const HOUR_MS = 3_600_000;
const DKIM_SELECTORS = ["google", "default", "selector1", "selector2", "k1"] as const;
const TURNSTILE_URL = "https://challenges.cloudflare.com/turnstile/v0/siteverify";

const hostBody = z
  .object({ host: z.string().trim().min(1).max(253), turnstile: z.string().max(2048) })
  .strict();
const uaBody = z.object({ userAgent: z.string().max(1024) }).strict();

/** "https://www.example.com/page" or "example.com" → "www.example.com". */
function hostOf(input: string): string | null {
  const bare = input.replace(/^[a-z]+:\/\//i, "").split(/[/?#]/)[0] ?? "";
  return normaliseDomain(bare);
}

async function human(c: AppContext, token: string): Promise<boolean> {
  const res = await fetch(c.var.config.TURNSTILE_VERIFY_URL ?? TURNSTILE_URL, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({
      secret: c.var.config.TURNSTILE_SECRET_KEY,
      response: token,
      remoteip: clientIp(c),
    }),
    signal: AbortSignal.timeout(5_000),
  }).catch(() => null);
  if (!res?.ok) return false;
  return ((await res.json()) as { success?: boolean }).success === true;
}

/** The marketing site calls these cross-origin; nothing here uses cookies. */
const cors: MiddlewareHandler<AppEnv> = async (c, next) => {
  const origin = c.req.header("origin");
  const allowed = origin && c.var.config.SITE_ORIGIN === origin ? origin : null;
  if (c.req.method === "OPTIONS") {
    return c.body(null, 204, {
      ...(allowed ? { "access-control-allow-origin": allowed } : {}),
      "access-control-allow-methods": "POST",
      "access-control-allow-headers": "content-type",
      "access-control-max-age": "86400",
      vary: "origin",
    });
  }
  await next();
  if (allowed) c.res.headers.set("access-control-allow-origin", allowed);
  c.res.headers.append("vary", "origin");
};

/** Every tool: 30 an hour per address, and Turnstile for the ones that fetch. */
const guard: MiddlewareHandler<AppEnv> = async (c, next) => {
  const limited = await checkLimits(c.env.RATE_LIMITER, [
    { key: `tools:${clientNetwork(c)}`, limit: 30, windowMs: HOUR_MS },
  ]);
  if (!limited.ok) {
    return c.json(
      { error: "That's a lot of checks. Try again in an hour.", code: "rate_limited" },
      429,
    );
  }
  return next();
};

async function checked(c: AppContext, body: { host: string; turnstile: string }) {
  const host = hostOf(body.host);
  if (!host)
    return {
      error: c.json(
        { error: "Enter a website address like example.com", code: "invalid_input" },
        400,
      ),
    };
  if (!(await human(c, body.turnstile))) {
    return {
      error: c.json({ error: "Please complete the check that you're human", code: "captcha" }, 400),
    };
  }
  return { host };
}

const unreachable = (c: AppContext, host: string) =>
  c.json({ error: `We couldn't reach ${host} over https.`, code: "unreachable" }, 422);

/**
 * Free tools for the marketing site (SPEC §13). They only make the passive
 * requests a browser makes: a page and its headers, robots.txt, public DNS
 * and Certificate Transparency logs. Anything more needs a verified site.
 */
export const toolRoutes = new Hono<AppEnv>()
  .use("*", cors, guard)
  .post("/headers", validate("json", hostBody), async (c) => {
    const r = await checked(c, c.req.valid("json"));
    if (r.error) return r.error;
    const dohUrl = c.var.config.DOH_URL;
    const [home, plain] = await Promise.all([
      safeFetch(`https://${r.host}/`, { dohUrl, maxBytes: 64 * 1024, timeoutMs: 8_000 }).catch(
        () => null,
      ),
      safeFetch(`http://${r.host}/`, {
        dohUrl,
        allowHttp: true,
        followRedirects: false,
        maxBytes: 1024,
      }).catch(() => null),
    ]);
    if (!home) return unreachable(c, r.host);
    const findings = [
      ...securityHeaders(home.headers),
      ...cookieFlags(home.headers.getSetCookie()),
      ...versionDisclosure(home.headers, home.body),
      ...httpsRedirect(plain?.status ?? null, plain?.headers.get("location") ?? null, r.host),
    ];
    const points = score(findings);
    return c.json({ host: r.host, score: points, grade: grade(points), findings });
  })
  .post("/ssl", validate("json", hostBody), async (c) => {
    const r = await checked(c, c.req.valid("json"));
    if (r.error) return r.error;
    const now = Date.now();
    const cert = await lookupCertificate(r.host, now).catch(() => undefined);
    if (cert === undefined) {
      return c.json(
        {
          error:
            "The public certificate logs aren't answering right now. Try again in a few minutes.",
          code: "logs_unavailable",
        },
        503,
      );
    }
    if (!cert) {
      return c.json(
        {
          error: `We found no current certificate for ${r.host} in the public logs.`,
          code: "not_found",
        },
        404,
      );
    }
    return c.json({
      host: r.host,
      expiresAt: cert.expiresAt,
      daysLeft: Math.floor((cert.expiresAt - now) / 86_400_000),
      issuer: cert.issuer,
      names: cert.names,
    });
  })
  .post("/email", validate("json", hostBody), async (c) => {
    const r = await checked(c, c.req.valid("json"));
    if (r.error) return r.error;
    const doh = c.var.config.DOH_URL;
    const txt = (name: string) =>
      resolve(name, "TXT", doh)
        .then((l) => l.map(joinTxt))
        .catch(() => [] as string[]);
    const domain = r.host.replace(/^www\./, "");
    const [root, dmarc, ...dkim] = await Promise.all([
      txt(domain),
      txt(`_dmarc.${domain}`),
      ...DKIM_SELECTORS.map((s) => txt(`${s}._domainkey.${domain}`)),
    ]);
    const records = {
      spf: root.find((t) => /^v=spf1\b/i.test(t)) ?? null,
      dmarc: dmarc.find((t) => /^v=DMARC1\b/i.test(t)) ?? null,
      dkim: DKIM_SELECTORS.filter((_, i) => (dkim[i] ?? []).some((t) => /v=DKIM1|\bp=/i.test(t))),
    };
    return c.json({ domain, records, findings: emailSecurity(records) });
  })
  .post("/robots", validate("json", hostBody), async (c) => {
    const r = await checked(c, c.req.valid("json"));
    if (r.error) return r.error;
    const res = await safeFetch(`https://${r.host}/robots.txt`, {
      dohUrl: c.var.config.DOH_URL,
      maxBytes: 512 * 1024,
      timeoutMs: 8_000,
    }).catch(() => null);
    if (!res) return unreachable(c, r.host);
    const found = res.status === 200;
    return c.json({ host: r.host, found, crawlers: aiCrawlerVerdicts(found ? res.body : "") });
  })
  .post("/user-agent", validate("json", uaBody), (c) => {
    const ua = c.req.valid("json").userAgent;
    const name = botName(ua);
    const lower = ua.toLowerCase();
    return c.json({
      device: deviceClass(ua),
      bot: name || null,
      aiCrawler: AI_CRAWLERS.some((a) => lower.includes(a)),
      // Claims to be a search engine: only reverse DNS can prove it.
      verifiableBy: crawlerDomains(ua),
    });
  });
