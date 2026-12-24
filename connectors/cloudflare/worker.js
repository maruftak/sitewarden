/**
 * SiteWarden connector for Cloudflare, version 1.0.0. MIT licence.
 *
 * Runs on your own Cloudflare account, in front of your website. Every request
 * goes to your site untouched; what happened is reported afterwards. If
 * anything in here fails, or SiteWarden is down, your visitors don't notice.
 *
 * Settings: one secret, SITEWARDEN_CODE, from your site's Connect page.
 * Source: https://github.com/maruftak/sitewarden
 */
// packages/shared/src/keys.ts
var PUBLIC_KEY_RE = /^pk_live_[0-9a-f]{24}$/;
var SECRET_KEY_RE = /^sk_live_[A-Za-z0-9_-]{20,128}$/;

// packages/shared/src/limits.ts
var FREE_TIER = {
  workersRequestsPerDay: 1e5,
  workersCpuMsPerRequest: 10,
  d1RowsReadPerDay: 5e6,
  d1RowsWrittenPerDay: 1e5,
  d1StorageBytes: 5 * 1024 ** 3,
  analyticsEngineWritesPerDay: 1e5,
  analyticsEngineQueriesPerDay: 1e4,
  kvWritesPerDay: 1e3,
  durableObjectRequestsPerDay: 1e5,
  durableObjectRowsWrittenPerDay: 1e5,
  /** Outbound fetches per Worker invocation (free plan). */
  subrequestsPerInvocation: 50,
  /** D1 queries per Worker invocation (free plan). */
  d1QueriesPerInvocation: 50
};
var INGEST_LIMITS = {
  collectMaxBytes: 2 * 1024,
  eventsMaxCount: 100,
  eventsMaxBytes: 256 * 1024,
  logsMaxLines: 500,
  logsMaxBytes: 512 * 1024,
  rawEventMaxBytes: 4 * 1024,
  queryStringMaxBytes: 1024,
  hmacMaxSkewMs: 5 * 6e4
};

// packages/shared/src/connection-code.ts
var VERIFY_TOKEN_RE = /^[A-Za-z0-9_-]{8,128}$/;
function crc32(s) {
  let crc = ~0;
  for (let i = 0; i < s.length; i++) {
    crc ^= s.charCodeAt(i);
    for (let bit = 0; bit < 8; bit++) crc = crc & 1 ? crc >>> 1 ^ 3988292384 : crc >>> 1;
  }
  return (~crc >>> 0).toString(16).padStart(8, "0");
}
function ingestOrigin(address) {
  try {
    const url = new URL(address);
    const local = ["localhost", "127.0.0.1", "[::1]"].includes(url.hostname);
    return url.protocol === "https:" || url.protocol === "http:" && local ? url.origin : null;
  } catch {
    return null;
  }
}
function readConnectionCode(code) {
  const m = /^sw1\.([A-Za-z0-9_-]{1,2000})\.([0-9a-f]{8})$/.exec(code.replace(/\s+/g, ""));
  if (!m?.[1] || crc32(m[1]) !== m[2]) return null;
  let raw;
  try {
    raw = JSON.parse(atob(m[1].replace(/-/g, "+").replace(/_/g, "/")));
  } catch {
    return null;
  }
  const { e, k, s, v } = raw ?? {};
  if (typeof e !== "string" || typeof k !== "string" || typeof s !== "string") return null;
  const endpoint = ingestOrigin(e);
  if (!endpoint || !PUBLIC_KEY_RE.test(k) || !SECRET_KEY_RE.test(s)) return null;
  const token = typeof v === "string" && VERIFY_TOKEN_RE.test(v) ? { verifyToken: v } : {};
  return { endpoint, siteKey: k, secretKey: s, ...token };
}

// packages/shared/src/brand.ts
var PRODUCT_SLUG = "sitewarden";
var VERIFY_NAME = `${PRODUCT_SLUG}-verify`;
var VERIFY_PATH = `/.well-known/${VERIFY_NAME}.txt`;

// packages/shared/src/redact.ts
var REDACTED = "[REDACTED]";
var ANYWHERE = /passw|passphrase|passcode|secret|token|apikey|accesskey|privatekey|sessid|sessionid|credential|creditcard|cardnumber|signature|bearer|email|passport/;
var WORDS = new Set(
  "pass pwd auth authorization session sess sid jwt card cvv cvc csc pan iban otp totp pin sig mail phone mobile tel telephone ssn dob birthday birthdate".split(
    " "
  )
);
var VAGUE = /* @__PURE__ */ new Set(["key", "code"]);
var QUALIFIERS = new Set(
  "api access private secret license licence reset activation activate auth verification verify confirm confirmation login sms security backup recovery invite invitation oauth".split(
    " "
  )
);
var EMAIL = /[a-z0-9._+-]{1,64}(?:@|%40)[a-z0-9-]{1,63}(?:\.[a-z0-9-]{1,63}){1,4}/gi;
var JWT = /\beyJ[\w-]{5,}\.[\w-]{5,}\.[\w-]*/g;
var CARD = /\b\d(?:(?:[ +-]|%20)?\d){12,18}\b/g;
function decodeKey(raw) {
  try {
    return decodeURIComponent(raw.replace(/\+/g, " "));
  } catch {
    return raw;
  }
}
function words(key) {
  return key.replace(/([a-z0-9])([A-Z])/g, "$1 $2").toLowerCase().split(/[^a-z0-9]+/).filter(Boolean);
}
function isSensitiveKey(rawKey) {
  const key = decodeKey(rawKey).slice(0, 128);
  const parts = words(key);
  if (ANYWHERE.test(parts.join(""))) return true;
  if (parts.some((w) => WORDS.has(w))) return true;
  const vague = parts.some((w) => VAGUE.has(w));
  return vague && (parts.length === 1 || parts.some((w) => QUALIFIERS.has(w)));
}
function luhn(digits) {
  let sum = 0;
  for (let i = 0; i < digits.length; i++) {
    let d = Number(digits[digits.length - 1 - i]);
    if (i % 2 === 1) d = d > 4 ? d * 2 - 9 : d * 2;
    sum += d;
  }
  return sum % 10 === 0;
}
function redactValue(value) {
  return value.replace(JWT, REDACTED).replace(EMAIL, REDACTED).replace(CARD, (m) => luhn(m.replace(/%20|\D/g, "")) ? REDACTED : m);
}
function redactQuery(query, maxBytes = INGEST_LIMITS.queryStringMaxBytes) {
  const q = query.startsWith("?") ? query.slice(1) : query;
  if (!q) return "";
  const out = truncateUtf8(q, maxBytes * 4).split("&").map((pair) => {
    const eq = pair.indexOf("=");
    if (eq < 0) return redactValue(pair);
    const key = pair.slice(0, eq);
    return `${key}=${isSensitiveKey(key) ? REDACTED : redactValue(pair.slice(eq + 1))}`;
  }).join("&");
  return truncateUtf8(out, maxBytes);
}
var enc = new TextEncoder();
var dec = new TextDecoder();
function truncateUtf8(s, maxBytes) {
  if (s.length * 3 <= maxBytes) return s;
  const bytes = enc.encode(s);
  if (bytes.length <= maxBytes) return s;
  return dec.decode(bytes.subarray(0, maxBytes)).replace(/\uFFFD$/, "");
}

// packages/shared/src/routine.ts
var SUSPICIOUS_QUERY = /['"<>;(){}`$\\]|\.\.|%2e%2e|%27|%22|%3c|%3e|%00|union\s|select\s|<script|jndi:/i;
var BARE_LOGIC = /\b(or|and)\s+(not\s+)?\d+\s*(=|like\b)|\border\s+by\s+\d/i;
var SAFE_METHODS = /* @__PURE__ */ new Set(["GET", "HEAD", "OPTIONS"]);
function decodeSafe(s) {
  const spaced = s.replace(/\+/g, " ");
  try {
    return `${s} ${decodeURIComponent(spaced)}`;
  } catch {
    return `${s} ${spaced}`;
  }
}
function needsDetail(e) {
  if (e.type !== "request") return true;
  if ((e.status ?? 200) >= 400) return true;
  if (!SAFE_METHODS.has((e.method ?? "GET").toUpperCase())) return true;
  const odd = (s) => {
    if (!s) return false;
    const plain = decodeSafe(s);
    return SUSPICIOUS_QUERY.test(plain) || BARE_LOGIC.test(plain);
  };
  return odd(e.query) || odd(e.path);
}
function bucketKey(e) {
  return [e.ip, e.method, e.path, e.status, e.ua, e.country, e.asn].join("|");
}
var Folder = class {
  buckets = /* @__PURE__ */ new Map();
  add(e) {
    const key = bucketKey(e);
    const b = this.buckets.get(key);
    if (!b) {
      this.buckets.set(key, { ...e, query: void 0, count: e.count ?? 1 });
      return;
    }
    const start = Math.min(b.ts, e.ts);
    const end = Math.max(b.ts + (b.spanMs ?? 0), e.ts + (e.spanMs ?? 0));
    b.ts = start;
    b.spanMs = end - start;
    b.count = (b.count ?? 1) + (e.count ?? 1);
  }
  /** Everything folded so far; starts again empty. */
  drain() {
    const all = [...this.buckets.values()];
    this.buckets.clear();
    return all;
  }
  get size() {
    return this.buckets.size;
  }
};

// packages/detections/src/lists.ts
function v4(ip) {
  const p = ip.split(".");
  if (p.length !== 4 || p.some((x) => !/^\d{1,3}$/.test(x) || Number(x) > 255)) return null;
  return p.reduce((n, x) => n * 256 + Number(x), 0);
}
function v6(ip) {
  if (!ip.includes(":")) return null;
  const [head = "", tail = ""] = ip.split("::");
  if (ip.split("::").length > 2) return null;
  const h = head ? head.split(":") : [];
  const t = tail ? tail.split(":") : [];
  const groups = ip.includes("::") ? [...h, ...Array(8 - h.length - t.length).fill("0"), ...t] : h;
  if (groups.length !== 8 || groups.some((g) => !/^[0-9a-f]{1,4}$/i.test(g))) return null;
  return groups.reduce((n, g) => n << 16n | BigInt(parseInt(g, 16)), 0n);
}
function inCidr(ip, cidr) {
  const [base = "", bitsRaw = ""] = cidr.split("/");
  const bits = Number(bitsRaw);
  const a4 = v4(ip);
  const b4 = v4(base);
  if (a4 !== null && b4 !== null) {
    if (!Number.isInteger(bits) || bits < 0 || bits > 32) return false;
    const mask = bits === 0 ? 0 : 4294967295 << 32 - bits >>> 0;
    return (a4 & mask) >>> 0 === (b4 & mask) >>> 0;
  }
  const a6 = v6(ip);
  const b6 = v6(base);
  if (a6 === null || b6 === null || !Number.isInteger(bits) || bits < 0 || bits > 128) return false;
  const shift = BigInt(128 - bits);
  return a6 >> shift === b6 >> shift;
}
function matchesEntry(s, e, now = Date.now()) {
  if (e.expiresAt && e.expiresAt <= now) return false;
  switch (e.match) {
    case "ip":
      return Boolean(s.ip) && s.ip?.toLowerCase() === e.value.toLowerCase();
    case "cidr":
      return Boolean(s.ip) && inCidr(s.ip ?? "", e.value);
    case "asn":
      return s.asn !== void 0 && String(s.asn) === e.value.replace(/^as/i, "");
    case "country":
      return Boolean(s.country) && s.country === e.value.toUpperCase();
    case "user_agent":
      return Boolean(s.ua) && e.value.length >= 3 && (s.ua ?? "").toLowerCase().includes(e.value.toLowerCase());
  }
}
function matchesAny(s, entries, now = Date.now()) {
  return entries.some((e) => matchesEntry(s, e, now));
}

// packages/detections/src/data/bots.ts
var SEARCH_ENGINES = [
  "googlebot",
  "google-inspectiontool",
  "bingbot",
  "applebot",
  "duckduckbot",
  "yandexbot",
  "baiduspider",
  "slurp",
  "seznambot",
  "naverbot",
  "petalbot"
];
var AI_CRAWLER_AGENTS = [
  "GPTBot",
  "ChatGPT-User",
  "OAI-SearchBot",
  "ClaudeBot",
  "Claude-User",
  "Claude-SearchBot",
  "anthropic-ai",
  "CCBot",
  "PerplexityBot",
  "Perplexity-User",
  "Bytespider",
  "Amazonbot",
  "Meta-ExternalAgent",
  "Meta-ExternalFetcher",
  "Google-Extended",
  "Applebot-Extended",
  "cohere-ai",
  "Diffbot",
  "YouBot",
  "Timpibot"
];
var AI_CRAWLERS = AI_CRAWLER_AGENTS.map((a) => a.toLowerCase());
var SEO_TOOLS = [
  "ahrefsbot",
  "ahrefssiteaudit",
  "semrushbot",
  "mj12bot",
  "dotbot",
  "rogerbot",
  "screaming frog",
  "seokicks",
  "blexbot",
  "dataforseobot",
  "serpstatbot"
];
var MONITORING = [
  // Our own uptime checks and scans.
  "sitewarden",
  "uptimerobot",
  "pingdom",
  "statuscake",
  "betteruptime",
  "better stack",
  "site24x7",
  "freshping",
  "hetrixtools",
  "feedly",
  "feedfetcher",
  "newsblur",
  "inoreader"
];
var SCANNERS = [
  "sqlmap",
  "nikto",
  "nuclei",
  "wpscan",
  "acunetix",
  "masscan",
  "zgrab",
  "ffuf",
  "gobuster",
  "dirbuster",
  "nmap",
  "openvas",
  "nessus",
  "burp",
  "wfuzz",
  "hydra",
  "jaeles",
  "netsparker"
];
var AUTOMATION = [
  "headlesschrome",
  "phantomjs",
  "puppeteer",
  "playwright",
  "selenium",
  "curl/",
  "wget/",
  "python-requests",
  "python-urllib",
  "aiohttp",
  "httpx",
  "go-http-client",
  "java/",
  "okhttp",
  "libwww-perl",
  "axios/",
  "node-fetch",
  "undici",
  "scrapy",
  "httpclient",
  "bot",
  "crawler",
  "spider"
];

// packages/detections/src/data/hosting-asns.ts
var HOSTING_ASNS = /* @__PURE__ */ new Set([
  16509,
  14618,
  8987,
  // Amazon
  15169,
  396982,
  19527,
  // Google Cloud
  8075,
  8068,
  // Microsoft Azure
  14061,
  // DigitalOcean
  16276,
  // OVH
  24940,
  // Hetzner
  63949,
  // Linode / Akamai
  20473,
  // Vultr
  31898,
  // Oracle Cloud
  45102,
  // Alibaba Cloud
  132203,
  // Tencent Cloud
  51167,
  // Contabo
  12876,
  // Scaleway
  9009,
  // M247
  60781,
  28753,
  // Leaseweb
  36352,
  // ColoCrossing
  53667,
  // FranTech / BuyVM
  62567,
  // DigitalOcean (legacy)
  13335
  // Cloudflare (Workers, WARP egress is classified separately)
]);

// packages/detections/src/bots.ts
var matchAny = (ua, list) => list.some((s) => ua.includes(s));
function isHostingAsn(asn) {
  return asn !== null && asn !== void 0 && HOSTING_ASNS.has(asn);
}
function classifyBot(s) {
  const ua = (s.userAgent ?? "").toLowerCase();
  if (!ua.trim()) return "automation";
  if (matchAny(ua, SCANNERS)) return "scanner";
  if (matchAny(ua, AI_CRAWLERS)) return "ai_crawler";
  if (matchAny(ua, SEARCH_ENGINES)) return "search_engine_claimed";
  if (matchAny(ua, SEO_TOOLS)) return "seo_tool";
  if (matchAny(ua, MONITORING)) return "monitoring";
  if (matchAny(ua, AUTOMATION)) return "automation";
  if (s.webdriver) return "automation";
  if (s.ranJs && (s.screenWidth === 0 || s.screenHeight === 0)) return "automation";
  if (!ua.startsWith("mozilla/")) return "automation";
  if (isHostingAsn(s.asn)) return "automation";
  return "human";
}

// packages/edge-connector/src/send.ts
var enc2 = new TextEncoder();
var hex = (b) => Array.from(new Uint8Array(b), (x) => x.toString(16).padStart(2, "0")).join("");
async function hmac(key, msg) {
  const k = await crypto.subtle.importKey(
    "raw",
    enc2.encode(key),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"]
  );
  return hex(await crypto.subtle.sign("HMAC", k, enc2.encode(msg)));
}
var read = null;
function siteOf(env) {
  const code = env.SITEWARDEN_CODE ?? "";
  if (read?.code !== code) {
    read = { code, site: readConnectionCode(code) };
    if (!read.site)
      console.warn(
        "SiteWarden isn't connected: set the secret SITEWARDEN_CODE to the whole connection code from your site's Connect page."
      );
  }
  return read.site;
}
var MAX_BATCH = 100;
var COMPLAIN_EVERY_MS = 6e4;
var complainedAt = 0;
async function signedHeaders(site, body, now = Date.now()) {
  const key = hex(await crypto.subtle.digest("SHA-256", enc2.encode(site.secretKey)));
  const timestamp = String(now);
  return {
    "x-source": "edge",
    "x-site-key": site.siteKey,
    "x-timestamp": timestamp,
    "x-signature": await hmac(key, `${timestamp}.${body}`)
  };
}
async function sendEvents(site, events) {
  const failed = [];
  for (let i = 0; i < events.length; i += MAX_BATCH) {
    const batch = events.slice(i, i + MAX_BATCH);
    const body = JSON.stringify({ events: batch });
    try {
      const res = await fetch(`${site.endpoint}/v1/events`, {
        method: "POST",
        headers: { "content-type": "application/json", ...await signedHeaders(site, body) },
        body,
        signal: AbortSignal.timeout(1e4)
      });
      if (res.status >= 500 || res.status === 429) failed.push(...batch);
      else if (!res.ok && Date.now() - complainedAt > COMPLAIN_EVERY_MS) {
        complainedAt = Date.now();
        console.warn(
          `SiteWarden refused this site's events (${res.status}). Copy a new connection code from its Connect page, and check that the site is still verified.`
        );
      }
    } catch {
      failed.push(...batch);
    }
  }
  return failed;
}
async function checkConnection(site) {
  if (!site) return "no_code";
  try {
    const res = await fetch(`${site.endpoint}/v1/blocklist`, {
      headers: await signedHeaders(site, ""),
      signal: AbortSignal.timeout(5e3)
    });
    if (res.ok) return "ok";
    const body = await res.json().catch(() => null);
    return typeof body?.error === "string" ? body.error.slice(0, 40) : `status_${res.status}`;
  } catch {
    return "unreachable";
  }
}

// packages/edge-connector/src/blocklist.ts
var REFRESH_MS = 6e4;
var MAX_ENTRIES = 1e3;
var MATCHES = /* @__PURE__ */ new Set(["ip", "cidr", "asn", "country", "user_agent"]);
var lists = null;
var looked = false;
var fetchedAt = 0;
var refreshing = null;
async function fetchLists(site) {
  try {
    const res = await fetch(`${site.endpoint}/v1/blocklist`, {
      headers: await signedHeaders(site, ""),
      signal: AbortSignal.timeout(5e3)
    });
    if (!res.ok) return null;
    const data = await res.json();
    if (!Array.isArray(data.entries)) return null;
    const out = { allow: [], block: [] };
    for (const raw of data.entries.slice(0, MAX_ENTRIES)) {
      if (!raw || typeof raw !== "object") continue;
      const { kind, match, value, expiresAt } = raw;
      if (kind !== "allow" && kind !== "block") continue;
      if (typeof match !== "string" || !MATCHES.has(match) || typeof value !== "string") continue;
      out[kind].push({
        match,
        value,
        expiresAt: typeof expiresAt === "number" ? expiresAt : null
      });
    }
    return out;
  } catch {
    return null;
  }
}
var SHARED_S = 86400;
var sharedUrl = (site) => `https://sitewarden.internal/lists/${site.siteKey}`;
async function sharedLists(site) {
  try {
    const hit = await caches.default.match(sharedUrl(site));
    return hit ? await hit.json() : null;
  } catch {
    return null;
  }
}
async function shareLists(site, fresh) {
  try {
    await caches.default.put(
      sharedUrl(site),
      Response.json(fresh, { headers: { "cache-control": `max-age=${SHARED_S}` } })
    );
  } catch {
  }
}
async function shouldBlock(site, ctx, subject, now = Date.now()) {
  if (!lists && !looked) {
    looked = true;
    lists = await sharedLists(site);
  }
  if (now - fetchedAt >= REFRESH_MS && !refreshing) {
    fetchedAt = now;
    refreshing = fetchLists(site).then(async (fresh) => {
      if (!fresh) return;
      lists = fresh;
      await shareLists(site, fresh);
    }).finally(() => {
      refreshing = null;
    });
    ctx.waitUntil(refreshing);
  }
  if (!lists) return false;
  if (matchesAny(subject, lists.allow, now)) return false;
  return matchesAny(subject, lists.block, now);
}

// packages/edge-connector/src/events.ts
function geo(cf) {
  return {
    country: typeof cf?.country === "string" && /^[A-Z]{2}$/.test(cf.country) ? cf.country : void 0,
    asn: typeof cf?.asn === "number" ? cf.asn : void 0
  };
}
function requestEvent(request, response, startMs, now = Date.now(), logins = []) {
  const url = new URL(request.url);
  const header = response.headers.get("content-length");
  const len = header === null ? Number.NaN : Number(header);
  const page = url.pathname.replace(/(.)\/+$/, "$1").toLowerCase();
  return {
    type: "request",
    ts: now,
    ip: request.headers.get("cf-connecting-ip") ?? "unknown",
    method: request.method,
    path: truncateUtf8(url.pathname, 2048),
    query: url.search ? redactQuery(url.search) : void 0,
    status: response.status,
    ua: truncateUtf8(request.headers.get("user-agent") ?? "", 512) || void 0,
    durationMs: Math.max(0, now - startMs),
    bytes: Number.isFinite(len) && len >= 0 ? len : void 0,
    contentType: response.headers.get("content-type")?.split(";")[0]?.trim().slice(0, 64),
    // Exactly the page itself: /admin is, /admin/settings isn't.
    loginPage: logins.some((p) => p.toLowerCase() === page) || void 0,
    ...geo(request.cf)
  };
}
function loginPaths(raw) {
  return (raw ?? "").split(",").map((p) => p.trim()).filter((p) => p.startsWith("/"));
}
function isUrgent(e, logins) {
  if (e.type === "pageview") return false;
  if (needsDetail(e)) return true;
  const path = (e.path ?? "/").toLowerCase();
  if (logins.some((p) => path === p.toLowerCase() || path.startsWith(`${p.toLowerCase()}/`)))
    return true;
  return classifyBot({ userAgent: e.ua, asn: e.asn }) === "scanner";
}

// packages/edge-connector/src/local.ts
var BATCH_MAX = 25;
var DIRECT_MAX = 500;
var WAIT_MS = { urgent: 1e3, routine: 1e4, direct: 2e4 };
var waiting = [];
var dueAt = 0;
async function handOn(env) {
  const batch = waiting;
  waiting = [];
  dueAt = 0;
  const site = siteOf(env);
  if (!batch.length || !site) return;
  if (env.BUFFER) {
    try {
      await env.BUFFER.get(env.BUFFER.idFromName("buffer")).add(batch);
    } catch {
      waiting = [...batch, ...waiting].slice(-DIRECT_MAX);
    }
    return;
  }
  const logins = loginPaths(env.LOGIN_PATHS);
  const routine = new Folder();
  const events = [];
  for (const e of batch) {
    if (e.type === "pageview" || isUrgent(e, logins)) events.push(e);
    else routine.add(e);
  }
  const failed = await sendEvents(site, [...events, ...routine.drain()]);
  waiting = [...failed, ...waiting].slice(-DIRECT_MAX);
}
var pause = (ms) => new Promise((resolve) => setTimeout(resolve, ms));
function enqueue(env, ctx, event, now = Date.now()) {
  waiting.push(event);
  const quietly = (p) => ctx.waitUntil(p.catch(() => void 0));
  if (waiting.length % (env.BUFFER ? BATCH_MAX : DIRECT_MAX) === 0) return quietly(handOn(env));
  const wait = isUrgent(event, loginPaths(env.LOGIN_PATHS)) ? WAIT_MS.urgent : env.BUFFER ? WAIT_MS.routine : WAIT_MS.direct;
  if (dueAt > now && dueAt <= now + wait) return;
  dueAt = now + wait;
  quietly(pause(wait).then(() => handOn(env)));
}

// packages/edge-connector/src/paths.ts
var BEACON_PATH = "/_sitewarden/collect";
var STATUS_PATH = "/_sitewarden/status";

// packages/edge-connector/src/status.ts
var VERSION = "1.0.0";
var STATUS_CACHE_MS = 15e3;
var lastStatus = { at: 0, result: "" };
async function status(env) {
  if (Date.now() - lastStatus.at > STATUS_CACHE_MS)
    lastStatus = { at: Date.now(), result: await checkConnection(siteOf(env)) };
  return Response.json(
    {
      connector: "sitewarden-cloudflare",
      version: VERSION,
      connection: lastStatus.result,
      buffered: Boolean(env.BUFFER),
      blocking: env.BLOCK_MODE === "on"
    },
    { headers: { "cache-control": "no-store", "x-robots-tag": "noindex" } }
  );
}

// packages/edge-connector/src/buffer.ts
import { DurableObject } from "cloudflare:workers";
var URGENT_INTERVAL_MS = 1e4;
var MAX_BUCKETS = 2e3;
var MAX_HELD = 5e3;
var BUSY_PER_MINUTE = 200;
var MINUTE_MS = 6e4;
var EventBuffer = class extends DurableObject {
  folded = new Folder();
  held = [];
  lastUrgentSend = 0;
  hasUrgent = false;
  /** Nothing sent yet since this buffer started: the first visit shows up at once. */
  fresh = true;
  busy = { since: 0, byIp: /* @__PURE__ */ new Map() };
  async add(events) {
    const logins = loginPaths(this.env.LOGIN_PATHS);
    const now = Date.now();
    for (const e of events) {
      if (isUrgent(e, logins)) {
        this.hold(e);
        this.hasUrgent = true;
      } else if (e.type === "pageview") {
        this.hold(e);
      } else {
        this.folded.add(e);
        if (this.isBusy(e, now)) this.hasUrgent = true;
      }
    }
    if (this.fresh || this.hasUrgent && now - this.lastUrgentSend >= URGENT_INTERVAL_MS) {
      this.lastUrgentSend = now;
      await this.flush();
    } else if (this.folded.size >= MAX_BUCKETS) {
      await this.flush();
    }
    if (this.held.length || this.folded.size)
      await this.schedule(this.hasUrgent ? URGENT_INTERVAL_MS : this.flushMs());
  }
  async alarm() {
    await this.flush();
    if (this.held.length || this.folded.size) await this.schedule(this.flushMs());
  }
  /** Sends everything held; undeliverable events are kept (bounded) for the next try. */
  async flush() {
    const events = [...this.held, ...this.folded.drain()];
    this.held = [];
    this.hasUrgent = false;
    const site = siteOf(this.env);
    if (!events.length || !site) return;
    this.fresh = false;
    const failed = await sendEvents(site, events);
    for (const e of failed) this.hold(e);
  }
  stats() {
    return { held: this.held.length, buckets: this.folded.size };
  }
  /** A flood is made of ordinary requests: notice it before the next routine send. */
  isBusy(e, now) {
    if (now - this.busy.since >= MINUTE_MS) this.busy = { since: now, byIp: /* @__PURE__ */ new Map() };
    const n = (this.busy.byIp.get(e.ip) ?? 0) + (e.count ?? 1);
    if (this.busy.byIp.size < MAX_BUCKETS || this.busy.byIp.has(e.ip)) this.busy.byIp.set(e.ip, n);
    return n >= BUSY_PER_MINUTE;
  }
  hold(e) {
    if (this.held.length >= MAX_HELD) this.held.shift();
    this.held.push(e);
  }
  flushMs() {
    const minutes = Number(this.env.FLUSH_MINUTES ?? "5");
    return (Number.isFinite(minutes) && minutes >= 1 ? minutes : 5) * 6e4;
  }
  /** At most one pending alarm; an earlier one wins. */
  async schedule(inMs) {
    const at = Date.now() + inMs;
    const current = await this.ctx.storage.getAlarm();
    if (current === null || current > at) await this.ctx.storage.setAlarm(at);
  }
};

// packages/edge-connector/src/index.ts
var BEACON_MAX_BYTES = 2048;
async function beacon(request, env, ctx) {
  if (request.method !== "POST")
    return new Response(null, { status: 405, headers: { allow: "POST" } });
  if (Number(request.headers.get("content-length") ?? 0) > BEACON_MAX_BYTES)
    return new Response(null, { status: 413 });
  const text = await request.text();
  if (text.length > BEACON_MAX_BYTES) return new Response(null, { status: 413 });
  let p;
  try {
    p = JSON.parse(text);
  } catch {
    return new Response(null, { status: 400 });
  }
  const str = (v, max) => typeof v === "string" ? v.slice(0, max) : void 0;
  const num = (v) => typeof v === "number" && Number.isInteger(v) && v >= 0 && v <= 2e4 ? v : void 0;
  const path = str(p.p, 2048) ?? "/";
  const event = {
    type: "pageview",
    ts: Date.now(),
    ip: request.headers.get("cf-connecting-ip") ?? "unknown",
    path: path.split(/[?#]/)[0] || "/",
    ua: str(request.headers.get("user-agent"), 512),
    referrer: str(p.r, 512),
    screenWidth: num(p.sw),
    screenHeight: num(p.sh),
    webdriver: p.wd === true,
    ...geo(request.cf)
  };
  enqueue(env, ctx, event);
  return new Response(null, { status: 202 });
}
async function blocked(request, env, ctx) {
  try {
    const site = siteOf(env);
    if (!site) return false;
    const cf = request.cf;
    return await shouldBlock(site, ctx, {
      ip: request.headers.get("cf-connecting-ip") ?? void 0,
      asn: typeof cf?.asn === "number" ? cf.asn : void 0,
      country: typeof cf?.country === "string" ? cf.country : void 0,
      ua: request.headers.get("user-agent") ?? void 0
    });
  } catch {
    return false;
  }
}
function record(request, response, env, ctx, t) {
  try {
    const event = requestEvent(request, response, t, Date.now(), loginPaths(env.LOGIN_PATHS));
    enqueue(env, ctx, event);
  } catch {
  }
}
var index_default = {
  async fetch(request, env, ctx) {
    const url = new URL(request.url);
    if (url.pathname === BEACON_PATH) {
      try {
        return await beacon(request, env, ctx);
      } catch {
        return new Response(null, { status: 202 });
      }
    }
    const site = siteOf(env);
    if (url.pathname === STATUS_PATH && (!site || url.searchParams.get("key") === site.siteKey))
      return status(env);
    if (url.pathname === VERIFY_PATH && site?.verifyToken)
      return new Response(site.verifyToken, {
        headers: { "content-type": "text/plain; charset=utf-8", "cache-control": "no-store" }
      });
    const start = Date.now();
    if (env.BLOCK_MODE === "on" && await blocked(request, env, ctx)) {
      const refused = new Response("Access denied.", {
        status: 403,
        headers: { "content-type": "text/plain; charset=utf-8", "cache-control": "no-store" }
      });
      record(request, refused, env, ctx, start);
      return refused;
    }
    const response = await fetch(request);
    record(request, response, env, ctx, start);
    return response;
  }
};
export {
  EventBuffer,
  index_default as default
};
