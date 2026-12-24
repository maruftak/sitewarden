/** What the demo's sample website went through: a normal week, then an attack. */

export interface DemoSite {
  orgId: string;
  id: string;
  domain: string;
  publicKey: string;
  secretKey: string;
}

const HOUR = 3_600_000;
const DAY = 24 * HOUR;

/** The same week every time (mulberry32). */
function dice(seed: number): () => number {
  let a = seed;
  return () => {
    a = (a + 0x6d2b79f5) | 0;
    let t = Math.imul(a ^ (a >>> 15), 1 | a);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4_294_967_296;
  };
}

type Weighted<T> = readonly (readonly [T, number])[];
function pick<T>(roll: () => number, from: Weighted<T>): T {
  let left = roll() * from.reduce((n, [, w]) => n + w, 0);
  for (const [value, weight] of from) if ((left -= weight) < 0) return value;
  return (from[0] as readonly [T, number])[0];
}

const PAGES: Weighted<string> = [
  ["/", 40],
  ["/menu", 25],
  ["/cakes", 12],
  ["/order", 9],
  ["/contact", 7],
  ["/about", 5],
  ["/blog/sourdough-at-home", 4],
];
const COUNTRIES: Weighted<string> = [
  ["GB", 70],
  ["IE", 9],
  ["US", 8],
  ["FR", 5],
  ["DE", 4],
  ["PL", 3],
];
const REFERRERS: Weighted<string> = [
  ["", 45],
  ["www.google.com", 35],
  ["www.instagram.com", 14],
  ["www.bing.com", 5],
];
const BOTS: Weighted<readonly [bot: string, name: string]> = [
  [["search_engine", "Googlebot"], 34],
  [["ai_crawler", "GPTBot"], 22],
  [["ai_crawler", "ClaudeBot"], 12],
  [["search_engine", "Bingbot"], 12],
  [["seo_tool", "AhrefsBot"], 12],
  [["monitoring", "UptimeRobot"], 8],
];

const sql = (v: string | number) =>
  typeof v === "number" ? String(v) : `'${v.replace(/'/g, "''")}'`;

/** A week of ordinary traffic, a scan and an uptime record, as SQL for the local database. */
export function history(site: DemoSite, now = Date.now()): string {
  const roll = dice(7);
  const rows: string[] = [];
  const add = (r: Record<string, string | number>) => {
    const { ts, source, kind, path, country, bot, visitor, referrer, device, name, status } = r;
    rows.push(
      `(${[
        site.id,
        ts ?? now,
        source ?? "",
        kind ?? "",
        path ?? "/",
        country ?? "",
        bot ?? "human",
        device ?? "",
        visitor ?? "",
        referrer ?? "",
        name ?? "",
        status ? `${String(status)[0]}xx` : "",
        status ?? 0,
        "GET",
      ]
        .map(sql)
        .join(", ")})`,
    );
  };
  for (let h = 7 * 24; h > 0; h--) {
    const at = now - h * HOUR;
    const hour = new Date(at).getUTCHours();
    // Quiet at night, busiest around lunch, more at the weekend.
    const busy = Math.max(0.08, Math.sin(((hour - 5) / 19) * Math.PI));
    const weekend = [0, 6].includes(new Date(at).getUTCDay()) ? 1.4 : 1;
    for (let v = 0; v < Math.round(9 * busy * weekend * (0.7 + roll() * 0.6)); v++) {
      const visitor = `v${Math.floor(at / DAY)}-${h}-${v}`;
      const country = pick(roll, COUNTRIES);
      const device = roll() < 0.68 ? "mobile" : "desktop";
      const referrer = pick(roll, REFERRERS);
      const start = at + roll() * HOUR * 0.9;
      for (let p = 0; p < 1 + Math.floor(roll() * 3); p++)
        add({
          ts: Math.round(start + p * 40_000),
          source: "snippet",
          kind: "pageview",
          path: pick(roll, PAGES),
          country,
          device,
          visitor,
          referrer: p === 0 ? referrer : "",
        });
    }
    for (let b = 0; b < 2 + Math.floor(roll() * 4); b++) {
      const [bot, name] = pick(roll, BOTS);
      add({
        ts: Math.round(at + roll() * HOUR * 0.9),
        source: "wordpress",
        kind: "request",
        path: pick(roll, PAGES),
        country: "US",
        bot,
        name,
        status: 200,
      });
    }
  }
  const out: string[] = [];
  const columns =
    "site_id, ts, source, kind, path, country, bot, device, visitor, referrer, bot_name, status_class, status, method";
  for (let i = 0; i < rows.length; i += 200)
    out.push(`INSERT INTO dev_traffic (${columns}) VALUES\n${rows.slice(i, i + 200).join(",\n")};`);

  const findings = [
    [
      "csp",
      "low",
      "No content security policy",
      "Browsers aren't told which scripts belong to your site, so injected ones would run.",
      "Add a Content-Security-Policy header. Start with report-only and tighten it.",
    ],
    [
      "dmarc",
      "medium",
      "Anyone can send email in your name",
      "There is no DMARC record, so mail providers don't know what to do with fakes.",
      "Add a TXT record for _dmarc with v=DMARC1; p=quarantine.",
    ],
    [
      "hsts",
      "low",
      "Browsers may still try plain HTTP",
      "Strict-Transport-Security isn't set.",
      "Add the header Strict-Transport-Security: max-age=31536000.",
    ],
  ].map(([id, severity, title, detail, fix]) => ({ id, severity, title, detail, fix }));
  const key = `${sql(site.orgId)}, ${sql(site.id)}`;
  out.push(
    `INSERT INTO scan_results (id, org_id, site_id, ts, kind, score, findings) VALUES ('demo-scan', ${key}, ${now - 2 * DAY}, 'full', 86, ${sql(JSON.stringify(findings))});`,
    `INSERT OR REPLACE INTO uptime_state (org_id, site_id, status, since, last_latency_ms, tls_expires_at) VALUES (${key}, 'up', ${now - 3 * DAY}, 182, ${now + 61 * DAY});`,
    `INSERT INTO uptime_changes (id, org_id, site_id, ts, status, latency_ms, reason) VALUES ('demo-down', ${key}, ${now - 3 * DAY - 420_000}, 'down', NULL, 'The site took too long to respond'), ('demo-up', ${key}, ${now - 3 * DAY}, 'up', 240, NULL);`,
  );
  return `${out.join("\n")}\n`;
}

const CHROME =
  "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0.0.0 Safari/537.36";

/**
 * An afternoon of attacks, as the WordPress plugin would report them. The
 * addresses belong to documentation ranges, so they are nobody's.
 */
export function attacks(site: DemoSite, now = Date.now()): { source: string; events: object[] }[] {
  void site;
  const page = (ts: number, over: object) => ({ type: "request", ts, method: "GET", ...over });
  const ago = (minutes: number, step = 0) => Math.round(now - minutes * 60_000 + step);

  const scanner = { ip: "203.0.113.66", country: "NL", asn: 64500, ua: "Mozilla/5.0 zgrab/0.x" };
  const scan = [
    "/.env",
    "/.git/config",
    "/wp-config.php.bak",
    "/backup.zip",
    "/phpmyadmin/",
    "/administrator/",
    "/admin/",
    "/manager/html",
    "/adminer.php",
    "/cgi-bin/test.cgi",
    "/vendor/phpunit/phpunit/src/Util/PHP/eval-stdin.php",
    "/server-status",
  ].map((path, i) => page(ago(12, i * 400), { ...scanner, path, status: 404 }));

  const injector = { ip: "198.51.100.23", country: "US", asn: 64501, ua: "sqlmap/1.9#stable" };
  const injections = [
    "id=1' OR '1'='1",
    "id=1' UNION SELECT user_login,user_pass FROM wp_users-- -",
    "id=1 AND SLEEP(5)",
    "id=1;DROP TABLE orders",
    "q=<script>document.location='//evil.example'</script>",
    "file=../../../../etc/passwd",
  ].map((query, i) =>
    page(ago(9, i * 900), {
      ...injector,
      path: "/cakes",
      query: query.replace(/ /g, "+"),
      status: 200,
    }),
  );

  // Password guessing on the owner's account, and then the right password.
  const burglar = { ip: "192.0.2.44", country: "SG", asn: 64502, ua: CHROME };
  const account = { identifierHash: "b0".repeat(32), identifierHint: "o***" };
  const guesses = Array.from({ length: 14 }, (_, i) => ({
    type: "auth.login.failure",
    ts: ago(7, i * 3_000),
    ...burglar,
    ...account,
    path: "/wp-login.php",
    reason: "incorrect_password",
  }));
  const breakIn = [
    { type: "auth.login.success", ts: ago(6), ...burglar, ...account },
    {
      type: "account.role_changed",
      ts: ago(5),
      ...burglar,
      identifierHash: "e7".repeat(32),
      identifierHint: "s***",
      reason: "administrator",
    },
    {
      type: "admin.action",
      ts: ago(4),
      ...burglar,
      ...account,
      reason: "plugin installed: wp-file-manager",
    },
  ];
  const fake = page(ago(3), {
    ip: "203.0.113.120",
    country: "DE",
    ua: "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)",
    path: "/menu",
    status: 200,
  });
  return [{ source: "wordpress", events: [...scan, ...injections, ...guesses, ...breakIn, fake] }];
}
