/**
 * Marketing content (SPEC §13 site map). Every page has a unique title under
 * 60 characters and a description under 155 (checked in test/content.test.ts).
 * Claims stay honest: what the product does today, on Cloudflare's free tier.
 */
export const PRODUCT = "SiteWarden";
export const TAGLINE = "Website security monitoring for small businesses";

export const APP_ORIGIN = import.meta.env.PUBLIC_APP_ORIGIN ?? "https://app.sitewarden.example";
export const SIGNUP = `${APP_ORIGIN}/login`;

export interface Section {
  title: string;
  body: string;
}

export interface Page {
  slug: string;
  /** <title>, under 60 characters. */
  title: string;
  /** Meta description, under 155 characters. */
  description: string;
  h1: string;
  intro: string;
  sections: Section[];
  related?: string[];
}

export const FEATURES: Page[] = [
  {
    slug: "attack-detection",
    title: "Attack detection for small websites",
    description:
      "30+ detection rules for SQL injection, XSS, brute force, scanners and more, explained in plain English with what to do next.",
    h1: "Know when someone attacks your website",
    intro:
      "Every request your server sees is checked against a library of rules: injection attempts, path traversal, web shells, scanners, floods and more. Attempts from one source become one incident, scored by risk, with a plain-English summary.",
    sections: [
      {
        title: "Incidents, not noise",
        body: "Ten thousand attempts from one address are one incident with a count, not ten thousand alerts. You get one message when it starts and one more only if it gets worse, or if it looks like it worked.",
      },
      {
        title: "Did it work?",
        body: "A failed login burst followed by a success, or a request for a secret file that came back 200, is marked as a possible break-in and goes straight to the top of the queue.",
      },
      {
        title: "Mapped for experts",
        body: "Switch to Expert mode for raw events, payloads shown safely as text, the order of techniques along the kill chain, and MITRE ATT&CK and OWASP mappings.",
      },
    ],
    related: ["login-security", "bot-detection"],
  },
  {
    slug: "bot-detection",
    title: "Bot and AI crawler detection",
    description:
      "See which visitors are people, search engines, AI crawlers or scrapers. Fake Googlebots are caught by DNS verification.",
    h1: "People, good bots and bad bots, told apart",
    intro:
      "Each visit is classified as a person, a verified search engine, an AI crawler, an SEO tool, a monitor or an automated client. Search engines are checked by reverse and forward DNS, so a scraper pretending to be Googlebot is flagged.",
    sections: [
      {
        title: "AI crawlers, by name",
        body: "GPTBot, ClaudeBot, PerplexityBot, CCBot, Bytespider and more are counted separately, with a robots.txt generator to allow or block each one.",
      },
      {
        title: "Scrapers and floods",
        body: "Aggressive scrapers and request floods become incidents. On sites behind our edge connector you can block them in one click.",
      },
    ],
    related: ["attack-detection"],
  },
  {
    slug: "login-security",
    title: "Login security monitoring",
    description:
      "Spot brute force, credential stuffing, password spraying and logins from new countries. Possible break-ins are alerted at once.",
    h1: "Watch your login page like a security team would",
    intro:
      "Send login events from your server with our SDK and we watch for brute force on one account, credential stuffing across many, password spraying, impossible travel and MFA fatigue. Usernames are hashed before they leave your server.",
    sections: [
      {
        title: "Success after failures",
        body: "Five failures then a success from the same address is treated as a possible break-in: a critical alert with the steps to lock the account down.",
      },
      {
        title: "Private by design",
        body: "We store a keyed hash of each username and a masked hint like j***@g***.com, never the username itself, and never passwords.",
      },
    ],
    related: ["attack-detection"],
  },
  {
    slug: "uptime",
    title: "Free website uptime monitoring",
    description:
      "Checks every 5 minutes, alerts when your site goes down and when it comes back, plus HTTPS certificate expiry warnings.",
    h1: "Know when your site is down before your customers do",
    intro:
      "We load your home page every five minutes, the way a visitor would, and tell you on email, Telegram, Slack or Discord when it stops answering, and again when it's back.",
    sections: [
      {
        title: "No false alarms from one blip",
        body: "A failed check is retried at once before we call the site down, so a single dropped connection doesn't wake you up.",
      },
      {
        title: "Certificate countdown",
        body: "We watch the public Certificate Transparency logs and warn you two weeks before your HTTPS certificate expires.",
      },
    ],
    related: ["security-scan"],
  },
  {
    slug: "security-scan",
    title: "Weekly website security scan",
    description:
      "Graded A to F: security headers, HTTPS, exposed files, cookie flags, version leaks and email security, with a fix for each.",
    h1: "A security grade you can actually improve",
    intro:
      "Every week we make the same requests a browser makes and grade what we find: security headers, the https redirect, files that should never be public, cookie flags, software versions on show, and SPF, DKIM and DMARC.",
    sections: [
      {
        title: "Fix-first order",
        body: "Findings come in the order to fix them, each with one sentence on what to do. An exposed .env file is top of the list and tells you to change every key in it.",
      },
      {
        title: "Only on sites you own",
        body: "We scan only domains you've proven you own. Scans are passive and non-intrusive, and never try to break in.",
      },
    ],
    related: ["uptime"],
  },
];

export interface Integration {
  slug: string;
  name: string;
  title: string;
  description: string;
  method: string;
  intro: string;
  steps: string[];
  notes: string;
}

const snippetSteps = (where: string) => [
  "Create a free account and add your website.",
  "Prove you own it with a DNS record, a meta tag or a file.",
  `Paste the one-line script from the Connect page ${where}.`,
  "Visit your site: the dashboard turns from “waiting” to live numbers within seconds.",
];

const edgeSteps = [
  "Move your domain's DNS to a free Cloudflare account, if it isn't there already.",
  "Deploy our edge connector to your own Cloudflare account with one click.",
  "Add a route for your domain and set it to fail open, so your site never depends on us.",
  "Turn on block mode when you're ready: blocked attackers get a 403 at the edge.",
];

export const INTEGRATIONS: Integration[] = [
  {
    slug: "wordpress",
    name: "WordPress",
    title: "WordPress security monitoring",
    description:
      "Brute force on wp-login.php, xmlrpc.php abuse, plugin probes and scanners: monitor a WordPress site for free in five minutes.",
    method: "Edge connector, or the snippet",
    intro:
      "WordPress sites get attacked constantly: password guessing on wp-login.php, xmlrpc.php floods and scans for vulnerable plugins. The edge connector sees all of it without touching your WordPress install.",
    steps: edgeSteps,
    notes:
      "Install the WordPress plugin for login events, plugin and theme changes and more; or, without touching WordPress, let the edge connector see requests to wp-login.php and xmlrpc.php.",
  },
  {
    slug: "wix",
    name: "Wix",
    title: "Wix website security monitoring",
    description:
      "Add uptime, a security grade and visitor and bot analytics to a Wix site with one line in custom code. Free.",
    method: "Snippet",
    intro:
      "Wix runs your servers, so attack detection there is Wix's job. What you add is visibility: uptime alerts, certificate warnings, a weekly security grade and who visits, including AI crawlers.",
    steps: snippetSteps("into Settings → Custom Code, in the head of all pages"),
    notes:
      "The snippet can't see attacks on Wix's own servers; server-side detection needs the edge connector or an SDK.",
  },
  {
    slug: "shopify",
    name: "Shopify",
    title: "Shopify store security monitoring",
    description:
      "Uptime alerts, a weekly security grade and visitor and bot analytics for a Shopify store, added in a few minutes for free.",
    method: "Snippet",
    intro:
      "Shopify secures its platform; you still want to know when your store is slow or down, which bots are scraping it, and whether your email domain can be spoofed.",
    steps: snippetSteps("into your theme's theme.liquid, before </head>"),
    notes: "Server-side attack detection isn't available on Shopify-hosted stores.",
  },
  {
    slug: "squarespace",
    name: "Squarespace",
    title: "Squarespace website security monitoring",
    description:
      "Add uptime alerts, certificate warnings and visitor and bot analytics to Squarespace with code injection. Free.",
    method: "Snippet",
    intro:
      "Squarespace looks after its servers; we tell you when your site is unreachable, when your certificate is about to expire, and what's visiting.",
    steps: snippetSteps("into Settings → Advanced → Code Injection → Header"),
    notes: "Code injection needs a Squarespace plan that allows it.",
  },
  {
    slug: "webflow",
    name: "Webflow",
    title: "Webflow website security monitoring",
    description:
      "Monitor a Webflow site's uptime, security headers and visitors, including AI crawlers, with one line of custom code.",
    method: "Snippet",
    intro:
      "Paste one line into Webflow's custom code and see uptime, a weekly security grade and every visitor, person or bot.",
    steps: snippetSteps("into Project settings → Custom code → Head code"),
    notes: "Publish the site after adding the code.",
  },
  {
    slug: "nextjs",
    name: "Next.js",
    title: "Next.js security monitoring with an SDK",
    description:
      "Detect injection attempts, scanners and login attacks in a Next.js app with our open Node package. Signed events, a few lines of code.",
    method: "Node SDK",
    intro:
      "The Node package sees every request your Next.js app handles and the login events you send it, signs them with your connection code and batches them so your app stays fast.",
    steps: [
      "Add your site and copy its connection code (shown once).",
      "Install the sitewarden package and create a monitor in middleware or a route handler.",
      "Call monitor.auth() on login success and failure; usernames are hashed before they leave.",
      "Deploy: incidents appear in the dashboard as attacks come in.",
    ],
    notes: "Keep the secret key in an environment variable, never in client code.",
  },
  {
    slug: "laravel",
    name: "Laravel",
    title: "Laravel security monitoring",
    description:
      "Monitor a Laravel app today with the edge connector; a PHP SDK for login events is on the roadmap. Free.",
    method: "Edge connector",
    intro:
      "Put the edge connector in front of your Laravel app on Cloudflare and every request is checked for attacks, with no change to your code.",
    steps: edgeSteps,
    notes: "A PHP SDK (plain PHP and Laravel) is planned for after launch.",
  },
  {
    slug: "nginx",
    name: "Nginx",
    title: "Nginx security monitoring and IP blocking",
    description:
      "Detect attacks on sites served by Nginx and get copy-paste deny rules for any attacker we find. Free.",
    method: "Edge connector, plus copy-paste rules",
    intro:
      "Whatever runs behind Nginx, the edge connector sees each request first. When you want to block an attacker in Nginx itself, every incident gives you a ready deny rule.",
    steps: edgeSteps,
    notes: "Log forwarding from Nginx directly is planned (Vector and Fluent Bit configs).",
  },
  {
    slug: "cloudflare",
    name: "Cloudflare",
    title: "Security monitoring for Cloudflare sites",
    description:
      "Already on Cloudflare? Deploy our edge connector to your own free account for attack detection and one-click blocking.",
    method: "Edge connector",
    intro:
      "If your domain is on Cloudflare, you're five minutes from full server-side monitoring. The connector runs on your account's free plan, records request metadata after the response, and can block attackers.",
    steps: edgeSteps,
    notes:
      "Queries are redacted before they leave your account; bodies and cookies are never sent.",
  },
];

export const USE_CASES: Page[] = [
  {
    slug: "restaurants",
    title: "Website security for restaurants",
    description:
      "Keep your restaurant's menu and booking site online and safe: uptime alerts, attack detection and plain-English fixes. Free.",
    h1: "Keep your menu and bookings online",
    intro:
      "When your site is down at 7pm, you lose bookings. When someone breaks into it, they can change your menu, your prices or your bank details. We watch both, and tell you in words you don't need a dictionary for.",
    sections: [
      {
        title: "Down at dinner time?",
        body: "Uptime checks every five minutes, with a message on email, Telegram, Slack or Discord.",
      },
      {
        title: "Booking forms attract bots",
        body: "See and block the bots hammering your contact and booking forms.",
      },
    ],
  },
  {
    slug: "travel-agencies",
    title: "Website security for travel agencies",
    description:
      "Protect booking enquiries and customer data on your travel site: login monitoring, attack alerts and uptime, free.",
    h1: "Protect every booking enquiry",
    intro:
      "Travel sites hold names, dates and passport-adjacent details that attackers want. We watch your forms, your logins and your uptime, and tell you exactly what to fix.",
    sections: [
      {
        title: "Login attacks on staff accounts",
        body: "Credential stuffing against your admin login is caught and blocked before it works.",
      },
      {
        title: "Email you can trust",
        body: "Our scan checks SPF, DKIM and DMARC so nobody can send fake booking confirmations in your name.",
      },
    ],
  },
  {
    slug: "online-shops",
    title: "Security monitoring for online shops",
    description:
      "Card-skimming attempts, bot checkouts and login attacks on your store, spotted early and explained plainly. Free to start.",
    h1: "Your shop, watched around the clock",
    intro:
      "Shops attract bots that test stolen cards, scrape prices and guess customer passwords. You get one incident per attack, a risk score, and the fix.",
    sections: [
      {
        title: "Bots that test stolen cards",
        body: "Floods on checkout and login paths become incidents you can block at the edge.",
      },
      {
        title: "Security headers that stop skimmers",
        body: "Our scan tells you when a Content Security Policy is missing, the header that stops injected card skimmers.",
      },
    ],
  },
  {
    slug: "agencies",
    title: "Security monitoring for web agencies",
    description:
      "Monitor every client site from one workspace: alerts, weekly reports and a security grade per site. Invite your team. Free.",
    h1: "Every client site, one dashboard",
    intro:
      "Add each client's site to one workspace, invite your developers as analysts, and send each client a weekly report with their traffic, incidents, uptime and security grade.",
    sections: [
      {
        title: "Roles that fit agencies",
        body: "Owners, admins, analysts and viewers. Only owners can add owners, and every change is in the activity log.",
      },
      {
        title: "Reports clients understand",
        body: "Weekly summaries in plain English, printable monthly reports and CSV exports.",
      },
    ],
  },
];

export const COMPARISONS: Page[] = [
  {
    slug: "wordfence-alternative",
    title: "Wordfence alternative: free, works beyond WordPress",
    description:
      "An honest comparison: Wordfence is a WordPress plugin firewall; we monitor any site from outside, free, with plain-English alerts.",
    h1: "Looking for a Wordfence alternative?",
    intro:
      "Wordfence is a mature WordPress security plugin with a firewall and malware scanner running inside WordPress. We work differently: from the edge or your server's code, for any platform, with alerts written for non-experts.",
    sections: [
      {
        title: "Where Wordfence is stronger",
        body: "File-level malware scanning and a firewall inside WordPress itself. If you need those, Wordfence is a good choice, and the two can run together.",
      },
      {
        title: "Where we're different",
        body: "Any platform, not just WordPress; detection outside the site, so a compromised install can't switch it off; team workspaces; uptime, scans and reports included; free on Cloudflare's free tier.",
      },
    ],
  },
  {
    slug: "sucuri-alternative",
    title: "Sucuri alternative: free security monitoring",
    description:
      "How we compare with Sucuri: no proxy migration, free monitoring and blocking on your own Cloudflare account, plain-English alerts.",
    h1: "Looking for a Sucuri alternative?",
    intro:
      "Sucuri offers a paid website firewall proxy and malware clean-up service. We focus on monitoring and response you control: detection on your own Cloudflare account or in your code, free.",
    sections: [
      {
        title: "Where Sucuri is stronger",
        body: "A managed proxy firewall, CDN and a human malware clean-up team. If you want someone else to clean a hacked site, that's their service.",
      },
      {
        title: "Where we're different",
        body: "No DNS move to a third-party proxy; blocking runs on your own free Cloudflare account and fails open; incidents explained in plain English; free for small sites.",
      },
    ],
  },
];

export interface Tool {
  slug: string;
  name: string;
  title: string;
  description: string;
  intro: string;
  /** API path under /api/tools. */
  endpoint: "headers" | "ssl" | "email" | "robots" | "user-agent";
  input: { label: string; placeholder: string; name: "host" | "userAgent" };
  explain: string;
}

export const TOOLS: Tool[] = [
  {
    slug: "security-headers-checker",
    name: "Security headers checker",
    title: "Free security headers checker",
    description:
      "Check any website's security headers: HSTS, CSP, X-Frame-Options, cookie flags and version leaks, graded A to F with fixes.",
    intro:
      "Enter a website to see which security headers it sends, what's missing, and how to fix each one.",
    endpoint: "headers",
    input: { label: "Website", placeholder: "example.com", name: "host" },
    explain:
      "We load the home page once, like a browser, and read the response headers and cookies. Nothing else is requested.",
  },
  {
    slug: "ssl-checker",
    name: "SSL certificate checker",
    title: "Free SSL certificate expiry checker",
    description:
      "See when a website's HTTPS certificate expires, who issued it and which names it covers, from public Certificate Transparency logs.",
    intro:
      "Enter a website to see its current certificate's expiry date, issuer and the names it covers.",
    endpoint: "ssl",
    input: { label: "Website", placeholder: "example.com", name: "host" },
    explain:
      "We look the hostname up in the public Certificate Transparency logs; we don't contact the site at all.",
  },
  {
    slug: "email-security-checker",
    name: "Email security checker",
    title: "Free SPF, DKIM and DMARC checker",
    description:
      "Check a domain's SPF, DKIM and DMARC records and find out whether someone could send email pretending to be you.",
    intro: "Enter a domain to check the DNS records that stop people sending email in its name.",
    endpoint: "email",
    input: { label: "Domain", placeholder: "example.com", name: "host" },
    explain: "We read public DNS records only: SPF, DMARC and DKIM under common selector names.",
  },
  {
    slug: "ai-crawler-robots-checker",
    name: "AI crawler robots.txt checker",
    title: "Which AI crawlers can read your site?",
    description:
      "Check a site's robots.txt against GPTBot, ClaudeBot, PerplexityBot, CCBot and other AI crawlers: see who is allowed and blocked.",
    intro: "Enter a website to see which AI crawlers its robots.txt allows to read the home page.",
    endpoint: "robots",
    input: { label: "Website", placeholder: "example.com", name: "host" },
    explain: "We fetch /robots.txt once and apply the standard rules (RFC 9309) for each crawler.",
  },
  {
    slug: "user-agent-lookup",
    name: "User agent lookup",
    title: "User agent lookup: person, bot or AI crawler?",
    description:
      "Paste a user agent string to see the device type, which bot it claims to be, whether it's an AI crawler and how to verify it.",
    intro: "Paste a user agent from your logs to see what it claims to be.",
    endpoint: "user-agent",
    input: {
      label: "User agent",
      placeholder: "Mozilla/5.0 (compatible; GPTBot/1.1; …)",
      name: "userAgent",
    },
    explain:
      "Nothing is fetched. Remember a user agent is only a claim: real search engines are confirmed by reverse DNS, which we do for every visit to monitored sites.",
  },
];

export const LEARN: Page[] = [
  {
    slug: "what-is-credential-stuffing",
    title: "What is credential stuffing?",
    description:
      "Credential stuffing uses passwords leaked from other sites to break into accounts on yours. How it works and how to stop it.",
    h1: "What is credential stuffing?",
    intro:
      "When another website is breached, its users' email and password pairs end up in lists traded online. Credential stuffing is trying those pairs on your login page, automatically, by the thousand. It works because people reuse passwords.",
    sections: [
      {
        title: "How to recognise it",
        body: "Many different accounts, a few attempts each, often from many addresses and hosting networks. Most fail; the dangerous ones are the few that succeed.",
      },
      {
        title: "How to stop it",
        body: "Turn on two-factor sign-in for staff, block repeated failures, check new passwords against breach lists, and watch for a success after a burst of failures.",
      },
    ],
    related: ["sql-injection"],
  },
  {
    slug: "sql-injection",
    title: "What is SQL injection? A plain-English guide",
    description:
      "SQL injection tricks a website into running an attacker's database commands. How it works, what it looks like, how to prevent it.",
    h1: "What is SQL injection?",
    intro:
      "SQL injection happens when a website builds a database query from what a visitor typed, and the visitor types database commands instead of a name or a number. A classic probe looks like ?id=1' OR '1'='1.",
    sections: [
      {
        title: "Why it's dangerous",
        body: "A successful injection can read every customer record, change prices or add an admin account. It's been in the OWASP Top 10 for twenty years.",
      },
      {
        title: "How to prevent it",
        body: "Use parameterised queries or an ORM everywhere, never string-building. Keep plugins updated. Monitor for probes: most attackers try many sites with the same payloads.",
      },
    ],
    related: ["what-is-credential-stuffing"],
  },
];

export const GLOSSARY: { term: string; definition: string }[] = [
  {
    term: "ASN",
    definition:
      "Autonomous System Number: the ID of the network an address belongs to, such as a home broadband provider or a cloud host.",
  },
  {
    term: "Brute force",
    definition: "Guessing a password by trying many in a row against one account.",
  },
  {
    term: "CSP",
    definition:
      "Content Security Policy: a header that tells browsers which scripts a page may run, stopping injected ones.",
  },
  {
    term: "DMARC",
    definition:
      "A DNS record that tells mail servers what to do with email that fails SPF and DKIM checks for your domain.",
  },
  {
    term: "HSTS",
    definition: "A header that tells browsers to only ever use https for your site.",
  },
  {
    term: "Incident",
    definition:
      "Related attack events from one source, grouped into one item with a risk score and a summary.",
  },
  {
    term: "Password spraying",
    definition:
      "Trying one or two common passwords against many accounts, to stay under lockout limits.",
  },
  {
    term: "SSRF",
    definition:
      "Server-side request forgery: tricking a server into fetching an address it shouldn't, often internal.",
  },
  {
    term: "Tor",
    definition:
      "A network that hides where a visitor is. Logins from Tor exits are riskier for business accounts.",
  },
  {
    term: "XSS",
    definition:
      "Cross-site scripting: getting a site to show someone else's script to its visitors.",
  },
];

export const GUIDES: Page[] = [
  {
    slug: "enable-2fa-wordpress",
    title: "How to enable two-factor login on WordPress",
    description:
      "Step-by-step: turn on two-factor authentication for WordPress admins, with an app or a passkey, and why it stops most takeovers.",
    h1: "Turn on two-factor login for WordPress",
    intro:
      "Two-factor authentication means a stolen password alone isn't enough to log in. It stops almost every credential stuffing and brute force attack on WordPress admin accounts.",
    sections: [
      {
        title: "1. Pick a plugin",
        body: "Install a well-maintained two-factor plugin from WordPress.org (look for recent updates and many active installs).",
      },
      {
        title: "2. Turn it on for every admin",
        body: "Each administrator scans a QR code with an authenticator app, or registers a passkey, and saves their backup codes somewhere safe.",
      },
      {
        title: "3. Make it required",
        body: "Require two-factor for administrator and editor roles, not just optional.",
      },
      {
        title: "4. Watch the logins",
        body: "Keep monitoring: a burst of failures followed by a success is the moment to act.",
      },
    ],
  },
  {
    slug: "block-ip-cloudflare",
    title: "How to block an IP address in Cloudflare",
    description:
      "Block an attacker's IP address or range in Cloudflare's WAF in under a minute, with the exact expression to paste.",
    h1: "Block an IP address in Cloudflare",
    intro:
      "When an incident names an attacking address, you can block it in Cloudflare in under a minute, on the free plan.",
    sections: [
      {
        title: "1. Open custom rules",
        body: "In the Cloudflare dashboard, pick your domain, then Security → WAF → Custom rules → Create rule.",
      },
      {
        title: "2. Paste the expression",
        body: "Use Edit expression and paste the rule from the incident page, such as (ip.src eq 203.0.113.5). For a range, (ip.src in {203.0.113.0/24}).",
      },
      {
        title: "3. Choose Block and deploy",
        body: "Set the action to Block and save. It takes effect in seconds.",
      },
      {
        title: "4. Or let us do it",
        body: "With our edge connector in block mode, the Block button on the incident page does this for you, with an undo.",
      },
    ],
  },
];

export interface Doc {
  slug: string;
  title: string;
  description: string;
  h1: string;
  intro: string;
  code?: { label: string; text: string }[];
  points: string[];
}

export const DOCS: Doc[] = [
  {
    slug: "snippet",
    title: "Browser snippet: install and options",
    description:
      "Install the browser snippet: one script tag with an integrity hash, under 1 KB gzipped, no cookies.",
    h1: "Browser snippet",
    intro:
      "One script tag reports page views, referrers and device classes. It sets no cookies and stores nothing in the browser.",
    code: [
      {
        label: "Paste before </head> (copy the exact tag from your Connect page)",
        text: '<script async src="https://app.example.com/s/v1.js" integrity="sha384-…" crossorigin="anonymous" data-site="pk_live_…"></script>',
      },
    ],
    points: [
      "The integrity hash means the browser refuses a modified file.",
      "Visitors are counted with a daily rotating, salted hash: no personal data is kept.",
      "The snippet can't see attacks; use the edge connector or an SDK for that.",
    ],
  },
  {
    slug: "edge-connector",
    title: "Edge connector: deploy on your Cloudflare",
    description:
      "Deploy the edge connector Worker on your own Cloudflare account: fail-open monitoring and optional blocking.",
    h1: "Edge connector",
    intro:
      "A small Worker on your own Cloudflare account, in front of your site. Requests go to your origin untouched; metadata is recorded after the response, buffered in your account and sent signed.",
    code: [
      { label: "Secret (your connection code)", text: "wrangler secret put SITEWARDEN_CODE" },
      { label: "Block mode (wrangler.jsonc vars)", text: '"BLOCK_MODE": "on"' },
    ],
    points: [
      "Choose “fail open” on the route: if the connector ever errors, visitors still get your site.",
      "Query strings are redacted before they leave your account; bodies and cookies never do.",
      "Block mode returns 403 to blocked sources; allow entries always win.",
    ],
  },
  {
    slug: "node-sdk",
    title: "Node SDK: Express, Fastify and Next.js",
    description:
      "Send signed request and login events from Node: Express middleware, Fastify plugin, Next.js handlers.",
    h1: "Node SDK",
    intro:
      "Batches events, signs them with your secret key and retries on failure without ever blocking a request.",
    code: [
      {
        label: "Create a monitor",
        text: 'import { createMonitor } from "sitewarden";\n\nconst monitor = createMonitor({ code: process.env.SITEWARDEN_CODE });\n\napp.use(monitor.express());',
      },
      {
        label: "Report logins",
        text: 'monitor.auth({ type: "login.failure", identifier: email, reason: "bad_password", req });\nmonitor.auth({ type: "login.success", identifier: email, req });',
      },
    ],
    points: [
      "Identifiers are hashed with a key derived from your secret before they leave your server.",
      "Events keep the order they happened in, which login rules depend on.",
      "Keep the secret key in an environment variable.",
    ],
  },
  {
    slug: "webhooks",
    title: "Alert webhooks: payload and signature",
    description:
      "Receive incident alerts as signed JSON: the payload, the X-SiteWarden-Signature header and how to verify it.",
    h1: "Alert webhooks",
    intro:
      "Add a webhook channel to get every alert as JSON. Each request is signed with the secret shown once when you add it.",
    code: [
      {
        label: "Verify a request (Node)",
        text: 'const [t, v1] = header.split(",").map((p) => p.split("=")[1]);\nconst expected = crypto.createHmac("sha256", secret).update(`${t}.${rawBody}`).digest("hex");\nconst ok = crypto.timingSafeEqual(Buffer.from(v1), Buffer.from(expected));',
      },
    ],
    points: [
      "Types: incident.new, incident.escalated, digest, site.down, site.up, certificate.expiring.",
      "Reject requests whose timestamp t is more than five minutes old.",
      "We never follow redirects and only send to public https addresses.",
    ],
  },
];

export interface Post {
  slug: string;
  title: string;
  description: string;
  date: string;
  author: string;
  paragraphs: string[];
}

export const POSTS: Post[] = [
  {
    slug: "how-to-tell-if-your-website-is-being-hacked",
    title: "How to tell if your website is being hacked",
    description:
      "Seven signs a small business website is under attack, what each one means, and what to check first. No jargon.",
    date: "2026-10-05",
    author: "Md Al Maruf Mia",
    paragraphs: [
      "Most small business websites are attacked every day, but almost never by a person who chose them. Automated tools scan the whole internet for weak passwords, old plugins and forgotten files, and try whatever they find.",
      "1. Bursts of failed logins. Dozens of wrong passwords for one account is brute force; a few each for many accounts is credential stuffing or spraying. Either way, two-factor login on staff accounts stops nearly all of it.",
      "2. Requests for files that shouldn't exist. Hits on /.env, /.git/HEAD or wp-config.php.bak are scanners hoping you left a secret file public. Check that each returns 404.",
      "3. Strange query strings. Quotes, UNION SELECT or <script> in your URLs are injection probes. They usually fail, but each one tells you someone is testing.",
      "4. A success after many failures. This is the one that matters most: it can mean a password was guessed. Change it, sign everyone out and check what that account did.",
      "5. New admin users or plugins you didn't add. A classic sign an attacker already got in and wants to stay.",
      "6. Pages you didn't write, especially spam or pharmacy links. Search engines may flag your site before you notice.",
      "7. Your site slows down or goes offline under a flood of requests from bots.",
      "You don't need to read server logs to see any of this. Monitoring that groups attacks into incidents, explains them in plain English and tells you what to do is free to set up, and the earlier you see the signs, the cheaper they are to fix.",
    ],
  },
];

export const NAV = [
  { href: "/features/attack-detection", label: "Features" },
  { href: "/integrations/wordpress", label: "Integrations" },
  { href: "/tools/security-headers-checker", label: "Free tools" },
  { href: "/pricing", label: "Pricing" },
  { href: "/docs", label: "Docs" },
] as const;
