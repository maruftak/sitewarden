/**
 * The rule catalogue (SPEC §9.3, plus AUTH-010 from ADR 0014). Detections are data: each rule's
 * explanation, fixes, mapping and default thresholds live here; the matching
 * logic lives in signatures.ts and stateful.ts, keyed by id.
 */
import type { RuleMeta } from "./types.ts";

const r = (meta: RuleMeta) => meta;

export const RULES: readonly RuleMeta[] = [
  r({
    id: "AUTH-001",
    name: "Brute force on one account",
    kind: "threshold",
    severity: "high",
    stage: "attempt",
    mitre: ["T1110.001"],
    owasp: ["A07:2021"],
    explain: {
      simple: "Someone is trying password after password on one account.",
      expert: "{{count}} failed logins for {{account}} in {{window}}, from {{ips}} address(es).",
    },
    fixes: [
      "Turn on two-factor sign-in",
      "Block this address",
      "Add a login rate limit or CAPTCHA",
    ],
    params: { count: 10, windowMinutes: 10 },
  }),
  r({
    id: "AUTH-002",
    name: "Credential stuffing",
    kind: "threshold",
    severity: "high",
    stage: "attempt",
    mitre: ["T1110.004"],
    owasp: ["A07:2021"],
    explain: {
      simple:
        "Someone is trying many different usernames and passwords from one place, probably from a leaked list.",
      expert:
        "{{count}} failed logins across {{distinct}} accounts from {{ip}} ({{network}}) in {{window}}.",
    },
    fixes: [
      "Turn on two-factor sign-in for all admin accounts",
      "Block this address",
      "Add rate limiting or a CAPTCHA on the login page",
    ],
    params: { count: 20, distinct: 10, windowMinutes: 10, autoBlockHours: 0 },
  }),
  r({
    id: "AUTH-003",
    name: "Password spraying",
    kind: "threshold",
    severity: "high",
    stage: "attempt",
    mitre: ["T1110.003"],
    owasp: ["A07:2021"],
    explain: {
      simple:
        "Many accounts are each getting a few password guesses from several places, so no single account looks under attack.",
      expert:
        "{{distinct}} accounts failed from {{ips}} addresses in {{window}}, about {{perAccount}} attempts each.",
    },
    fixes: ["Ban common passwords", "Require two-factor sign-in", "Rate-limit logins per network"],
    params: { distinct: 30, distinctIps: 5, maxPerAccount: 3, windowMinutes: 30 },
  }),
  r({
    id: "AUTH-004",
    name: "Login success after failures",
    kind: "sequence",
    severity: "critical",
    stage: "access",
    mitre: ["T1078"],
    owasp: ["A07:2021"],
    explain: {
      simple:
        "An address that kept getting the password wrong then logged in. Someone may have guessed it.",
      expert:
        "Successful login for {{account}} from {{ip}} after {{failures}} failures from that address in {{window}}.",
    },
    fixes: [
      "Reset this account's password now",
      "Sign the account out everywhere",
      "Turn on two-factor sign-in",
    ],
    params: { failures: 5, windowMinutes: 30 },
  }),
  r({
    id: "AUTH-005",
    name: "Login from a new country",
    kind: "sequence",
    severity: "medium",
    stage: "access",
    mitre: ["T1078"],
    owasp: ["A07:2021"],
    explain: {
      simple: "An account logged in from a country it hasn't used in the last month.",
      expert:
        "{{account}} logged in from {{country}}; previously seen from {{previous}} in the last {{days}} days.",
    },
    fixes: [
      "Check with the account owner",
      "If it wasn't them, reset the password and sign out everywhere",
    ],
    params: { days: 30 },
  }),
  r({
    id: "AUTH-006",
    name: "Impossible travel",
    kind: "sequence",
    severity: "high",
    stage: "access",
    mitre: ["T1078"],
    owasp: ["A07:2021"],
    explain: {
      simple:
        "The same account logged in from two places too far apart to travel between in the time.",
      expert:
        "{{account}}: {{from}} → {{to}}, about {{km}} km in {{minutes}} minutes ({{speed}} km/h).",
    },
    fixes: [
      "Check with the account owner",
      "Reset the password and sign out everywhere",
      "Turn on two-factor sign-in",
    ],
    params: { kmPerHour: 900, slackKm: 500 },
  }),
  r({
    id: "AUTH-007",
    name: "Login from a risky network",
    kind: "signature",
    severity: "medium",
    stage: "access",
    mitre: ["T1078"],
    owasp: ["A07:2021"],
    explain: {
      simple:
        "Someone logged in through an anonymous network or a rented server, which people rarely do from home.",
      expert: "Successful login for {{account}} from {{ip}} ({{network}}).",
    },
    fixes: [
      "Check with the account owner",
      "Consider blocking Tor and hosting networks from admin logins",
    ],
    params: {},
  }),
  r({
    id: "AUTH-008",
    name: "MFA fatigue",
    kind: "threshold",
    severity: "high",
    stage: "attempt",
    mitre: ["T1621"],
    owasp: ["A07:2021"],
    explain: {
      simple:
        "Someone with the password is repeatedly failing the second sign-in step, hoping the owner gives in.",
      expert: "{{count}} second-factor failures for {{account}} in {{window}}.",
    },
    fixes: [
      "Reset this account's password: it is probably known",
      "Tell the account owner not to approve unexpected prompts",
    ],
    params: { count: 5, windowMinutes: 10 },
  }),
  r({
    id: "AUTH-009",
    name: "Account given admin rights",
    kind: "signature",
    severity: "high",
    stage: "access",
    mitre: ["T1098"],
    owasp: ["A01:2021"],
    explain: {
      simple:
        "An account was made an administrator. If nobody on your team did this, treat it as a break-in.",
      expert: "Role change to {{role}} for {{account}} from {{ip}}.",
    },
    fixes: [
      "Check who gave the account admin rights. If it wasn't one of you, take them away and reset its password",
    ],
    params: {},
  }),
  r({
    id: "AUTH-010",
    name: "Password guessing on the login page",
    kind: "threshold",
    severity: "high",
    stage: "attempt",
    mitre: ["T1110"],
    owasp: ["A07:2021"],
    explain: {
      simple: "One address keeps submitting your login form, far more often than a person would.",
      expert: "{{count}} sign-in attempts on {{path}} from {{ip}} in {{window}}.",
    },
    fixes: [
      "Block this address",
      "Turn on two-factor sign-in for all admin accounts",
      "Add a login rate limit or CAPTCHA",
    ],
    params: { count: 20, windowMinutes: 10, autoBlockHours: 0 },
  }),
  r({
    id: "WEB-001",
    name: "SQL injection attempt",
    kind: "signature",
    severity: "high",
    stage: "attempt",
    mitre: ["T1190"],
    owasp: ["A03:2021"],
    explain: {
      simple:
        "Someone sent database commands in a web address, trying to read or change your data.",
      expert: "SQL injection pattern in {{where}}: {{sample}}",
    },
    fixes: [
      "Keep your software and plugins up to date",
      "Make sure database queries use parameters",
      "Block this address",
    ],
    params: { autoBlockHours: 0 },
  }),
  r({
    id: "WEB-002",
    name: "Cross-site scripting attempt",
    kind: "signature",
    severity: "medium",
    stage: "attempt",
    mitre: ["T1190"],
    owasp: ["A03:2021"],
    explain: {
      simple: "Someone tried to sneak a script into your pages so it runs in visitors' browsers.",
      expert: "Script injection pattern in {{where}}: {{sample}}",
    },
    fixes: [
      "Keep your software up to date",
      "Add a Content-Security-Policy header",
      "Block this address",
    ],
    params: { autoBlockHours: 0 },
  }),
  r({
    id: "WEB-003",
    name: "Path traversal / file inclusion",
    kind: "signature",
    severity: "high",
    stage: "attempt",
    mitre: ["T1190"],
    owasp: ["A01:2021"],
    explain: {
      simple:
        "Someone tried to read files outside your website, such as server passwords or settings.",
      expert: "Traversal or wrapper pattern in {{where}}: {{sample}}",
    },
    fixes: ["Keep your software up to date", "Block this address"],
    params: { autoBlockHours: 0 },
  }),
  r({
    id: "WEB-004",
    name: "Command injection attempt",
    kind: "signature",
    severity: "high",
    stage: "attempt",
    mitre: ["T1190"],
    owasp: ["A03:2021"],
    explain: {
      simple: "Someone tried to make your server run commands of their choosing.",
      expert: "Shell command pattern in {{where}}: {{sample}}",
    },
    fixes: ["Keep your software up to date", "Block this address"],
    params: { autoBlockHours: 0 },
  }),
  r({
    id: "WEB-005",
    name: "Server-side request forgery attempt",
    kind: "signature",
    severity: "high",
    stage: "attempt",
    mitre: ["T1190"],
    owasp: ["A10:2021"],
    explain: {
      simple:
        "Someone tried to make your server fetch internal addresses, such as cloud passwords.",
      expert: "Internal address or unusual scheme in {{where}}: {{sample}}",
    },
    fixes: [
      "Keep your software up to date",
      "Block outgoing requests to private and cloud-metadata addresses",
    ],
    params: { autoBlockHours: 0 },
  }),
  r({
    id: "WEB-006",
    name: "Template / JNDI injection",
    kind: "signature",
    severity: "critical",
    stage: "attempt",
    mitre: ["T1190"],
    owasp: ["A03:2021"],
    explain: {
      simple:
        "Someone tried a well-known trick (like Log4Shell) that can take over a server in one request.",
      expert: "Template or JNDI expression in {{where}}: {{sample}}",
    },
    fixes: ["Update Java/logging libraries and template engines now", "Block this address"],
    params: { autoBlockHours: 0 },
  }),
  r({
    id: "WEB-007",
    name: "Sensitive file probe",
    kind: "signature",
    severity: "medium",
    stage: "recon",
    mitre: ["T1595"],
    owasp: ["A05:2021"],
    explain: {
      simple:
        "Someone looked for secret files like passwords or backups. If one was found, it is exposed.",
      expert: "Request for {{path}} answered with {{status}}.",
    },
    fixes: [
      "If the answer was 200, remove the file from your website now and change any password in it",
      "Block access to dot-files and backups",
    ],
    params: {},
  }),
  r({
    id: "WEB-008",
    name: "Admin panel discovery",
    kind: "threshold",
    severity: "low",
    stage: "recon",
    mitre: ["T1595.003"],
    owasp: ["A05:2021"],
    explain: {
      simple: "Someone is looking for your website's admin login page.",
      expert: "{{distinct}} different admin paths tried from {{ip}} in {{window}}.",
    },
    fixes: [
      "Turn on two-factor sign-in for all admin accounts",
      "Consider restricting admin pages to your own network",
    ],
    params: { distinct: 5, windowMinutes: 5 },
  }),
  r({
    id: "WEB-009",
    name: "Known attack tool",
    kind: "signature",
    severity: "medium",
    stage: "recon",
    mitre: ["T1595.002"],
    owasp: [],
    explain: {
      simple: "A known hacking tool is scanning your website for weaknesses.",
      expert: "User agent of {{tool}} from {{ip}}.",
    },
    fixes: ["Block this address", "Keep your software up to date"],
    params: { autoBlockHours: 0 },
  }),
  r({
    id: "WEB-010",
    name: "Directory brute force",
    kind: "threshold",
    severity: "medium",
    stage: "recon",
    mitre: ["T1595.003"],
    owasp: [],
    explain: {
      simple: "Someone is guessing hundreds of page addresses to find hidden ones.",
      expert: "{{count}} not-found responses for {{ip}} in {{window}}.",
    },
    fixes: ["Block this address", "Check that nothing private is reachable without a login"],
    params: { count: 50, windowMinutes: 5, autoBlockHours: 0 },
  }),
  r({
    id: "WEB-011",
    name: "Known exploit attempt",
    kind: "signature",
    severity: "high",
    stage: "attempt",
    mitre: ["T1190"],
    owasp: ["A06:2021"],
    explain: {
      simple: "Someone tried a published attack against a specific piece of software.",
      expert: "Request matches a known exploit path: {{path}}",
    },
    fixes: [
      "Update the affected software or plugin",
      "Remove software you don't use",
      "Block this address",
    ],
    params: { autoBlockHours: 0 },
  }),
  r({
    id: "WEB-012",
    name: "XML-RPC abuse",
    kind: "threshold",
    severity: "high",
    stage: "attempt",
    mitre: ["T1110"],
    owasp: ["A07:2021"],
    explain: {
      simple: "Someone is using WordPress's XML-RPC feature to guess passwords quickly.",
      expert: "{{count}} POSTs to xmlrpc.php from {{ip}} in {{window}}.",
    },
    fixes: ["Turn off XML-RPC if you don't use the WordPress app or Jetpack", "Block this address"],
    params: { count: 10, windowMinutes: 5, autoBlockHours: 0 },
  }),
  r({
    id: "WEB-013",
    name: "Unusual HTTP method",
    kind: "signature",
    severity: "low",
    stage: "recon",
    mitre: ["T1190"],
    owasp: ["A05:2021"],
    explain: {
      simple: "Someone sent an unusual kind of request, often used to test servers for weaknesses.",
      expert: "{{method}} request to {{path}}.",
    },
    fixes: ["Make sure your server rejects methods your site doesn't use"],
    params: {},
  }),
  r({
    id: "WEB-014",
    name: "Possible web shell",
    kind: "signature",
    severity: "critical",
    stage: "access",
    mitre: ["T1505.003"],
    owasp: ["A01:2021"],
    explain: {
      simple:
        "A script file in a place where only images belong answered successfully. Your site may already be broken into.",
      expert: "{{method}} {{path}} answered 200.",
    },
    fixes: [
      "Check that file now and delete it if you don't recognise it",
      "Change all admin and hosting passwords",
      "Ask your host for help restoring from a clean backup",
    ],
    params: {},
  }),
  r({
    id: "RATE-001",
    name: "Request flood",
    kind: "threshold",
    severity: "high",
    stage: "attempt",
    mitre: ["T1499"],
    owasp: [],
    explain: {
      simple:
        "One address is sending far more requests than any person could, which can slow your site down.",
      expert: "{{count}} requests from {{ip}} in {{window}}.",
    },
    fixes: [
      "Block or rate-limit this address",
      "Turn on your host's or Cloudflare's rate limiting",
    ],
    params: { count: 300, windowMinutes: 1, autoBlockHours: 0 },
  }),
  r({
    id: "RATE-002",
    name: "Traffic anomaly",
    kind: "anomaly",
    severity: "medium",
    stage: "attempt",
    mitre: ["T1499"],
    owasp: [],
    explain: {
      simple: "Your site got several times its usual traffic for this hour.",
      expert:
        "{{count}} requests this hour against a 7-day median of {{median}} for the same hour.",
    },
    fixes: [
      "Check the Bots and Live pages for who is sending it",
      "If it's an attack, turn on rate limiting",
    ],
    params: { factor: 5, minMedian: 20 },
  }),
  r({
    id: "RATE-003",
    name: "Error spike",
    kind: "threshold",
    severity: "medium",
    stage: "attempt",
    mitre: [],
    owasp: [],
    explain: {
      simple: "Lots of pages are failing with server errors right now.",
      expert: "{{errors}} of {{count}} requests ({{percent}}%) answered 5xx in {{window}}.",
    },
    fixes: ["Check your server and hosting status", "Look at recent changes to the site"],
    params: { percent: 10, minRequests: 50, windowMinutes: 5 },
  }),
  r({
    id: "BOT-001",
    name: "Aggressive scraper",
    kind: "threshold",
    severity: "low",
    stage: "recon",
    mitre: ["T1593"],
    owasp: [],
    explain: {
      simple: "A bot is copying your pages very quickly.",
      expert: "{{count}} pages in {{window}} from {{ip}} ({{bot}}).",
    },
    fixes: ["Block or rate-limit this bot", "Use robots.txt to ask well-behaved bots to slow down"],
    params: { count: 60, windowMinutes: 1, autoBlockHours: 0 },
  }),
  r({
    id: "BOT-002",
    name: "Fake search-engine bot",
    kind: "signature",
    severity: "medium",
    stage: "recon",
    mitre: ["T1036"],
    owasp: [],
    explain: {
      simple:
        "Something pretends to be Google or Bing to get past defences, but its address doesn't belong to them.",
      expert: "{{tool}} user agent from {{ip}} failed reverse DNS verification.",
    },
    fixes: ["Block this address; real search engines aren't affected"],
    params: { autoBlockHours: 0 },
  }),
  r({
    id: "ADMIN-001",
    name: "Plugin or theme change",
    kind: "signature",
    severity: "medium",
    stage: "access",
    mitre: ["T1505"],
    owasp: ["A08:2021"],
    explain: {
      simple:
        "A plugin or theme was installed, changed or switched on or off. Attackers do this to leave themselves a way back in.",
      expert: "{{reason}} by {{account}} from {{ip}}.",
    },
    fixes: [
      "Check the plugin or theme that changed. If it wasn't one of you, remove it and change every admin password",
    ],
    params: {},
  }),
  r({
    id: "INT-001",
    name: "Known malicious source",
    kind: "modifier",
    severity: "medium",
    stage: "attempt",
    mitre: [],
    owasp: [],
    explain: {
      simple: "This address has attacked other websites too.",
      expert: "Reputation score {{score}}; seen on {{sites}} other sites.",
    },
    fixes: ["Block this address"],
    params: { score: 70 },
  }),
];

export const RULE_BY_ID: ReadonlyMap<string, (typeof RULES)[number]> = new Map(
  RULES.map((m) => [m.id, m]),
);
