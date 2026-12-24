/**
 * Stateless signature rules (SPEC §9.3). They run inline at ingest on the
 * decoded, lower-cased request and on single auth/admin events. Every pattern
 * ships with positive and negative fixtures (test/fixtures/*.ts): search
 * boxes full of SQL words and blog posts about code must not fire.
 *
 * Attackers choose the input, and ingest has 10 ms of CPU for a batch of 100
 * events: "anything until" is always bounded ({0,200}), never * or +, so no
 * request can make a pattern slow enough to get its whole batch dropped.
 */
import { botName } from "../bots.ts";
import {
  ADMIN_PATHS,
  COMMAND_PARAM,
  EXPLOIT_PATTERNS,
  HTML_BY_NATURE,
  LOGIN_PAGE,
  SCRIPT_FILE,
  SENSITIVE_FILE,
  SHELL_NAMES,
  STATIC_FOLDER,
  UNUSUAL_METHODS,
  UPLOAD_FOLDER,
} from "../data/web.ts";
import { normalize } from "../decode.ts";
import type { DetectionEvent, Match, Severity } from "./types.ts";

const SQLI: readonly RegExp[] = [
  // Tautologies: ' or 1=1, " and 'a'='a, ') or ('x'='x
  /['"`)]\s*(or|and|\|\||&&)\s*\(?\s*['"]?[\w-]+['"]?\s*(=|<>|!=|like\b|<|>)\s*\(?['"]?[\w-]+/,
  // Tautologies on numbers, which need no quote: id=1 or 1=1, 1) and 5=5
  /\b(or|and)\s+\(?\s*(not\s+)?\d{1,10}\s*(=|<>|!=|<|>|like\b)\s*\(?\s*\d{1,10}\b/,
  // Column counting: order by 10--
  /\border\s+by\s+\d{1,4}\s*(--|#)/,
  // UNION-based: only with the column-probing tail attackers need
  /\bunion(\s+all)?\s+select\s+(null|\d|@@|concat|char\s*\(|group_concat|table_name|column_name|user\s*\(|version\s*\(|0x[0-9a-f])/,
  // Time-based blind
  /\b(sleep|benchmark|pg_sleep)\s*\(\s*\d|\bwaitfor\s+delay\s+['"]\d/,
  // Stacked queries
  /;\s*(drop|truncate|alter|create)\s+(table|database|schema)\b|;\s*(insert\s+into|delete\s+from|update\s+\w+\s+set|exec(ute)?\s+(xp_|sp_))/,
  // Quote then comment, to cut off the rest of the query
  /['"`]\s*(--(\s|$)|#|;\s*--)/,
  // Error-based and schema probing
  /\b(extractvalue|updatexml)\s*\(|\binformation_schema\.(tables|columns|schemata)\b|\bload_file\s*\(|\binto\s+(out|dump)file\b/,
];

const XSS: readonly RegExp[] = [
  /<\s*script\b/,
  /<\s*\/\s*script\s*>/,
  /<\s*(img|svg|iframe|body|video|audio|details|object|embed|input|marquee|math|style|link|a|div|form)\b[^>]{0,200}?\bon[a-z]{2,24}\s*=/,
  /<\s*(iframe|object|embed|svg)\b[^>]{0,200}?\b(src|data|href)\s*=\s*['"]?\s*(javascript|data):/,
  /(^|[\s"'=(&?])javascript\s*:\s*(\/\/|[a-z_$][\w$.]*\s*\()/,
  /\bdocument\s*\.\s*(cookie|domain|write)\b/,
  /\bon(error|load|mouseover|focus|toggle|animationstart|pageshow)\s*=\s*['"]?\s*[a-z_$][\w$.]*\s*\(/,
];

const TRAVERSAL: readonly RegExp[] = [
  /(\.\.[/\\]){2,}/,
  /\.\.[/\\].{0,200}?\b(etc\/(passwd|shadow|hosts|group)|win\.ini|boot\.ini|\.env|proc\/self|windows\\system32)/,
  /(^|[=/])\/?etc\/(passwd|shadow)\b/,
  /\b(php|phar|zip|glob|expect|data|zlib|compress\.zlib):\/\/(filter|input|stdin|text|[^\s&]{0,100}?base64)/,
  /\bfile:\/\/\/?(etc|c:|proc|var|home|root)\b/,
  /\bproc\/self\/(environ|cmdline|fd)/,
  /\bc:(\\|\/)(windows|boot\.ini|inetpub)/,
];

const COMMAND: readonly RegExp[] = [
  // Bare probes right after a separator (";id", "|whoami"); "&" alone is too common in searches.
  /(;|\|\|?|&&|\n|`)\s*(id|whoami|uname(\s+-a)?|pwd|hostname)\s*($|[;|&`#])/,
  // File readers and listings need a path argument ("dog & cat" must not fire).
  /[;|&`\n]\s*(cat|tac|head|tail|more|less|ls|dir)\s+(-\w{1,20}\s+){0,5}[/~.]/,
  /[;|&`\n]\s*(wget|curl)\s+(-\S{1,40}\s+){0,5}(https?:\/\/|[\w.-]{1,100}\.[\w.-]{1,40}\/)/,
  /[;|&`\n]\s*(bash|sh|zsh|python[23]?|perl|ruby|php)\s+-(c|i|e|r)\b/,
  /[;|&`\n]\s*(ping|sleep)\s+(-[a-z]\s*\d+\s+)?\d/,
  /[;|&`\n]\s*(rm\s+-\w*[rf]|chmod\s+[+0-7])/,
  /\$\(\s*(cat|id|whoami|uname|curl|wget|sleep|ls)\b/,
  /`\s*(id|whoami|uname|cat|ls)\b[^`]{0,200}`/,
  /[;|&`]\s*\/bin\/(sh|bash)\b|\/bin\/(sh|bash)\s+-[ci]\b/,
  /\b(cmd(\.exe)?\s+\/c|powershell(\.exe)?\s+-(enc|e|nop|c))\b/,
];

const SSRF: readonly RegExp[] = [
  /\b(https?|gopher|dict|ftp|ldap|tftp|sftp):\/\/(127\.\d+\.\d+\.\d+|localhost|0\.0\.0\.0|0x7f|2130706433|\[::1?\]|169\.254\.169\.254|metadata\.google\.internal|metadata\.azure\.com|100\.100\.100\.200|10\.\d+\.\d+\.\d+|192\.168\.\d+\.\d+|172\.(1[6-9]|2\d|3[01])\.\d+\.\d+)/,
  /\b(gopher|dict|ldap|tftp):\/\//,
  /\b169\.254\.169\.254\b|\bmetadata\.google\.internal\b/,
];

const TEMPLATE: readonly RegExp[] = [
  /\$\{\s*(jndi:|lower:|upper:|env:|sys:|date:|java:|main:|bundle:|ctx:|::-)/,
  /\$\{jndi\s*:/,
  /\{\{\s*(7\s*\*\s*7|7\s*\*\s*'7'|config\b|self\.|request\.|''\.__class__|\[\]\.__class__|cycler|joiner|lipsum)/,
  /<%=?\s*7\s*\*\s*7\s*%>|#\{\s*7\s*\*\s*7\s*\}|\$\{\s*7\s*\*\s*7\s*\}|\*\{\s*7\s*\*\s*7\s*\}/,
  /__class__\s*\.\s*__(mro|subclasses|globals|bases)__/,
  /\bt\(\s*java\.lang\.(runtime|system)\)/,
  /\bclass\.module\.classloader\b/,
];

interface Input {
  path: string;
  query: string;
  all: string;
}

function input(e: DetectionEvent): Input {
  const path = normalize(e.path ?? "/");
  const query = normalize(e.query ?? "");
  return { path, query, all: query ? `${path}?${query}` : path };
}

const sample = (s: string) => (s.length > 120 ? `${s.slice(0, 117)}...` : s);

type Check = (e: DetectionEvent, i: Input) => Omit<Match, "ruleId" | "attackerKey"> | null;

function patterns(severity: Severity, list: readonly RegExp[]): Check {
  return (_e, i) => {
    const where = list.some((re) => re.test(i.query))
      ? "the query string"
      : list.some((re) => re.test(i.path))
        ? "the path"
        : null;
    if (!where) return null;
    return { severity, possibleSuccess: false, facts: { where, sample: sample(i.all) } };
  };
}

const isHtml = (e: DetectionEvent) => /^(text\/html|application\/xhtml)/i.test(e.contentType ?? "");

const isLoginSuccess = (e: DetectionEvent) => e.type === "auth.login.success";

/** Checks keyed by rule id. Request rules only see "request" events. */
export const SIGNATURES: Readonly<Record<string, { requests: boolean; check: Check }>> = {
  "WEB-001": { requests: true, check: patterns("high", SQLI) },
  "WEB-002": { requests: true, check: patterns("medium", XSS) },
  "WEB-003": { requests: true, check: patterns("high", TRAVERSAL) },
  "WEB-004": { requests: true, check: patterns("high", COMMAND) },
  "WEB-005": { requests: true, check: patterns("high", SSRF) },
  "WEB-006": { requests: true, check: patterns("critical", TEMPLATE) },
  "WEB-007": {
    requests: true,
    check: (e, i) => {
      if (!SENSITIVE_FILE.test(i.path)) return null;
      const answered = e.status === 200 || e.status === 206;
      const html = isHtml(e);
      // A web page in place of a secret file is the site's friendly "not
      // found" (single-page apps answer 200 to everything), not the file.
      const friendly = html && !HTML_BY_NATURE.test(i.path);
      const exposed = answered && !friendly;
      return {
        severity: exposed ? "critical" : "medium",
        possibleSuccess: exposed,
        facts: { path: i.path, status: e.status ?? "unknown" },
        // Without a telling media type, the 200 is the only evidence.
        ...(exposed && (html || !e.contentType) ? { statusOnly: "medium" as const } : {}),
      };
    },
  },
  "WEB-009": {
    requests: true,
    check: (e) =>
      e.bot === "scanner"
        ? {
            severity: "medium",
            possibleSuccess: false,
            facts: { tool: botName(e.ua) || "a scanner", ip: e.ip },
          }
        : null,
  },
  "WEB-011": {
    requests: true,
    check: (_e, i) =>
      EXPLOIT_PATTERNS.some((re) => re.test(i.all))
        ? { severity: "high", possibleSuccess: false, facts: { path: sample(i.all) } }
        : null,
  },
  "WEB-013": {
    requests: true,
    check: (e, i) => {
      const method = (e.method ?? "").toUpperCase();
      return UNUSUAL_METHODS.has(method)
        ? { severity: "low", possibleSuccess: false, facts: { method, path: i.path } }
        : null;
    },
  },
  "WEB-014": {
    requests: true,
    check: (e, i) => {
      if (e.status !== 200 || !SCRIPT_FILE.test(i.path)) return null;
      const method = (e.method ?? "GET").toUpperCase();
      const shell =
        SHELL_NAMES.test(i.path) ||
        UPLOAD_FOLDER.test(i.path) ||
        (STATIC_FOLDER.test(i.path) && (method === "POST" || COMMAND_PARAM.test(i.query)));
      return shell
        ? {
            severity: "critical",
            possibleSuccess: true,
            facts: { method, path: i.path },
            statusOnly: "medium",
          }
        : null;
    },
  },
  "BOT-002": {
    requests: true,
    check: (e) =>
      e.bot === "fake_bot"
        ? {
            severity: "medium",
            possibleSuccess: false,
            facts: { tool: botName(e.ua) || "search engine", ip: e.ip },
          }
        : null,
  },
  "AUTH-007": {
    requests: false,
    check: (e) =>
      isLoginSuccess(e) && (e.tor || e.hosting)
        ? {
            severity: "medium",
            possibleSuccess: false,
            facts: {
              account: e.identifierHint ?? "an account",
              ip: e.ip,
              network: e.tor ? "Tor exit node" : "hosting provider",
            },
          }
        : null,
  },
  "AUTH-009": {
    requests: false,
    check: (e) =>
      e.type === "account.role_changed" &&
      /\b(admin|administrator|owner|super ?user|superadmin|root)\b/i.test(e.reason ?? "")
        ? {
            severity: "high",
            possibleSuccess: true,
            facts: { role: e.reason ?? "", account: e.identifierHint ?? "an account", ip: e.ip },
          }
        : null,
  },
  "ADMIN-001": {
    requests: false,
    check: (e) =>
      e.type === "admin.action" && /\b(plugin|theme)\b/i.test(e.reason ?? "")
        ? {
            severity: "medium",
            possibleSuccess: true,
            facts: { reason: e.reason ?? "", account: e.identifierHint ?? "an admin", ip: e.ip },
          }
        : null,
  },
};

/** A form or API call that tries to sign in: a POST to a login page. */
export function isLoginAttempt(e: DetectionEvent): boolean {
  if (e.type !== "request" || (e.method ?? "").toUpperCase() !== "POST") return false;
  const path = normalize(e.path ?? "/");
  // WordPress uses one address for signing in, resetting and registering.
  if (/\/wp-login\.php$/.test(path)) {
    const action = /(?:^|&)action=([^&]*)/.exec(normalize(e.query ?? ""))?.[1];
    return !action || action === "login";
  }
  return Boolean(e.loginPage) || LOGIN_PAGE.test(path);
}

/** Answers about the password itself. A firewall, a lock or a rate limit says nothing about it. */
const WRONG_PASSWORD = new Set([400, 401, 422]);
const TURNED_AWAY = new Set([...WRONG_PASSWORD, 403, 423, 429]);

export function isWrongPassword(e: DetectionEvent): boolean {
  return e.status !== undefined && WRONG_PASSWORD.has(e.status) && isLoginAttempt(e);
}

/**
 * What a login attempt's answer says about it, for connectors that only see
 * traffic. WordPress shows the form again (200) when a password is wrong and
 * redirects when it's right. Other sites differ: many answer 200 or a redirect
 * either way, so there a login only counts as one when the same page told the
 * same address before that its password was wrong (`toldWrong`).
 */
export function loginOutcome(
  e: DetectionEvent,
  toldWrong = false,
): "auth.login.success" | "auth.login.failure" | null {
  if (!isLoginAttempt(e) || e.status === undefined) return null;
  if (TURNED_AWAY.has(e.status)) return "auth.login.failure";
  if (/\/wp-login\.php$/.test(normalize(e.path ?? "/"))) {
    if (e.status === 302) return "auth.login.success";
    return e.status === 200 ? "auth.login.failure" : null;
  }
  return toldWrong && e.status >= 200 && e.status < 400 ? "auth.login.success" : null;
}

/** Admin paths for WEB-008, matched on the decoded path. */
export function adminPath(e: Pick<DetectionEvent, "path">): string | null {
  const p = normalize(e.path ?? "/").replace(/\/+$/, "") || "/";
  return ADMIN_PATHS.find((a) => p === a || p.startsWith(`${a}/`)) ?? null;
}

export type SignatureHit = Omit<Match, "attackerKey">;

/** Every enabled signature that fires for this event. */
export function signatureHits(
  e: DetectionEvent,
  enabled: (ruleId: string) => boolean = () => true,
): SignatureHit[] {
  const isRequest = e.type === "request";
  const i = isRequest ? input(e) : { path: "", query: "", all: "" };
  const hits: SignatureHit[] = [];
  for (const [ruleId, rule] of Object.entries(SIGNATURES)) {
    if (rule.requests !== isRequest || !enabled(ruleId)) continue;
    const hit = rule.check(e, i);
    if (hit) hits.push({ ruleId, ...hit });
  }
  return hits;
}
