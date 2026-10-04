/**
 * Stateless signature rules (SPEC §9.3). They run inline at ingest on the
 * decoded, lower-cased request and on single auth/admin events. Every pattern
 * ships with positive and negative fixtures (test/fixtures/*.ts): search
 * boxes full of SQL words and blog posts about code must not fire.
 */
import { botName } from "../bots.ts";
import {
  ADMIN_PATHS,
  EXPLOIT_PATTERNS,
  SENSITIVE_FILE,
  SHELL_NAMES,
  UNUSUAL_METHODS,
  UPLOAD_SCRIPT,
} from "../data/web.ts";
import { normalize } from "../decode.ts";
import type { DetectionEvent, Match, Severity } from "./types.ts";

const SQLI: readonly RegExp[] = [
  // Tautologies: ' or 1=1, " and 'a'='a, ') or ('x'='x
  /['"`)]\s*(or|and|\|\||&&)\s*\(?\s*['"]?[\w-]+['"]?\s*(=|<>|!=|like\b|<|>)\s*\(?['"]?[\w-]+/,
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
  /<\s*(img|svg|iframe|body|video|audio|details|object|embed|input|marquee|math|style|link|a|div|form)\b[^>]*\bon[a-z]+\s*=/,
  /<\s*(iframe|object|embed|svg)\b[^>]*\b(src|data|href)\s*=\s*['"]?\s*(javascript|data):/,
  /(^|[\s"'=(&?])javascript\s*:\s*(\/\/|[a-z_$][\w$.]*\s*\()/,
  /\bdocument\s*\.\s*(cookie|domain|write)\b/,
  /\bon(error|load|mouseover|focus|toggle|animationstart|pageshow)\s*=\s*['"]?\s*[a-z_$][\w$.]*\s*\(/,
];

const TRAVERSAL: readonly RegExp[] = [
  /(\.\.[/\\]){2,}/,
  /\.\.[/\\].*\b(etc\/(passwd|shadow|hosts|group)|win\.ini|boot\.ini|\.env|proc\/self|windows\\system32)/,
  /(^|[=/])\/?etc\/(passwd|shadow)\b/,
  /\b(php|phar|zip|glob|expect|data|zlib|compress\.zlib):\/\/(filter|input|stdin|text|[^\s&]*?base64)/,
  /\bfile:\/\/\/?(etc|c:|proc|var|home|root)\b/,
  /\bproc\/self\/(environ|cmdline|fd)/,
  /\bc:(\\|\/)(windows|boot\.ini|inetpub)/,
];

const COMMAND: readonly RegExp[] = [
  // Bare probes right after a separator (";id", "|whoami"); "&" alone is too common in searches.
  /(;|\|\|?|&&|\n|`)\s*(id|whoami|uname(\s+-a)?|pwd|hostname)\s*($|[;|&`#])/,
  // File readers and listings need a path argument ("dog & cat" must not fire).
  /[;|&`\n]\s*(cat|tac|head|tail|more|less|ls|dir)\s+(-\w+\s+)*[/~.]/,
  /[;|&`\n]\s*(wget|curl)\s+(-\S+\s+)*(https?:\/\/|\S+\.\S+\/)/,
  /[;|&`\n]\s*(bash|sh|zsh|python[23]?|perl|ruby|php)\s+-(c|i|e|r)\b/,
  /[;|&`\n]\s*(ping|sleep)\s+(-[a-z]\s*\d+\s+)?\d/,
  /[;|&`\n]\s*(rm\s+-\w*[rf]|chmod\s+[+0-7])/,
  /\$\(\s*(cat|id|whoami|uname|curl|wget|sleep|ls)\b/,
  /`\s*(id|whoami|uname|cat|ls)\b[^`]*`/,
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
      const exposed = e.status === 200;
      return {
        severity: exposed ? "critical" : "medium",
        possibleSuccess: exposed,
        facts: { path: i.path, status: e.status ?? "unknown" },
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
    check: (e, i) =>
      e.status === 200 && (UPLOAD_SCRIPT.test(i.path) || SHELL_NAMES.test(i.path))
        ? {
            severity: "critical",
            possibleSuccess: true,
            facts: { method: (e.method ?? "GET").toUpperCase(), path: i.path },
          }
        : null,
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

/** Admin paths for WEB-008, matched on the decoded path. */
export function adminPath(e: DetectionEvent): string | null {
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
