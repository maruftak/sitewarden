import { INGEST_LIMITS } from "./limits.ts";

/**
 * Query-string redaction (SPEC §6, §8). Values of sensitive keys become
 * [REDACTED]; attack payloads in other keys are kept so analysts can see the
 * technique. The result is capped at 1 KB.
 *
 * Keys are matched word by word, so "api_key" and "apiKey" are sensitive but
 * "keyword", "postcode" and "author" are not: hiding a search box's value
 * would hide every injection attempt sent through it. The PHP and Python
 * connectors implement the same rules; test/vectors/redact.json keeps the
 * three in step.
 */
export const REDACTED = "[REDACTED]";

/** Unambiguous wherever they appear, even inside a longer word ("userpassword"). */
const ANYWHERE =
  /passw|passphrase|passcode|secret|token|apikey|accesskey|privatekey|sessid|sessionid|credential|creditcard|cardnumber|signature|bearer|email|passport/;
/** Sensitive as a whole word of the key. */
const WORDS = new Set(
  "pass pwd auth authorization session sess sid jwt card cvv cvc csc pan iban otp totp pin sig mail phone mobile tel telephone ssn dob birthday birthdate".split(
    " ",
  ),
);
/** "key" and "code" are secrets on their own (?key=, ?code=) or next to one of these. */
const VAGUE = new Set(["key", "code"]);
const QUALIFIERS = new Set(
  "api access private secret license licence reset activation activate auth verification verify confirm confirmation login sms security backup recovery invite invitation oauth".split(
    " ",
  ),
);

/** Personal data and credentials recognisable whatever the key is called. */
const EMAIL = /[a-z0-9._+-]{1,64}(?:@|%40)[a-z0-9-]{1,63}(?:\.[a-z0-9-]{1,63}){1,4}/gi;
const JWT = /\beyJ[\w-]{5,}\.[\w-]{5,}\.[\w-]*/g;
const CARD = /\b\d(?:(?:[ +-]|%20)?\d){12,18}\b/g;

function decodeKey(raw: string): string {
  try {
    return decodeURIComponent(raw.replace(/\+/g, " "));
  } catch {
    return raw;
  }
}

/** "userApiKey[0]" -> ["user", "api", "key", "0"]. */
function words(key: string): string[] {
  return key
    .replace(/([a-z0-9])([A-Z])/g, "$1 $2")
    .toLowerCase()
    .split(/[^a-z0-9]+/)
    .filter(Boolean);
}

export function isSensitiveKey(rawKey: string): boolean {
  const key = decodeKey(rawKey).slice(0, 128);
  const parts = words(key);
  if (ANYWHERE.test(parts.join(""))) return true;
  if (parts.some((w) => WORDS.has(w))) return true;
  const vague = parts.some((w) => VAGUE.has(w));
  return vague && (parts.length === 1 || parts.some((w) => QUALIFIERS.has(w)));
}

/** The Luhn check every payment card number passes; ids and timestamps rarely do. */
function luhn(digits: string): boolean {
  let sum = 0;
  for (let i = 0; i < digits.length; i++) {
    let d = Number(digits[digits.length - 1 - i]);
    if (i % 2 === 1) d = d > 4 ? d * 2 - 9 : d * 2;
    sum += d;
  }
  return sum % 10 === 0;
}

export function redactValue(value: string): string {
  return value
    .replace(JWT, REDACTED)
    .replace(EMAIL, REDACTED)
    .replace(CARD, (m) => (luhn(m.replace(/%20|\D/g, "")) ? REDACTED : m));
}

export function redactQuery(
  query: string,
  maxBytes: number = INGEST_LIMITS.queryStringMaxBytes,
): string {
  const q = query.startsWith("?") ? query.slice(1) : query;
  if (!q) return "";
  // Bounded before any pattern runs, so a huge query costs no more than a long one.
  const out = truncateUtf8(q, maxBytes * 4)
    .split("&")
    .map((pair) => {
      const eq = pair.indexOf("=");
      if (eq < 0) return redactValue(pair);
      const key = pair.slice(0, eq);
      return `${key}=${isSensitiveKey(key) ? REDACTED : redactValue(pair.slice(eq + 1))}`;
    })
    .join("&");
  return truncateUtf8(out, maxBytes);
}

const enc = new TextEncoder();
const dec = new TextDecoder();

/** Cuts a string to at most maxBytes of UTF-8 without splitting a character. */
export function truncateUtf8(s: string, maxBytes: number): string {
  // Every UTF-16 unit is at most 3 bytes: short strings need no encoding.
  if (s.length * 3 <= maxBytes) return s;
  const bytes = enc.encode(s);
  if (bytes.length <= maxBytes) return s;
  return dec.decode(bytes.subarray(0, maxBytes)).replace(/\uFFFD$/, "");
}
