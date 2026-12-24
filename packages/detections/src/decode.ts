/**
 * Decoding pipeline for signature rules (SPEC §9.3). Attackers hide payloads
 * behind URL, double-URL, HTML-entity and Unicode encodings; rules match the
 * decoded, lower-cased form so one pattern covers every variant without
 * matching ordinary text.
 */

const MAX_ROUNDS = 3;
const MAX_LEN = 8192;

const NAMED_ENTITIES: Record<string, string> = {
  lt: "<",
  gt: ">",
  quot: '"',
  apos: "'",
  amp: "&",
  sol: "/",
  bsol: "\\",
  lpar: "(",
  rpar: ")",
  colon: ":",
  semi: ";",
  equals: "=",
  nbsp: " ",
  tab: "\t",
  newline: "\n",
};

function fromCode(n: number): string {
  return Number.isFinite(n) && n > 0 && n <= 0x10ffff ? String.fromCodePoint(n) : "";
}

/** %XX and %uXXXX, tolerant of broken sequences (decodeURIComponent throws on those). */
export function percentDecode(s: string): string {
  return s
    .replace(/%u([0-9a-f]{4})/gi, (_, h: string) => fromCode(parseInt(h, 16)))
    .replace(/(?:%[0-9a-f]{2})+/gi, (seq) => {
      try {
        return decodeURIComponent(seq);
      } catch {
        // Overlong or invalid UTF-8 (e.g. %c0%ae): decode byte by byte, mapping
        // the classic overlong dot and slash to what servers historically did.
        return seq
          .replace(/%c0%ae/gi, ".")
          .replace(/%c0%af|%c1%9c/gi, "/")
          .replace(/%([0-9a-f]{2})/gi, (_m, h: string) => String.fromCharCode(parseInt(h, 16)));
      }
    });
}

export function entityDecode(s: string): string {
  return s
    .replace(/&#x([0-9a-f]+);?/gi, (_, h: string) => fromCode(parseInt(h, 16)))
    .replace(/&#(\d+);?/g, (_, d: string) => fromCode(parseInt(d, 10)))
    .replace(/&([a-z]+);/gi, (m, name: string) => NAMED_ENTITIES[name.toLowerCase()] ?? m);
}

export function unicodeEscapeDecode(s: string): string {
  return s
    .replace(/\\u\{([0-9a-f]{1,6})\}/gi, (_, h: string) => fromCode(parseInt(h, 16)))
    .replace(/\\u([0-9a-f]{4})/gi, (_, h: string) => fromCode(parseInt(h, 16)))
    .replace(/\\x([0-9a-f]{2})/gi, (_, h: string) => fromCode(parseInt(h, 16)));
}

/** SQL comments become spaces. A hand-written scan: a pattern would be quadratic on "/* /* /*". */
function dropComments(s: string): string {
  let out = "";
  let from = 0;
  for (;;) {
    const start = s.indexOf("/*", from);
    const end = start < 0 ? -1 : s.indexOf("*/", start + 2);
    if (end < 0) return out + s.slice(from);
    out += `${s.slice(from, start)} `;
    from = end + 2;
  }
}

/**
 * The form every signature sees: repeatedly decoded until stable (catches
 * double encoding), "+" as space, SQL comments as spaces, whitespace
 * collapsed, lower case.
 */
export function normalize(input: string): string {
  let s = input.slice(0, MAX_LEN).replace(/\+/g, " ");
  for (let i = 0; i < MAX_ROUNDS; i++) {
    const next = unicodeEscapeDecode(entityDecode(percentDecode(s)));
    if (next === s) break;
    s = next;
  }
  // Newlines separate shell commands ("%0aid"), so they survive as "\n";
  // every other control character and whitespace run becomes one space.
  return dropComments(s)
    .replace(/\r\n?/g, "\n")
    .replace(/[^\S\n]+|[^\P{Cc}\n]/gu, " ")
    .replace(/ *\n[\n ]*/g, "\n")
    .replace(/ {2,}/g, " ")
    .toLowerCase();
}
