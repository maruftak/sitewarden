import { expect, test } from "vitest";
import { csvCell, deviceLabel, toCsv } from "../src/csv.ts";

test.each([
  ['=HYPERLINK("http://evil")', `"'=HYPERLINK(""http://evil"")"`],
  ["+1-555", `"'+1-555"`],
  ["-2+3", `"'-2+3"`],
  ["@SUM(A1)", `"'@SUM(A1)"`],
  ["\tcmd", `"'\tcmd"`],
  ["\r=1", `"'\r=1"`],
  ["203.0.113.7", `"203.0.113.7"`],
  ['say "hi"', `"say ""hi"""`],
  [null, `""`],
  [42, `"42"`],
])("csvCell(%j) -> %s", (input, out) => {
  expect(csvCell(input)).toBe(out);
});

test("toCsv uses CRLF and quotes everything", () => {
  expect(toCsv(["a", "b"], [["=1", 2]])).toBe(`"a","b"\r\n"'=1","2"\r\n`);
});

test.each([
  [
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_0) AppleWebKit/605.1.15 Version/18.0 Safari/605.1.15",
    "Safari on macOS",
  ],
  [
    "Mozilla/5.0 (Windows NT 10.0) AppleWebKit/537.36 Chrome/140.0 Safari/537.36 Edg/140.0",
    "Edge on Windows",
  ],
  ["Mozilla/5.0 (X11; Linux x86_64; rv:130.0) Gecko/20100101 Firefox/130.0", "Firefox on Linux"],
  ["Mozilla/5.0 (Linux; Android 14) Chrome/140.0 Mobile Safari/537.36", "Chrome on Android"],
  ["Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) Safari/604.1", "Safari on iOS"],
  ["Mozilla/5.0 (Windows NT 10.0) Chrome/140.0 OPR/110.0", "Opera on Windows"],
  ["curl/8", "a browser on an unknown system"],
  [null, "a browser on an unknown system"],
])("deviceLabel %s", (ua, out) => {
  expect(deviceLabel(ua)).toBe(out);
});
