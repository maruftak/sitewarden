import { describe, expect, test } from "vitest";
import {
  botName,
  classifyBot,
  crawlerDomains,
  deviceClass,
  hostInDomains,
  isHostingAsn,
} from "../src/bots.ts";

const CHROME =
  "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0 Safari/537.36";
const IPHONE =
  "Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.0 Mobile/15E148 Safari/604.1";

describe("classifyBot", () => {
  test.each([
    [CHROME, "human"],
    [IPHONE, "human"],
    [
      "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)",
      "search_engine_claimed",
    ],
    ["Mozilla/5.0 (compatible; bingbot/2.0)", "search_engine_claimed"],
    ["Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; GPTBot/1.2)", "ai_crawler"],
    ["Mozilla/5.0 (compatible; ClaudeBot/1.0; +claudebot@anthropic.com)", "ai_crawler"],
    ["CCBot/2.0 (https://commoncrawl.org/faq/)", "ai_crawler"],
    ["Mozilla/5.0 (compatible; AhrefsBot/7.0)", "seo_tool"],
    ["Mozilla/5.0 (compatible; SemrushBot/7~bl)", "seo_tool"],
    ["Mozilla/5.0+(compatible; UptimeRobot/2.0)", "monitoring"],
    ["sqlmap/1.8#stable (https://sqlmap.org)", "scanner"],
    ["Mozilla/5.0 (compatible; Nuclei - Open-source project)", "scanner"],
    ["WPScan v3.8 (https://wpscan.com/wordpress-security-scanner)", "scanner"],
    // A scanner pretending to be Googlebot is still a scanner.
    ["Mozilla/5.0 (compatible; Googlebot/2.1) sqlmap", "scanner"],
    ["curl/8.5.0", "automation"],
    ["python-requests/2.32", "automation"],
    ["Mozilla/5.0 HeadlessChrome/120.0", "automation"],
    ["SomeRandomCrawler/1.0", "automation"],
    ["", "automation"],
  ])("%s -> %s", (ua, expected) => {
    expect(classifyBot({ userAgent: ua })).toBe(expected);
  });

  test("null user agent is automation", () => {
    expect(classifyBot({ userAgent: null })).toBe("automation");
  });

  test("browser signals from the snippet", () => {
    expect(classifyBot({ userAgent: CHROME, webdriver: true })).toBe("automation");
    expect(classifyBot({ userAgent: CHROME, ranJs: true, screenWidth: 0, screenHeight: 0 })).toBe(
      "automation",
    );
    expect(
      classifyBot({ userAgent: CHROME, ranJs: true, screenWidth: 1280, screenHeight: 720 }),
    ).toBe("human");
  });

  test("a browser UA from a hosting network is automation", () => {
    expect(classifyBot({ userAgent: CHROME, asn: 16509 })).toBe("automation");
    expect(classifyBot({ userAgent: CHROME, asn: 2856 })).toBe("human");
  });
});

test("isHostingAsn", () => {
  expect(isHostingAsn(24940)).toBe(true);
  expect(isHostingAsn(3320)).toBe(false);
  expect(isHostingAsn(null)).toBe(false);
  expect(isHostingAsn(undefined)).toBe(false);
});

test.each([
  [IPHONE, "mobile"],
  ["Mozilla/5.0 (Linux; Android 14; Pixel 8) Mobile Safari", "mobile"],
  ["Mozilla/5.0 (Linux; Android 14; SM-X710) Safari", "tablet"],
  ["Mozilla/5.0 (iPad; CPU OS 18_0 like Mac OS X)", "tablet"],
  [CHROME, "desktop"],
  ["", "unknown"],
  [null, "unknown"],
  ["python-requests/2.32", "unknown"],
])("deviceClass %s -> %s", (ua, expected) => {
  expect(deviceClass(ua)).toBe(expected);
});

test.each([
  ["Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)", "Googlebot"],
  ["Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; GPTBot/1.2)", "GPTBot"],
  ["sqlmap/1.8#stable", "sqlmap"],
  ["curl/8.5.0", "curl"],
  ["SomeRandomCrawler/1.0", ""],
  [CHROME, ""],
  [null, ""],
])("botName %s -> %j", (ua, expected) => {
  expect(botName(ua)).toBe(expected);
});

test("crawler domains for search engines with reverse DNS", () => {
  expect(crawlerDomains("Mozilla/5.0 (compatible; Googlebot/2.1)")).toContain("googlebot.com");
  expect(crawlerDomains("Mozilla/5.0 (compatible; bingbot/2.0)")).toEqual(["search.msn.com"]);
  expect(crawlerDomains("DuckDuckBot/1.1")).toEqual([]);
  expect(crawlerDomains(null)).toEqual([]);
});

test("hostInDomains matches the domain or a subdomain, never a lookalike", () => {
  expect(hostInDomains("crawl-66-249-66-1.googlebot.com.", ["googlebot.com"])).toBe(true);
  expect(hostInDomains("googlebot.com", ["googlebot.com"])).toBe(true);
  expect(hostInDomains("evilgooglebot.com", ["googlebot.com"])).toBe(false);
  expect(hostInDomains("googlebot.com.evil.net", ["googlebot.com"])).toBe(false);
});
