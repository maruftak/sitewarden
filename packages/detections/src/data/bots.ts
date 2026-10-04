/**
 * User-agent signatures for bot classes (SPEC §9.1). Data, not code: refreshed
 * from public lists by a weekly job later (M5). Matched case-insensitively.
 */
export const SEARCH_ENGINES = [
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
  "petalbot",
] as const;

export const AI_CRAWLERS = [
  "gptbot",
  "chatgpt-user",
  "oai-searchbot",
  "claudebot",
  "claude-user",
  "claude-searchbot",
  "anthropic-ai",
  "ccbot",
  "perplexitybot",
  "perplexity-user",
  "bytespider",
  "amazonbot",
  "meta-externalagent",
  "meta-externalfetcher",
  "google-extended",
  "applebot-extended",
  "cohere-ai",
  "diffbot",
  "youbot",
  "timpibot",
] as const;

export const SEO_TOOLS = [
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
  "serpstatbot",
] as const;

export const MONITORING = [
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
  "inoreader",
] as const;

/** Attack tools and scanners (rule WEB-009 uses the same list in M3). */
export const SCANNERS = [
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
  "netsparker",
] as const;

/** Generic automation: HTTP libraries and headless browsers. */
export const AUTOMATION = [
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
  "spider",
] as const;

/**
 * Hostname suffixes a search engine's reverse DNS must end with (SPEC §9.1).
 * Forward DNS must then resolve back to the same IP. Engines without a
 * published reverse-DNS scheme are absent and stay "claimed".
 */
export const CRAWLER_DOMAINS: Readonly<Record<string, readonly string[]>> = {
  googlebot: ["googlebot.com", "google.com", "googleusercontent.com"],
  "google-inspectiontool": ["googlebot.com", "google.com"],
  bingbot: ["search.msn.com"],
  applebot: ["applebot.apple.com"],
  yandexbot: ["yandex.ru", "yandex.net", "yandex.com"],
  baiduspider: ["baidu.com", "baidu.jp"],
  slurp: ["crawl.yahoo.net"],
  seznambot: ["seznam.cz"],
  naverbot: ["naver.com"],
  petalbot: ["petalsearch.com", "aspiegel.com"],
};
