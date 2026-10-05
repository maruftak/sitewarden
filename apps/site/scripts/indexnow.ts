// After a deploy: tell IndexNow (Bing, Yandex and others) every page changed.
// Needs INDEXNOW_KEY (also used at build to publish the key file) and SITE_URL.
import { readFileSync } from "node:fs";

const site = new URL(process.env.SITE_URL ?? "");
const key = process.env.INDEXNOW_KEY;
if (!key) {
  console.warn("INDEXNOW_KEY not set; skipping IndexNow");
  process.exit(0);
}
const xml = readFileSync(new URL("../dist/sitemap-0.xml", import.meta.url), "utf8");
const urlList = [...xml.matchAll(/<loc>([^<]+)<\/loc>/g)].map((m) => m[1] ?? "");
const res = await fetch("https://api.indexnow.org/indexnow", {
  method: "POST",
  headers: { "content-type": "application/json; charset=utf-8" },
  body: JSON.stringify({ host: site.host, key, keyLocation: `${site.origin}/${key}.txt`, urlList }),
});
console.warn(`IndexNow: ${res.status} for ${urlList.length} URLs`);
if (!res.ok && res.status !== 202) process.exit(1);
