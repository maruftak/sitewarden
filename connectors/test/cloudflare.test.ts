/**
 * The built Worker with its real settings file, run by Wrangler on
 * Cloudflare's own runtime in front of a small website.
 */
import { spawn, type ChildProcess } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { createServer } from "node:http";
import type { AddressInfo } from "node:net";
import { createServer as createSocketServer } from "node:net";
import os from "node:os";
import path from "node:path";
import { afterAll, beforeAll, describe, expect, test } from "vitest";
import { connectionCode, VERIFY_PATH } from "@soc/shared";
import { StandIn } from "./ingest.ts";

const FOLDER = path.join(import.meta.dirname, "../cloudflare");
/** Kept in step by packages/edge-connector's own tests. */
const STATUS_PATH = "/_sitewarden/status";

const service = new StandIn();
let hits = 0;
/** The website behind the Worker. */
const origin = createServer((req, res) => {
  hits += 1;
  res.writeHead(req.url === "/missing" ? 404 : 200, {
    "content-type": "text/html",
    "x-origin": "yes",
  });
  res.end(`page ${req.url}`);
});
const running: ChildProcess[] = [];
const folders: string[] = [];

const freePort = () =>
  new Promise<number>((done) => {
    const s = createSocketServer().listen(0, "127.0.0.1", () => {
      const { port } = s.address() as AddressInfo;
      s.close(() => done(port));
    });
  });

/** Starts the Worker and returns a way to visit the website through it. */
async function start(code: string | null, buffered: boolean) {
  const dir = mkdtempSync(path.join(os.tmpdir(), "sitewarden-cf-"));
  folders.push(dir);
  writeFileSync(path.join(dir, "worker.js"), readFileSync(path.join(FOLDER, "worker.js")));
  const settings = readFileSync(path.join(FOLDER, "wrangler.jsonc"), "utf8");
  writeFileSync(
    path.join(dir, "wrangler.jsonc"),
    // Pasted into Cloudflare's editor there is no Durable Object.
    buffered ? settings : settings.replace(/^ {2}"(durable_objects|migrations)":.*$/gm, ""),
  );
  if (code !== null) writeFileSync(path.join(dir, ".dev.vars"), `SITEWARDEN_CODE="${code}"\n`);
  const port = await freePort();
  const upstream = `127.0.0.1:${(origin.address() as AddressInfo).port}`;
  const bin = path.join(import.meta.dirname, "../node_modules/.bin/wrangler");
  const args = ["dev", "--port", String(port), "--ip", "127.0.0.1"];
  const child = spawn(bin, [...args, "--local-upstream", upstream, "--upstream-protocol", "http"], {
    cwd: dir,
    detached: true,
    env: { ...process.env, CI: "1", WRANGLER_SEND_METRICS: "false" },
  });
  running.push(child);
  let log = "";
  child.stdout.on("data", (d: Buffer) => (log += d.toString()));
  child.stderr.on("data", (d: Buffer) => (log += d.toString()));
  const visit = (p: string, ip = "203.0.113.5", init: RequestInit = {}) =>
    fetch(`http://127.0.0.1:${port}${p}`, {
      ...init,
      headers: { "cf-connecting-ip": ip, "user-agent": "Mozilla/5.0 test" },
    });
  for (let i = 0; i < 150; i++) {
    if (log.includes("Ready on")) return { visit, log: () => log };
    await new Promise((r) => setTimeout(r, 200));
  }
  throw new Error(`Wrangler didn't start: ${log.slice(-1500)}`);
}

beforeAll(async () => {
  await service.start();
  await new Promise<void>((done) => origin.listen(0, "127.0.0.1", done));
});
afterAll(async () => {
  for (const child of running) if (child.pid) process.kill(-child.pid, "SIGKILL");
  for (const dir of folders) rmSync(dir, { recursive: true, force: true });
  origin.close();
  await service.stop();
});

describe.each([
  ["deployed", true],
  ["pasted into the editor", false],
])("%s", (_how, buffered) => {
  test("the website is untouched, everything is reported, and ownership is proven", async () => {
    const from = service.events.length;
    const { visit } = await start(service.code, buffered);
    const page = await visit("/menu");
    expect([page.status, await page.text(), page.headers.get("x-origin")]).toEqual([
      200,
      "page /menu",
      "yes",
    ]);
    expect((await visit("/missing", "203.0.113.6")).status).toBe(404);
    await visit("/?id=1%27+OR+1=1&password=hunter2", "203.0.113.7");
    await visit("/wp-login.php", "203.0.113.8", { method: "POST", body: "log=a&pwd=secret" });
    const ips = ["203.0.113.5", "203.0.113.6", "203.0.113.7", "203.0.113.8"];
    await service.until(
      "all four requests",
      (all) => ips.every((ip) => all.slice(from).some((e) => e.ip === ip)),
      25_000,
    );
    const all = service.events.slice(from);
    const by = (ip: string) => all.find((e) => e.ip === ip);
    expect(by("203.0.113.6")).toMatchObject({ path: "/missing", status: 404 });
    expect(by("203.0.113.7")?.query).toBe("id=1%27+OR+1=1&password=[REDACTED]");
    expect(by("203.0.113.8")).toMatchObject({ method: "POST", loginPage: true });
    expect(JSON.stringify(all)).not.toMatch(/hunter2|secret/);
    expect(service.deliveries.at(-1)?.source).toBe("edge");

    const before = hits;
    expect(await (await visit(VERIFY_PATH)).text()).toBe(service.verifyToken);
    expect(await (await visit(`${STATUS_PATH}?key=${service.siteKey}`)).json()).toEqual({
      connector: "sitewarden-cloudflare",
      version: "1.0.0",
      connection: "ok",
      buffered,
      blocking: false,
    });
    expect(hits).toBe(before);
    // Without the key it's just another address on the website.
    expect(await (await visit(STATUS_PATH)).text()).toBe(`page ${STATUS_PATH}`);
  }, 90_000);
});

test("without a code the website still works, and the status page says what's missing", async () => {
  const { visit } = await start(null, true);
  expect(await (await visit("/?a=%27")).text()).toBe("page /?a=%27");
  expect(await (await visit(STATUS_PATH)).json()).toMatchObject({ connection: "no_code" });
}, 90_000);

test("a code this service doesn't know is reported as such", async () => {
  const siteKey = `pk_live_${"0".repeat(24)}`;
  const { origin: endpoint, secretKey } = service;
  const { visit } = await start(connectionCode({ endpoint, siteKey, secretKey }), true);
  const res = await visit(`${STATUS_PATH}?key=${siteKey}`);
  expect(await res.json()).toMatchObject({ connection: "unknown_key" });
}, 90_000);
