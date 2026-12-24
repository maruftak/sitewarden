/** The files people download: well-formed, reproducible, and working once unpacked. */
import { execFileSync, spawn } from "node:child_process";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { afterAll, beforeAll, describe, expect, test } from "vitest";
import { VERIFY_PATH } from "@soc/shared";
import { tarGz, zip } from "../src/archive.ts";
import { buildConnectors, CLOUDFLARE_COPY, contentType, type Connectors } from "../src/index.ts";
import { StandIn } from "./ingest.ts";

const dir = mkdtempSync(path.join(os.tmpdir(), "sitewarden-dl-"));
let built: Connectors;
const save = (name: string) => {
  const file = path.join(dir, name);
  writeFileSync(file, built.files.get(name) as Buffer);
  return file;
};

beforeAll(async () => {
  built = await buildConnectors();
});
afterAll(() => rmSync(dir, { recursive: true, force: true }));

test("building twice gives the same bytes, so checksums can be checked", async () => {
  const again = await buildConnectors();
  expect(again.manifest).toEqual(built.manifest);
  for (const [name, data] of built.files) expect(again.files.get(name)?.equals(data)).toBe(true);
});

test("the copy behind the Deploy button is up to date (pnpm --filter @soc/connectors build)", () => {
  const worker = built.files.get(built.manifest.worker.file) as Buffer;
  expect(readFileSync(CLOUDFLARE_COPY).equals(worker)).toBe(true);
});

test("no download carries a development address, a path of ours or a dependency", () => {
  for (const [name, data] of built.files) {
    if (!/\.(js|json|py)$/.test(name)) continue;
    const text = data.toString("utf8");
    expect(text, name).not.toMatch(/\/home\/|\/Users\/|node_modules|127\.0\.0\.1:8788/);
    expect(text.length, name).toBeLessThan(120_000);
  }
});

test("content types", () => {
  expect(contentType("a.zip")).toBe("application/zip");
  expect(contentType("a.unknown")).toBe("application/octet-stream");
});

test("the WordPress zip unpacks into one folder, with a version WordPress can read", () => {
  const file = save(built.manifest.wordpress.file);
  execFileSync("unzip", ["-q", file, "-d", path.join(dir, "wp")]);
  const plugin = path.join(dir, "wp", "sitewarden");
  const main = readFileSync(path.join(plugin, "sitewarden.php"), "utf8");
  const readme = readFileSync(path.join(plugin, "readme.txt"), "utf8");
  const { version } = built.manifest.wordpress;
  expect(main).toContain(`define( 'SITEWARDEN_VERSION', '${version}' );`);
  expect(readme).toContain(`Stable tag: ${version}`);
  expect(readFileSync(path.join(plugin, "LICENSE"), "utf8")).toContain(
    "GNU GENERAL PUBLIC LICENSE",
  );
});

test("archives with odd contents", () => {
  const files = [
    { path: "b/empty.txt", data: Buffer.alloc(0) },
    { path: "a/ünï.txt", data: Buffer.from("héllo\n".repeat(1000)), executable: true },
  ];
  const z = path.join(dir, "odd.zip");
  const t = path.join(dir, "odd.tgz");
  writeFileSync(z, zip(files));
  writeFileSync(t, tarGz(files));
  mkdirSync(path.join(dir, "z"));
  mkdirSync(path.join(dir, "t"));
  execFileSync("unzip", ["-q", z, "-d", path.join(dir, "z")]);
  execFileSync("tar", ["xzf", t, "-C", path.join(dir, "t")]);
  for (const d of ["z", "t"])
    expect(readFileSync(path.join(dir, d, "a/ünï.txt"), "utf8")).toHaveLength(6000);
  expect(() => tarGz([{ path: "x".repeat(101), data: Buffer.alloc(1) }])).toThrow("too long");
});

describe("the Node.js package", () => {
  const app = path.join(dir, "app");
  beforeAll(() => {
    const home = path.join(app, "node_modules", "sitewarden");
    mkdirSync(home, { recursive: true });
    const file = save(built.manifest.node.file);
    execFileSync("tar", ["xzf", file, "-C", home, "--strip-components=1"]);
  });

  test.each([
    ["import", "server.mjs", 'import { createMonitor } from "sitewarden";'],
    ["require", "server.cjs", 'const { createMonitor } = require("sitewarden");'],
  ])("works with %s", async (_how, name, line) => {
    const service = await new StandIn().start();
    const source = `${line}
const http = ${name.endsWith("cjs") ? 'require("node:http")' : '(await import("node:http")).default'};
const monitor = createMonitor({ code: process.env.SITEWARDEN_CODE, flushIntervalMs: 100 });
const watch = monitor.express();
const server = http.createServer((req, res) => watch(req, res, () => {
  if (req.url.startsWith("/login")) {
    monitor.auth({ type: "login.failure", identifier: "Jane@Example.com", req });
    res.statusCode = 401;
  }
  res.end("hello");
}));
server.listen(0, "127.0.0.1", () => console.log(server.address().port));
`;
    writeFileSync(path.join(app, name), source);
    const child = spawn(process.execPath, [name], {
      cwd: app,
      env: { ...process.env, SITEWARDEN_CODE: service.code },
    });
    try {
      const port = await new Promise<string>((done, fail) => {
        child.stdout.once("data", (d: Buffer) => done(d.toString().trim()));
        child.stderr.once("data", (d: Buffer) => fail(new Error(d.toString())));
      });
      const get = async (p: string) =>
        (
          await fetch(`http://127.0.0.1:${port}${p}`, {
            headers: { "x-forwarded-for": "203.0.113.5" },
          })
        ).text();
      expect(await get("/?q=%3Cscript%3E&token=abc")).toBe("hello");
      expect(await get("/login")).toBe("hello");
      expect(await get(VERIFY_PATH)).toBe(service.verifyToken);
      await service.until("the visit and the login", (all) =>
        ["/", "/login"].every((p) => all.some((e) => e.type === "request" && e.path === p)),
      );
      expect(service.events.find((e) => e.path === "/")).toMatchObject({
        ip: "203.0.113.5",
        query: "q=%3Cscript%3E&token=[REDACTED]",
        status: 200,
      });
      const login = service.events.find((e) => e.type === "auth.login.failure");
      expect(login).toMatchObject({ identifierHint: "J***@E***.com", ip: "203.0.113.5" });
      expect(JSON.stringify(service.events)).not.toMatch(/jane/i);
    } finally {
      child.kill();
      await service.stop();
    }
  });
});
