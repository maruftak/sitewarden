/** The server agent, following a log file and reporting to the strict stand-in. */
import { spawn, spawnSync, type ChildProcess } from "node:child_process";
import { appendFileSync, mkdtempSync, renameSync, rmSync, writeFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { afterAll, afterEach, beforeAll, expect, test } from "vitest";
import { StandIn } from "./ingest.ts";

const AGENT = path.join(import.meta.dirname, "../server/sitewarden-agent.py");
const hasPython = spawnSync("python3", ["--version"]).status === 0;
if (!hasPython && process.env.CI) throw new Error("python3 is needed for these tests");

const service = new StandIn();
const dir = mkdtempSync(path.join(os.tmpdir(), "sitewarden-agent-"));
const log = path.join(dir, "access.log");
const state = path.join(dir, "state.json");
let agent: ChildProcess | null = null;

const two = (n: number) => String(n).padStart(2, "0");
function line(request: string, ip: string, status = 200): string {
  const d = new Date();
  const month = d.toLocaleString("en-US", { month: "short", timeZone: "UTC" });
  const time = [d.getUTCHours(), d.getUTCMinutes(), d.getUTCSeconds()].map(two).join(":");
  const when = `${two(d.getUTCDate())}/${month}/${d.getUTCFullYear()}:${time} +0000`;
  return `${ip} - - [${when}] "${request}" ${status} 100 "-" "Mozilla/5.0 test"\n`;
}

async function start(): Promise<void> {
  const child = spawn("python3", [AGENT, "run", "--state", state], {
    env: { ...process.env, SITEWARDEN_CODE: service.code, SITEWARDEN_LOGS: log },
  });
  agent = child;
  let said = "";
  await new Promise<void>((done, fail) => {
    child.stderr.on("data", (d: Buffer) => {
      said += d.toString();
      if (said.includes("reading")) done();
    });
    child.once("exit", () => fail(new Error(said)));
  });
}

/** Asks it to stop, as systemd does; it sends what it still has. */
function stop(): Promise<number | null> {
  const child = agent;
  agent = null;
  if (!child) return Promise.resolve(null);
  return new Promise((done) => {
    child.once("exit", done);
    child.kill("SIGTERM");
  });
}

const paths = () => service.events.map((e) => e.path);

beforeAll(async () => {
  await service.start();
  writeFileSync(log, line("GET /before-it-was-installed HTTP/1.1", "203.0.113.1"));
});
afterEach(() => stop());
afterAll(async () => {
  await service.stop();
  rmSync(dir, { recursive: true, force: true });
});

test.skipIf(!hasPython)("reports new lines, once each, across rotation and restarts", async () => {
  await start();
  appendFileSync(log, line("GET /?id=1%27&token=abc HTTP/1.1", "203.0.113.2"));
  appendFileSync(log, "not a line of an access log\n");
  await service.until("the attack", (all) => all.some((e) => e.ip === "203.0.113.2"));
  expect(service.events[0]).toMatchObject({
    type: "request",
    query: "id=1%27&token=[REDACTED]",
    status: 200,
    ua: "Mozilla/5.0 test",
  });
  expect(service.deliveries[0]).toMatchObject({
    source: "logs",
    userAgent: "SiteWarden-Agent/1.0.0",
  });

  appendFileSync(log, line("GET /late HTTP/1.1", "203.0.113.3"));
  renameSync(log, `${log}.1`);
  writeFileSync(log, line("GET /new-file HTTP/1.1", "203.0.113.3"));
  await new Promise((r) => setTimeout(r, 1_200));
  expect(await stop()).toBe(0);
  expect(paths()).toEqual(["/", "/late", "/new-file"]);

  appendFileSync(log, line("GET /while-it-was-off HTTP/1.1", "203.0.113.4"));
  await start();
  await service.until("what happened meanwhile", (all) =>
    all.some((e) => e.path === "/while-it-was-off"),
  );
  await stop();
  expect(paths()).toEqual(["/", "/late", "/new-file", "/while-it-was-off"]);
  expect(service.refused).toEqual([]);
});

test.skipIf(!hasPython)("a service that is down and a clock that is wrong", async () => {
  service.mood = "down";
  await start();
  appendFileSync(log, line("GET /?q=%3Cx HTTP/1.1", "203.0.113.5"));
  while (!service.refused.includes("down")) await new Promise((r) => setTimeout(r, 50));
  service.mood = "ok";
  service.clockAhead = 3 * 3_600_000;
  await stop();
  const e = service.events.find((x) => x.ip === "203.0.113.5");
  expect(e?.query).toBe("q=%3Cx");
  expect(new Set(service.refused)).toEqual(new Set(["down", "stale"]));
});
