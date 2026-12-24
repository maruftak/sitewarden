/**
 * The whole product on your own computer, with a sample website that has just
 * been attacked. No account, no Cloudflare, nothing leaves this machine.
 *
 *   pnpm demo            start it and print the address
 *   pnpm demo --empty    without the sample website
 *
 * It runs the real API and ingest Workers on Cloudflare's local runtime, with
 * stand-ins for email and DNS (e2e/mock-world.ts). Everything it writes is in
 * .demo/, which is emptied each time it starts.
 */
import { spawn, type ChildProcess } from "node:child_process";
import { createHash, createHmac } from "node:crypto";
import { createWriteStream, mkdirSync, rmSync, writeFileSync } from "node:fs";
import { createServer } from "node:http";
import { connect } from "node:net";
import path from "node:path";
import { attacks, history, type DemoSite } from "./demo-data.ts";

const ROOT = path.join(import.meta.dirname, "..");
const DIR = path.join(ROOT, ".demo");
const STATE = path.join(DIR, "state");
const PORTS = { door: 8020, world: 8025, api: 8787, ingest: 8788, dashboard: 5173 } as const;
const APP = `http://localhost:${PORTS.dashboard}`;
const API = `http://127.0.0.1:${PORTS.api}`;
const INGEST = `http://127.0.0.1:${PORTS.ingest}`;
const WORLD = `http://127.0.0.1:${PORTS.world}`;
const EMAIL = "demo@example.com";

/** Fixed on purpose: this only ever runs on localhost, and the Workers refuse these settings when deployed. */
const SECRETS = {
  BETTER_AUTH_SECRET: "demo-only-demo-only-demo-only-demo-only",
  ENCRYPTION_KEY: "demo-only-encryption-key-demo-only-encryption",
};

const say = (line = "") => process.stdout.write(`${line}\n`);
const children: ChildProcess[] = [];

function start(name: string, cwd: string, args: string[], env: Record<string, string> = {}) {
  const log = createWriteStream(path.join(DIR, `${name}.log`));
  const [command = "", ...rest] = args;
  const child = spawn(command, rest, {
    cwd: path.join(ROOT, cwd),
    env: { ...process.env, WRANGLER_SEND_METRICS: "false", CI: "1", ...env },
    detached: process.platform !== "win32",
    shell: process.platform === "win32",
  });
  child.stdout?.pipe(log);
  child.stderr?.pipe(log);
  child.once("exit", (code) => {
    if (code && !stopping) {
      say(`${name} stopped (exit code ${code}). See .demo/${name}.log`);
      stop(1);
    }
  });
  children.push(child);
  return child;
}

let stopping = false;
function stop(code = 0): void {
  if (stopping) return;
  stopping = true;
  for (const child of children) {
    try {
      // Wrangler and Vite start programs of their own: stop the whole group.
      if (child.pid && process.platform !== "win32") process.kill(-child.pid, "SIGTERM");
      else child.kill();
    } catch {
      // Already gone.
    }
  }
  setTimeout(() => process.exit(code), 500);
}

function once(cwd: string, args: string[]): Promise<void> {
  const child = start(`setup-${children.length}`, cwd, args);
  return new Promise((done, fail) =>
    child.once("exit", (code) => (code ? fail(new Error(args.join(" "))) : done())),
  );
}

async function ready(name: string, url: string): Promise<void> {
  for (let i = 0; i < 240; i++) {
    const res = await fetch(url).catch(() => null);
    if (res?.ok) return;
    await new Promise((r) => setTimeout(r, 500));
  }
  throw new Error(`${name} didn't start. See .demo/${name}.log`);
}

/** Checked first: starting over would empty .demo/ under a demo that's still running. */
async function busyPorts(): Promise<number[]> {
  const taken = (port: number) =>
    new Promise<boolean>((done) => {
      const socket = connect({ port, host: "127.0.0.1" });
      socket.once("connect", () => (socket.destroy(), done(true)));
      socket.once("error", () => done(false));
    });
  const ports = Object.values(PORTS);
  const answers = await Promise.all(ports.map(taken));
  return ports.filter((_, i) => answers[i]);
}

const wrangler = (...args: string[]) => ["pnpm", "exec", "wrangler", ...args];
const vars = (o: Record<string, string>) =>
  Object.entries(o).flatMap(([k, v]) => ["--var", `${k}:${v}`]);

/** The person using the demo: signs up over HTTP, like a browser would. */
class Person {
  cookies = new Map<string, string>();
  raw = new Map<string, string>();
  csrf = "";

  async call<T>(
    url: string,
    body?: unknown,
    method = body === undefined ? "GET" : "POST",
  ): Promise<T> {
    const res = await fetch(url.startsWith("http") ? url : `${API}/api${url}`, {
      method,
      redirect: "manual",
      headers: {
        origin: APP,
        "content-type": "application/json",
        "x-captcha-response": "pass",
        "x-csrf-token": this.csrf,
        cookie: [...this.cookies].map(([k, v]) => `${k}=${v}`).join("; "),
      },
      body: body === undefined ? undefined : JSON.stringify(body),
    });
    for (const line of res.headers.getSetCookie()) {
      const [, name = "", value = ""] = /^([^=]+)=([^;]*)/.exec(line) ?? [];
      this.cookies.set(name, value);
      this.raw.set(name, line);
    }
    if (res.status >= 400) throw new Error(`${url} answered ${res.status}: ${await res.text()}`);
    return (await res.json().catch(() => null)) as T;
  }

  /** Magic link from the pretend inbox, then a second factor: the demo holds the authenticator. */
  async signUp(): Promise<void> {
    await this.call("/auth/sign-in/magic-link", { email: EMAIL, callbackURL: "/" });
    const mail = await this.call<{ text: string }>(`${WORLD}/mail/last?to=${EMAIL}`);
    const link = new URL(/https?:\/\/\S+/.exec(mail.text)?.[0] ?? "");
    await this.call(`${API}${link.pathname}${link.search}`);
    const { totpURI } = await this.call<{ totpURI: string }>("/auth/two-factor/enable", {});
    const secret = new URL(totpURI).searchParams.get("secret") ?? "";
    await this.call("/auth/two-factor/verify-totp", { code: totp(secret) });
    this.csrf = (await this.call<{ csrfToken: string }>("/session")).csrfToken;
    await this.call("/session/passkey-prompt", {});
  }
}

/** The six digits an authenticator app would show (RFC 6238). */
function totp(base32: string, now = Date.now()): string {
  const bits = [...base32.replace(/=+$/, "")]
    .map((c) => "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567".indexOf(c).toString(2).padStart(5, "0"))
    .join("");
  const key = Buffer.from((bits.match(/.{8}/g) ?? []).map((b) => parseInt(b, 2)));
  const counter = Buffer.alloc(8);
  counter.writeBigUInt64BE(BigInt(Math.floor(now / 30_000)));
  const mac = createHmac("sha1", key).update(counter).digest();
  const at = (mac.at(-1) ?? 0) & 15;
  return String((mac.readUInt32BE(at) & 0x7fffffff) % 1_000_000).padStart(6, "0");
}

async function sendEvents(site: DemoSite, events: object[], source: string): Promise<void> {
  const key = createHash("sha256").update(site.secretKey).digest("hex");
  for (let i = 0; i < events.length; i += 100) {
    const body = JSON.stringify({ events: events.slice(i, i + 100) });
    const ts = String(Date.now());
    const res = await fetch(`${INGEST}/v1/events`, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        "x-site-key": site.publicKey,
        "x-timestamp": ts,
        "x-signature": createHmac("sha256", key).update(`${ts}.${body}`).digest("hex"),
        "x-source": source,
      },
      body,
    });
    if (!res.ok) throw new Error(`Ingest answered ${res.status}: ${await res.text()}`);
  }
}

async function addSite(who: Person, orgId: string, domain: string): Promise<DemoSite> {
  const { site, secretKey } = await who.call<{
    site: { id: string; publicKey: string; verification: { dnsTxt: string } };
    secretKey: string;
  }>(`/orgs/${orgId}/sites`, { domain });
  await fetch(`${WORLD}/zones`, {
    method: "POST",
    body: JSON.stringify({ name: domain, records: { TXT: [site.verification.dnsTxt] } }),
  });
  await who.call(`/orgs/${orgId}/sites/${site.id}/verify`, {});
  return { orgId, id: site.id, domain, publicKey: site.publicKey, secretKey };
}

/** http://localhost:8020 hands your browser the demo's session and moves on to the dashboard. */
function openDoor(who: Person, to: string): void {
  createServer((_req, res) => {
    res.writeHead(302, { "set-cookie": [...who.raw.values()], location: to });
    res.end();
  }).listen(PORTS.door, "127.0.0.1");
}

async function main(): Promise<void> {
  const empty = process.argv.includes("--empty");
  const busy = await busyPorts();
  if (busy.length)
    throw new Error(
      `Something is already using port ${busy.join(", ")} on this computer. If that's another demo, stop it with Ctrl+C first.`,
    );
  rmSync(DIR, { recursive: true, force: true });
  mkdirSync(STATE, { recursive: true });
  process.on("SIGINT", () => stop());
  process.on("SIGTERM", () => stop());

  say("Starting SiteWarden on this computer. The first time takes about a minute.");
  start("world", "e2e", ["node", "--experimental-strip-types", "mock-world.ts"], {
    MOCK_PORT: String(PORTS.world),
  });
  await once("apps/api", [
    ...wrangler("d1", "migrations", "apply", "sitewarden-db", "--local"),
    "--persist-to",
    STATE,
  ]);
  const common = {
    ENVIRONMENT: "test",
    APP_ORIGIN: APP,
    ENCRYPTION_KEY: SECRETS.ENCRYPTION_KEY,
    DOH_URL: `${WORLD}/dns-query`,
  };
  const dev = (port: number) => [
    ...wrangler("dev", "--port", String(port), "--ip", "127.0.0.1", "--persist-to", STATE),
    "--show-interactive-dev-session=false",
  ];
  start("api", "apps/api", [
    ...dev(PORTS.api),
    ...vars({
      ...common,
      BETTER_AUTH_SECRET: SECRETS.BETTER_AUTH_SECRET,
      TURNSTILE_SECRET_KEY: "demo",
      TURNSTILE_VERIFY_URL: `${WORLD}/siteverify`,
      EMAIL_TRANSPORT: "sink",
      MAIL_SINK_URL: `${WORLD}/mail`,
      SITE_ORIGIN: "http://127.0.0.1:4321",
    }),
  ]);
  await ready("api", `${API}/api/health`);
  start("ingest", "apps/ingest", [
    ...dev(PORTS.ingest),
    ...vars({
      ...common,
      DEV_TRAFFIC_MIRROR: "1",
      EMAIL_TRANSPORT: "sink",
      MAIL_SINK_URL: `${WORLD}/mail`,
    }),
  ]);
  const vite = ["pnpm", "exec", "vite", "--mode", "e2e", "--port", String(PORTS.dashboard)];
  start("dashboard", "apps/dashboard", vite, {
    VITE_TURNSTILE_MODE: "off",
    VITE_INGEST_URL: `${INGEST}/v1/collect`,
    API_ORIGIN: API,
  });
  await ready("ingest", `${INGEST}/health`);
  await ready("dashboard", APP);

  const who = new Person();
  await who.signUp();
  const { org } = await who.call<{ org: { id: string } }>("/orgs", { name: "Demo workspace" });
  let to = `${APP}/o/${org.id}`;
  if (!empty) {
    say("Making a website's week, and an attack on it.");
    const site = await addSite(who, org.id, "bakery.example.com");
    writeFileSync(path.join(DIR, "history.sql"), history(site));
    await once("apps/api", [
      ...wrangler("d1", "execute", "sitewarden-db", "--local", "--persist-to", STATE),
      "--file",
      path.join(DIR, "history.sql"),
    ]);
    for (const { source, events } of attacks(site)) await sendEvents(site, events, source);
    to = `${APP}/o/${org.id}/sites/${site.id}`;
  }
  openDoor(who, to);

  say();
  say(`  Open  http://localhost:${PORTS.door}   (you're signed in already)`);
  say(`  Mail  ${WORLD}/inbox   (what it would have emailed)`);
  say();
  say("Stop it with Ctrl+C. Everything it wrote is in .demo/");
}

main().catch((err: unknown) => {
  say(err instanceof Error ? err.message : String(err));
  stop(1);
});
