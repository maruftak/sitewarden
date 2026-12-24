/**
 * Everything people download to connect a website, built from this repository:
 * the Cloudflare Worker, the WordPress plugin, the Node.js package and the
 * server agent. The dashboard serves them at /connectors/, next to a list of
 * their checksums.
 */
import { createHash } from "node:crypto";
import { readdirSync, readFileSync, statSync } from "node:fs";
import path from "node:path";
import { build, type BuildOptions } from "esbuild";
import { tarGz, zip, type ArchiveFile } from "./archive.ts";
import type { Download, Manifest } from "./manifest.ts";

const ROOT = path.join(import.meta.dirname, "..");
const PACKAGES = path.join(ROOT, "..", "packages");

export interface Connectors {
  manifest: Manifest;
  /** By file name, manifest.json included. */
  files: Map<string, Buffer>;
}

const text = (s: string) => Buffer.from(s, "utf8");
const read = (...parts: string[]) => readFileSync(path.join(ROOT, ...parts));

/** Every file under a folder, tests and hidden files left out. */
function folder(dir: string, as: string): ArchiveFile[] {
  return readdirSync(dir)
    .filter((name) => !name.startsWith("."))
    .flatMap((name) => {
      const full = path.join(dir, name);
      return statSync(full).isDirectory()
        ? folder(full, `${as}/${name}`)
        : [{ path: `${as}/${name}`, data: readFileSync(full) }];
    });
}

async function bundle(options: BuildOptions): Promise<string> {
  const out = await build({
    bundle: true,
    // Left readable on purpose: this runs in front of or inside someone's website.
    minify: false,
    treeShaking: true,
    charset: "utf8",
    legalComments: "none",
    logLevel: "silent",
    // Paths in comments would otherwise differ between machines.
    absWorkingDir: path.join(ROOT, ".."),
    write: false,
    ...options,
  });
  return out.outputFiles?.[0]?.text ?? "";
}

/** The edge connector as one file: paste it into Cloudflare's editor or deploy it with Wrangler. */
export async function cloudflareWorker(version: string): Promise<string> {
  const code = await bundle({
    entryPoints: [path.join(PACKAGES, "edge-connector", "src", "index.ts")],
    format: "esm",
    target: "es2022",
    conditions: ["workerd", "worker"],
    external: ["cloudflare:workers"],
  });
  return `/**
 * SiteWarden connector for Cloudflare, version ${version}. MIT licence.
 *
 * Runs on your own Cloudflare account, in front of your website. Every request
 * goes to your site untouched; what happened is reported afterwards. If
 * anything in here fails, or SiteWarden is down, your visitors don't notice.
 *
 * Settings: one secret, SITEWARDEN_CODE, from your site's Connect page.
 * Source: https://github.com/maruftak/sitewarden
 */
${code}`;
}

/** The package.json version of a package, or of this one. */
const versionOf = (...parts: string[]) =>
  (JSON.parse(readFileSync(path.join(...parts, "package.json"), "utf8")) as { version: string })
    .version;

export async function nodePackage(): Promise<{ version: string; tgz: Buffer }> {
  const entryPoints = [path.join(PACKAGES, "sdk-node", "src", "index.ts")];
  const common = { entryPoints, platform: "neutral", target: "es2022" } as const;
  const [esm, cjs] = await Promise.all([
    bundle({ ...common, format: "esm" }),
    bundle({ ...common, format: "cjs" }),
  ]);
  const about =
    "/** SiteWarden for Node.js. MIT licence. https://github.com/maruftak/sitewarden */\n";
  const files: ArchiveFile[] = [
    { path: "package/package.json", data: read("node", "package.json") },
    { path: "package/README.md", data: read("node", "README.md") },
    { path: "package/LICENSE", data: read("LICENSE") },
    { path: "package/index.js", data: text(about + esm) },
    { path: "package/index.cjs", data: text(about + cjs) },
    { path: "package/index.d.ts", data: read("node", "index.d.ts") },
    { path: "package/index.d.cts", data: read("node", "index.d.ts") },
  ];
  return { version: versionOf(ROOT, "node"), tgz: tarGz(files) };
}

export function wordpressPlugin(): { version: string; zip: Buffer } {
  const dir = path.join(ROOT, "wordpress", "sitewarden");
  const main = readFileSync(path.join(dir, "sitewarden.php"), "utf8");
  const version = /^ \* Version:\s+(\S+)$/m.exec(main)?.[1];
  if (!version) throw new Error("The WordPress plugin has no version");
  return { version, zip: zip(folder(dir, "sitewarden")) };
}

export function serverAgent(): { version: string; source: Buffer } {
  const source = read("server", "sitewarden-agent.py");
  const version = /^VERSION = "(\S+)"$/m.exec(source.toString("utf8"))?.[1];
  if (!version) throw new Error("The server agent has no version");
  return { version, source };
}

/** The committed copy the "Deploy to Cloudflare" button uses must match the source. */
export const CLOUDFLARE_COPY = path.join(ROOT, "cloudflare", "worker.js");

export async function buildConnectors(): Promise<Connectors> {
  const files = new Map<string, Buffer>();
  const add = (file: string, version: string, data: Buffer): Download => {
    files.set(file, data);
    const sha256 = createHash("sha256").update(data).digest("hex");
    return { file, version, bytes: data.length, sha256 };
  };
  const cloudflareVersion = versionOf(ROOT, "cloudflare");
  const wordpress = wordpressPlugin();
  const node = await nodePackage();
  const agent = serverAgent();
  const manifest: Manifest = {
    wordpress: add("sitewarden-wordpress.zip", wordpress.version, wordpress.zip),
    worker: add(
      "sitewarden-cloudflare.js",
      cloudflareVersion,
      text(await cloudflareWorker(cloudflareVersion)),
    ),
    node: add("sitewarden-node.tgz", node.version, node.tgz),
    agent: add("sitewarden-agent.py", agent.version, agent.source),
  };
  files.set("manifest.json", text(`${JSON.stringify(manifest, null, 2)}\n`));
  return { manifest, files };
}

export const contentType = (file: string): string =>
  ({
    js: "text/javascript; charset=utf-8",
    json: "application/json",
    py: "text/x-python; charset=utf-8",
    zip: "application/zip",
    tgz: "application/gzip",
  })[file.split(".").at(-1) ?? ""] ?? "application/octet-stream";
