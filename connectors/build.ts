/**
 * Builds every download into connectors/dist, and refreshes the committed
 * Cloudflare Worker that the "Deploy to Cloudflare" button uses.
 *
 *   node build.ts           build
 *   node build.ts --check   fail if the committed Worker isn't up to date
 */
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import path from "node:path";
import { buildConnectors, CLOUDFLARE_COPY } from "./src/index.ts";

const { files, manifest } = await buildConnectors();
const worker = files.get(manifest.worker.file) as Buffer;
if (process.argv.includes("--check")) {
  if (!worker.equals(readFileSync(CLOUDFLARE_COPY))) {
    console.error(
      "connectors/cloudflare/worker.js is out of date. Run: pnpm --filter @soc/connectors build",
    );
    process.exit(1);
  }
} else {
  writeFileSync(CLOUDFLARE_COPY, worker);
}
const dist = path.join(import.meta.dirname, "dist");
mkdirSync(dist, { recursive: true });
for (const [name, data] of files) writeFileSync(path.join(dist, name), data);
for (const d of Object.values(manifest))
  process.stdout.write(`${d.file} ${d.version} ${d.bytes} B ${d.sha256.slice(0, 12)}\n`);
