/** Builds dist/s.js. INGEST_URL sets the default endpoint (data-endpoint overrides). */
import { mkdirSync, writeFileSync } from "node:fs";
import { gzipSync } from "node:zlib";
import { buildSnippet, SNIPPET_MAX_GZIP } from "./src/build-lib.ts";

const code = await buildSnippet(process.env.INGEST_URL ?? "");
mkdirSync("dist", { recursive: true });
writeFileSync("dist/s.js", code);
const gz = gzipSync(code).length;
process.stdout.write(`dist/s.js ${code.length} B, ${gz} B gzipped (budget ${SNIPPET_MAX_GZIP})\n`);
if (gz > SNIPPET_MAX_GZIP) process.exit(1);
