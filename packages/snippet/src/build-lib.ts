import path from "node:path";
import { build } from "esbuild";

/** SPEC §3.9: under 5 KB gzipped. */
export const SNIPPET_MAX_GZIP = 5 * 1024;

export async function buildSnippet(ingestUrl: string): Promise<string> {
  const out = await build({
    entryPoints: [path.join(import.meta.dirname, "main.ts")],
    bundle: true,
    minify: true,
    format: "iife",
    target: "es2017",
    write: false,
    legalComments: "none",
    define: { __INGEST_URL__: JSON.stringify(ingestUrl) },
  });
  return out.outputFiles[0]?.text ?? "";
}
