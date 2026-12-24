/// <reference types="vite/client" />

interface ImportMetaEnv {
  readonly VITE_TURNSTILE_SITE_KEY?: string;
  readonly VITE_TURNSTILE_MODE?: "on" | "off";
}

interface ImportMeta {
  readonly env: ImportMetaEnv;
}

/** Set at build time by the snippet plugin in vite.config.ts. */
declare const __SNIPPET_PATH__: string;
declare const __SNIPPET_SRI__: string;
declare const __INGEST_URL__: string;
/** What can be downloaded from /connectors/, set by the connectors plugin in vite.config.ts. */
// eslint-disable-next-line @typescript-eslint/consistent-type-imports -- an import would turn this file into a module
declare const __CONNECTORS__: import("../../../connectors/src/manifest.ts").Manifest;
