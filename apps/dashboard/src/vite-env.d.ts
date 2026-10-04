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
