// Marketing site (SPEC §13): static HTML only, no client rendering except
// the free tools. URLs have no trailing slash; every page is a .html file.
import sitemap from "@astrojs/sitemap";
import { defineConfig } from "astro/config";

export default defineConfig({
  site: process.env.SITE_URL ?? "https://soc-platform.pages.dev",
  trailingSlash: "never",
  build: { format: "file", inlineStylesheets: "never" },
  // External files only: the CSP allows 'self' scripts and styles, no inline.
  vite: { build: { assetsInlineLimit: 0 } },
  integrations: [
    sitemap({
      filter: (page) => !page.includes("/404"),
    }),
  ],
});
