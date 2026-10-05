/**
 * Social preview images, rendered at build time for every page (SPEC §13).
 * The paper-and-ink card with the page title; no external requests.
 */
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { Resvg } from "@resvg/resvg-js";
import type { APIRoute, GetStaticPaths } from "astro";
import satori from "satori";
import { ALL_PAGES, type PageRef } from "../../data/pages";
import { PRODUCT } from "../../data/site";

const font = (weight: 400 | 600) =>
  readFileSync(
    join(
      process.cwd(),
      `node_modules/@fontsource/ibm-plex-sans/files/ibm-plex-sans-latin-${weight}-normal.woff`,
    ),
  );

export const getStaticPaths: GetStaticPaths = () =>
  ALL_PAGES.map((page) => ({ params: { slug: page.path.slice(1) }, props: { page } }));

export const GET: APIRoute = async ({ props }) => {
  const { page } = props as { page: PageRef };
  const svg = await satori(
    {
      type: "div",
      key: "card",
      props: {
        style: {
          width: "1200px",
          height: "630px",
          display: "flex",
          flexDirection: "column",
          justifyContent: "space-between",
          padding: "72px",
          background: "#f7f4ee",
          color: "#1d2a24",
          borderTop: "16px solid #2f7a52",
          fontFamily: "Plex",
        },
        children: [
          {
            type: "div",
            key: "s",
            props: {
              style: {
                fontSize: 30,
                letterSpacing: 4,
                textTransform: "uppercase",
                color: "#4f5c55",
              },
              children: page.section,
            },
          },
          {
            type: "div",
            key: "t",
            props: {
              style: { fontSize: 72, fontWeight: 600, lineHeight: 1.1 },
              children: page.title,
            },
          },
          {
            type: "div",
            key: "p",
            props: { style: { fontSize: 32, color: "#4f5c55" }, children: PRODUCT },
          },
        ],
      },
    },
    {
      width: 1200,
      height: 630,
      fonts: [
        { name: "Plex", data: font(400), weight: 400, style: "normal" },
        { name: "Plex", data: font(600), weight: 600, style: "normal" },
      ],
    },
  );
  const png = new Resvg(svg).render().asPng();
  return new Response(new Uint8Array(png), { headers: { "content-type": "image/png" } });
};
