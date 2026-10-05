import { describe, expect, test } from "vitest";
import { ALL_PAGES } from "../src/data/pages";
import {
  COMPARISONS,
  DOCS,
  FEATURES,
  GUIDES,
  INTEGRATIONS,
  LEARN,
  POSTS,
  TOOLS,
  USE_CASES,
} from "../src/data/site";

const metas = [
  ...FEATURES,
  ...USE_CASES,
  ...COMPARISONS,
  ...LEARN,
  ...GUIDES,
  ...INTEGRATIONS,
  ...TOOLS,
  ...DOCS,
  ...POSTS,
];

describe("SEO limits (SPEC §13)", () => {
  test.each(metas.map((m) => [m.slug, m.title, m.description] as const))(
    "%s: title under 60, description under 155",
    (_slug, title, description) => {
      expect(title.length).toBeLessThan(60);
      expect(description.length).toBeLessThanOrEqual(155);
      expect(description.length).toBeGreaterThan(50);
    },
  );

  test("every path is unique and lowercase", () => {
    const paths = ALL_PAGES.map((p) => p.path);
    expect(new Set(paths).size).toBe(paths.length);
    for (const p of paths) expect(p).toMatch(/^\/[a-z0-9/-]+$/);
  });

  test("titles are unique", () => {
    const titles = metas.map((m) => m.title);
    expect(new Set(titles).size).toBe(titles.length);
  });
});
