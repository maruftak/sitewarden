/**
 * Proves the SPEC §7 and §12 lint bans fire: raw D1 access outside
 * packages/db, and HTML injection sinks anywhere.
 */
import path from "node:path";
import { ESLint } from "eslint";
import { expect, test } from "vitest";

const root = path.resolve(import.meta.dirname, "..");
const eslint = new ESLint({ cwd: root });

async function errors(code: string, file: string): Promise<string[]> {
  const [result] = await eslint.lintText(code, { filePath: path.join(root, file) });
  return (result?.messages ?? []).filter((m) => m.severity === 2).map((m) => m.ruleId ?? "");
}

test.each([
  ['import { drizzle } from "drizzle-orm/d1";', "no-restricted-imports"],
  ['import { sqliteTable } from "drizzle-orm/sqlite-core";', "no-restricted-imports"],
  ["export const f = (env: { DB: unknown }) => env.DB;", "no-restricted-syntax"],
])("apps cannot touch the raw database: %s", async (code, rule) => {
  expect(await errors(code, "apps/api/src/bad.ts")).toContain(rule);
});

test("packages/db may use the raw database", async () => {
  const code =
    'import { drizzle } from "drizzle-orm/d1";\nexport const f = (env: { DB: D1Database }) => drizzle(env.DB);';
  expect(await errors(code, "packages/db/src/ok.ts")).not.toContain("no-restricted-imports");
  expect(await errors(code, "packages/db/src/ok.ts")).not.toContain("no-restricted-syntax");
});

test.each([
  "export function f(el: HTMLElement, s: string) { el.innerHTML = s; }",
  "export function f(el: HTMLElement, s: string) { el.outerHTML = s; }",
  'export function f(el: HTMLElement, s: string) { el.insertAdjacentHTML("beforeend", s); }',
  "export function f(s: string) { document.write(s); }",
])("HTML sinks are banned everywhere, including packages/db: %s", async (code) => {
  expect(await errors(code, "apps/api/src/bad.ts")).toContain("no-restricted-syntax");
  expect(await errors(code, "packages/db/src/bad.ts")).toContain("no-restricted-syntax");
});

test("dangerouslySetInnerHTML is banned in components", async () => {
  const code =
    "export const C = (p: { s: string }) => <div dangerouslySetInnerHTML={{ __html: p.s }} />;";
  expect(await errors(code, "apps/dashboard/src/C.tsx")).toContain("no-restricted-syntax");
});
