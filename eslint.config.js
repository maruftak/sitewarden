// @ts-check
import js from "@eslint/js";
import tseslint from "typescript-eslint";

/**
 * Security rules from SPEC.md Sections 7 and 12.
 * Exported so scripts/eslint-rules.test.ts can prove they fire.
 */
export const RAW_DB_IMPORTS = ["drizzle-orm/d1", "drizzle-orm/sqlite-core"];

const unsafeHtmlSyntax = [
  {
    selector: "JSXAttribute[name.name='dangerouslySetInnerHTML']",
    message: "Attacker data must render as text. dangerouslySetInnerHTML is banned (SPEC §12).",
  },
  {
    selector: "MemberExpression[property.name=/^(innerHTML|outerHTML)$/]",
    message: "innerHTML/outerHTML are banned (SPEC §12). Use textContent.",
  },
  {
    selector: "CallExpression[callee.property.name='insertAdjacentHTML']",
    message: "insertAdjacentHTML is banned (SPEC §12).",
  },
  {
    selector: "CallExpression[callee.object.name='document'][callee.property.name=/^write(ln)?$/]",
    message: "document.write is banned (SPEC §12).",
  },
];

const rawDbSyntax = [
  {
    selector: "MemberExpression[property.name='DB']",
    message: "Only packages/db may touch the raw D1 binding. Pass env to createDb() (SPEC §7).",
  },
];

export default tseslint.config(
  { ignores: ["**/dist/**", "**/.wrangler/**", "**/node_modules/**", "**/coverage/**"] },
  js.configs.recommended,
  ...tseslint.configs.strict,
  {
    languageOptions: { ecmaVersion: 2023, sourceType: "module" },
    rules: {
      "no-restricted-syntax": ["error", ...unsafeHtmlSyntax, ...rawDbSyntax],
      "no-restricted-imports": [
        "error",
        {
          paths: RAW_DB_IMPORTS.map((name) => ({
            name,
            message: "Only packages/db may import the raw database layer (SPEC §7).",
          })),
        },
      ],
      "@typescript-eslint/consistent-type-imports": "error",
      "no-console": ["error", { allow: ["warn", "error"] }],
    },
  },
  {
    files: ["packages/db/**"],
    rules: {
      "no-restricted-syntax": ["error", ...unsafeHtmlSyntax],
      "no-restricted-imports": "off",
    },
  },
  {
    // Tests may read D1 directly to set up fixtures and assert stored state.
    // Production code (src/**) stays behind the scoped layer.
    files: ["**/test/**"],
    rules: { "no-restricted-syntax": ["error", ...unsafeHtmlSyntax] },
  },
  {
    files: ["scripts/**"],
    rules: { "no-console": "off" },
  },
);
