import { defineConfig } from "vitest/config";

export default defineConfig({
  test: {
    coverage: {
      provider: "istanbul",
      include: ["src/**"],
      reporter: ["text-summary"],
      // SPEC §16: 95% in packages/detections.
      thresholds: { lines: 95, statements: 95, functions: 95, branches: 95 },
    },
  },
});
