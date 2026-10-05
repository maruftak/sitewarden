import { defineConfig } from "vitest/config";

export default defineConfig({
  test: {
    environment: "node",
    coverage: {
      provider: "istanbul",
      include: ["src/data/**"],
      reporter: ["text-summary"],
      thresholds: { lines: 80, statements: 80 },
    },
  },
});
