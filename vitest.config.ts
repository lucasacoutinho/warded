import { defineConfig } from "vitest/config";

export default defineConfig({
  test: {
    include: ["test/**/*.test.ts"],
    fileParallelism: true,
    pool: "threads",
    sequence: {
      concurrent: true,
    },
    testTimeout: 15_000,
  },
});
