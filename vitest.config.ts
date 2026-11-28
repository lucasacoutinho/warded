import { defineConfig } from "vitest/config";

export default defineConfig({
  test: {
    fileParallelism: true,
    pool: "threads",
    sequence: {
      concurrent: true,
    },
    testTimeout: 15_000,
  },
});
