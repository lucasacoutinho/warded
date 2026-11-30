import { defineConfig } from "vitest/config";

export default defineConfig({
  test: {
    include: ["test/**/*.test.ts"],
    fileParallelism: true,
    pool: "threads",
    sequence: {
      concurrent: true,
    },
    // The Postgres suites compete for the CPU, so a timeout means a hang rather than a slow machine.
    testTimeout: 60_000,
  },
});
