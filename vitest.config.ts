import { defineConfig } from "vitest/config";

// Only this repo's tests: shared/ has its own.
export default defineConfig({ test: { include: ["test/**/*.test.ts"] } });
