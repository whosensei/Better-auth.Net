import { defineConfig } from "@playwright/test";

export default defineConfig({
  testDir: "./tests",
  use: { baseURL: "http://localhost:3210", channel: "chrome" },
  projects: [
    { name: "desktop", use: { viewport: { width: 1366, height: 820 } } },
    { name: "mobile", use: { viewport: { width: 375, height: 760 } } },
  ],
});
