// The Playwright tests of the extension (test/e2e). The fixture server (`test/e2e/server.ts`) runs
// on 127.0.0.1; Chromium maps the test hosts `*.example` to it. The test certificate is accepted
// only in the test contexts (`ignoreHTTPSErrors`), not with a browser-wide flag.
// Build first: the tests load `dist/`.
import { defineConfig } from "@playwright/test";

export default defineConfig({
  testDir: "test/e2e",
  globalSetup: "./test/e2e/server.ts",
  forbidOnly: true,
  reporter: "list",
  use: {
    browserName: "chromium",
    ignoreHTTPSErrors: true,
    launchOptions: { args: ["--host-resolver-rules=MAP *.example 127.0.0.1"] },
  },
});
