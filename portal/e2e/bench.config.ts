// The latency bench of the portal (docs/bancs.md), run by `cargo xtask
// bench portal` through tests/portal/e2e.sh. Chromium alone, one worker:
// nothing else runs in the browser while it measures.
import { defineConfig, devices } from "@playwright/test";

const origin = process.env.OSTENA_E2E_ORIGIN ?? "https://localhost";

export default defineConfig({
  testDir: "bench",
  forbidOnly: true,
  retries: 0,
  workers: 1,
  reporter: [["list"]],
  timeout: 15 * 60_000,
  expect: { timeout: 15_000 },
  use: {
    baseURL: origin,
    ignoreHTTPSErrors: true,
    // The page opens a WebSocket to the echo of the direct path, which the
    // policy of the portal refuses; the policy has its own tests.
    bypassCSP: true,
    locale: "fr-FR",
    serviceWorkers: "block",
  },
  projects: [
    {
      name: "chromium",
      use: {
        ...devices["Desktop Chrome"],
        channel: process.env.OSTENA_E2E_CHANNEL || undefined,
        // Chromium holds the messages that follow a key until its next frame,
        // up to 16 ms, in some of the samples of either path: noise of the
        // browser, larger than what is measured, and that hides it.
        launchOptions: { args: ["--disable-features=DeferRendererTasksAfterInput"] },
      },
    },
  ],
});
