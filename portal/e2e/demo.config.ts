// The demonstrations in the lab (lab/demo-m2.sh, lab/demo-m3.sh): journeys
// through the portal, filmed. Never part of the offline build. The desktops come from
// real Windows targets through the Windows agent of the isolated zone: one
// worker, long timeouts, a video and screenshots of every step.
import { defineConfig, devices } from "@playwright/test";

const origin = process.env.OSTENA_DEMO_ORIGIN ?? "https://localhost";
const output = process.env.OSTENA_DEMO_OUTPUT ?? "demo-results";
// Two journeys at once (M3, the approval in the background) never share a
// folder; the names of the bastion and of its web applications have no DNS.
const results = process.env.OSTENA_DEMO_RESULTS ?? "";
const hosts = process.env.OSTENA_DEMO_HOSTS ?? "";

export default defineConfig({
  testDir: "demo",
  outputDir: `${output}/playwright${results === "" ? "" : `-${results}`}`,
  forbidOnly: true,
  retries: 0,
  workers: 1,
  reporter: [["list"]],
  timeout: 15 * 60_000,
  expect: { timeout: 30_000 },
  use: {
    baseURL: origin,
    // The core presents a certificate of the Ostena root of the run.
    ignoreHTTPSErrors: true,
    locale: "fr-FR",
    launchOptions: { args: hosts === "" ? [] : [`--host-resolver-rules=${hosts}`] },
    serviceWorkers: "block",
    viewport: { width: 1280, height: 900 },
    video: { mode: "on", size: { width: 1280, height: 900 } },
    trace: "retain-on-failure",
  },
  projects: [
    {
      name: "demo",
      // Google Chrome when present (H.264 decoded by WebCodecs, the main
      // path of ADR-0019); Chromium otherwise, which falls back to tiles.
      use: { ...devices["Desktop Chrome"], viewport: { width: 1280, height: 900 }, channel: process.env.OSTENA_DEMO_CHANNEL || undefined },
    },
  ],
});
