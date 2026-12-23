// Latency the bastion adds to the sessions of the portal, one at a time, and
// time to open them (NF-01, NF-02; docs/bancs.md): the SSH terminal, against
// OpenSSH, and the VNC desktop, against the scripted target of the benches
// (crates/ostena-rfb/examples/bench_target.rs). The method is in probe.ts;
// `cargo xtask bench portal` judges the samples.
import { expect, test, type Page } from "@playwright/test";
import { home, login, quit, userFor } from "../tests/common";
import { instrument, measure, open, rawTerminal, write, type Kind } from "./probe";

const terminal = process.env.OSTENA_E2E_SSH_RESOURCE ?? "";
const desktop = process.env.OSTENA_E2E_BENCH_VNC ?? "";
const SETUPS = Number(process.env.OSTENA_E2E_BENCH_SETUPS ?? 40);

test.beforeEach(async ({ context }) => instrument(context));

/** 40 openings, within what the core allows one login: ten at once, then
 *  one every six seconds (ACCESS_REQUESTS). */
async function openings(page: Page, resource: string, kind: Kind): Promise<number[]> {
  const samples: number[] = [];
  for (let i = 0; i < SETUPS; i += 1) {
    if (i >= 9) {
      await page.waitForTimeout(6_100);
    }
    samples.push(await open(page, resource, kind));
    await quit(page, resource);
  }
  return samples;
}

test("terminal SSH du portail : ouverture et latence ajoutée", async ({ page }, info) => {
  await page.goto("/");
  await login(page, userFor(info, 4));
  await expect(home(page)).toBeVisible();
  write("portal", "setup", 0, [], await openings(page, terminal, "terminal"));
  await open(page, terminal, "terminal");
  await rawTerminal(page);
  await measure(page, "portal", "key");
});

test("bureau VNC du portail : ouverture et latence ajoutée, jusqu'au dessin", async ({ page }, info) => {
  await page.goto("/");
  await login(page, userFor(info, 17));
  await expect(home(page)).toBeVisible();
  write("portal-vnc", "setup", 0, [], await openings(page, desktop, "desktop"));
  await open(page, desktop, "desktop");
  await measure(page, "portal-vnc", "key");
});
