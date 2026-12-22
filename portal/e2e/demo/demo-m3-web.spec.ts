// The M3 demonstration (lab/demo-m3.sh), web applications (ADR-0030): the
// web console of a network equipment, opened from the portal through the
// proxy, under a disposable origin. OPNsense asks for its login in a form
// with an anti-forgery token, which the proxy does not fill: the user types
// it there (known limit, docs/demo-m3.md); the light console of the tests
// gets nothing either, no account secret being deposited.
import { expect, test } from "@playwright/test";
import { Measures, login, shot, tile, userOf } from "./common";

const [resource = ""] = (process.env.OSTENA_DEMO_WEB ?? "").split(" ");
const opnsense = process.env.OSTENA_DEMO_FIREWALL === "opnsense";
const m = new Measures("portal-web");

test("console web de l'équipement réseau", async ({ context, page }) => {
  await login(page, userOf("OSTENA_DEMO_USER"));
  await expect(tile(page, resource)).toContainText("Application web");
  const opened = context.waitForEvent("page");
  const t0 = Date.now();
  await tile(page, resource).click();
  const app = await opened;
  await app.waitForURL(/^https:\/\/[a-z2-7]{26}\.ostena-apps\.test/, { timeout: 60_000 });
  m.set("disposable_origin", true);
  if (!opnsense) {
    await expect(app.locator("body")).toContainText(/authentification requise|Console du laboratoire/);
    m.set("page_ms", Date.now() - t0);
    await shot(app, "40-web");
    return;
  }
  const name = app.locator("#usernamefld");
  await expect(name).toBeVisible({ timeout: 60_000 });
  m.set("page_ms", Date.now() - t0);
  await shot(app, "40-web");
  // The factory account of a firewall just started, on a network closed.
  await name.fill("root");
  await app.locator("#passwordfld").fill("opnsense");
  await app.locator("button[name=login]").click();
  await expect(app.locator("#usernamefld")).toHaveCount(0, { timeout: 60_000 });
  await expect(app.locator("body")).toContainText(/OPNsense/i);
  m.set("logged_in", true);
  await shot(app, "41-web-connecte");
  // A page of the application, by its own address.
  await app.goto(new URL("/ui/diagnostics/interface/arp", app.url()).toString());
  await expect(app.locator("body")).toContainText(/ARP/, { timeout: 60_000 });
  await app.waitForTimeout(3000);
  await shot(app, "42-web-page");
  expect(new URL(app.url()).hostname).toMatch(/\.ostena-apps\.test$/);
  await app.close();
  // The end of the portal session ends the application session: its
  // journal is then sealed.
  await page.getByRole("link", { name: /^Compte de / }).click();
  await page.getByRole("button", { name: "Se déconnecter" }).click();
  await expect(page.getByLabel("Identifiant")).toBeVisible();
});
