// The M3 demonstration (lab/demo-m3.sh), web applications (ADR-0030): the
// web console of a network equipment, opened from the portal through the
// proxy, under a disposable origin, already logged in: the agent plays the
// account and its secret (the form of OPNsense, with its anti-forgery
// token; HTTP Basic for the light console of the tests). The user types no
// password, and the browser never sees nor sends one.
import { expect, test } from "@playwright/test";
import { Measures, login, shot, tile, userOf } from "./common";

const [resource = ""] = (process.env.OSTENA_DEMO_WEB ?? "").split(" ");
const opnsense = process.env.OSTENA_DEMO_FIREWALL === "opnsense";
const m = new Measures("portal-web");

test("console web de l'équipement réseau", async ({ context, page }) => {
  await login(page, userOf("OSTENA_DEMO_USER"));
  await expect(tile(page, resource)).toContainText("Application web");
  // What the browser sends to the application, and the cookies it gets.
  const bodies: string[] = [];
  const cookies: string[] = [];
  const ofApp = (url: string) => /\.ostena-apps\.test$/.test(new URL(url).hostname);
  context.on("request", (r) => {
    if (ofApp(r.url())) {
      bodies.push(r.postData() ?? "");
    }
  });
  context.on("response", (r) => {
    if (ofApp(r.url()) && /PHPSESSID|cookie_test/.test(r.headers()["set-cookie"] ?? "")) {
      cookies.push(new URL(r.url()).pathname);
    }
  });
  const opened = context.waitForEvent("page");
  const t0 = Date.now();
  await tile(page, resource).click();
  const app = await opened;
  await app.waitForURL(/^https:\/\/[a-z2-7]{26}\.ostena-apps\.test/, { timeout: 60_000 });
  m.set("disposable_origin", true);
  if (!opnsense) {
    await expect(app.locator("body")).toContainText(/Compte reconnu : root/);
    m.set("page_ms", Date.now() - t0);
    await shot(app, "40-web");
    return;
  }
  // The dashboard, or the wizard of a firewall just started: the menu of a
  // logged-in user, never the login form.
  await expect(app.locator(".navbar-text", { hasText: /root@/ }).first()).toBeAttached({ timeout: 60_000 });
  m.set("page_ms", Date.now() - t0);
  await expect(app.locator("#passwordfld")).toHaveCount(0);
  await shot(app, "40-web");
  // A page of the application, by its own address.
  await app.goto(new URL("/ui/diagnostics/interface/arp", app.url()).toString());
  await expect(app.locator("body")).toContainText(/ARP/, { timeout: 60_000 });
  await expect(app.locator("#passwordfld")).toHaveCount(0);
  await app.waitForTimeout(3000);
  await shot(app, "42-web-page");
  expect(bodies.length).toBeGreaterThan(0);
  expect(bodies.filter((b) => b.includes("passwordfld"))).toEqual([]);
  expect(cookies).toEqual([]);
  m.set("logged_in_without_password", true);
  expect(new URL(app.url()).hostname).toMatch(/\.ostena-apps\.test$/);
  await app.close();
  // The end of the portal session ends the application session: its
  // journal is then sealed.
  await page.getByRole("link", { name: /^Compte de / }).click();
  await page.getByRole("button", { name: "Se déconnecter" }).click();
  await expect(page.getByLabel("Identifiant")).toBeVisible();
});
