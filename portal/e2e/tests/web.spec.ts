// A web application from the catalogue (ADR-0030): the button of a web
// access opens the console of the lab (tests/portal/console.py) in a new
// tab, under the disposable origin of the session. The console asks for
// HTTP Basic: it answers only because the agent presents the account and
// its secret (PR 7b2), which the browser never sees nor is asked for. The
// access has no function: the session is read-only (WPX-E003) and bounded
// to its paths (WPX-E012). tests/portal/e2e.sh then checks that the journal
// of the session was sealed, encrypted.
import { expect, test } from "@playwright/test";
import { axe, clean, login, userFor, watch } from "./common";

const resource = process.env.OSTENA_E2E_WEB_RESOURCE ?? "";
const appHost = /^[a-z2-7]{26}\.apps-e2e\.test$/;

test.beforeEach(async ({ context, page }) => {
  await watch(context, page);
  // The disposable origins of the web applications: allowed, after the
  // watch (the last route registered is tried first).
  await context.route(
    (url) => appHost.test(url.hostname),
    (route) => route.continue(),
  );
});

test("catalogue : une application web s'ouvre authentifiée, en lecture seule", async ({ context, page }, info) => {
  test.skip(resource === "", "pas d'application web");
  // Firefox has no host-resolver rules: the disposable origin of the
  // session, drawn by the core, would need a DNS name for each test.
  test.skip(info.project.name !== "chromium", "origines jetables résolues par Chromium seul");
  const user = userFor(info, 18);
  await page.goto("/");
  await login(page, user);
  await expect(page.getByRole("heading", { name: "Catalogue" })).toBeVisible();
  const row = page.getByRole("row", { name: new RegExp(resource) });
  await expect(row).toContainText("admin");
  await axe(page);

  const opened = context.waitForEvent("page");
  const granted = page.waitForResponse((r) => r.url().endsWith("/api/v1/access"));
  await page.getByRole("button", { name: `Ouvrir l'application web ${resource} avec le compte admin, dans un nouvel onglet` }).click();
  const response = await granted;
  expect(response.status()).toBe(200);
  const grant = (await response.json()) as { protocol: string; launch?: string };
  expect(grant.protocol).toBe("web");
  expect(appHost.test(new URL(grant.launch ?? "").hostname)).toBe(true);
  await expect(page.getByText("Application ouverte dans un nouvel onglet.")).toBeVisible();

  // The launch, then the console: no prompt, the browser never sends nor
  // receives the credentials.
  const app = await opened;
  const authorizations: string[] = [];
  app.on("request", (r) => {
    const h = r.headers()["authorization"];
    if (h !== undefined) {
      authorizations.push(h);
    }
  });
  await expect(app.getByRole("heading", { name: "Console du laboratoire E2E" })).toBeVisible({ timeout: 15_000 });
  await expect(app.locator("#auth")).toHaveText("Compte reconnu : admin");
  expect(appHost.test(new URL(app.url()).hostname)).toBe(true);
  // Not the bastion's: no opener, no referrer from the portal.
  expect(await app.evaluate(() => window.opener === null && document.referrer === "")).toBe(true);

  // Read-only: the form is refused by the bastion, never relayed.
  const saved = app.waitForResponse((r) => r.url().endsWith("/ui/save"));
  await app.getByRole("button", { name: "Enregistrer" }).click();
  const refusal = await saved;
  expect(refusal.status()).toBe(403);
  expect((await refusal.text()).trim()).toBe("WPX-E003");
  // Outside the paths of the application.
  const admin = await app.goto(new URL("/admin", app.url()).toString());
  expect(admin?.status()).toBe(403);
  expect((await admin?.text())?.trim()).toBe("WPX-E012");
  expect(authorizations).toEqual([]);
  await app.close();

  // The end of the portal session ends the application session, whose
  // journal is then sealed (checked by tests/portal/e2e.sh).
  await clean(page);
  await page.getByRole("button", { name: "Se déconnecter" }).click();
  await expect(page.getByLabel("Identifiant")).toBeVisible();
});
