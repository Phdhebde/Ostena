// The login page end to end (ADR-0020, § 6): login with password and TOTP,
// the WebAssembly client, logout, a refusal; on every page, zero request
// to another origin, zero CSP violation, no console error, and no axe
// violation of the WCAG 2.0 and 2.1 A and AA rules, in both themes.
import { expect, test } from "@playwright/test";
import { axe, clean, gate, home, login, userFor, watch } from "./common";

test.beforeEach(async ({ context, page }) => {
  await watch(context, page);
});

for (const scheme of ["light", "dark"] as const) {
  test.describe(`thème ${scheme === "light" ? "clair" : "sombre"}`, () => {
    test.use({ colorScheme: scheme });

    test("connexion, client WebAssembly et déconnexion", async ({ page }, info) => {
      const user = userFor(info, scheme === "light" ? 1 : 2);
      // The portal is cross-origin isolated (COOP same-origin, COEP
      // require-corp): Firefox opens it in a new browsing context, which
      // does not inherit the colour scheme emulated on the blank page. The
      // scheme is set again on the portal's context, then the reload
      // (same origin, same context) shows the first paint in that scheme.
      await page.goto("/");
      await page.emulateMedia({ colorScheme: scheme });
      const response = await page.reload();
      expect(response?.status()).toBe(200);
      expect(response?.headers()["content-security-policy"]).toContain("default-src 'none'");
      expect(await page.evaluate((s) => matchMedia(`(prefers-color-scheme: ${s})`).matches, scheme)).toBe(true);
      await expect(gate(page)).toBeVisible();
      const background = await page.evaluate(() => getComputedStyle(document.body).backgroundColor);
      expect(background).toBe(scheme === "light" ? "rgb(250, 247, 245)" : "rgb(21, 13, 16)");
      await axe(page);

      await login(page, user);
      await expect(home(page)).toBeVisible();
      // No right: an empty home page, said in words.
      await expect(page.getByText("Aucun accès ne vous est ouvert pour l'instant.")).toBeVisible();
      await axe(page);
      await page.getByRole("link", { name: "Historique" }).click();
      await expect(page.getByRole("heading", { name: "Vos derniers passages" })).toBeFocused();
      await expect(page.getByText("Aucune session.")).toBeVisible();
      await axe(page);

      await page.getByRole("link", { name: /^Compte de / }).click();
      await axe(page);
      await page.getByRole("button", { name: "Se déconnecter" }).click();
      await expect(gate(page)).toBeVisible();
      await clean(page);
    });
  });
}

test("refus sans dire pourquoi, annoncé et accessible", async ({ page }, info) => {
  const user = userFor(info, 3);
  await page.goto("/");
  await login(page, user, "pas le bon mot de passe");
  const alert = page.getByRole("alert");
  await expect(alert).toContainText("AUTH-E001");
  await expect(page.getByLabel("Mot de passe")).toHaveValue("");
  await axe(page);
  // The browser reports the refused login (401) in the console.
  await clean(page, [/401/]);
});

test("retour d'une connexion à Entra ID : la réponse va au portail, jamais dans l'adresse", async ({ context, page }) => {
  await page.goto("/");
  await expect(gate(page)).toBeVisible();
  await page.evaluate(() => {
    const channel = new BroadcastChannel("ostena.signin");
    channel.onmessage = ({ data }) => {
      document.documentElement.dataset["answer"] = String(data);
    };
  });
  const back = await context.newPage();
  await watch(context, back);
  await back.goto("/signin.html#error=access_denied&state=s1");
  await expect(back.getByRole("heading")).toHaveText("La connexion n'a pas abouti. Revenez au portail.");
  await expect(page.locator("html")).toHaveAttribute("data-answer", "error=access_denied&state=s1");
  expect(new URL(back.url()).hash).toBe("");
  await axe(back);
  await clean(back);
  // Accepted: the window may close itself, which some browsers refuse.
  await back.goto("/signin.html?again#code=c1&state=s2");
  await expect(page.locator("html")).toHaveAttribute("data-answer", "code=c1&state=s2");
});

test("thème imposé par l'utilisateur avant le premier affichage", async ({ page }) => {
  await page.emulateMedia({ colorScheme: "light" });
  await page.goto("/");
  await page.evaluate(() => window.localStorage.setItem("ostena.theme", "dark"));
  await page.reload();
  expect(await page.evaluate(() => document.documentElement.dataset.theme)).toBe("dark");
  const background = await page.evaluate(() => getComputedStyle(document.body).backgroundColor);
  expect(background).toBe("rgb(21, 13, 16)");
  await axe(page);
  await clean(page);
});

test("mention d'information sur la page de connexion, dans les deux langues", async ({ page }) => {
  await page.goto("/");
  // [core.notice] of tests/portal/e2e.sh: French inline, English in a file.
  const notice = page.getByRole("region", { name: "Information sur l'enregistrement des sessions" });
  await expect(notice).toBeVisible();
  await expect(notice).toContainText("Mention d'information du laboratoire E2E.");
  await expect(notice).toContainText("Vos sessions sont enregistrées.");
  await axe(page);
  await page.getByLabel("Langue").selectOption("en");
  const english = page.getByRole("region", { name: "Information on the recording of the sessions" });
  await expect(english).toContainText("Information notice of the E2E lab.");
  await expect(english).toContainText("Your sessions are recorded.");
  await clean(page);
});

test("guides embarqués : recherche, page, titre et retour", async ({ page }, info) => {
  const user = userFor(info, 44);
  await page.goto("/");
  await login(page, user);
  await expect(home(page)).toBeVisible();
  await page.getByRole("link", { name: "Aide" }).click();
  await expect(page.getByRole("heading", { name: "Aide", level: 1 })).toBeFocused();
  await axe(page);
  await page.getByRole("searchbox").fill("durcissement windows");
  await page.getByRole("link", { name: /^Durcissement Windows/ }).click();
  await expect(page.getByRole("heading", { name: /^Durcissement Windows/, level: 1 })).toBeFocused();
  await axe(page);
  // A link to a heading of another guide stays inside the portal.
  await page.getByRole("link", { name: "installation de l'agent" }).first().click();
  await expect(page).toHaveURL(/#help\/exploitation-agent-installation\/windows$/);
  await expect(page.getByRole("heading", { name: "Windows", exact: true })).toBeInViewport();
  await page.reload();
  await expect(page.getByRole("heading", { name: "Windows", exact: true })).toBeInViewport();
  await clean(page);
});
