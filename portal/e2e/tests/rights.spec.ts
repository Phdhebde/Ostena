// The rights end to end (ADR-0052, section 5): an administrator takes the
// role, gives an access in one sentence, asks "may they?", makes it on
// request, takes it back; the person sees each change. Axe on every page,
// in both themes; zero request elsewhere, zero CSP violation.
import { expect, test, type Page } from "@playwright/test";
import { axe, clean, home, login, userFor, watch } from "./common";

const resource = process.env.OSTENA_E2E_WATCHED_RESOURCE ?? "";

test.beforeEach(async ({ context, page }) => {
  await watch(context, page);
});

/** The page is right in both themes. */
async function bothThemes(page: Page) {
  await page.emulateMedia({ colorScheme: "dark" });
  await axe(page);
  await page.emulateMedia({ colorScheme: "light" });
  await axe(page);
}

test("droits : donner, vérifier, passer sur demande, retirer", async ({ page, browser }, info) => {
  test.skip(resource === "", "cible SSH absente (OSTENA_E2E_SSH=0)");
  test.setTimeout(90_000);
  const person = `E2E ${info.project.name} 47`;
  const heading = (name: string | RegExp) => page.getByRole("heading", { name, level: 1 });

  // The person, who may go nowhere there yet.
  const context = await browser.newContext({ ignoreHTTPSErrors: true, locale: "fr-FR", serviceWorkers: "block" });
  const own = await context.newPage();
  await watch(context, own);
  await own.goto("/");
  await login(own, userFor(info, 47));
  await expect(home(own)).toBeVisible();
  const tile = own.getByRole("main").getByText(resource);
  await expect(tile).toHaveCount(0);

  // An administrator without the role takes it, on the page itself.
  await page.goto("/");
  await login(page, userFor(info, 46));
  await expect(home(page)).toBeVisible();
  await page.getByRole("navigation").getByRole("link", { name: "Administration" }).click();
  await expect(heading("Vue d'ensemble")).toBeFocused();
  await page.getByRole("navigation").getByRole("link", { name: "Utilisateurs" }).click();
  await expect(heading("Utilisateurs")).toBeFocused();
  await page.getByRole("link", { name: "Droits", exact: true }).click();
  await expect(heading("Droits")).toBeFocused();
  await bothThemes(page);
  await page.getByRole("button", { name: "Prendre ce rôle" }).click();
  await expect(heading("Qui peut aller où")).toBeVisible();
  await bothThemes(page);
  // Nothing is wider than a phone.
  const size = page.viewportSize();
  await page.setViewportSize({ width: 390, height: 844 });
  await expect.poll(() => page.evaluate(() => document.documentElement.scrollWidth)).toBe(390);
  await page.setViewportSize(size ?? { width: 1280, height: 720 });

  // One sentence, with hours of its own and no end: advised against, done.
  await page.getByRole("link", { name: "Donner un accès" }).click();
  await expect(heading("Donner un accès")).toBeFocused();
  await bothThemes(page);
  await page.getByLabel("Qui", { exact: true }).selectOption({ label: person });
  await page.getByLabel("Où", { exact: true }).selectOption({ label: resource });
  await expect(page.getByLabel("Comment", { exact: true })).toHaveValue("ssh");
  await page.getByLabel("Quand", { exact: true }).selectOption({ label: "à d'autres heures…" });
  for (const day of ["samedi", "dimanche"]) {
    await page.getByText(day, { exact: true }).click();
  }
  await page.getByLabel("De", { exact: true }).fill("00:00");
  await page.getByLabel("À", { exact: true }).fill("23:59");
  await page.getByLabel("Jusqu'à quand").selectOption({ label: "sans fin" });
  await expect(page.getByText("Un accès sans fin")).toBeVisible();
  await page.getByText("Plus de réglages").click();
  await bothThemes(page);
  await page.getByRole("button", { name: "Donner l'accès" }).click();
  await expect(page.getByText(`Accès donné à ${person}.`)).toBeVisible();
  await expect(heading("Qui peut aller où")).toBeFocused();
  await page.getByLabel("Chercher un droit").fill(person);
  const line = page.getByRole("listitem").filter({ hasText: person });
  await expect(line).toHaveCount(1);
  await expect(line).toContainText("Sans fin");
  await expect(line).toContainText("tous les jours, de 0 h à 23 h 59");
  await bothThemes(page);
  await own.reload();
  await expect(tile.first()).toBeVisible();

  // "May they?", and why.
  const check = async (verdict: string) => {
    await page.getByRole("link", { name: "Vérifier un accès" }).click();
    await expect(heading("Vérifier un accès")).toBeFocused();
    await page.getByLabel("Qui", { exact: true }).selectOption({ label: person });
    await page.getByLabel("Où", { exact: true }).selectOption({ label: resource });
    await page.getByRole("button", { name: "Vérifier" }).click();
    await expect(page.getByRole("heading", { name: verdict, exact: true, level: 2 })).toBeFocused();
    await bothThemes(page);
  };
  await check("Oui");
  await expect(page.getByText("Une passerelle connectée rejoint cette destination.")).toBeVisible();

  // The same right, on request from now on.
  await page.getByRole("link", { name: "Modifier ce droit" }).click();
  await expect(heading("Modifier un accès")).toBeFocused();
  await expect(page.getByLabel("Jusqu'à quand")).toHaveValue("none");
  await page.getByLabel("Demander l'accord d'une personne à chaque fois").check();
  await page.getByRole("button", { name: "Enregistrer" }).click();
  await expect(page.getByText(`Droit de ${person} modifié.`)).toBeVisible();
  await page.getByLabel("Chercher un droit").fill(person);
  await expect(line).toHaveCount(1);
  await expect(line).toContainText("Sur demande");
  await check("Oui, si quelqu'un accepte");

  // Taken back: nothing leads there any more.
  await page.getByRole("link", { name: "Modifier ce droit" }).click();
  await page.getByRole("button", { name: "Retirer ce droit" }).click();
  await expect(page.getByRole("heading", { name: "Retirer ce droit ?" })).toBeVisible();
  await axe(page);
  await page.getByRole("dialog").getByRole("button", { name: "Retirer ce droit" }).click();
  await expect(page.getByText(`Droit de ${person} retiré.`)).toBeVisible();
  await check("Non, aucun droit n'y mène");

  await clean(page, [/409/]);
  await clean(own, [/401/]);
  await context.close();
});
