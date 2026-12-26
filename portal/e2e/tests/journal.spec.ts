// The home page of the administration and the journal end to end
// (ADR-0055): what is to be done, a role taken from one's own page, an
// account handed to the vault, then both read back in the journal. Axe on
// every page, in both themes.
import { expect, test, type Page } from "@playwright/test";
import { axe, clean, login, userFor, watch } from "./common";

const resource = process.env.OSTENA_E2E_SSH_RESOURCE ?? "";

test.beforeEach(async ({ context, page }) => {
  await watch(context, page);
});

/** The page is right in both themes, and holds on a phone. */
async function everywhere(page: Page) {
  await page.emulateMedia({ colorScheme: "dark" });
  await axe(page);
  await page.emulateMedia({ colorScheme: "light" });
  await axe(page);
  const size = page.viewportSize();
  await page.setViewportSize({ width: 390, height: 844 });
  expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(390);
  await page.setViewportSize(size ?? { width: 1280, height: 800 });
}

test("journal : l'accueil de l'administration, un compte confié au coffre, tout relu", async ({ page }, info) => {
  test.skip(resource === "", "aucune cible SSH");
  test.setTimeout(180_000);
  const me = userFor(info, 49);
  const account = `coffre-${info.project.name}`;
  const heading = (title: string, level = 1) => page.getByRole("heading", { name: title, level, exact: true });
  const band = (name: string) => page.getByRole("navigation").getByRole("link", { name, exact: true });
  await page.goto("/");
  await login(page, me);
  await band("Administration").click();
  await expect(heading("Vue d'ensemble")).toBeFocused();
  await expect(heading("À faire", 2)).toBeVisible();
  await expect(page.getByRole("link", { name: /Passerelles reliées/ })).toBeVisible();
  await everywhere(page);

  // The journal is for a role: taken from one's own page, against advice.
  await expect(band("Journal")).toHaveCount(0);
  await page.getByRole("link", { name: "Ouvrir ma page" }).last().click();
  await page.getByLabel("Lire les journaux et revoir les sessions").click();
  await page.getByRole("button", { name: "Continuer quand même" }).click();
  await expect(page.getByText("Rôle donné.")).toBeFocused();
  await expect(band("Journal")).toBeVisible();

  // An account handed to the vault, which this bastion does not have.
  await band("Destinations").click();
  await page.getByRole("link", { name: new RegExp(`${resource}\\b`) }).click();
  await page.getByLabel("Nouveau compte").fill(account);
  await page.getByRole("button", { name: "Ajouter le compte" }).click();
  await expect(page.locator("#admin-result")).toHaveText("Compte ajouté.");
  await page.getByRole("button", { name: `Choisir qui garde le mot de passe de ${account}` }).click();
  const dialog = page.getByRole("dialog");
  await expect(dialog.getByRole("button", { name: "Changer dès la prochaine session" })).toBeDisabled();
  await dialog.getByRole("radio", { name: "Le coffre" }).check();
  await expect(dialog.getByText(/^sudo ostena vault secret put/)).toContainText(`--account '${account}'`);
  await everywhere(page);
  await dialog.getByRole("button", { name: "Changer dès la prochaine session" }).click();
  await expect(page.locator("#admin-result")).toHaveText(/^Le secret est maintenant demandé au coffre/);
  await expect(page.getByRole("listitem").filter({ hasText: account })).toContainText("Secret gardé par le coffre");

  // From the destination to what was done to it.
  await page.getByRole("link", { name: "Voir dans le journal" }).click();
  await expect(heading("Journal")).toBeFocused();
  await expect(page.getByLabel("Rechercher")).toHaveValue(resource);
  const kept = page.getByRole("listitem").filter({ hasText: "Gardien d'un mot de passe changé" }).filter({ hasText: account });
  await expect(kept).toContainText(`${account}@${resource}`);
  await expect(kept).toContainText(`par ${me.name}`);
  await kept.locator("summary").click();
  await expect(kept.getByText("Le coffre", { exact: true })).toBeVisible();
  await everywhere(page);

  // Another topic: who read the journal, this person included.
  await page.getByLabel("Rechercher").fill(me.name);
  await page.getByLabel("Afficher").selectOption({ label: "Consultations" });
  await expect(page.getByRole("listitem").filter({ hasText: "Journal consulté" }).first()).toContainText(`par ${me.name}`);
  await page.getByLabel("Période").selectOption({ label: "Dates choisies" });
  await page.getByLabel("Du", { exact: true }).fill("2026-02-02");
  await page.getByLabel("Au", { exact: true }).fill("2026-02-01");
  await expect(page.getByRole("alert")).toHaveText("La période se termine avant de commencer.");
  await page.getByLabel("Du", { exact: true }).fill("2020-01-01");
  await page.getByLabel("Au", { exact: true }).fill("2020-01-02");
  await page.getByRole("button", { name: "Rechercher" }).click();
  await expect(page.getByText(/^Rien ne correspond/)).toBeVisible();
  await everywhere(page);

  // The home page says what waits for the vault.
  await band("Vue d'ensemble").click();
  await expect(page.getByRole("link", { name: /attend un coffre absent/ })).toBeVisible();
  await everywhere(page);
  // The advice on the roles of one person is a 409.
  await clean(page, [/409/]);
});
