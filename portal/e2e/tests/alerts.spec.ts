// The alerts outside the portal (ADR-0066): a destination created, tried,
// changed and deleted. The address is one the core refuses to join, so that
// nothing leaves the machine of the test: the page says so. Axe on every
// page, in both themes.
import { expect, test, type Page } from "@playwright/test";
import { axe, clean, home, login, userFor, watch } from "./common";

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

test("alertes : ajouter une destination, l'essayer, la changer, la supprimer", async ({ page }, info) => {
  const name = `Astreinte ${info.project.name}`;
  const heading = (title: string) => page.getByRole("heading", { name: title, level: 1, exact: true });
  await page.goto("/");
  await login(page, userFor(info, 51));
  await expect(home(page)).toBeVisible();
  await page.getByRole("navigation").getByRole("link", { name: "Administration" }).click();
  await page.getByRole("navigation").getByRole("link", { name: "Alertes" }).click();
  await expect(heading("Alertes")).toBeFocused();
  await bothThemes(page);

  await page.getByRole("link", { name: "Ajouter une destination" }).click();
  await expect(heading("Ajouter une destination")).toBeFocused();
  await expect(page.getByLabel("Serveur et port")).toBeVisible();
  await page.getByLabel("Identifiant").fill("ostena");
  await expect(page.locator("#alert-secret")).toHaveAttribute("required");
  await bothThemes(page);
  await page.getByRole("radio", { name: "Webhook" }).check();
  await page.getByLabel("Nom", { exact: true }).fill(name);
  await page.getByLabel("Adresse", { exact: true }).fill("http://127.0.0.1/chemin-secret");
  await page.getByRole("checkbox", { name: "Signer les messages" }).check();
  await expect(page.getByLabel("Clé de signature")).toHaveValue(/^[0-9a-f]{64}$/);
  await page.getByRole("checkbox", { name: "Accès bientôt finis" }).uncheck();
  await page.getByRole("button", { name: "Ajouter", exact: true }).click();
  await expect(page.getByRole("alert")).toContainText("Cette adresse ne convient pas");
  await expect(page.getByLabel("Adresse", { exact: true })).toBeFocused();
  await bothThemes(page);
  await page.getByLabel("Adresse", { exact: true }).fill("https://127.0.0.1:9/chemin-secret");
  await page.setViewportSize({ width: 390, height: 844 });
  expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(390);
  await axe(page);
  await page.setViewportSize({ width: 1280, height: 800 });
  await page.getByRole("button", { name: "Ajouter", exact: true }).click();

  // Listed, without the path of its address; the trial says why not.
  await expect(page.locator("#alerts-result")).toContainText(`${name} est ajoutée.`);
  const card = page.getByRole("listitem").filter({ hasText: name });
  await expect(card).toContainText("127.0.0.1:9");
  await expect(card).toContainText("Prête");
  await expect(page.locator("body")).not.toContainText("chemin-secret");
  await page.getByRole("button", { name: `Envoyer un essai à ${name}` }).click();
  await expect(card.getByRole("alert")).toContainText("Cette adresse est interdite");
  await bothThemes(page);

  await card.getByRole("link", { name }).click();
  await expect(heading(name)).toBeFocused();
  await expect(page.getByLabel("Adresse", { exact: true })).toHaveValue("");
  await expect(page.getByRole("checkbox", { name: "Accès bientôt finis" })).not.toBeChecked();
  await page.getByRole("switch", { name: "Envoyer les alertes" }).uncheck();
  await page.getByRole("button", { name: "Enregistrer" }).click();
  await expect(card).toContainText("En pause");

  await card.getByRole("link", { name }).click();
  await page.getByRole("button", { name: "Supprimer", exact: true }).click();
  const dialog = page.getByRole("dialog");
  await expect(dialog).toContainText(`Supprimer ${name}`);
  await bothThemes(page);
  await dialog.getByRole("button", { name: "Supprimer" }).click();
  await expect(page.locator("#alerts-result")).toContainText(`${name} est supprimée.`);
  await expect(card).toHaveCount(0);
  // The address refused on purpose.
  await clean(page, [/status of 400/]);
});
