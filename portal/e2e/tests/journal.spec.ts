// The home page of the administration and the journal end to end
// (ADR-0055): what is to be done, a role taken from one's own page, an
// account handed to the vault, then both read back in the journal, filtered,
// followed and exported. Axe on every page, in both themes.
import { readFileSync } from "node:fs";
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

test("journal : l'accueil de l'administration, un compte confié au coffre, tout relu", async ({ browser, page }, info) => {
  test.skip(resource === "", "aucune cible SSH");
  test.setTimeout(180_000);
  const me = userFor(info, 49);
  const account = `coffre-${info.project.name}`;
  const heading = (title: string, level = 1) => page.getByRole("heading", { name: title, level, exact: true });
  const band = (name: string) => page.getByRole("navigation").getByRole("link", { name, exact: true });
  await page.goto("/");
  await login(page, me);
  await band("Administration").click();
  await expect(page.locator("#titre-overview")).toBeFocused();
  await expect(heading("À faire", 2)).toBeVisible();
  await expect(page.getByRole("link", { name: /Passerelles reliées/ })).toBeVisible();
  await everywhere(page);

  // The journal is for a role: added where it is missing, against advice.
  await band("Journal").click();
  await expect(heading("Il vous manque un droit")).toBeFocused();
  await everywhere(page);
  await page.getByRole("radio", { name: "Sans fin" }).check();
  await page.getByRole("button", { name: "L'ajouter et continuer" }).click();
  await page.getByRole("button", { name: "Continuer quand même" }).click();
  await expect(heading("Journal")).toBeFocused();

  // An account handed to the vault, which this bastion does not have.
  await band("Destinations").click();
  await page.getByRole("link", { name: new RegExp(`${resource}\\b`) }).click();
  await page.getByLabel("Nouveau compte").fill(account);
  await page.getByRole("button", { name: "Ajouter le compte" }).click();
  await expect(page.locator("#admin-result")).toHaveText("Compte ajouté.");
  await page.getByRole("button", { name: `Choisir qui garde le mot de passe de ${account}` }).click();
  const dialog = page.getByRole("dialog");
  await expect(dialog.getByRole("button", { name: "Changer dès la prochaine session" })).toHaveCount(0);
  await dialog.getByRole("radio", { name: "Le coffre" }).check();
  await expect(dialog.getByText(/^sudo ostena vault secret put/)).toContainText(`--account '${account}'`);
  await everywhere(page);
  await dialog.getByRole("button", { name: "Changer dès la prochaine session" }).click();
  await expect(page.locator("#admin-result")).toHaveText(/^Le secret est maintenant demandé au coffre/);
  await expect(page.getByRole("listitem").filter({ hasText: account })).toContainText("Secret gardé par le coffre");

  // From the destination to what was done to it.
  await page.getByRole("link", { name: "Voir dans le journal" }).click();
  await expect(heading("Journal")).toBeFocused();
  await expect(page.getByLabel("Rechercher", { exact: true })).toHaveValue(resource);
  const table = page.getByRole("table", { name: "Journal" });
  const row = (event: string) => table.getByRole("row").filter({ has: page.getByRole("button", { name: event, exact: true }) });
  const facets = page.getByRole("complementary", { name: "Filtres" });
  const custody = "Gardien d'un mot de passe changé";
  const kept = row(custody).first();
  await expect(kept).toContainText(me.name);
  await expect(kept).toContainText(resource);
  await expect(kept).toContainText(account);
  await kept.getByRole("button", { name: custody }).click();
  await expect(table.getByText("Le coffre", { exact: true })).toBeVisible();
  await expect(table.getByText("target_account.custody_set", { exact: true })).toBeVisible();
  await expect(page.getByRole("img", { name: /^Activité, de/ })).toBeVisible();
  await everywhere(page);

  // Only this event, then all but this one; the filter goes by its name.
  await table.getByRole("button", { name: "Seulement cet événement" }).click();
  await expect(row("Compte ajouté à une destination")).toHaveCount(0);
  await expect(kept).toBeVisible();
  await facets.getByRole("button", { name: `Exclure ${custody}` }).click();
  await expect(row(custody)).toHaveCount(0);
  await expect(row("Compte ajouté à une destination").first()).toBeVisible();
  await everywhere(page);
  await page.getByRole("button", { name: `Retirer le filtre Événement sauf ${custody}` }).click();
  await expect(kept).toBeVisible();
  // What the screen shows, for a spreadsheet.
  const saving = page.waitForEvent("download");
  await page.getByRole("button", { name: "Exporter en CSV" }).click();
  const file = await saving;
  expect(file.suggestedFilename()).toMatch(/^ostena-journal-.*\.csv$/);
  expect(readFileSync(await file.path(), "utf8")).toContain("target_account.custody_set");

  // The chart zooms in on what is chosen.
  const chart = page.getByRole("img", { name: /^Activité, de/ });
  const box = await chart.boundingBox();
  expect(box).not.toBeNull();
  if (box !== null) {
    await page.mouse.move(box.x + box.width * 0.6, box.y + 20);
    await page.mouse.down();
    await page.mouse.move(box.x + box.width - 2, box.y + 20);
    await page.mouse.up();
  }
  await expect(page.getByLabel("Période", { exact: true })).toHaveValue("span");
  await expect(kept).toBeVisible();
  await page.getByRole("button", { name: "Tout effacer" }).click();
  await expect(page.getByLabel("Période", { exact: true })).toHaveValue("day");

  // Who read the journal, this person included, among what is automatic.
  await page.getByLabel("Rechercher", { exact: true }).fill(me.name);
  await page.getByLabel("Montrer aussi l'activité automatique").check();
  await page.getByRole("button", { name: "Consultations", exact: true }).click();
  await expect(row("Journal consulté").first()).toContainText(me.name);
  await page.getByLabel("Montrer aussi l'activité automatique").uncheck();
  await expect(row("Journal consulté")).toHaveCount(0);

  // Followed live: what someone else does shows without a click.
  await page.getByLabel("Rechercher", { exact: true }).fill("");
  await page.getByRole("button", { name: "Tout", exact: true }).click();
  await page.getByRole("button", { name: "Suivre en direct", exact: true }).click();
  await expect(page.getByRole("button", { name: "En direct", exact: true })).toHaveAttribute("aria-pressed", "true");
  const other = await browser.newContext();
  const stranger = await other.newPage();
  await stranger.goto("/");
  await login(stranger, { ...me, name: `inconnu-${info.project.name}` });
  await expect(stranger.getByRole("alert")).toBeVisible();
  await other.close();
  await expect(page.getByRole("status").filter({ hasText: /nouve/ })).toBeAttached({ timeout: 20_000 });
  // What came first may be of another test: this one is at the next turn.
  await expect(row("Connexion à Ostena refusée").first()).toBeVisible({ timeout: 20_000 });
  await page.getByRole("button", { name: "En direct", exact: true }).click();

  // Dates the wrong way round, then a period without anything.
  await page.getByLabel("Période", { exact: true }).selectOption({ label: "Dates choisies" });
  await page.getByLabel("Du", { exact: true }).fill("2026-02-02");
  await page.getByLabel("Au", { exact: true }).fill("2026-02-01");
  await expect(page.getByRole("alert")).toHaveText("La période se termine avant de commencer.");
  await page.getByLabel("Du", { exact: true }).fill("2020-01-01");
  await page.getByLabel("Au", { exact: true }).fill("2020-01-02");
  await page.getByRole("button", { name: "Rechercher", exact: true }).click();
  await expect(page.getByText(/^Rien ne correspond/)).toBeVisible();
  await everywhere(page);

  // The home page says what waits for the vault.
  await band("Tableau de bord").click();
  await expect(page.getByRole("link", { name: /attend un coffre absent/ })).toBeVisible();
  await everywhere(page);
  // Where security stands, then who could open the target now (ADR-0060).
  await band("Sécurité").click();
  await expect(heading("Où en est la sécurité ?")).toBeFocused();
  await expect(page.getByRole("rowheader", { name: /Qui peut tout administrer/ })).toBeVisible();
  await expect(page.getByRole("button", { name: "Imprimer le rapport" })).toBeVisible();
  await everywhere(page);
  await page.getByRole("searchbox", { name: "Qui avait accès à…" }).fill(resource);
  await page.locator(".finder").getByRole("button", { name: new RegExp(`${resource}\\b`) }).first().click();
  await page.getByLabel("À ce moment").fill(await page.getByLabel("À ce moment").getAttribute("max") ?? "");
  await page.getByRole("button", { name: "Répondre", exact: true }).click();
  await expect(page.locator("#titre-alors")).toBeFocused();
  await everywhere(page);
  await band("Journal").click();
  await page.getByLabel("Montrer aussi l'activité automatique").check();
  await page.getByRole("button", { name: "Consultations", exact: true }).click();
  await expect(row("Historique des droits consulté").first()).toContainText(me.name);
  // The advice on the roles of one person is a 409.
  await clean(page, [/409/]);
});
