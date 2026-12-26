// The destinations end to end (ADR-0054): one added with the key read on the
// target, tried down to its account, changed, disabled, deleted; then a
// list imported from a CSV file. Axe on every page, in both themes.
import { expect, test, type Page } from "@playwright/test";
import { axe, clean, login, userFor, watch } from "./common";

const resource = process.env.OSTENA_E2E_SSH_RESOURCE ?? "";
const account = process.env.OSTENA_E2E_SSH_ACCOUNT ?? "";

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

interface Known {
  name: string;
  settings: { host: string; port: number };
}
/** Where the SSH target of the tests is, as the core knows it. */
async function target(page: Page) {
  const list = await page.evaluate(async () => {
    const response = await fetch("/api/v1/admin/destinations", { headers: { Accept: "application/json" } });
    return ((await response.json()) as { destinations: Known[] }).destinations;
  });
  const found = list.find((d) => d.name === resource);
  expect(found).toBeDefined();
  return found?.settings ?? { host: "", port: 0 };
}

test("destinations : lire la clé, essayer, changer, désactiver, supprimer, importer", async ({ page }, info) => {
  test.skip(resource === "", "aucune cible SSH");
  test.setTimeout(180_000);
  const label = `Boutique ${info.project.name}`;
  const name = `boutique-${info.project.name}`;
  const heading = (title: string, level = 1) => page.getByRole("heading", { name: title, level, exact: true });
  const done = page.locator("#admin-result");
  await page.goto("/#admin");
  await login(page, userFor(info, 48));
  await expect(heading("Destinations")).toBeVisible();
  await expect(page.getByRole("link", { name: new RegExp(resource) })).toContainText("SSH");
  await everywhere(page);
  const place = await target(page);

  // A new one: its technical name follows its name.
  await page.getByRole("link", { name: "Nouvelle destination" }).click();
  await expect(heading("Nouvelle destination")).toBeFocused();
  await page.getByLabel("Nom affiché").fill(label);
  await expect(page.getByLabel("Nom technique")).toHaveValue(name);
  await page.getByLabel("Passerelle", { exact: true }).selectOption("e2e");
  await page.getByLabel("Comptes sur cette machine").fill(`${account}, personne`);

  // The network of the gateway does not admit this address: said as such.
  await page.getByLabel("Adresse", { exact: true }).fill("10.99.0.1");
  await page.getByRole("button", { name: "Tester la connexion" }).click();
  await expect(page.getByText("La passerelle n'a pas le droit de joindre cette adresse.")).toBeVisible();
  await everywhere(page);
  // Without the key, the destination opens nothing: refused, and told.
  await page.getByRole("button", { name: "Ajouter la destination" }).click();
  await expect(page.getByRole("alert")).toContainText("ecdsa-sha2-nistp256");
  await expect(page.getByLabel("Clé d'hôte SSH")).toBeFocused();

  // The key read on the target, compared, accepted, then the account tried.
  await page.getByLabel("Adresse", { exact: true }).fill(place.host);
  await page.getByLabel("Port", { exact: true }).fill(String(place.port));
  await page.getByRole("button", { name: "Lire la clé de la machine" }).click();
  await expect(page.getByText(/^SHA256:/)).toBeVisible();
  await everywhere(page);
  await page.getByRole("button", { name: "C'est bien elle" }).click();
  await expect(page.getByText(`le compte ${account} s'ouvre.`)).toBeVisible();
  await expect(page.getByLabel("Clé d'hôte SSH")).toHaveValue(/^ecdsa-sha2-nistp256 /);
  await everywhere(page);

  // Every protocol shows its settings.
  for (const other of ["Bureau Windows (RDP)", "Écran VNC", "Application web"]) {
    await page.getByRole("checkbox", { name: other }).check();
  }
  for (const more of await page.getByText("Autres réglages").all()) {
    await more.click();
  }
  await everywhere(page);
  for (const other of ["Bureau Windows (RDP)", "Écran VNC", "Application web"]) {
    await page.getByRole("checkbox", { name: other }).uncheck();
  }
  await page.getByRole("button", { name: "Ajouter la destination" }).click();
  await expect(heading(label)).toBeVisible();
  await expect(done).toHaveText("Destination ajoutée.");
  await everywhere(page);

  // An account that nobody opens any more, then again.
  await page.getByRole("button", { name: "Désactiver personne" }).click();
  await expect(done).toHaveText(/^Compte désactivé/);
  await page.getByRole("button", { name: "Réactiver personne" }).click();
  await expect(done).toHaveText("Compte réactivé.");

  // Its address changes: nobody answers there.
  await page.getByLabel("Port", { exact: true }).fill(String(place.port + 1));
  await page.getByLabel("Nom affiché").fill(`${label} bis`);
  await page.getByRole("button", { name: "Enregistrer les réglages" }).click();
  await expect(done).toHaveText("Réglages enregistrés.");
  await expect(heading(`${label} bis`)).toBeVisible();

  // Disabled, back, then deleted: it never served.
  await page.getByRole("button", { name: "Désactiver", exact: true }).click();
  await expect(page.getByRole("dialog")).toContainText("Ses sessions ouvertes se ferment");
  await axe(page);
  await page.getByRole("dialog").getByRole("button", { name: "Désactiver" }).click();
  await expect(done).toHaveText("Destination désactivée.");
  await everywhere(page);
  await page.getByRole("button", { name: "Réactiver", exact: true }).click();
  await expect(done).toHaveText("Destination réactivée.");
  await page.getByRole("button", { name: "Supprimer" }).click();
  await page.getByRole("dialog").getByRole("button", { name: "Supprimer" }).click();
  await expect(done).toHaveText(`${label} bis : destination supprimée.`);
  await expect(page.getByRole("link", { name: new RegExp(name) })).toHaveCount(0);

  // A list, with a mistake: the good lines are created.
  await page.getByRole("link", { name: "Importer une liste" }).click();
  await expect(heading("Importer des destinations")).toBeFocused();
  await everywhere(page);
  const csv = [
    "Nom affiché;Adresse;Passerelle;Protocoles;Comptes",
    `Import ${info.project.name};${place.host};e2e;ssh:${place.port};${account}`,
    `Import web ${info.project.name};;e2e;web;admin`,
  ].join("\r\n");
  await page
    .getByLabel("Choisir un fichier")
    .setInputFiles({ name: "parc.csv", mimeType: "text/csv", buffer: Buffer.from(csv, "latin1") });
  await expect(page.getByRole("row", { name: /Import web/ })).toContainText("Il manque l'URL");
  const line = page.getByRole("row", { name: new RegExp(`import-${info.project.name}`) });
  await expect(line).toContainText("Clé à lire");
  await everywhere(page);
  await page.getByRole("button", { name: "Lire sur les machines" }).click();
  await expect(line).toContainText("SHA256:");
  await expect(line).toContainText("Prête");
  await everywhere(page);
  await page.getByRole("button", { name: "Ajouter 1 destination" }).click();
  await expect(done).toHaveText("1 destination créée.");
  await expect(line).toContainText("Créée");
  await page.getByRole("link", { name: "Voir les destinations" }).click();
  await page.getByRole("link", { name: new RegExp(`import-${info.project.name}`) }).click();
  await page.getByRole("button", { name: "Tester la connexion" }).click();
  await expect(page.getByText(`le compte ${account} s'ouvre.`)).toBeVisible();
  // The key refused (400) is reported by the browser in the console.
  await clean(page, [/400/]);
});
