// What stayed in the commands of the core (ADR-0068): an RDS farm behind a
// destination, then what the requests for that destination require. Nothing
// is set everywhere: the other tests run at the same time. Axe on every
// page, in both themes.
import { expect, test, type Page } from "@playwright/test";
import { axe, clean, login, userFor, watch } from "./common";

const shots = process.env.OSTENA_E2E_SHOTS ?? "";
const PIN = "3a".repeat(32);

test.beforeEach(async ({ context, page }) => {
  await watch(context, page);
});

/** The page is right in both themes, and holds on a phone. */
async function everywhere(page: Page, name: string) {
  await page.emulateMedia({ colorScheme: "dark" });
  await axe(page);
  await page.emulateMedia({ colorScheme: "light" });
  await axe(page);
  if (shots !== "") {
    await page.screenshot({ path: `${shots}/${name}.png`, fullPage: true });
  }
  const size = page.viewportSize();
  await page.setViewportSize({ width: 390, height: 844 });
  expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(390);
  await page.setViewportSize(size ?? { width: 1280, height: 800 });
}

test.use({ actionTimeout: 8_000 });

test("exigences et ferme RDS : régler, changer, retirer", async ({ page }, info) => {
  test.setTimeout(60_000);
  const label = `Bureaux ${info.project.name}`;
  const heading = (title: string, level = 1) => page.getByRole("heading", { name: title, level, exact: true });
  await page.goto("/#admin/new");
  await login(page, userFor(info, 53));
  await page.getByLabel("Nom affiché").fill(label);
  await page.getByLabel("Passerelle", { exact: true }).selectOption("e2e");
  await page.getByLabel("Adresse", { exact: true }).fill("rds.corp.example");
  await page.getByRole("checkbox", { name: /RDP/ }).check();
  await page.getByRole("checkbox", { name: /SSH/ }).uncheck();
  await page.getByLabel("Empreinte du certificat").fill(PIN);
  await page.getByRole("button", { name: "Ajouter la destination" }).click();

  // The farm: a server needs its certificate, as the destination has one.
  const farm = page.getByRole("region", { name: "Ferme RDS" });
  const said = page.locator("#farm-result");
  await expect(farm.getByText("Aucun serveur")).toBeVisible();
  await farm.getByLabel("Nom DNS du serveur").fill("rdsh1.corp.example");
  await farm.getByRole("button", { name: "Ajouter le serveur" }).click();
  await expect(farm.getByRole("alert")).toContainText("celle de chaque serveur est donc nécessaire");
  await expect(farm.getByLabel("Empreinte de son certificat")).toBeFocused();
  for (const name of ["rdsh1.corp.example", "rdsh2.corp.example"]) {
    await farm.getByLabel("Nom DNS du serveur").fill(name);
    await farm.getByLabel("Empreinte de son certificat").fill(PIN);
    await farm.getByRole("button", { name: "Ajouter le serveur" }).click();
    await expect(said).toHaveText(`${name} fait partie de la ferme.`);
  }
  await farm.getByLabel("Information de répartition").fill("tsv://bureaux");
  await farm.getByRole("button", { name: "Enregistrer la répartition" }).click();
  await expect(said).toHaveText("Répartition enregistrée.");
  await everywhere(page, "ferme-rds");
  await farm.getByRole("button", { name: "Retirer rdsh2.corp.example" }).click();
  await expect(said).toHaveText("rdsh2.corp.example ne fait plus partie de la ferme.");

  // The requirements on it.
  await page.getByRole("navigation").getByRole("link", { name: "Exigences" }).click();
  await expect(heading("Exigences")).toBeFocused();
  await expect(heading("Partout", 2)).toBeVisible();
  await page.getByRole("button", { name: "Ajouter une exigence" }).click();
  await expect(heading("Ajouter une exigence", 2)).toBeFocused();
  await page.getByRole("searchbox", { name: "Destination" }).fill(label);
  await page.getByRole("button", { name: new RegExp(label) }).click();
  await expect(page.getByRole("button", { name: "Enregistrer" })).toBeDisabled();
  await page.getByRole("checkbox", { name: /Deux accords/ }).check();
  await page.getByRole("checkbox", { name: /Un superviseur présent/ }).check();
  await everywhere(page, "exigences-ajouter");
  await page.getByRole("button", { name: "Enregistrer" }).click();
  const done = page.locator("#requirements-result");
  await expect(done).toHaveText(`Exigence enregistrée : ${label}.`);
  const line = page.getByRole("listitem").filter({ hasText: label });
  await expect(line).toContainText("Deux accords");
  await everywhere(page, "exigences");
  await line.getByRole("button", { name: `Changer : ${label}` }).click();
  await page.getByRole("checkbox", { name: /Un superviseur présent/ }).uncheck();
  await page.getByRole("checkbox", { name: /Un numéro de ticket/ }).check();
  await page.getByRole("button", { name: "Enregistrer" }).click();
  await expect(line).toContainText("Un numéro de ticket");
  await expect(line).not.toContainText("Un superviseur présent");
  await line.getByRole("button", { name: `Retirer : ${label}` }).click();
  await page.getByRole("dialog").getByRole("button", { name: "Retirer" }).click();
  await expect(done).toHaveText(`Exigence retirée : ${label}.`);
  await expect(line).toHaveCount(0);
  // The server refused without its certificate (400) is in the console.
  await clean(page, [/status of 400/]);
});
