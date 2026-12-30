// The rights end to end (ADR-0052, ADR-0056): an administrator takes the
// role, gives an access to several people at once, reads the map and the
// list, asks "may they?", makes it on request, takes it back; the person sees each change. Axe on every page,
// in both themes; zero request elsewhere, zero CSP violation.
import { expect, test, type Page } from "@playwright/test";
import { axe, clean, home, login, userFor, watch, choose } from "./common";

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
  await expect(page.locator("#titre-overview")).toBeFocused();
  await page.getByRole("navigation").getByRole("link", { name: "Utilisateurs" }).click();
  await expect(heading("Utilisateurs")).toBeFocused();
  await page.getByRole("link", { name: "Qui va où", exact: true }).click();
  await expect(heading("Il vous manque un droit")).toBeFocused();
  await bothThemes(page);
  await page.getByRole("button", { name: "L'ajouter et continuer" }).click();
  await expect(heading("Qui va où")).toBeFocused();
  await bothThemes(page);
  // Nothing is wider than a phone.
  const size = page.viewportSize();
  await page.setViewportSize({ width: 390, height: 844 });
  await expect.poll(() => page.evaluate(() => document.documentElement.scrollWidth)).toBe(390);
  await page.setViewportSize(size ?? { width: 1280, height: 720 });

  // Two people to one destination in one action, with hours of their own
  // and no end: advised against, done.
  const second = `E2E ${info.project.name} 46`;
  const pick = (part: string, name: string) =>
    page.getByRole("region", { name: part, exact: true }).getByRole("checkbox", { name: new RegExp(`^${name}`) });
  // The list shrinks when the core answers, and the terms below it move up:
  // nothing is clicked before.
  const search = async (label: string, name: string) => {
    const answer = page.waitForResponse((r) => {
      const url = new URL(r.url());
      return url.pathname.endsWith("/choices") && url.searchParams.get("q") === name;
    });
    await page.getByLabel(label).fill(name);
    await answer;
  };
  await page.getByRole("link", { name: "Donner des accès" }).click();
  await expect(heading("Donner des accès")).toBeFocused();
  await bothThemes(page);
  for (const name of [person, second]) {
    await search("Une personne ou un groupe", name);
    await pick("Qui", name).check();
  }
  await search("Une destination ou un groupe de comptes", resource);
  await pick("Où", resource).first().check();
  await expect(page.locator(".sum-line")).toHaveText("2 personnes × 1 destination = 2 accès");
  await page.getByRole("radio", { name: "D'autres heures…" }).check();
  for (const day of ["samedi", "dimanche"]) {
    await page.getByText(day, { exact: true }).click();
  }
  await page.getByLabel("De", { exact: true }).fill("00:00");
  await page.getByLabel("À", { exact: true }).fill("23:59");
  await page.getByRole("radio", { name: "Sans fin" }).check();
  await page.getByText("Régler permission par permission").click();
  await bothThemes(page);
  await page.getByRole("button", { name: "Donner les 2 accès" }).click();
  await expect(page.getByText("C'est fait : 2 accès en place.")).toBeVisible();
  await bothThemes(page);

  // Undone at once, then given to the one person only.
  await page.getByRole("button", { name: "Tout annuler" }).click();
  await expect(page.getByText("2 accès repris.")).toBeVisible();
  await page.getByLabel("Une personne ou un groupe").fill(second);
  await pick("Qui", second).uncheck();
  await page.getByRole("button", { name: "Donner l'accès" }).click();
  await expect(page.getByText("C'est fait : 1 accès en place.")).toBeVisible();
  await page.getByRole("link", { name: "Voir qui va où" }).click();
  await expect(heading("Qui va où")).toBeFocused();

  // Drawn, then listed.
  await page.getByLabel("Chercher un accès").fill(person);
  await expect(page.getByRole("button", { name: new RegExp(`^${person}`) })).toHaveAttribute("aria-pressed", "true");
  await expect(page.getByRole("heading", { name: `${person} : 1 accès` })).toBeVisible();
  await bothThemes(page);
  await page.getByRole("radio", { name: "Liste" }).check();
  const line = page.getByRole("row").filter({ hasText: person });
  await expect(line).toHaveCount(1);
  await expect(line).toContainText("Sans fin");
  await expect(line).toContainText("tous les jours, de 0 h à 23 h 59");
  await bothThemes(page);

  // Another end, for those chosen in the list.
  await line.getByRole("checkbox").check();
  await page.getByRole("button", { name: "Changer la fin" }).click();
  await page.getByRole("dialog").getByLabel("Jusqu'à quand").selectOption("30");
  await axe(page);
  await page.getByRole("dialog").getByRole("button", { name: "Enregistrer" }).click();
  await expect(page.getByText("Fin changée pour 1 accès.")).toBeVisible();
  await expect(line).toContainText("Jusqu'au");
  await own.reload();
  await expect(tile.first()).toBeVisible();

  // "May they?", and why.
  const check = async (verdict: string) => {
    await page.getByRole("link", { name: "Tester un accès" }).click();
    await expect(heading("Tester un accès")).toBeFocused();
    await choose(page, "Qui", person);
    await choose(page, "Où", resource);
    await page.getByRole("button", { name: "Tester" }).click();
    await expect(page.getByRole("heading", { name: verdict, exact: true, level: 2 })).toBeFocused();
    await bothThemes(page);
  };
  await check("Oui");
  await expect(page.getByText("Une passerelle connectée rejoint cette destination.")).toBeVisible();

  // Bound to a network the person is not on (ADR-0064): the destination
  // stays in sight, closed, and says why.
  await page.getByRole("link", { name: "Modifier cet accès" }).click();
  await expect(heading("Modifier un accès")).toBeFocused();
  await page.getByRole("radio", { name: "Un autre réseau…" }).check();
  await page.getByLabel("Nom du réseau").fill(`Site ${info.project.name}`);
  const addresses = page.getByLabel("Ses adresses");
  await addresses.fill("203.0.113.0/24\nici");
  await expect(page.getByText("Adresse illisible : ici")).toBeVisible();
  await expect(page.getByRole("button", { name: "Enregistrer" })).toBeDisabled();
  await addresses.fill("203.0.113.0/24");
  await bothThemes(page);
  await page.getByRole("button", { name: "Enregistrer" }).click();
  await expect(page.getByText(`Accès de ${person} modifié.`)).toBeVisible();
  await page.getByLabel("Chercher un accès").fill(person);
  await expect(line).toContainText(`depuis le réseau site-${info.project.name}`);
  await own.reload();
  await expect(tile.first()).toBeVisible();
  await expect(own.getByText("Fermé depuis ce réseau").first()).toBeVisible();
  await bothThemes(own);

  // The same right, from anywhere again, and on request from now on.
  await check("Oui");
  await page.getByRole("link", { name: "Modifier cet accès" }).click();
  await expect(heading("Modifier un accès")).toBeFocused();
  await page.getByRole("radio", { name: "De partout" }).check();
  await page.getByRole("radio", { name: "Avec un accord à chaque fois" }).check();
  await bothThemes(page);
  await page.getByRole("button", { name: "Enregistrer" }).click();
  await expect(page.getByText(`Accès de ${person} modifié.`)).toBeVisible();
  await page.getByLabel("Chercher un accès").fill(person);
  await expect(line).toHaveCount(1);
  await expect(line).toContainText("Avec un accord à chaque fois");
  await check("Oui, si quelqu'un accepte");

  // Taken back: nothing leads there any more.
  await page.getByRole("link", { name: "Modifier cet accès" }).click();
  await page.getByRole("button", { name: "Retirer cet accès" }).click();
  await expect(page.getByRole("heading", { name: "Retirer cet accès ?" })).toBeVisible();
  await axe(page);
  await page.getByRole("dialog").getByRole("button", { name: "Retirer cet accès" }).click();
  await expect(page.getByText(`Accès de ${person} retiré.`)).toBeVisible();
  await check("Non, aucun accès n'y mène");

  await clean(page, [/409/]);
  await clean(own, [/401/]);
  await context.close();
});
