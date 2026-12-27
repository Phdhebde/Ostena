// The administration of the people end to end (ADR-0052): a group, someone
// invited with two roles advised against, the link opened in another
// browser, the account disabled and enabled again. Axe on every page, in
// both themes; zero request elsewhere, zero CSP violation.
import { expect, test, type Page } from "@playwright/test";
import { axe, clean, home, login, userFor, watch } from "./common";
import { totp } from "./totp.mjs";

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

test("utilisateurs : inviter, rejoindre, désactiver, réactiver", async ({ page, browser }, info) => {
  test.setTimeout(90_000);
  const tag = info.project.name;
  const team = `Équipe ${tag}`;
  const person = `Léa ${tag}`;
  const heading = (name: string | RegExp) => page.getByRole("heading", { name, level: 1 });
  await page.goto("/");
  await login(page, userFor(info, 45));
  await expect(home(page)).toBeVisible();
  await page.getByRole("navigation").getByRole("link", { name: "Administration" }).click();
  await expect(heading("Tableau de bord")).toBeFocused();
  await page.getByRole("navigation").getByRole("link", { name: "Utilisateurs" }).click();
  await expect(heading("Utilisateurs")).toBeFocused();
  await expect(page.locator("main").getByRole("link", { name: new RegExp(`E2E ${tag} 45`) })).toContainText("administre");
  await bothThemes(page);

  // A group first, named as people say it.
  await page.getByRole("link", { name: "Voir les groupes" }).click();
  await expect(heading("Groupes")).toBeFocused();
  await page.getByRole("button", { name: "Nouveau groupe" }).click();
  await page.getByLabel("Nom du groupe").fill(team);
  await page.getByRole("button", { name: "Créer" }).click();
  await expect(page.getByRole("heading", { name: team, level: 2 })).toBeVisible();
  await bothThemes(page);

  // Someone in it, who would administer and read the logs: advised
  // against, and done.
  await page.getByRole("link", { name: "Utilisateurs" }).first().click();
  await page.getByRole("link", { name: "Inviter une personne" }).click();
  await expect(heading("Qui voulez-vous inviter ?")).toBeFocused();
  await page.getByLabel("Son nom").fill(person);
  await expect(page.getByLabel("Son identifiant")).toHaveValue(`l.${tag}`);
  await page.getByLabel("Son groupe").selectOption({ label: team });
  await page.getByLabel("Gérer les utilisateurs et les destinations").check();
  await page.getByLabel("Lire les journaux et revoir les sessions").check();
  await axe(page);
  await page.getByRole("button", { name: "Créer l'invitation" }).click();
  await expect(page.getByRole("heading", { name: "Cette personne pourrait relire ses propres actions" })).toBeFocused();
  await bothThemes(page);
  await page.getByRole("button", { name: "Continuer quand même" }).click();
  await expect(heading(`L'invitation de ${person} est prête`)).toBeFocused();
  await bothThemes(page);
  const link = (await page.locator("#lien-invitation").textContent()) ?? "";

  // The person, in their own browser.
  const context = await browser.newContext({ ignoreHTTPSErrors: true, locale: "fr-FR", serviceWorkers: "block" });
  const own = await context.newPage();
  await watch(context, own);
  await own.goto(link);
  await expect(own.getByRole("heading", { name: "Bienvenue, Léa" })).toBeFocused();
  await expect(own.getByRole("img", { name: /^Code à scanner/ })).toBeVisible();
  await bothThemes(own);
  await own.getByText("Impossible de scanner ? Tapez cette clé.").click();
  const secret = ((await own.locator("details .mono").textContent()) ?? "").replaceAll(" ", "");
  const password = "une phrase que Léa retient";
  await own.getByLabel("Mot de passe").fill(password);
  const good = totp(secret, 0);
  await own.getByLabel("Code à six chiffres").fill(good === "000000" ? "000001" : "000000");
  await own.getByRole("button", { name: "Entrer" }).click();
  await expect(own.getByRole("alert")).toContainText("(PPL-E002)");
  await axe(own);
  // The password is still there: only the code is typed again.
  await own.getByLabel("Code à six chiffres").fill(totp(secret, 0));
  await own.getByRole("button", { name: "Entrer" }).click();
  await expect(home(own)).toBeVisible();
  expect(own.url()).not.toContain("invitation");
  await own.goto(link);
  await own.reload();
  await expect(own.getByRole("heading", { name: "Ce lien ne marche plus" })).toBeFocused();
  await axe(own);

  // Their page: roles, group, sign-in.
  await page.getByRole("button", { name: `Voir la fiche de ${person}` }).click();
  await expect(heading(person)).toBeVisible();
  await expect(page.getByLabel("Lire les journaux et revoir les sessions")).toBeChecked();
  await expect(page.getByRole("link", { name: team })).toBeVisible();
  await expect(page.getByText(/^Choisi le /)).toBeVisible();
  await bothThemes(page);
  await page.getByLabel("Lire les journaux et revoir les sessions").click();
  await expect(page.getByText("Rôle retiré.")).toBeFocused();
  await expect(page.getByLabel("Lire les journaux et revoir les sessions")).not.toBeChecked();

  // Disabled: out at once.
  await page.getByRole("button", { name: "Désactiver" }).click();
  await expect(page.getByRole("heading", { name: `Désactiver ${person} ?` })).toBeVisible();
  await axe(page);
  await page.getByLabel("Pourquoi ?").fill("Fin de mission");
  await page.getByRole("dialog").getByRole("button", { name: "Désactiver" }).click();
  await expect(page.getByText("Compte désactivé.")).toBeFocused();
  await expect(page.getByText("Motif : Fin de mission.")).toBeVisible();
  await bothThemes(page);
  await own.goto("/");
  await own.reload();
  await expect(own.getByRole("heading", { name: "Bonjour", exact: true })).toBeVisible();

  // Found among the disabled, enabled again with a new link.
  await page.getByRole("link", { name: "Utilisateurs" }).first().click();
  await page.getByRole("radio", { name: "Désactivés" }).check();
  await page.getByLabel("Chercher une personne").fill(person);
  await page.getByRole("link", { name: new RegExp(person) }).click();
  await page.getByRole("button", { name: "Réactiver" }).click();
  await expect(heading(`L'invitation de ${person} est prête`)).toBeFocused();
  await page.getByRole("button", { name: `Voir la fiche de ${person}` }).click();
  await expect(page.getByText(/^Lien valable jusqu'à/)).toBeVisible();

  // Out of the group, then back in by its name.
  await page.getByRole("link", { name: team }).click();
  await page.getByRole("button", { name: `Retirer ${person} du groupe ${team}` }).click();
  await expect(page.getByText("Retiré du groupe.")).toBeFocused();
  await page.getByLabel("Ajouter une personne").fill(person);
  await page.getByRole("button", { name: `Ajouter ${person} au groupe ${team}` }).click();
  await expect(page.getByText("Ajouté au groupe.")).toBeFocused();

  // The advice (409), the wrong code, the link spent, the session cut.
  await clean(page, [/409/]);
  await clean(own, [/40[0149]/]);
  await context.close();
});
