// The review of the rights end to end (ADR-0040, section 10): an
// administrator opens a campaign on a group of accounts, a named reviewer
// confirms a right and withdraws another, the administrator gives it back.
// Zero request elsewhere, zero CSP violation, axe in both themes.
import { expect, test } from "@playwright/test";
import { administer, axe, belled, clean, home, login, origin, setTheme, userFor, watch, choose } from "./common";

const ready = (process.env.OSTENA_E2E_RDP_RESOURCE ?? "") !== "";

test.beforeEach(async ({ context, page }) => {
  await watch(context, page);
});

test("revue des droits : ouverte, répondue par un relecteur, un droit retiré puis rétabli", async ({
  browser,
  page,
}, info) => {
  test.skip(!ready, "pas de ressource RDP");
  test.setTimeout(120_000);
  const [administrator, reviewer, person] = [userFor(info, 26), userFor(info, 27), userFor(info, 28)];
  const group = `revue-${info.project.name}`;
  const scope = `Accès aux comptes de ${group}`;
  const shown = `E2E ${info.project.name} 28`;

  // The administrator opens it, for one reviewer.
  await page.goto("/");
  await login(page, administrator);
  await expect(home(page)).toBeVisible();
  // No review for who does not decide.
  await expect(page.getByRole("button", { name: "Notifications, rien de nouveau" })).toBeVisible();
  await page.goto("/#campaigns");
  await expect(page.getByRole("heading", { name: "Vérifications", level: 1 })).toBeVisible();
  await page.getByRole("link", { name: "Lancer une vérification" }).click();
  await expect(page.getByRole("heading", { name: "Lancer une vérification", level: 1 })).toBeVisible();
  await page.getByRole("radio", { name: "Vers un groupe de comptes" }).check();
  await choose(page, "Groupe de comptes", group);
  await page.getByRole("radio", { name: "14 jours" }).check();
  await page.getByRole("radio", { name: "Certains seulement" }).check();
  await expect(page.getByRole("button", { name: "Lancer la vérification" })).toBeDisabled();
  await page.getByRole("checkbox", { name: `E2E ${info.project.name} 27` }).check();
  await expect(page.getByRole("radio", { name: /^Mettre l'accès en pause/ })).toBeChecked();
  await page.getByRole("radio", { name: /^Garder l'accès et le signaler/ }).check();
  await axe(page);
  await page.getByRole("button", { name: "Lancer la vérification" }).click();
  await expect(page.locator("#campaigns-result")).toContainText("Vérification lancée.");
  const line = page.getByRole("article", { name: scope });
  await expect(line).toContainText("0 vérifiés sur 2");
  await expect(line).toContainText(reviewer.name);
  await expect(line).toContainText("Garder l'accès et le signaler");
  await axe(page);
  // The account is reached from the home page, not from the administration.
  await page.goto("/#home");
  await setTheme(page, "Sombre");
  await page.goto("/#campaigns");
  await expect(line).toBeVisible();
  await axe(page);
  await page.goto("/#home");
  await setTheme(page, "Clair");

  // The reviewer, in a browser of their own: told of it, then decides.
  const other = await browser.newContext({ baseURL: origin, ignoreHTTPSErrors: true, locale: "fr-FR" });
  const decider = await other.newPage();
  await watch(other, decider);
  await decider.goto("/");
  await login(decider, reviewer);
  await (await belled(decider, /2 accès à vérifier/)).click();
  await expect(decider.getByRole("heading", { name: "Ces accès servent-ils encore ?" })).toBeFocused();
  await expect(decider.getByText("l'accès est gardé et compté comme jamais vérifié")).toBeVisible();
  const rights = decider.getByRole("main").getByRole("listitem").filter({ hasText: shown });
  await expect(rights).toHaveCount(2);
  await expect(rights.first()).toContainText(`groupe ${group}`);
  await expect(rights.first()).toContainText("Aucun usage connu");
  await axe(decider);
  await setTheme(decider, "Sombre");
  await administer(decider, /^Accès à vérifier 2/);
  await expect(rights).toHaveCount(2);
  await axe(decider);
  await setTheme(decider, "Clair");
  await administer(decider, /^Accès à vérifier 2/);

  // With the keyboard alone: an answer, another one, then none.
  const keep = rights.filter({ hasText: "RDP" }).getByRole("button", { name: "Garder" });
  const take = rights.filter({ hasText: "SSH" }).getByRole("button", { name: "Retirer" });
  await keep.focus();
  await decider.keyboard.press("Space");
  await expect(keep).toHaveAttribute("aria-pressed", "true");
  await take.click();
  await expect(decider.locator(".sum-line")).toHaveText("1 à garder, 1 à retirer");
  await axe(decider);
  await take.click();
  await expect(decider.locator(".sum-line")).toHaveText("1 à garder, 0 à retirer");
  await decider.getByRole("button", { name: "Enregistrer ma réponse" }).click();
  await expect(decider.locator("#reviews-result")).toHaveText("1 réponse enregistrée.");
  await expect(rights).toHaveCount(1);
  await take.click();
  await decider.getByRole("button", { name: "Enregistrer ma réponse" }).click();
  await expect(decider.getByRole("heading", { name: "Rien à vérifier" })).toBeFocused();
  await axe(decider);
  // Nothing left: the bell says so. The requests of the other tests may
  // still wait there.
  await decider.getByRole("link", { name: "Accueil", exact: true }).click();
  await decider.getByRole("button", { name: /^Notifications, / }).click();
  await expect(decider.locator(".bell-panel")).toBeVisible();
  await expect(decider.locator(".bell-panel").getByRole("link", { name: /à vérifier/ })).toHaveCount(0);
  await clean(decider);
  await other.close();

  // The administrator finds the right withdrawn, and gives it back.
  await page.goto("/#suspended");
  const suspended = page.getByRole("row").filter({ hasText: shown });
  await expect(suspended).toHaveCount(1);
  await expect(suspended).toContainText("Retiré lors d'une vérification");
  await axe(page);
  await page.getByRole("button", { name: `Rétablir l'accès de ${shown} à groupe ${group}` }).click();
  await expect(page.locator("#suspended-result")).toHaveText(`Accès de ${shown} rétabli.`);
  await expect(suspended).toHaveCount(0);
  expect(person.name).toContain("-28");
  await clean(page);
});
