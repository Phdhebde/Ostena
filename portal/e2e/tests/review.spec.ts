// The review of the rights end to end (ADR-0040, section 10): an
// administrator opens a campaign on a group of accounts, a named reviewer
// confirms a right and withdraws another, the administrator gives it back.
// Zero request elsewhere, zero CSP violation, axe in both themes.
import { expect, test } from "@playwright/test";
import { administer, axe, belled, clean, home, login, origin, setTheme, userFor, watch } from "./common";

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
  const scope = `Droits sur le groupe de comptes ${group}`;
  const shown = `E2E ${info.project.name} 28`;

  // The administrator opens it, for one reviewer.
  await page.goto("/");
  await login(page, administrator);
  await expect(home(page)).toBeVisible();
  // No review for who does not decide.
  await expect(page.getByRole("button", { name: "Notifications, rien de nouveau" })).toBeVisible();
  await page.goto("/#campaigns");
  await expect(page.getByRole("heading", { name: "Campagnes", level: 1 })).toBeVisible();
  await page.getByLabel("Quels droits").selectOption("accounts");
  await page.getByLabel("Sur un groupe de comptes").selectOption(group);
  await page.getByLabel("Jours pour répondre").fill("14");
  await axe(page);
  const names = page.getByLabel("Relecteurs");
  await names.fill(`${reviewer.name}, personne`);
  await page.getByRole("button", { name: "Ouvrir la revue" }).click();
  await expect(page.getByRole("alert")).toContainText("(RVW-E006)");
  await names.fill(reviewer.name);
  await page.getByRole("button", { name: "Ouvrir la revue" }).click();
  await expect(page.locator("#reviews-admin-result")).toHaveText("Revue ouverte.");
  await expect(page.locator("#reviews-admin-result")).toBeFocused();
  const line = page.getByRole("listitem").filter({ hasText: scope });
  await expect(line).toContainText("En cours, 0 %");
  await expect(line).toContainText(`Relecteurs : ${reviewer.name}.`);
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
  await expect(decider.getByRole("heading", { name: "Qui a encore besoin de ces accès ?" })).toBeFocused();
  const rights = decider.getByRole("group", { name: new RegExp(shown) });
  await expect(rights.getByRole("checkbox")).toHaveCount(2);
  await expect(rights).toContainText(`groupe ${group}`);
  await expect(rights).toContainText("Aucun usage connu.");
  const confirm = decider.getByRole("button", { name: "Confirmer", exact: true });
  const withdraw = decider.getByRole("button", { name: "Retirer", exact: true });
  await expect(confirm).toBeDisabled();
  await axe(decider);
  await setTheme(decider, "Sombre");
  await administer(decider, /^Accès à vérifier 2/);
  await expect(rights.getByRole("checkbox")).toHaveCount(2);
  await axe(decider);
  await setTheme(decider, "Clair");
  await administer(decider, /^Accès à vérifier 2/);

  // With the keyboard alone.
  await rights.getByRole("checkbox", { name: /RDP/ }).focus();
  await decider.keyboard.press("Space");
  await expect(decider.getByText("1 coché(s)")).toBeVisible();
  await confirm.click();
  await expect(decider.locator("#reviews-result")).toHaveText("1 droit(s) confirmé(s).");
  await expect(rights.getByRole("checkbox")).toHaveCount(1);
  await rights.getByRole("checkbox", { name: /SSH/ }).check();
  await withdraw.click();
  const dialog = decider.getByRole("dialog", { name: "Retirer 1 droit(s) ?" });
  await axe(decider);
  await dialog.getByRole("button", { name: "Annuler" }).click();
  await expect(rights.getByRole("checkbox")).toBeChecked();
  await withdraw.click();
  await dialog.getByRole("button", { name: "Retirer" }).click();
  await expect(decider.getByRole("heading", { name: "Rien à revoir" })).toBeFocused();
  await axe(decider);
  // Nothing left: the bell says so.
  await decider.getByRole("link", { name: "Accueil", exact: true }).click();
  await expect(decider.getByRole("button", { name: "Notifications, rien de nouveau" })).toBeVisible();
  await clean(decider);
  await other.close();

  // The administrator finds the right withdrawn, and gives it back.
  await page.goto("/#suspended");
  const suspended = page.getByRole("listitem").filter({ hasText: shown });
  await expect(suspended).toHaveCount(1);
  await expect(suspended).toContainText("Retiré par un relecteur");
  await axe(page);
  await page.getByRole("button", { name: `Rétablir le droit de ${shown} sur groupe ${group}` }).click();
  await expect(page.locator("#reviews-admin-result")).toHaveText("Droit rétabli.");
  await expect(suspended).toHaveCount(0);
  expect(person.name).toContain("-28");
  // The refusal of the unknown reviewer.
  await clean(page, [/400/]);
});
