// An emergency access end to end (ADR-0039, section 11): opened at once
// from the home page with a reason and a recent authentication, the
// terminal follows; ended by its user, then reviewed by a second account
// of the role policy. Zero request elsewhere, zero CSP violation, axe in
// both themes.
import { expect, test } from "@playwright/test";
import {
  axe,
  belled,
  clean,
  database,
  enter,
  home,
  login,
  origin,
  quit,
  sessionOpen,
  setTheme,
  sql,
  tile,
  userFor,
  watch,
} from "./common";
import { totp } from "./totp.mjs";

const resource = process.env.OSTENA_E2E_SSH_RESOURCE ?? "";
const account = process.env.OSTENA_E2E_SSH_ACCOUNT ?? "";
const target = `${account}@${resource}`;

test.beforeEach(async ({ context, page }) => {
  await watch(context, page);
});

test("urgence : ouverte sans accord, terminée, revue par un second compte", async ({ browser, page }, info) => {
  test.skip(resource === "" || account === "" || !database, "pas de cible SSH ou pas d'accès à la base");
  test.setTimeout(120_000);
  const user = userFor(info, 29);
  const reviewer = userFor(info, 30);

  await page.goto("/");
  await login(page, user);
  await expect(home(page)).toBeVisible();
  // A click still leads to a request, which says that there is another way.
  await expect(tile(page, resource)).toContainText("Fermé à cette heure. Demander");
  await enter(page, resource);
  await expect(page.getByRole("button", { name: "Ouvrir en urgence, 30 min" })).toBeVisible();
  await page.getByRole("link", { name: "Accueil", exact: true }).click();

  // From the details: what it costs is said first.
  await tile(page, resource).getByRole("button", { name: /^Détails de/ }).click();
  await axe(page);
  await page.getByRole("button", { name: "Terminal : ouvrir en urgence, 30 min" }).click();
  const dialog = page.getByRole("dialog", { name: `Aller sur ${resource} en urgence` });
  await expect(dialog).toContainText("Une alerte est envoyée");
  const reason = dialog.getByLabel("Raison");
  await expect(reason).toBeFocused();
  await axe(page);
  await reason.fill("Sauvegarde perdue, astreinte seule e2e");
  await dialog.getByLabel("Numéro de ticket").fill("INC42");
  const open = dialog.getByRole("button", { name: "Ouvrir en urgence" });
  await open.click();
  await expect(dialog.getByRole("alert")).toContainText("(EMG-E009)");
  await dialog.getByLabel("Numéro de ticket").fill("INC0004243");

  // Two minutes for a local account: the two factors are asked again.
  sql(`UPDATE web_session SET authenticated_at = authenticated_at - 180
        WHERE login_session_id IN (SELECT l.id FROM login_session l JOIN app_user u ON u.id = l.user_id
                                    WHERE u.name = '${user.name}')`);
  sql(`UPDATE user_credential SET totp_last_step = 0
        WHERE user_id = (SELECT id FROM app_user WHERE name = '${user.name}')`);
  await open.click();
  const again = page.getByRole("dialog", { name: "C'est bien vous ?" });
  await again.getByLabel("Mot de passe").fill(user.password);
  await axe(page);
  await again.getByLabel("Code à six chiffres").fill(totp(user.secret));
  await again.getByRole("button", { name: "Confirmer", exact: true }).click();

  // Straight to the terminal, then back.
  await sessionOpen(page);
  await quit(page, resource);
  await page.getByRole("link", { name: "Historique", exact: true }).click();
  await expect(page.locator("main li").filter({ hasText: target }).first()).toContainText("Urgence");
  await axe(page);

  await page.getByRole("link", { name: "Mes demandes", exact: true }).click();
  const mine = page.locator("main section").filter({ hasText: target });
  await expect(mine).toContainText("Ouvert");
  await expect(mine).toContainText("INC0004243");
  await expect(mine).toContainText("Non vérifié.");
  await axe(page);
  await mine.getByRole("button", { name: `Mettre fin à l'accès d'urgence sur ${resource}` }).click();
  await expect(page.getByText("Accès d'urgence terminé.")).toBeVisible();
  await expect(mine).toContainText("À revoir");
  await expect(mine.getByRole("button")).toHaveCount(0);

  // Someone else reviews it.
  const other = await browser.newContext({ baseURL: origin, ignoreHTTPSErrors: true, locale: "fr-FR" });
  const second = await other.newPage();
  await watch(other, second);
  await second.goto("/");
  await login(second, reviewer);
  await (await belled(second, /accès d'urgence à relire/)).click();
  const card = second.locator("main section").filter({ hasText: user.name });
  await expect(card).toContainText("Sauvegarde perdue, astreinte seule e2e");
  await axe(second);
  await setTheme(second, "Sombre");
  await second.goto("/#emergencies");
  await expect(card).toBeVisible();
  await axe(second);
  const justified = card.getByRole("button", { name: /^Justifié/ });
  await justified.click();
  await expect(card.getByRole("alert")).toContainText("Écrivez ce que vous avez vérifié");
  await card.getByLabel("Ce que vous avez vérifié").fill("Enregistrement relu avec l'astreinte");
  await justified.click();
  await expect(second.locator("#emergencies-result")).toHaveText("Revue enregistrée.");
  await expect(second.locator("main li").filter({ hasText: user.name })).toContainText("Justifié");
  await axe(second);
  await clean(second);
  await other.close();

  await page.getByRole("link", { name: "Accueil", exact: true }).click();
  await expect(tile(page, resource)).toContainText("Fermé à cette heure. Demander");
  await page.getByRole("link", { name: "Mes demandes", exact: true }).click();
  await expect(page.locator("main li").filter({ hasText: target })).toContainText(`revu par ${reviewer.name}`);
  // The refused ticket, and the authentication asked again.
  await clean(page, [/400/, /401/]);
});
