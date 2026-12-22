// Simple approval end to end (ADR-0031, § 8): an access outside its window
// is asked for from the home page, approved by a second account of the
// role policy, then opened; the session ends with the temporary rule.
// Zero request elsewhere, zero CSP violation, axe in both themes.
import { expect, test } from "@playwright/test";
import {
  axe,
  clean,
  database,
  enter,
  home,
  login,
  origin,
  sessionOpen,
  sessionStatus,
  setTheme,
  sql,
  tile,
  userFor,
  watch,
} from "./common";

const resource = process.env.OSTENA_E2E_SSH_RESOURCE ?? "";
const account = process.env.OSTENA_E2E_SSH_ACCOUNT ?? "";
const ssh = resource !== "" && account !== "";
const target = `${account}@${resource}`;

test.beforeEach(async ({ context, page }) => {
  await watch(context, page);
});

test("approbation : demande hors fenêtre, approuvée par un second compte, session coupée à la fin", async ({
  browser,
  page,
}, info) => {
  test.skip(!ssh || !database, "pas de cible SSH ou pas d'accès à la base");
  // The cut comes about 25 s after the approval.
  test.setTimeout(150_000);
  const requester = userFor(info, 15);

  // The requester: a rule whose window is closed (tests/portal/e2e.sh).
  await page.goto("/");
  await login(page, requester);
  await expect(home(page)).toBeVisible();
  await expect(tile(page, resource)).toContainText("Fermé à cette heure. Demander");
  await axe(page);
  await enter(page, resource);

  // The sentence, filled from the destination; the reason is required.
  await expect(page.getByLabel("Destination").locator("option:checked")).toHaveText(resource);
  await expect(page.getByText(`Compte ${target}, SSH`)).toBeVisible();
  const reason = page.getByLabel("Raison");
  await expect(reason).toBeFocused();
  await axe(page);
  await reason.fill("Intervention planifiée sur le service e2e");
  await page.getByRole("button", { name: "Envoyer" }).click();
  await expect(page.getByText("Demande envoyée.")).toBeVisible();
  const mine = page.locator("main").locator("section, li").filter({ hasText: target });
  await expect(mine).toContainText("En attente");
  await setTheme(page, "Sombre");
  await page.getByRole("link", { name: "Demandes", exact: true }).click();
  await expect(mine).toContainText("En attente");
  await axe(page);
  await setTheme(page, "Clair");
  // The requester waits on this page: the decision comes to it.
  await page.getByRole("link", { name: "Demandes", exact: true }).click();
  await expect(mine).toContainText("En attente");

  // The approver, of the role policy, in a browser of their own.
  const other = await browser.newContext({ baseURL: origin, ignoreHTTPSErrors: true, locale: "fr-FR" });
  const approver = await other.newPage();
  await watch(other, approver);
  await approver.goto("/");
  await login(approver, userFor(info, 16));
  const link = approver.getByRole("link", { name: /À valider/ });
  await expect(link).toContainText("1 en attente");
  await link.click();
  await expect(
    approver.getByRole("heading", { name: new RegExp(`${requester.name} veut aller sur ${resource} pendant 1 h`) }),
  ).toBeFocused();
  await expect(approver.getByText(target)).toBeVisible();
  await expect(approver.getByText("Intervention planifiée sur le service e2e")).toBeVisible();
  await expect(approver.getByText("Hors de ses heures habituelles.")).toBeVisible();
  await axe(approver);
  await setTheme(approver, "Sombre");
  await link.click();
  await expect(approver.getByText(target)).toBeVisible();
  await axe(approver);
  await approver
    .getByRole("button", { name: `Accepter la demande de ${requester.name} pour ${resource}` })
    .click();
  await expect(approver.locator("#approvals-result")).toHaveText("Demande acceptée.");
  await expect(approver.getByRole("heading", { name: "Tout est décidé" })).toBeVisible();
  await clean(approver);
  await other.close();

  // Without any action of the requester (read every 30 s).
  await expect(mine).toContainText("Acceptée", { timeout: 45_000 });

  // The temporary rule ends in 25 s (aged in the database: an approval
  // lasts 15 min at least).
  sql(`UPDATE access_rule SET valid_until = extract(epoch FROM now())::bigint + 25
        WHERE request_id = (SELECT q.id FROM access_request q JOIN app_user u ON u.id = q.requester_id
                             WHERE u.name = '${requester.name}' AND q.state = 'approved')`);

  // The requester opens the terminal.
  await page.getByRole("link", { name: "Accueil", exact: true }).click();
  await enter(page, resource);
  await sessionOpen(page);

  // Cut at the end of the validity.
  await expect(sessionStatus(page)).toContainText("La durée maximale de la session est atteinte.", {
    timeout: 45_000,
  });
  await expect(page.getByRole("heading", { name: "Le temps est écoulé" })).toBeFocused();
  await page.getByRole("button", { name: "Aller ailleurs" }).click();
  await expect(home(page)).toBeVisible();
  // The right ended with the session: the page no longer offers it.
  await expect(tile(page, resource)).toContainText("Fermé à cette heure. Demander");
  await clean(page);
});
