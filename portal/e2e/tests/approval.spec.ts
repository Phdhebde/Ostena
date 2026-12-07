// Simple approval end to end (ADR-0031, § 8): an access outside its window
// is asked for from the catalogue, approved by a second account of the
// role policy, then opened; the session ends with the temporary rule.
// Zero request elsewhere, zero CSP violation, axe in both themes.
import { expect, test } from "@playwright/test";
import { axe, clean, database, login, origin, sql, userFor, watch } from "./common";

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
  test.setTimeout(120_000);
  const requester = userFor(info, 15);

  // The requester: a rule whose window is closed (tests/portal/e2e.sh).
  await page.goto("/");
  await login(page, requester);
  await expect(page.getByRole("heading", { name: "Catalogue" })).toBeVisible();
  const row = page.getByRole("row", { name: new RegExp(resource) });
  await expect(row).toContainText("SSH : hors fenêtre");
  await expect(page.getByRole("button", { name: `Ouvrir un terminal SSH sur ${target}` })).toHaveCount(0);
  await axe(page);
  await page.getByRole("button", { name: `Demander un accès SSH à ${target}` }).click();

  // The form, filled from the catalogue; the reason is required.
  await expect(page.getByRole("heading", { name: "Mes demandes" })).toBeVisible();
  await expect(page.getByLabel("Ressource")).toHaveValue(resource);
  await expect(page.getByLabel("Compte")).toHaveValue(account);
  await expect(page.getByLabel("Motif")).toBeFocused();
  await page.getByLabel("Motif").fill("Intervention planifiée sur le service e2e");
  await page.getByRole("button", { name: "Envoyer la demande" }).click();
  await expect(page.locator("#requests-result")).toHaveText("Demande envoyée.");
  const mine = page.getByRole("row", { name: new RegExp(target) });
  await expect(mine).toContainText("En attente");
  await page.getByLabel("Thème").selectOption("dark");
  await axe(page);
  await page.getByLabel("Thème").selectOption("light");

  // The approver, of the role policy, in a browser of their own.
  const other = await browser.newContext({ baseURL: origin, ignoreHTTPSErrors: true, locale: "fr-FR" });
  const approver = await other.newPage();
  await watch(other, approver);
  await approver.goto("/");
  await login(approver, userFor(info, 16));
  const link = approver.getByRole("link", { name: /Approbations/ });
  await expect(link).toContainText("1 en attente");
  await link.click();
  await expect(approver.getByRole("heading", { name: "Approbations" })).toBeVisible();
  await expect(approver.getByRole("heading", { name: target })).toBeVisible();
  await expect(approver.getByText("Intervention planifiée sur le service e2e")).toBeVisible();
  await expect(approver.getByText("Hors fenêtre horaire")).toBeVisible();
  await axe(approver);
  await approver.getByLabel("Thème").selectOption("dark");
  await axe(approver);
  await approver
    .getByRole("button", { name: `Approuver l'accès à ${target} demandé par ${requester.name}` })
    .click();
  await expect(approver.locator("#approvals-result")).toHaveText("Demande approuvée.");
  await expect(approver.getByText("Aucune demande en attente.")).toBeVisible();
  await clean(approver);
  await other.close();

  // The temporary rule ends in 25 s (aged in the database: an approval
  // lasts 15 min at least).
  sql(`UPDATE access_rule SET valid_until = extract(epoch FROM now())::bigint + 25
        WHERE request_id = (SELECT q.id FROM access_request q JOIN app_user u ON u.id = q.requester_id
                             WHERE u.name = '${requester.name}' AND q.state = 'approved')`);

  // The requester sees the decision, then opens the terminal.
  await page.getByRole("button", { name: "Actualiser" }).click();
  await expect(mine).toContainText("Approuvée");
  await page.getByRole("link", { name: "Catalogue" }).click();
  await expect(page.getByText("Client de session prêt (protocole ostena-frame v2).")).toBeVisible();
  await page.getByRole("button", { name: `Ouvrir un terminal SSH sur ${target}` }).click();
  await expect(page.getByRole("status")).toContainText("Session ouverte", { timeout: 10_000 });

  // Cut at the end of the validity.
  await expect(page.getByRole("status")).toContainText("La durée maximale de la session est atteinte.", {
    timeout: 45_000,
  });
  await page.getByRole("button", { name: "Retour" }).click();
  await expect(page.getByRole("heading", { name: "Catalogue" })).toBeVisible();
  await clean(page);
});
