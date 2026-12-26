// Approval end to end (ADR-0031, § 8; two approvals and a ticket,
// ADR-0039): an access outside its window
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
const desktop = process.env.OSTENA_E2E_RDP_RESOURCE ?? "";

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
  await expect(approver.getByText("Un droit y mène, mais il demande un accord en ce moment.")).toBeVisible();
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

test("approbation : deux personnes différentes, un numéro de ticket et le presse-papiers", async ({
  browser,
  page,
}, info) => {
  test.skip(desktop === "" || !database, "pas de ressource RDP ou pas d'accès à la base");
  test.setTimeout(120_000);
  const requester = userFor(info, 23);
  const people = [userFor(info, 24), userFor(info, 25)];

  // Without any rule: the destination is typed.
  await page.goto("/");
  await login(page, requester);
  await expect(home(page)).toBeVisible();
  await page.goto("/#request");
  await page.getByLabel("Destination").selectOption("other");
  await page.getByLabel("Machine", { exact: true }).fill(desktop);
  await page.getByLabel("Compte", { exact: true }).fill("E2E\\adm");
  // The functions offered follow the type of access.
  await page.getByLabel("Type d'accès").selectOption("ssh");
  await expect(page.getByLabel("rediriger des ports")).toBeVisible();
  await page.getByLabel("rediriger des ports").check();
  await page.getByLabel("Type d'accès").selectOption("rdp");
  await expect(page.getByLabel("rediriger des ports")).toHaveCount(0);
  await page.getByLabel("coller vers la machine").check();
  await page.getByLabel("échanger des fichiers par les lecteurs de mon poste").check();
  await page.getByLabel("Raison").fill("Mise à jour planifiée du serveur e2e");
  await axe(page);
  await setTheme(page, "Sombre");
  await page.goBack();
  await expect(page.getByLabel("Raison")).toBeVisible();
  await axe(page);
  await setTheme(page, "Clair");
  await page.goBack();

  // The page was made again: filled for good, without the ticket first.
  await page.getByLabel("Destination").selectOption("other");
  await page.getByLabel("Machine", { exact: true }).fill(desktop);
  await page.getByLabel("Compte", { exact: true }).fill("E2E\\adm");
  await page.getByLabel("coller vers la machine").check();
  await page.getByLabel("échanger des fichiers par les lecteurs de mon poste").check();
  await page.getByLabel("Raison").fill("Mise à jour planifiée du serveur e2e");
  const send = page.getByRole("button", { name: "Envoyer" });
  await send.click();
  await expect(page.getByRole("alert")).toContainText("Cet accès exige un numéro de ticket. (APR-E013)");
  const ticket = page.getByLabel("Numéro de ticket");
  await expect(ticket).toBeFocused();
  await ticket.fill("INC42");
  await send.click();
  await expect(page.getByRole("alert")).toContainText("(APR-E014)");
  await ticket.fill("INC0004242");
  await send.click();
  await expect(page.getByText("Demande envoyée.")).toBeVisible();
  const mine = page.locator("main").locator("section, li").filter({ hasText: "INC0004242" });
  await expect(mine).toContainText("En attente");
  await expect(mine).toContainText("Accords : 0 sur 2");
  await axe(page);

  for (const [i, person] of people.entries()) {
    const context = await browser.newContext({ baseURL: origin, ignoreHTTPSErrors: true, locale: "fr-FR" });
    const approver = await context.newPage();
    await watch(context, approver);
    await approver.goto("/");
    await login(approver, person);
    await approver.getByRole("link", { name: /À valider/ }).click();
    // The other browser of the tests may have a request there too.
    const accept = approver.getByRole("button", {
      name: `Accepter la demande de ${requester.name} pour ${desktop}`,
    });
    const one = approver.getByRole("button", { name: new RegExp(`^${requester.name},`) });
    await expect(accept.or(one).first()).toBeVisible();
    if (await one.isVisible()) {
      await one.click();
    }
    const main = approver.locator("main");
    await expect(main).toContainText("INC0004242");
    await expect(main).toContainText("Avec : transférer des fichiers, coller vers la machine, voir les lecteurs du poste.");
    await expect(approver.locator("#approvals-progress")).toHaveText(
      i === 0
        ? "Accords : 0 sur 2. Deux personnes différentes doivent accepter."
        : `Accords : 1 sur 2, de ${people[0]?.name}.`,
    );
    if (i === 0) {
      await approver.getByLabel("Un mot pour cette personne").fill("Vu avec l'astreinte");
    } else {
      await expect(main).toContainText("« Vu avec l'astreinte »");
    }
    await axe(approver);
    await accept.click();
    await expect(approver.locator("#approvals-result")).toHaveText(
      i === 0 ? "Accord enregistré. Une autre personne doit encore accepter." : "Demande acceptée.",
    );
    // Neither again by the same person.
    await expect(accept).toHaveCount(0);
    await clean(approver);
    await context.close();

    await page.goto("/#home");
    await page.getByRole("link", { name: "Demandes", exact: true }).click();
    if (i === 0) {
      await expect(mine).toContainText(`Accords : 1 sur 2, de ${people[0]?.name}.`);
      await expect(mine).toContainText("En attente");
    } else {
      await expect(mine).toContainText("Acceptée");
      await expect(mine).toContainText(`Accords : 2 sur 2, de ${people[0]?.name}, ${people[1]?.name}.`);
      await axe(page);
    }
  }
  // The two refusals of the ticket.
  await clean(page, [/400/]);
});
