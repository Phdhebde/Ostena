// The M3 demonstration (lab/demo-m3.sh), approval (ADR-0031): an access
// outside its hours is asked for, approved by a second account, opened,
// used until the end of the approved range, then cut by the bastion. The
// range is the shortest there is, 15 minutes, played in real time.
import { expect, test } from "@playwright/test";
import { Measures, login, shot, tile, userOf } from "./common";

const [resource = "", account = ""] = (process.env.OSTENA_DEMO_SSH ?? "").split(" ");
const origin = process.env.OSTENA_DEMO_ORIGIN ?? "";
const requester = userOf("OSTENA_DEMO_USER");
const m = new Measures("portal-approval");
const REASON = "Intervention planifiée, démonstration M3";

test("demande hors fenêtre, approbation, coupure à la fin", async ({ browser, page }) => {
  test.setTimeout(25 * 60_000);
  await login(page, requester);
  await expect(tile(page, resource)).toContainText("Fermé à cette heure. Demander");
  await shot(page, "50-ferme");
  await tile(page, resource).click();
  await page.getByLabel("Durée").selectOption("900");
  await page.getByLabel("Raison").fill(REASON);
  await shot(page, "51-demande");
  await page.getByRole("button", { name: "Envoyer" }).click();
  await expect(page.getByText("Demande envoyée.")).toBeVisible();

  const other = await browser.newContext({
    baseURL: origin,
    ignoreHTTPSErrors: true,
    locale: "fr-FR",
    viewport: { width: 1280, height: 900 },
    recordVideo: { dir: test.info().outputPath("approver"), size: { width: 1280, height: 900 } },
  });
  const approver = await other.newPage();
  await login(approver, userOf("OSTENA_DEMO_APPROVER"));
  await approver.getByRole("navigation").getByRole("link", { name: "Administration" }).click();
  const menu = approver.getByRole("navigation", { name: "Administration" });
  // In a part of the menu that may be folded.
  const wanted = approver.getByRole("link", { name: /^Demandes à valider/, includeHidden: true });
  const kept = menu.locator(wanted);
  await expect(kept).toHaveCount(1);
  if (!(await kept.isVisible())) {
    await menu.locator(".side-part", { has: wanted }).getByRole("button").click();
  }
  await kept.click();
  await expect(approver.getByText(REASON)).toBeVisible();
  await shot(approver, "52-a-valider");
  await approver
    .getByRole("button", { name: `Accepter la demande de ${requester.name} pour ${resource}` })
    .click();
  await expect(approver.locator("#approvals-result")).toHaveText("Demande acceptée.");
  const approved = Date.now();
  await shot(approver, "53-acceptee");
  await other.close();

  // The requester waited on the page of the requests: the decision comes to
  // it, without any action.
  await expect(page.locator("main").locator("section, li").filter({ hasText: `${account}@${resource}` })).toContainText(
    "Acceptée",
    { timeout: 45_000 },
  );
  m.set("decision_shown_ms", Date.now() - approved);
  await shot(page, "53-demande-acceptee");
  await page.getByRole("link", { name: "Accueil", exact: true }).click();
  await tile(page, resource).click();
  const status = page.locator(".session .status");
  await expect(status).toHaveAttribute("data-state", "open", { timeout: 60_000 });
  m.set("opened_after_approval_ms", Date.now() - approved);
  await page.keyboard.type("echo session approuvee");
  await page.keyboard.press("Enter");
  await page.waitForTimeout(2000);
  await shot(page, "54-session");
  // Used until the end: the cut is not the one of an idle session.
  const end = approved + 15 * 60_000;
  while (Date.now() < end - 20_000) {
    await expect(status, "session coupée avant la fin").toHaveAttribute("data-state", "open");
    await page.keyboard.type("date");
    await page.keyboard.press("Enter");
    await page.waitForTimeout(20_000);
  }
  await expect(page.getByRole("heading", { name: "Le temps est écoulé" })).toBeVisible({ timeout: 90_000 });
  m.set("cut_after_end_ms", Date.now() - end);
  await shot(page, "55-coupee");
  await page.getByRole("button", { name: "Aller ailleurs" }).click();
  await expect(tile(page, resource)).toContainText("Fermé à cette heure. Demander");
  await shot(page, "56-referme");
});
