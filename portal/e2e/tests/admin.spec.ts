// The groups of accounts end to end (ADR-0020, PR 16b): an
// administrator creates a group of accounts, is asked the two factors again
// once the authentication is older than five minutes (WEB-E007), then adds
// and removes a member. Zero request elsewhere, zero CSP violation, axe.
import { expect, test, type Page } from "@playwright/test";
import { administer, axe, clean, database, home, login, sql, userFor, watch, choose } from "./common";
import { totp } from "./totp.mjs";

const resource = process.env.OSTENA_E2E_SSH_RESOURCE ?? "";
const account = process.env.OSTENA_E2E_SSH_ACCOUNT ?? "";

test.beforeEach(async ({ context, page }) => {
  await watch(context, page);
});

/** The login session of the page, as the core gives it. */
async function loginSession(page: Page): Promise<string> {
  const id = await page.evaluate(async () => {
    const response = await fetch("/api/v1/session", { headers: { Accept: "application/json" } });
    return ((await response.json()) as { login_session: string }).login_session;
  });
  if (!/^[0-9a-f-]{36}$/.test(id)) {
    throw new Error(`session de connexion inattendue : ${id}`);
  }
  return id;
}

test("administration : groupe de comptes, authentification récente, membres", async ({ page }, info) => {
  test.skip(!database, "pas d'accès à la base (OSTENA_E2E_PSQL)");
  const user = userFor(info, 12);
  const group = `e2e-${info.project.name}`;
  await page.goto("/");
  await login(page, user);
  await expect(home(page)).toBeVisible();

  await page.getByRole("navigation").getByRole("link", { name: "Administration" }).click();
  await expect(page.locator("#titre-overview")).toBeFocused();
  await administer(page, "Utilisateurs");
  await expect(page.getByRole("heading", { name: "Utilisateurs", level: 1 })).toBeFocused();
  await administer(page, "Destinations");
  await expect(page.getByRole("heading", { name: "Destinations", level: 1 })).toBeFocused();
  await axe(page);
  await page.getByRole("link", { name: "Voir les groupes de comptes" }).click();
  await expect(page.getByRole("heading", { name: "Groupes de comptes", level: 1 })).toBeFocused();
  await expect(page.getByRole("navigation", { name: "Administration" }).getByRole("link", { name: "Destinations" })).toHaveAttribute("aria-current", "page");
  // The breadcrumb: the part of the menu, the entry, then the page.
  const trail = page.getByRole("navigation", { name: "Fil d'Ariane" });
  await expect(trail.getByRole("listitem")).toHaveText(["Administration", "Machines", "Destinations", "Groupes de comptes"]);
  await expect(trail.getByText("Groupes de comptes")).toHaveAttribute("aria-current", "page");
  await axe(page);

  // Just signed in: the creation applies at once.
  await page.locator("#group-name").fill(group);
  await page.getByRole("button", { name: "Créer" }).click();
  await expect(page.getByRole("status").filter({ hasText: "Groupe de comptes créé." })).toBeVisible();
  await expect(page.getByText("Aucun compte dans ce groupe.")).toBeVisible();

  // Ten minutes later, for the core: a change that grants asks the two
  // factors again, then applies.
  const id = await loginSession(page);
  sql(`UPDATE web_session SET authenticated_at = authenticated_at - 600 WHERE login_session_id = '${id}'`);
  // The code of the login is accepted again (a step is accepted once).
  sql(`UPDATE user_credential SET totp_last_step = 0
         WHERE user_id = (SELECT user_id FROM login_session WHERE id = '${id}')`);
  await page.locator("#group-name").fill(`${group}-b`);
  await page.getByRole("button", { name: "Créer" }).click();
  await expect(page.getByRole("heading", { name: "C'est bien vous ?" })).toBeVisible();
  const password = page.locator("#reauth-password");
  await expect(password).toBeFocused();
  await axe(page);
  await password.fill(user.password);
  await page.locator("#reauth-totp").fill(totp(user.secret, 1));
  await page.getByRole("button", { name: "Confirmer", exact: true }).click();
  await expect(page.getByRole("status").filter({ hasText: "Groupe de comptes créé." })).toBeFocused();
  await expect(page.getByRole("button", { name: new RegExp(`^${group}-b`) })).toBeVisible();
  await expect(page.getByRole("heading", { name: "C'est bien vous ?" })).toHaveCount(0);

  if (resource !== "" && account !== "") {
    // A member, then its removal (which needs no recent authentication).
    await page.getByRole("button", { name: new RegExp(`^${group} `) }).click();
    await choose(page, "Ajouter un compte", resource, `${account}@${resource}`);
    await page.getByRole("form", { name: "Ajouter un compte" }).getByRole("button", { name: "Ajouter au groupe" }).click();
    await expect(page.getByRole("status").filter({ hasText: "Compte ajouté au groupe." })).toBeVisible();
    const remove = page.getByRole("button", { name: `Retirer ${account}@${resource} du groupe ${group}` });
    await expect(remove).toBeVisible();
    await page.emulateMedia({ colorScheme: "dark" });
    await axe(page);
    await remove.click();
    await expect(page.getByRole("status").filter({ hasText: "Compte retiré du groupe." })).toBeFocused();
    await expect(remove).toHaveCount(0);
  }

  // A name already taken: the code of the inventory, translated.
  await page.locator("#group-name").fill(group);
  await page.getByRole("button", { name: "Créer" }).click();
  await expect(page.getByRole("alert")).toContainText("Ce nom est déjà pris");
  await expect(page.getByRole("alert")).toContainText("(CORE-E012)");
  await expect(page.locator("#group-name")).toBeFocused();
  await expect(page.locator("#group-name")).toHaveAttribute("aria-invalid", "true");
  await page.locator("#group-name").fill("Équipe Web");
  await page.getByRole("button", { name: "Créer" }).click();
  await expect(page.getByRole("alert")).toContainText("minuscules sans accent");
  await axe(page);
  // The refused calls (401 for WEB-E007, 409) are reported by the browser
  // in the console.
  await clean(page, [/400/, /401/, /409/]);
});
