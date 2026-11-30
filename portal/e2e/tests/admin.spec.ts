// The administration of the inventory end to end (ADR-0020, PR 16b): an
// administrator creates a group of accounts, is asked the two factors again
// once the authentication is older than five minutes (WEB-E007), then adds
// and removes a member. Zero request elsewhere, zero CSP violation, axe.
import { execFileSync } from "node:child_process";
import { expect, test, type Page } from "@playwright/test";
import { axe, clean, login, userFor, watch } from "./common";
import { totp } from "./totp.mjs";

const resource = process.env.OSTENA_E2E_SSH_RESOURCE ?? "";
const account = process.env.OSTENA_E2E_SSH_ACCOUNT ?? "";
/** psql and its arguments for the database of the core (tests/portal/e2e.sh). */
const psql = JSON.parse(process.env.OSTENA_E2E_PSQL ?? "[]") as string[];

test.beforeEach(async ({ context, page }) => {
  await watch(context, page);
});

/** Runs `sql` in the database of the core. */
function sql(statement: string) {
  const [command = "psql", ...args] = psql;
  execFileSync(command, [...args, "-q", "-c", statement]);
}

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
  test.skip(psql.length === 0, "pas d'accès à la base (OSTENA_E2E_PSQL)");
  const user = userFor(info, 12);
  const group = `e2e-${info.project.name}`;
  await page.goto("/");
  await login(page, user);
  await expect(page.getByRole("heading", { name: "Catalogue" })).toBeVisible();

  await page.getByRole("link", { name: "Administration" }).click();
  await expect(page.getByRole("heading", { name: "Administration de l'inventaire" })).toBeFocused();
  await expect(page.getByRole("link", { name: "Administration" })).toHaveAttribute("aria-current", "page");
  await axe(page);

  // Just signed in: the creation applies at once.
  await page.locator("#group-name").fill(group);
  await page.getByRole("button", { name: "Créer" }).click();
  await expect(page.getByRole("status").filter({ hasText: "Groupe de comptes créé." })).toBeVisible();
  await expect(page.getByRole("row", { name: new RegExp(group) })).toContainText("Aucun membre.");

  // Ten minutes later, for the core: a change that grants asks the two
  // factors again, then applies.
  const id = await loginSession(page);
  sql(`UPDATE web_session SET authenticated_at = authenticated_at - 600 WHERE login_session_id = '${id}'`);
  // The code of the login is accepted again (a step is accepted once).
  sql(`UPDATE user_credential SET totp_last_step = 0
         WHERE user_id = (SELECT user_id FROM login_session WHERE id = '${id}')`);
  await page.locator("#group-name").fill(`${group}-b`);
  await page.getByRole("button", { name: "Créer" }).click();
  await expect(page.getByRole("heading", { name: "Confirmer votre identité" })).toBeVisible();
  const password = page.locator("#reauth-password");
  await expect(password).toBeFocused();
  await axe(page);
  await password.fill(user.password);
  await page.locator("#reauth-totp").fill(totp(user.secret, 1));
  await page.getByRole("button", { name: "Confirmer et appliquer" }).click();
  await expect(page.getByRole("status").filter({ hasText: "Groupe de comptes créé." })).toBeFocused();
  await expect(page.getByRole("row", { name: new RegExp(`${group}-b`) })).toBeVisible();
  await expect(page.getByRole("heading", { name: "Confirmer votre identité" })).toHaveCount(0);

  if (resource !== "" && account !== "") {
    // A member, then its removal (which needs no recent authentication).
    await page.locator("#member-group").selectOption(group);
    await page.locator("#member-account").selectOption(`${account}@${resource}`);
    await page.getByRole("form", { name: "Ajouter un compte à un groupe" }).getByRole("button").click();
    await expect(page.getByRole("status").filter({ hasText: "Compte ajouté au groupe." })).toBeVisible();
    const remove = page.getByRole("button", { name: `Retirer ${account}@${resource} du groupe ${group}` });
    await expect(remove).toBeVisible();
    await page.getByLabel("Thème").selectOption("dark");
    await axe(page);
    await remove.click();
    await expect(page.getByRole("status").filter({ hasText: "Compte retiré du groupe." })).toBeFocused();
    await expect(remove).toHaveCount(0);
  }

  // A name already taken: the code of the inventory, translated.
  await page.locator("#group-name").fill(group);
  await page.getByRole("button", { name: "Créer" }).click();
  await expect(page.getByRole("alert")).toContainText("(CORE-E012)");
  // The refused calls (401 for WEB-E007, 409) are reported by the browser
  // in the console.
  await clean(page, [/401/, /409/]);
});
