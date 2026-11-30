// Security keys end to end (ADR-0021, PR 15 part 4): a virtual
// authenticator of Chromium (DevTools protocol, user verification on)
// registers a key in the portal, signs in with the password and the key
// instead of the code, then confirms a removal asked again after five
// minutes (WEB-E007). Zero request elsewhere, zero CSP violation, axe.
import { expect, test, type BrowserContext, type Page } from "@playwright/test";
import { axe, clean, database, login, sql, userFor, watch } from "./common";

test.beforeEach(async ({ context, page }) => {
  await watch(context, page);
});

/** A platform authenticator with resident keys and user verification,
 *  which answers without a touch. */
async function virtualAuthenticator(context: BrowserContext, page: Page) {
  const cdp = await context.newCDPSession(page);
  await cdp.send("WebAuthn.enable");
  await cdp.send("WebAuthn.addVirtualAuthenticator", {
    options: {
      protocol: "ctap2",
      transport: "internal",
      hasResidentKey: true,
      hasUserVerification: true,
      isUserVerified: true,
      automaticPresenceSimulation: true,
    },
  });
}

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

test("clé de sécurité : enregistrement, connexion, retrait après ré-authentification", async ({
  context,
  page,
  browserName,
}, info) => {
  test.skip(browserName !== "chromium", "authentificateur virtuel : Chromium seulement (DevTools)");
  test.skip(!database, "pas d'accès à la base (OSTENA_E2E_PSQL)");
  const user = userFor(info, 13);
  await page.goto("/");
  await virtualAuthenticator(context, page);
  await login(page, user);
  await expect(page.getByRole("heading", { name: "Catalogue" })).toBeVisible();

  // Just signed in: the registration applies at once.
  await page.getByRole("link", { name: "Clés de sécurité" }).click();
  await expect(page.getByRole("heading", { name: "Clés de sécurité", level: 1 })).toBeFocused();
  await expect(page.getByText("Aucune clé de sécurité enregistrée.")).toBeVisible();
  await axe(page);
  await page.getByLabel("Nom", { exact: true }).fill("Clé bleue");
  await page.getByRole("button", { name: "Enregistrer", exact: true }).click();
  await expect(page.getByRole("status").filter({ hasText: "Clé de sécurité enregistrée." })).toBeVisible();
  const row = page.getByRole("row", { name: /Clé bleue/ });
  await expect(row).toContainText("ES256");
  await expect(row).toContainText("Jamais");
  await axe(page);

  // Signed out, then in again with the password and the key.
  await page.getByRole("button", { name: "Se déconnecter" }).click();
  await expect(page.getByRole("heading", { name: "Connexion au bastion" })).toBeVisible();
  await page.getByLabel("Identifiant").fill(user.name);
  await page.getByLabel("Mot de passe").fill(user.password);
  await page.getByRole("radio", { name: "Clé de sécurité" }).check();
  await expect(page.getByLabel("Code à usage unique")).toHaveCount(0);
  await axe(page);
  await page.getByRole("button", { name: "Se connecter" }).click();
  // Back on the view of the address (#keys), the key now used.
  await expect(page.getByRole("heading", { name: "Clés de sécurité", level: 1 })).toBeVisible();
  await expect(row).not.toContainText("Jamais");

  // Ten minutes later, for the core: the removal asks again, and the key
  // (with the password) confirms it.
  const id = await loginSession(page);
  sql(`UPDATE web_session SET authenticated_at = authenticated_at - 600 WHERE login_session_id = '${id}'`);
  await page.getByRole("button", { name: "Retirer la clé Clé bleue" }).click();
  await expect(page.getByRole("heading", { name: "Confirmer votre identité" })).toBeVisible();
  await expect(page.locator("#reauth-password")).toBeFocused();
  await axe(page);
  await page.locator("#reauth-password").fill(user.password);
  await page.getByRole("button", { name: "Confirmer avec une clé de sécurité" }).click();
  await expect(page.getByRole("status").filter({ hasText: "Clé de sécurité retirée." })).toBeFocused();
  await expect(page.getByText("Aucune clé de sécurité enregistrée.")).toBeVisible();
  await expect(page.getByRole("heading", { name: "Confirmer votre identité" })).toHaveCount(0);
  // The refused removal (401, WEB-E007) is reported by the browser.
  await clean(page, [/401/]);
});
