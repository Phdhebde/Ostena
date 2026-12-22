// The signed-in portal end to end (ADR-0020, PR 16): the catalogue and its
// two-click launch, the sessions of the user, the second language, the
// keyboard alone, the expiry of the session and its revocation by an
// administrator, which cuts the open terminal. Zero request elsewhere,
// zero CSP violation, axe in both themes and both languages.
import { expect, test, type Locator, type Page } from "@playwright/test";
import { axe, clean, database, login, origin, sql, userFor, watch } from "./common";
import { totp } from "./totp.mjs";

const resource = process.env.OSTENA_E2E_SSH_RESOURCE ?? "";
const account = process.env.OSTENA_E2E_SSH_ACCOUNT ?? "";
const ssh = resource !== "" && account !== "";

test.beforeEach(async ({ context, page }) => {
  await watch(context, page);
});

/** The text shown by the terminal. */
async function screen(page: Page): Promise<string> {
  return (await page.locator(".xterm-rows").textContent()) ?? "";
}

/** The login session of the page, as the core gives it. */
async function loginSession(page: Page): Promise<string> {
  return page.evaluate(async () => {
    const response = await fetch("/api/v1/session", { headers: { Accept: "application/json" } });
    return ((await response.json()) as { login_session: string }).login_session;
  });
}

/** Presses Tab (or `key`) until `target` has the focus: the keyboard
 *  reaches it. Backwards for the header from the content: a browser need
 *  not wrap from the end of the page to its start (Firefox leaves it). */
async function tabTo(page: Page, target: Locator, max = 30, key = "Tab") {
  for (let i = 0; i < max; i += 1) {
    if (await target.evaluate((el) => el === document.activeElement)) {
      return;
    }
    await page.keyboard.press(key);
  }
  await expect(target).toBeFocused();
}

test("catalogue : lancement en deux clics, puis mes sessions", async ({ page }, info) => {
  test.skip(!ssh, "pas de cible SSH");
  const user = userFor(info, 7);
  await page.goto("/");
  await login(page, user);
  // First click: the catalogue is the page after the login.
  await expect(page.getByRole("heading", { name: "Catalogue" })).toBeVisible();
  // Not an administrator: no administration in the navigation.
  await expect(page.getByRole("link", { name: "Administration" })).toHaveCount(0);
  const row = page.getByRole("row", { name: new RegExp(`${resource}`) });
  await expect(row).toContainText(account);
  await expect(row).toContainText("Terminal SSH");
  await axe(page);

  // The filter is applied by the core.
  await page.getByLabel("Filtrer").fill("absente");
  await page.getByRole("button", { name: "Chercher" }).click();
  await expect(page.getByText("Aucun accès ne correspond au filtre.")).toBeVisible();
  await page.getByLabel("Filtrer").fill(`${account}@${resource}`);
  await page.getByRole("button", { name: "Chercher" }).click();
  await expect(page.getByText("1 compte(s) affiché(s).")).toBeVisible();

  // The dark theme, chosen in the portal, applies at once.
  await page.getByLabel("Thème").selectOption("dark");
  expect(await page.evaluate(() => document.documentElement.dataset.theme)).toBe("dark");
  expect(await page.evaluate(() => getComputedStyle(document.body).backgroundColor)).toBe("rgb(21, 16, 18)");
  await axe(page);

  // Second click: the terminal.
  await expect(page.getByText("Client de session prêt (protocole ostena-frame v2).")).toBeVisible();
  await page.getByRole("button", { name: `Ouvrir un terminal SSH sur ${account}@${resource}` }).click();
  await expect(page.getByRole("status")).toContainText("Session ouverte", { timeout: 10_000 });
  await page.keyboard.type("echo catalogue-$((40+2))");
  await page.keyboard.press("Enter");
  await expect.poll(async () => screen(page)).toContain("catalogue-42");
  await page.getByRole("button", { name: "Fermer la session" }).click();
  await expect(page.getByRole("status")).toContainText("La session est terminée.");
  await page.getByRole("button", { name: "Retour" }).click();
  await expect(page.getByRole("heading", { name: "Catalogue" })).toBeFocused();

  // My sessions: the one just closed, from the portal, recorded.
  await page.getByRole("link", { name: "Mes sessions" }).click();
  await expect(page.getByRole("heading", { name: "Mes sessions" })).toBeFocused();
  const session = page.getByRole("row", { name: new RegExp(`${account}@${resource}`) }).first();
  await expect(session).toContainText("Portail");
  await expect
    .poll(async () => {
      await page.getByRole("button", { name: "Actualiser" }).click();
      return (await session.textContent()) ?? "";
    })
    .toMatch(/Fermée le .* : terminée.*Scellé/);
  await axe(page);

  // The transcript, replayed in a terminal that only shows (ADR-0016):
  // the output of the command typed above, then the end of the replay.
  await session.getByRole("button", { name: `Rejouer la session ${account}@${resource}` }).click();
  await expect(page.getByRole("heading", { name: /Rejeu/ })).toBeVisible();
  const replayed = page.getByRole("region", { name: `Terminal enregistré de la session ${account}@${resource}` });
  await expect(replayed).toBeVisible();
  await page.getByLabel("Vitesse").selectOption("8");
  await expect.poll(async () => (await replayed.locator(".xterm-rows").textContent()) ?? "").toContain("catalogue-42");
  await expect(page.getByText("Fin de l'enregistrement.")).toBeVisible({ timeout: 30_000 });
  // The replay terminal takes no input.
  await replayed.click();
  await page.keyboard.type("rien");
  await expect(replayed.locator(".xterm-rows")).not.toContainText("rien");
  await axe(page);
  await page.getByRole("button", { name: "Retour aux sessions" }).click();
  await expect(page.getByRole("heading", { name: "Mes sessions" })).toBeVisible();
  await page.getByLabel("Thème").selectOption("system");
  await clean(page);
});

test("audit : rejeu de la session d'un autre utilisateur avec un motif", async ({ page }, info) => {
  test.skip(!ssh, "pas de cible SSH");
  // The session of the user of the test above, sealed.
  const owner = userFor(info, 7).name;
  const auditor = userFor(info, 19);
  await page.goto("/");
  await login(page, auditor);
  await page.getByRole("link", { name: "Sessions (audit)" }).click();
  await expect(page.getByRole("heading", { name: "Sessions de tous les utilisateurs" })).toBeFocused();
  await page.getByLabel("Utilisateur, compte ou ressource").fill(owner);
  await page.getByRole("button", { name: "Chercher" }).click();
  const row = page.getByRole("row", { name: new RegExp(`${account}@${resource}`) }).first();
  await expect(row).toContainText(owner);
  await expect(row).toContainText("Scellé");
  await axe(page);

  // A reason is asked first; too short, it cannot be sent.
  await row.getByRole("button", { name: `Rejouer la session ${account}@${resource}` }).click();
  const reason = page.getByLabel("Motif", { exact: true });
  await expect(reason).toBeFocused();
  const confirm = page.getByRole("button", { name: "Rejouer avec ce motif" });
  await reason.fill("court");
  await expect(confirm).toBeDisabled();
  await axe(page);
  await reason.fill("Contrôle E2E de la demande INC-4211");
  await confirm.click();
  const replayed = page.getByRole("region", { name: `Terminal enregistré de la session ${account}@${resource}` });
  await page.getByLabel("Vitesse").selectOption("8");
  await expect.poll(async () => (await replayed.locator(".xterm-rows").textContent()) ?? "").toContain("catalogue-42");
  await page.getByRole("button", { name: "Retour aux sessions" }).click();
  await expect(page.getByRole("heading", { name: "Sessions de tous les utilisateurs" })).toBeVisible();
  await clean(page);
});

test("seconde langue : anglais choisi, retenu, et accessible", async ({ page }, info) => {
  const user = userFor(info, 6);
  await page.goto("/");
  await expect(page.getByRole("heading", { name: "Connexion au bastion" })).toBeVisible();
  expect(await page.evaluate(() => document.documentElement.lang)).toBe("fr");
  await page.getByLabel("Langue").selectOption("en");
  await expect(page.getByRole("heading", { name: "Sign in to the bastion" })).toBeVisible();
  expect(await page.evaluate(() => document.documentElement.lang)).toBe("en");
  // Kept, and applied before the first paint.
  await page.reload();
  await expect(page.getByRole("heading", { name: "Sign in to the bastion" })).toBeVisible();
  expect(await page.evaluate(() => document.documentElement.lang)).toBe("en");
  await axe(page);

  // A refusal, in English, with its code.
  await page.getByLabel("Username").fill(user.name);
  await page.getByLabel("Password").fill("not the password");
  await page.getByLabel("One-time code").fill("000000");
  await page.getByRole("button", { name: "Sign in", exact: true }).click();
  await expect(page.getByRole("alert")).toContainText("Wrong username, password or one-time code. (AUTH-E001)");

  await page.getByLabel("Password").fill(user.password);
  await page.getByLabel("One-time code").fill(totp(user.secret, 1));
  await page.getByRole("button", { name: "Sign in", exact: true }).click();
  await expect(page.getByRole("heading", { name: "Catalogue" })).toBeVisible();
  await expect(page.getByText("No authorised access.")).toBeVisible();
  for (const scheme of ["light", "dark"] as const) {
    await page.getByLabel("Theme").selectOption(scheme);
    await axe(page);
  }
  await page.getByRole("link", { name: "My sessions" }).click();
  await expect(page.getByRole("heading", { name: "My sessions" })).toBeFocused();
  await expect(page.getByText("No session.")).toBeVisible();
  await axe(page);
  await page.getByRole("button", { name: "Sign out" }).click();
  await expect(page.getByRole("heading", { name: "Sign in to the bastion" })).toBeVisible();
  await page.getByLabel("Theme").selectOption("system");
  await page.getByLabel("Language").selectOption("fr");
  // The refused login (401) is reported by the browser in the console.
  await clean(page, [/401/]);
});

test("clavier seul : connexion, catalogue, terminal et navigation", async ({ page }, info) => {
  test.skip(!ssh, "pas de cible SSH");
  const user = userFor(info, 8);
  await page.goto("/");
  // The skip link comes first and leads to the content.
  await page.keyboard.press("Tab");
  await expect(page.getByRole("link", { name: "Aller au contenu" })).toBeFocused();
  await page.keyboard.press("Enter");
  await expect(page.locator("main")).toBeFocused();

  await tabTo(page, page.getByLabel("Identifiant"));
  await page.keyboard.type(user.name);
  await page.keyboard.press("Tab");
  await expect(page.getByLabel("Mot de passe")).toBeFocused();
  await page.keyboard.type(user.password);
  await page.keyboard.press("Tab");
  await expect(page.getByLabel("Code à usage unique")).toBeFocused();
  await page.keyboard.type(totp(user.secret, 1));
  await page.keyboard.press("Enter");
  await expect(page.getByRole("heading", { name: "Catalogue" })).toBeVisible();
  await expect(page.getByText("Client de session prêt (protocole ostena-frame v2).")).toBeVisible();

  const open = page.getByRole("button", { name: `Ouvrir un terminal SSH sur ${account}@${resource}` });
  await tabTo(page, open);
  await page.keyboard.press("Enter");
  await expect(page.getByRole("status")).toContainText("Session ouverte", { timeout: 10_000 });
  await page.keyboard.type("echo clavier-$((40+2))");
  await page.keyboard.press("Enter");
  await expect.poll(async () => screen(page)).toContain("clavier-42");
  // The terminal takes Tab: the documented shortcut gives the focus back.
  await page.keyboard.press("Control+Alt+Shift+F12");
  await expect(page.getByRole("button", { name: "Fermer la session" })).toBeFocused();
  await page.keyboard.press("Enter");
  await expect(page.getByRole("button", { name: "Retour" })).toBeFocused();
  await page.keyboard.press("Enter");
  await expect(page.getByRole("heading", { name: "Catalogue" })).toBeFocused();

  // The navigation, then the logout, both in the header before the content.
  await tabTo(page, page.getByRole("link", { name: "Mes sessions" }), 20, "Shift+Tab");
  await page.keyboard.press("Enter");
  await expect(page.getByRole("heading", { name: "Mes sessions" })).toBeFocused();
  await tabTo(page, page.getByRole("button", { name: "Se déconnecter" }), 20, "Shift+Tab");
  await page.keyboard.press("Enter");
  await expect(page.getByRole("heading", { name: "Connexion au bastion" })).toBeVisible();
  await clean(page);
});

test("expiration : la session inactive renvoie à la connexion, qui le dit", async ({ page }, info) => {
  test.skip(!database, "pas d'accès à la base (OSTENA_E2E_PSQL)");
  const user = userFor(info, 9);
  await page.goto("/");
  await login(page, user);
  await expect(page.getByRole("heading", { name: "Catalogue" })).toBeVisible();
  // An hour without activity, for the core: beyond the idle delay.
  const id = await loginSession(page);
  if (!/^[0-9a-f-]{36}$/.test(id)) {
    throw new Error(`session de connexion inattendue : ${id}`);
  }
  sql(`UPDATE web_session SET authenticated_at = authenticated_at - 3600,
         last_activity_at = authenticated_at - 3600 WHERE login_session_id = '${id}'`);
  await page.getByRole("link", { name: "Mes sessions" }).click();
  await expect(page.getByRole("heading", { name: "Connexion au bastion" })).toBeVisible();
  await expect(page.getByRole("alert")).toContainText(
    "Votre session a expiré ou a été révoquée. Reconnectez-vous. (WEB-E001)",
  );
  await expect(page.getByLabel("Identifiant")).toBeFocused();
  await axe(page);
  // The refused call (401) is reported by the browser in the console.
  await clean(page, [/401/]);
});

test("révocation par un administrateur : le terminal ouvert est coupé", async ({ browser, page }, info) => {
  test.skip(!ssh, "pas de cible SSH");
  const user = userFor(info, 10);
  await page.goto("/");
  await login(page, user);
  await expect(page.getByText("Client de session prêt (protocole ostena-frame v2).")).toBeVisible();
  const id = await loginSession(page);
  await page.getByRole("button", { name: `Ouvrir un terminal SSH sur ${account}@${resource}` }).click();
  await expect(page.getByRole("status")).toContainText("Session ouverte", { timeout: 10_000 });

  // The administrator, in a browser of their own, revokes the login session.
  const admin = await browser.newContext({ baseURL: origin, ignoreHTTPSErrors: true, locale: "fr-FR" });
  const adminPage = await admin.newPage();
  await watch(admin, adminPage);
  await adminPage.goto("/");
  await login(adminPage, userFor(info, 11));
  await expect(adminPage.getByRole("heading", { name: "Catalogue" })).toBeVisible();
  const status = await adminPage.evaluate(async (session) => {
    const response = await fetch(`/api/v1/login-sessions/${session}`, {
      method: "DELETE",
      headers: { Accept: "application/json", "Content-Type": "application/json" },
      body: JSON.stringify({ reason: "test de révocation" }),
    });
    return response.status;
  }, id);
  expect(status).toBe(204);
  await clean(adminPage);
  await admin.close();

  // The terminal is cut, then the portal goes back to its login page.
  await expect(page.getByRole("button", { name: "Retour" })).toBeFocused({ timeout: 10_000 });
  await axe(page, [".terminal-screen"]);
  await page.getByRole("button", { name: "Retour" }).click();
  await expect(page.getByRole("heading", { name: "Connexion au bastion" })).toBeVisible();
  await expect(page.getByRole("alert")).toContainText("(WEB-E001)");
  // The session check after the cut (401) is reported in the console.
  await clean(page, [/401/]);
});
