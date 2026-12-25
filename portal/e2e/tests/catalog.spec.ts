// The signed-in portal end to end (ADR-0020, PR 16): the destinations and
// their two-click launch, the sessions of the user, the second language, the
// keyboard alone, the expiry of the session and its revocation by an
// administrator, which cuts the open terminal. Zero request elsewhere,
// zero CSP violation, axe in both themes and both languages.
import { expect, test, type Locator, type Page } from "@playwright/test";
import {
  axe,
  clean,
  database,
  enter,
  gate,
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
  // First click: the destinations are the page after the login.
  await expect(home(page)).toBeVisible();
  await expect(tile(page, resource)).toContainText("Terminal");
  await axe(page);

  // The technical name and the native clients are in the details.
  await page.getByRole("button", { name: `Détails de ${resource}, ${account}@${resource}` }).click();
  const details = page.getByRole("dialog", { name: resource });
  await expect(details.getByText(`${account}@${resource}`).first()).toBeVisible();
  await expect(details.getByRole("button", { name: "Ouvrir le terminal" })).toBeVisible();
  await axe(page);
  await page.keyboard.press("Escape");
  await expect(details).toHaveCount(0);

  // The search narrows the tiles, by name or by technical name.
  const search = page.getByLabel("Chercher une destination");
  await search.fill("absente");
  await expect(page.getByText("Rien à ce nom.")).toBeVisible();
  await search.fill(`${account}@${resource}`);
  await expect(page.getByText("1 destination(s) trouvée(s).")).toBeAttached();
  await search.fill("");

  // Not an administrator: no administration in the account.
  await page.getByRole("link", { name: /^Compte de / }).click();
  await expect(page.getByRole("link", { name: /Autoriser un ordinateur/ })).toBeVisible();
  await expect(page.getByRole("link", { name: /Administration/ })).toHaveCount(0);

  // The dark theme, chosen in the portal, applies at once.
  await page.getByRole("radio", { name: "Sombre" }).check();
  expect(await page.evaluate(() => document.documentElement.dataset.theme)).toBe("dark");
  expect(await page.evaluate(() => getComputedStyle(document.body).backgroundColor)).toBe("rgb(21, 13, 16)");
  await axe(page);

  // Second click: the terminal.
  await page.getByRole("link", { name: "Accueil", exact: true }).click();
  await axe(page);
  await enter(page, resource);
  await sessionOpen(page);
  await page.keyboard.type("echo catalogue-$((40+2))");
  await page.keyboard.press("Enter");
  await expect.poll(async () => screen(page)).toContain("catalogue-42");
  await quit(page, resource);

  // My sessions: the one just closed, from the portal, recorded.
  await page.getByRole("link", { name: "Historique" }).click();
  await expect(page.getByRole("heading", { name: "Vos derniers passages" })).toBeFocused();
  const session = page.locator("li.line").filter({ hasText: `${account}@${resource}` }).first();
  await expect
    .poll(async () => {
      await page.getByRole("button", { name: "Actualiser" }).click();
      return (await session.textContent()) ?? "";
    })
    .toMatch(/Terminal\..*Enregistrement scellé/s);
  await axe(page);

  // The transcript, replayed in a terminal that only shows (ADR-0016):
  // the output of the command typed above, then the end of the replay.
  await session.getByRole("button", { name: `Revoir ${resource}, ${account}@${resource}` }).click();
  await expect(page.getByRole("heading", { name: `Enregistrement de ${resource}` })).toBeVisible();
  const replayed = page.getByRole("region", { name: `Terminal enregistré de ${account}@${resource}` });
  await expect(replayed).toBeVisible();
  await page.getByLabel("Vitesse").selectOption("8");
  await expect.poll(async () => (await replayed.locator(".xterm-rows").textContent()) ?? "").toContain("catalogue-42");
  await expect(page.getByText("Fin de l'enregistrement.")).toBeVisible({ timeout: 30_000 });
  // The replay terminal takes no input.
  await replayed.click();
  await page.keyboard.type("rien");
  await expect(replayed.locator(".xterm-rows")).not.toContainText("rien");
  await axe(page);
  await page.getByRole("button", { name: "Revenir à la liste" }).click();
  await expect(page.getByRole("heading", { name: "Vos derniers passages" })).toBeVisible();

  // The same output, found by its text (ADR-0046), once it is indexed.
  await page.getByRole("link", { name: "Chercher dans le contenu" }).click();
  await expect(page.getByRole("heading", { name: "Chercher dans les sessions" })).toBeFocused();
  await axe(page);
  await page.getByLabel("Ce qui s'est affiché").fill("catalogue 42");
  const moment = page.locator("li.line").filter({ hasText: "catalogue-42" }).first();
  await expect(async () => {
    await page.getByRole("button", { name: "Chercher", exact: true }).click();
    await expect(moment).toBeVisible({ timeout: 2_000 });
  }).toPass({ timeout: 60_000 });
  await axe(page);
  await moment.getByRole("button", { name: `Revoir ${resource}, ${account}@${resource}` }).click();
  await expect(replayed).toBeVisible();
  await expect.poll(async () => (await replayed.locator(".xterm-rows").textContent()) ?? "").toContain("catalogue-42");
  await page.getByRole("button", { name: "Revenir à la liste" }).click();
  await expect(moment).toBeVisible();
  await setTheme(page, "Auto");
  await clean(page);
});

test("audit : rejeu de la session d'un autre utilisateur avec un motif", async ({ page }, info) => {
  test.skip(!ssh, "pas de cible SSH");
  // The session of the user of the test above, sealed.
  const owner = userFor(info, 7).name;
  const auditor = userFor(info, 19);
  await page.goto("/");
  await login(page, auditor);
  await page.getByRole("link", { name: /^Compte de / }).click();
  await page.getByRole("link", { name: /^Audit/ }).click();
  await expect(page.getByRole("heading", { name: "Toutes les sessions" })).toBeFocused();
  await page.getByLabel("Personne, compte ou machine").fill(owner);
  await page.getByRole("button", { name: "Chercher" }).click();
  const row = page.locator("li.line").filter({ hasText: `${account}@${resource}` }).first();
  await expect(row).toContainText(owner);
  await expect(row).toContainText("Enregistrement scellé");
  await axe(page);

  // A reason is asked first; too short, it cannot be sent.
  await row.getByRole("button", { name: `Revoir ${resource}, ${account}@${resource}` }).click();
  const reason = page.getByLabel("Raison", { exact: true });
  await expect(reason).toBeFocused();
  const confirm = page.getByRole("button", { name: "Revoir avec cette raison" });
  await reason.fill("court");
  await expect(confirm).toBeDisabled();
  await axe(page);
  await reason.fill("Contrôle E2E de la demande INC-4211");
  await confirm.click();
  const replayed = page.getByRole("region", { name: `Terminal enregistré de ${account}@${resource}` });
  await page.getByLabel("Vitesse").selectOption("8");
  await expect.poll(async () => (await replayed.locator(".xterm-rows").textContent()) ?? "").toContain("catalogue-42");
  await page.getByRole("button", { name: "Revenir à la liste" }).click();
  await expect(page.getByRole("heading", { name: "Toutes les sessions" })).toBeVisible();

  // The search in the sessions of everyone (ADR-0046): not one's own
  // without the box, and with it only for a reason.
  await page.goto("/#search");
  await page.getByLabel("Ce qui s'est affiché").fill("catalogue 42");
  const send = page.getByRole("button", { name: "Chercher", exact: true });
  await send.click();
  await expect(page.getByText("Rien trouvé.")).toBeVisible();
  await page.getByLabel("Dans les sessions de tout le monde").check();
  await expect(send).toBeDisabled();
  await page.getByLabel("Raison", { exact: true }).fill("Contrôle E2E de la demande INC-4211");
  await page.getByLabel("Personne, compte ou machine").fill(owner);
  await send.click();
  const moment = page.locator("li.line").filter({ hasText: "catalogue-42" }).first();
  await expect(moment).toContainText(owner);
  await axe(page);
  await moment.getByRole("button", { name: `Revoir ${resource}, ${account}@${resource}` }).click();
  await expect.poll(async () => (await replayed.locator(".xterm-rows").textContent()) ?? "").toContain("catalogue-42");
  await clean(page);
});

test("seconde langue : anglais choisi, retenu, et accessible", async ({ page }, info) => {
  const user = userFor(info, 6);
  await page.goto("/");
  await expect(gate(page)).toBeVisible();
  expect(await page.evaluate(() => document.documentElement.lang)).toBe("fr");
  await page.getByLabel("Langue").selectOption("en");
  await expect(page.getByRole("heading", { name: "Hello", exact: true })).toBeVisible();
  expect(await page.evaluate(() => document.documentElement.lang)).toBe("en");
  // Kept, and applied before the first paint.
  await page.reload();
  await expect(page.getByRole("heading", { name: "Hello", exact: true })).toBeVisible();
  expect(await page.evaluate(() => document.documentElement.lang)).toBe("en");
  await axe(page);

  // A refusal, in English, with its code.
  await page.getByLabel("Username").fill(user.name);
  await page.getByLabel("Password").fill("not the password");
  await page.getByLabel("Six-digit code").fill("000000");
  await page.getByRole("button", { name: "Enter", exact: true }).click();
  await expect(page.getByRole("alert")).toContainText("Wrong username, password or one-time code. (AUTH-E001)");

  await page.getByLabel("Password").fill(user.password);
  await page.getByLabel("Six-digit code").fill(totp(user.secret, 1));
  await page.getByRole("button", { name: "Enter", exact: true }).click();
  await expect(home(page)).toBeVisible();
  await expect(page.getByText("No access is open to you yet.")).toBeVisible();
  await axe(page);
  await page.getByRole("link", { name: /^Account of / }).click();
  for (const scheme of ["Light", "Dark"]) {
    await page.getByRole("radio", { name: scheme }).check();
    await axe(page);
  }
  await page.getByRole("link", { name: "History" }).click();
  await expect(page.getByRole("heading", { name: "Your last visits" })).toBeFocused();
  await expect(page.getByText("No session.")).toBeVisible();
  await axe(page);
  await page.getByRole("link", { name: /^Account of / }).click();
  await page.getByRole("button", { name: "Sign out" }).click();
  await expect(page.getByRole("heading", { name: "Hello", exact: true })).toBeVisible();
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
  await expect(page.getByLabel("Code à six chiffres")).toBeFocused();
  await page.keyboard.type(totp(user.secret, 1));
  await page.keyboard.press("Enter");
  await expect(home(page)).toBeVisible();

  const open = tile(page, resource).locator("[data-go]");
  await tabTo(page, open);
  await page.keyboard.press("Enter");
  await sessionOpen(page);
  await page.keyboard.type("echo clavier-$((40+2))");
  await page.keyboard.press("Enter");
  await expect.poll(async () => screen(page)).toContain("clavier-42");
  // The terminal takes Tab: the documented shortcut gives the focus back.
  await page.keyboard.press("Control+Alt+Shift+F12");
  await expect(page.getByRole("button", { name: `${resource}, enregistré. Options de la session` })).toBeFocused();
  await page.keyboard.press("Tab");
  await expect(page.getByRole("button", { name: `Quitter ${resource}` })).toBeFocused();
  await page.keyboard.press("Enter");
  await expect(home(page)).toBeFocused();

  // The navigation, then the logout, both in the header before the content.
  await tabTo(page, page.getByRole("link", { name: "Historique" }), 20, "Shift+Tab");
  await page.keyboard.press("Enter");
  await expect(page.getByRole("heading", { name: "Vos derniers passages" })).toBeFocused();
  await tabTo(page, page.getByRole("link", { name: /^Compte de / }), 20, "Shift+Tab");
  await page.keyboard.press("Enter");
  await expect(page.locator("#titre-account")).toBeFocused();
  await tabTo(page, page.getByRole("button", { name: "Se déconnecter" }));
  await page.keyboard.press("Enter");
  await expect(gate(page)).toBeVisible();
  await clean(page);
});

test("expiration : la session inactive renvoie à la connexion, qui le dit", async ({ page }, info) => {
  test.skip(!database, "pas d'accès à la base (OSTENA_E2E_PSQL)");
  const user = userFor(info, 9);
  await page.goto("/");
  await login(page, user);
  await expect(home(page)).toBeVisible();
  // An hour without activity, for the core: beyond the idle delay.
  const id = await loginSession(page);
  if (!/^[0-9a-f-]{36}$/.test(id)) {
    throw new Error(`session de connexion inattendue : ${id}`);
  }
  sql(`UPDATE web_session SET authenticated_at = authenticated_at - 3600,
         last_activity_at = authenticated_at - 3600 WHERE login_session_id = '${id}'`);
  await page.getByRole("link", { name: "Historique" }).click();
  await expect(gate(page)).toBeVisible();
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
  await expect(home(page)).toBeVisible();
  const id = await loginSession(page);
  await enter(page, resource);
  await sessionOpen(page);

  // The administrator, in a browser of their own, revokes the login session.
  const admin = await browser.newContext({ baseURL: origin, ignoreHTTPSErrors: true, locale: "fr-FR" });
  const adminPage = await admin.newPage();
  await watch(admin, adminPage);
  await adminPage.goto("/");
  await login(adminPage, userFor(info, 11));
  await expect(home(adminPage)).toBeVisible();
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

  // The terminal is cut, and the portal goes back to its login page.
  await expect(gate(page)).toBeVisible();
  await expect(page.getByRole("alert")).toContainText("(WEB-E001)");
  // The session check after the cut (401) is reported in the console.
  await clean(page, [/401/]);
});
