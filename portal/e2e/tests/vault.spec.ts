// The vault in the portal (ADR-0038, section 13): a password asked for,
// approved by someone else, shown once in the page and gone after a minute;
// the accounts of the vault and where they stand. The core of these tests
// has no vault: the first test sees that, the others answer in its place at
// the edge of the page, with a true envelope made for the key the page
// sent. Zero request elsewhere, zero CSP violation, axe in both themes.
import { createCipheriv, createECDH, hkdfSync } from "node:crypto";
import { expect, test, type Page } from "@playwright/test";
import { axe, belled, clean, home, login, setTheme, still, userFor, watch } from "./common";

const shots = process.env.OSTENA_E2E_SHOTS ?? "";
test.use({ deviceScaleFactor: shots === "" ? undefined : 2 });

async function shot(page: Page, name: string) {
  if (shots !== "") {
    await still(page);
    await page.screenshot({ path: `${shots}/${name}.png`, fullPage: true });
  }
}

const REQUEST = "0b8f4c1e-7a52-4d0e-9f3b-2c6d1a9e8f70";
const OTHER = "0b8f4c1e-7a52-4d0e-9f3b-2c6d1a9e8f71";
const SHEET = "5e5e5e5e-5e5e-4e5e-8e5e-5e5e5e5e5e5e";
const PASSWORD = "k7#Vq9-tR2&hé-Lm4wZ8";
const uuid = (id: string) => Buffer.from(id.replace(/-/g, ""), "hex");

/** What the vault does (`ostena_vault_proto::checkout::Display::seal`). */
function seal(publicKey: string, rotatesAt: number): string {
  const page = Buffer.from(publicKey, "base64url");
  const mine = createECDH("prime256v1");
  const point = mine.generateKeys();
  const info = Buffer.concat([Buffer.from("ostena/browser-envelope/v1\0"), point, page]);
  const okm = Buffer.from(hkdfSync("sha256", mine.computeSecret(page), Buffer.alloc(0), info, 44));
  const numbers = Buffer.alloc(12);
  numbers.writeUInt32BE(3, 0);
  numbers.writeBigUInt64BE(BigInt(rotatesAt), 4);
  const cipher = createCipheriv("aes-256-gcm", okm.subarray(0, 32), okm.subarray(32));
  cipher.setAAD(Buffer.concat([Buffer.from("ostena/vault/checkout/v1\0"), uuid(REQUEST), uuid(SHEET), numbers]));
  const body = Buffer.alloc(512);
  const value = Buffer.from(PASSWORD);
  body.writeUInt16BE(value.length, 0);
  value.copy(body, 2);
  const sealed = Buffer.concat([cipher.update(body), cipher.final()]);
  return Buffer.concat([Buffer.from([0, 2]), point, sealed, cipher.getAuthTag()]).toString("base64url");
}

const now = () => Math.floor(Date.now() / 1000);
const request = (more: object = {}) => ({
  id: REQUEST,
  requester: "alice",
  resource: "srv-paie01",
  display_name: "Serveur de paie",
  account: "svc-paie",
  reason: "Console du boîtier, hors du bastion",
  state: "pending",
  created_at: now() - 60,
  expires_at: now() + 3600,
  approvals_required: 1,
  approvals: [],
  ...more,
});

const json = (body: unknown, status = 200) => ({
  status,
  contentType: "application/json",
  body: JSON.stringify(body),
});

test.beforeEach(async ({ context, page }) => {
  await watch(context, page);
});

const ACCOUNT = "0b8f4c1e-7a52-4d0e-9f3b-2c6d1a9e8f7";

test("coffre : sans coffre, rien n'est proposé ; avec, on change et on suit", async ({ page }, info) => {
  await page.goto("/");
  await login(page, userFor(info, 33));
  await expect(home(page)).toBeVisible();
  await expect(page.getByRole("link", { name: "Mots de passe" })).toHaveCount(0);
  await page.goto("/#vault");
  await expect(page.getByRole("heading", { name: "Aucun coffre n'est relié" })).toBeVisible();
  await axe(page);
  await page.getByRole("link", { name: "Relier un coffre" }).click();
  await expect(page.getByRole("heading", { level: 1, name: "Relier un coffre" })).toBeVisible();
  await expect(page.getByText("sudo ostena vault peer token --role core")).toBeVisible();
  await axe(page);
  await shot(page, "coffre-relier-clair");
  await page.goto("/#passwords");
  await expect(page.getByText("n'est pas activé sur ce bastion")).toBeVisible();

  // Then with one: counted, filtered, several changed at once.
  const state = { status: "ready", certificate: false, rotation: true, failures: 0, changed_at: now() - 864_000 };
  const accounts = [
    { id: `${ACCOUNT}1`, resource: "bdd01", display_name: "Base clients", account: "postgres", state: { ...state, every_days: 30 } },
    { id: `${ACCOUNT}2`, resource: "srv-paie01", display_name: "Serveur de paie", account: "svc-paie", state: { ...state, every_days: 30, shown_for_mins: 15, rotates_at: now() + 600 } },
    { id: `${ACCOUNT}3`, resource: "srv-web02", account: "deploy", state: { status: "ready", certificate: true, rotation: false, failures: 0 } },
    { id: `${ACCOUNT}4`, resource: "win-ad01", display_name: "Contrôleur de domaine", account: "adm", state: { ...state, status: "incident", failures: 4 } },
    { id: `${ACCOUNT}5`, resource: "win-files", display_name: "Fichiers", account: "adm", state: { ...state, failures: 2, every_days: 7 } },
  ];
  const ordered: string[][] = [];
  await page.route("**/api/v1/vault/summary", (route) =>
    route.fulfill(json({ configured: true, total: 5, counted: 5, attention: 2, changing: 0, seen: 1, manual: 0 })),
  );
  await page.route(/\/api\/v1\/vault\/accounts\?/, (route) => {
    const asked = new URL(route.request().url()).searchParams;
    const found = accounts.filter(
      (a) => (asked.get("state") !== "attention" || a.state.failures > 0) && (a.display_name ?? a.resource).toLowerCase().includes((asked.get("q") ?? "").toLowerCase()),
    );
    return route.fulfill(json({ configured: true, accounts: found, total: found.length, truncated: false }));
  });
  await page.route("**/api/v1/vault/accounts/change", (route) => {
    const ids = (route.request().postDataJSON() as { accounts: string[] }).accounts;
    ordered.push(ids);
    return route.fulfill(json({ results: ids.map((id) => ({ id, outcome: id.endsWith("4") ? "blocked" : "ordered" })) }));
  });
  await page.route(`**/api/v1/vault/accounts/${ACCOUNT}5`, (route) =>
    route.fulfill(json({ account: accounts[4], seen: [{ person: "Alice Martin", approvers: ["Paul Durand"], shown_at: now() - 1_728_000 }] })),
  );
  await page.goto("/#vault");
  await page.reload();
  await expect(page.getByRole("heading", { name: "5 secrets que personne n'a à connaître" })).toBeVisible();
  const lines = page.locator("tbody tr");
  await expect(lines).toHaveCount(5);
  await expect(lines.filter({ hasText: "Contrôleur de domaine" })).toContainText("Bloqué");
  await axe(page);
  await shot(page, "coffre-comptes-clair");
  await page.getByRole("radio", { name: "À régler" }).check();
  await expect(lines).toHaveCount(2);
  await page.getByRole("checkbox", { name: "Choisir toute la page" }).check();
  await expect(page.getByText("2 comptes choisis")).toBeVisible();
  await axe(page);
  await page.getByRole("button", { name: "Changer maintenant" }).click();
  await expect(page.locator("#vault-result")).toBeFocused();
  await expect(page.locator("#vault-result")).toContainText("Le mot de passe change dès qu'aucune session ne s'en sert.");
  await expect(page.locator("#vault-result")).toContainText("Seul l'administrateur du coffre peut débloquer ce compte.");
  expect(ordered).toEqual([[`${ACCOUNT}4`, `${ACCOUNT}5`]]);

  await page.getByLabel("Un compte ou une machine").fill("fichiers");
  await expect(lines).toHaveCount(1);
  await page.getByRole("link", { name: /Fichiers/ }).click();
  await expect(page.getByRole("heading", { name: "adm sur Fichiers" })).toBeVisible();
  await expect(page.getByText("Vu par Alice Martin, accord de Paul Durand")).toBeVisible();
  await axe(page);
  await shot(page, "coffre-compte-clair");
  await page.getByRole("button", { name: "Réessayer maintenant" }).click();
  await expect(page.locator("#vault-result")).toBeFocused();
  expect(ordered).toHaveLength(2);

  await page.goto("/#account");
  await setThemeHere(page, "Sombre");
  await page.goto("/#vault");
  await expect(lines).toHaveCount(5);
  await axe(page);
  await shot(page, "coffre-comptes-sombre");
  await clean(page);
});

/** The theme, from the page of the account already open. */
async function setThemeHere(page: Page, theme: "Clair" | "Sombre") {
  await page.getByRole("radio", { name: theme }).check();
}

test("mot de passe : demandé, accordé, affiché une fois, puis effacé", async ({ page, context, browserName }, info) => {
  let state = "none";
  const rotates = now() + 900;
  let sent: Record<string, unknown> = {};
  const keys: string[] = [];
  await page.route("**/api/v1/vault/requestable", (route) =>
    route.fulfill(
      json({
        available: true,
        accounts: [
          { resource: "srv-paie01", display_name: "Serveur de paie", account: "svc-paie", approvals_required: 1, ticket_required: false, shown_for_mins: 15 },
        ],
        ticket_formats: ["INC#{7}"],
      }),
    ),
  );
  await page.route("**/api/v1/vault/checkouts", (route) => {
    if (route.request().method() === "POST") {
      sent = route.request().postDataJSON() as Record<string, unknown>;
      state = "pending";
      return route.fulfill(json({ id: REQUEST }, 201));
    }
    const past = request({ id: OTHER, state: "denied", denied_by: "bruno", denial_reason: "Le portail suffit pour cela" });
    const more = state === "shown" ? { shown_at: now(), rotates_at: rotates } : {};
    return route.fulfill(json({ enabled: true, checkouts: state === "none" ? [past] : [request({ state, ...more }), past] }));
  });
  await page.route("**/api/v1/vault/checkouts/*/show", (route) => {
    const key = (route.request().postDataJSON() as { public_key: string }).public_key;
    keys.push(key);
    state = "shown";
    return route.fulfill(json({ secret: SHEET, version: 3, rotates_at: rotates, envelope: seal(key, rotates) }));
  });

  await page.goto("/");
  await login(page, userFor(info, 31));
  await expect(home(page)).toBeVisible();
  // The keyboard alone, from the navigation to the request.
  const entry = page.getByRole("link", { name: "Mots de passe", exact: true });
  await entry.focus();
  await page.keyboard.press("Enter");
  await expect(page.locator("#titre-passwords")).toBeFocused();
  await page.getByRole("button", { name: "Demander le mot de passe de Serveur de paie" }).focus();
  await page.keyboard.press("Enter");
  await expect(page.locator("#password-cost")).toContainText("15 min après l'affichage");
  await page.getByLabel("Raison").focus();
  await page.keyboard.type("Console du boîtier, hors du bastion");
  await axe(page);
  await shot(page, "mot-de-passe-demande-clair");
  await page.getByRole("button", { name: "Envoyer" }).focus();
  await page.keyboard.press("Enter");
  await expect(page.locator("#passwords-result")).toBeFocused();
  expect(sent).toEqual({ resource: "srv-paie01", account: "svc-paie", reason: "Console du boîtier, hors du bastion" });
  await expect(page.locator("main li").filter({ hasText: "En attente d'un accord" })).toBeVisible();
  await expect(page.getByRole("button", { name: /^Afficher/ })).toHaveCount(0);

  state = "approved";
  await page.reload();
  const show = page.getByRole("button", { name: "Afficher le mot de passe de Serveur de paie" });
  await expect(show).toBeVisible();
  await axe(page);
  await shot(page, "mot-de-passe-accorde-clair");
  await page.clock.install();
  await show.focus();
  await page.keyboard.press("Enter");
  const dialog = page.getByRole("dialog", { name: "Mot de passe de Serveur de paie" });
  await expect(dialog.locator("#mot-de-passe")).toHaveText(PASSWORD);
  await axe(page);
  await shot(page, "mot-de-passe-affiche-clair");

  // Nowhere but on the page, and not in the clipboard without a gesture.
  const kept = await page.evaluate(() =>
    JSON.stringify([{ ...window.localStorage }, { ...window.sessionStorage }, window.location.href, window.history.state]),
  );
  expect(kept).not.toContain(PASSWORD);
  if (browserName === "chromium") {
    await context.grantPermissions(["clipboard-read", "clipboard-write"]);
    const held = () => page.evaluate(() => navigator.clipboard.readText());
    expect(await held()).not.toBe(PASSWORD);
    await dialog.getByRole("button", { name: "Copier" }).click();
    await expect(dialog.getByRole("status")).toHaveText("Copié.");
    expect(await held()).toBe(PASSWORD);
  }

  await page.clock.fastForward(61_000);
  await expect(dialog).toHaveCount(0);
  expect(await page.content()).not.toContain(PASSWORD);
  await expect(page.locator("#titre-passwords")).toBeFocused();
  await expect(show).toHaveCount(0);
  await expect(page.locator("main li").filter({ hasText: "Affiché" })).toContainText("Changement prévu");
  expect(keys).toHaveLength(1);

  // In the dark theme, and in English.
  await setTheme(page, "Sombre");
  await page.getByRole("radio", { name: "English" }).check();
  state = "approved";
  await page.goto("/#passwords");
  await page.getByRole("button", { name: "Show the password of Serveur de paie" }).click();
  await expect(page.locator("#mot-de-passe")).toHaveText(PASSWORD);
  await axe(page);
  await shot(page, "password-shown-dark-en");
  await page.keyboard.press("Escape");
  await expect(page.locator("#mot-de-passe")).toHaveCount(0);
  await axe(page);
  await shot(page, "password-page-dark-en");
  // A key serves one display.
  expect(new Set(keys).size).toBe(2);
  await clean(page);
});

test("mot de passe : l'approbateur décide, un refus dit pourquoi", async ({ page }, info) => {
  let waiting = [request(), request({ id: OTHER, requester: "chloe", approvals_required: 2, ticket: "INC0012345" })];
  const decided: string[] = [];
  await page.route("**/api/v1/vault/requestable", (route) => route.fulfill(json({ available: true, accounts: [] })));
  await page.route("**/api/v1/vault/checkouts", (route) => route.fulfill(json({ enabled: true, checkouts: [] })));
  await page.route("**/api/v1/vault/checkout-approvals", (route) =>
    route.fulfill(json({ enabled: true, checkouts: waiting })),
  );
  await page.route("**/api/v1/vault/checkout-approvals/*/*", (route) => {
    const [id, decision] = new URL(route.request().url()).pathname.split("/").slice(-2);
    decided.push(`${decision} ${String(id)} ${String((route.request().postDataJSON() as { reason: unknown }).reason)}`);
    waiting = waiting.filter((r) => r.id !== id);
    return route.fulfill({ status: 204 });
  });
  await page.goto("/");
  await login(page, userFor(info, 32));
  await (await belled(page, /2 mots de passe demandés/)).click();
  await expect(page.getByRole("heading", { name: "alice veut voir le mot de passe de Serveur de paie" })).toBeVisible();
  await axe(page);
  await shot(page, "mot-de-passe-accord-clair");
  await page.getByRole("button", { name: /^Refuser que chloe/ }).click();
  await expect(page.getByRole("alert")).toContainText("(CKO-E016)");
  await expect(page.locator(`#note-${OTHER}`)).toBeFocused();
  await page.locator(`#note-${OTHER}`).fill("Le portail suffit pour cela");
  await page.getByRole("button", { name: /^Refuser que chloe/ }).click();
  await expect(page.locator("#passwords-result")).toHaveText("Demande refusée.");
  await page.getByRole("button", { name: /^Accepter que alice/ }).click();
  await expect(page.locator("#passwords-result")).toHaveText("Demande acceptée.");
  expect(decided).toEqual([`deny ${OTHER} Le portail suffit pour cela`, `approve ${REQUEST} null`]);
  await clean(page);
});
