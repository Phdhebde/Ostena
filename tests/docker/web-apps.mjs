// The web applications of the test environment (compose.yaml), in a real
// browser: each one opened from the portal, as the accounts of
// ostena-test/comptes.html; the accounts kept by the vault; then a supervised
// session, and a request that another account accepts. For a new environment: Emma gets a right. Started
// by tests/docker/test-env.py.
//
//   node tests/docker/web-apps.mjs [folder of the screenshots]
//
// Playwright: the one of portal/e2e, or of OSTENA_TEST_PLAYWRIGHT (a folder
// that has it in its node_modules).
import assert from "node:assert/strict";
import { createRequire } from "node:module";
import { execFileSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import { mkdirSync } from "node:fs";

const repo = fileURLToPath(new URL("../../", import.meta.url));
const { chromium } = createRequire(`${process.env.OSTENA_TEST_PLAYWRIGHT ?? `${repo}portal/e2e`}/x.js`)("playwright");
const shots = process.argv[2];
if (shots) mkdirSync(shots, { recursive: true });

const PORTAL = "https://ostena.localhost:8446/";
const APP = /^https:\/\/[a-z2-7]{26}\.apps\.localhost:8446\//;
const browser = await chromium.launch();

/** Someone at the portal, with the password and the code of the page. */
async function person(name) {
  const context = await browser.newContext({ ignoreHTTPSErrors: true, locale: "fr-FR", viewport: { width: 1300, height: 900 } });
  const accounts = await context.newPage();
  await accounts.goto(`file://${repo}ostena-test/comptes.html`);
  const row = accounts.locator("tr").filter({ has: accounts.getByText(name, { exact: true }) });
  const password = await row.locator("code").nth(1).textContent();
  const code = row.locator("[data-secret]");
  const page = await context.newPage();
  await page.goto(PORTAL);
  // A code is accepted once, and the preparation may just have used this one.
  let used = "";
  for (let attempt = 0; attempt < 3; attempt++) {
    await code.filter({ hasText: /^\d{6}$/ }).filter({ hasNotText: used || "-" }).waitFor({ timeout: 40_000 });
    used = await code.textContent();
    await page.getByLabel("Identifiant").fill(name);
    await page.getByLabel("Mot de passe").fill(password);
    await page.getByLabel("Code à six chiffres").fill(used);
    await page.getByRole("button", { name: "Entrer", exact: true }).click();
    const refused = page.getByRole("alert").filter({ hasText: /\S/ });
    await page.locator("#titre-home").or(refused).first().waitFor();
    if (await page.locator("#titre-home").isVisible()) break;
  }
  await page.locator("#titre-home").waitFor();
  await accounts.close();
  return { context, page };
}
const tile = (page, text) => page.locator("#destinations li").filter({ hasText: text }).first();

/** Opens a page of the administration. */
async function administer(page, entry) {
  await page.getByRole("navigation").getByRole("link", { name: "Administration" }).click();
  const menu = page.getByRole("navigation", { name: "Administration" });
  // In a part of the menu that may be folded.
  const wanted = page.getByRole("link", { name: entry, includeHidden: true });
  const kept = menu.locator(wanted);
  await kept.waitFor({ state: "attached" });
  if (!(await kept.isVisible())) await menu.locator(".side-part", { has: wanted }).getByRole("button").click();
  await menu.getByRole("link", { name: entry }).click();
}

/** Opens a tile that gives a tab, checks it, closes it. */
async function tab({ context, page }, text, check, shot) {
  const opened = context.waitForEvent("page");
  await tile(page, text).locator("[data-go]").click();
  const app = await opened;
  try {
    await check(app);
  } catch (e) {
    await app.screenshot({ path: `${shots ?? "."}/failed.png` }).catch(() => undefined);
    throw new Error(`${text}, at ${app.url().split("?")[0]}`, { cause: e });
  }
  if (shots) await app.screenshot({ path: `${shots}/${shot}.png` });
  await app.close();
  console.log(`ok: ${text}`);
}

/** Opens a tile shown in the portal, as pictures: a picture came. */
async function isolated({ page }, text, shot) {
  await onScreen(page, text, shot);
  console.log(`ok: ${text}`);
}
async function onScreen(page, text, shot) {
  await page.goto(PORTAL);
  await tile(page, text).locator("[data-go]").click();
  await page.getByText("Enregistré").waitFor();
  // More than one colour: the application is drawn.
  await page.waitForFunction(() => {
    const canvas = [...document.querySelectorAll("canvas")].find((c) => c.width > 300);
    const context = canvas?.getContext("2d");
    if (!context) return false;
    const { data } = context.getImageData(0, 0, canvas.width, canvas.height);
    const colours = new Set();
    for (let i = 0; i < data.length; i += 404) colours.add(data[i] * 65536 + data[i + 1] * 256 + data[i + 2]);
    return colours.size > 3;
  }, undefined, { timeout: 40_000 });
  if (shots) {
    await page.waitForTimeout(4000);
    await page.screenshot({ path: `${shots}/${shot}.png` });
  }
  await page.getByRole("button", { name: "Quitter" }).click();
}
/** What the test bench found: { id: text }. */
async function found(app) {
  await app.locator("body[data-done]").waitFor({ timeout: 30_000 });
  return app.locator("#essais td[id]").evaluateAll((cells) => Object.fromEntries(cells.map((c) => [c.id, c.textContent])));
}
const dashboard = (user) => async (app) => {
  await app.getByText("Charge des machines").waitFor({ timeout: 60_000 });
  const who = await app.evaluate(async () => (await fetch("/api/user")).json());
  assert.equal(who.login, user);
};

try {
  const chloe = await person("chloe");
  await tab(chloe, "Banc d'essai (proxy)", async (app) => {
    const tests = await found(app);
    assert.match(app.url(), APP);
    assert.equal(Object.keys(tests).length, 6);
    for (const [id, text] of Object.entries(tests)) assert.match(text, /^✓/, `${id}: ${text}`);
    const download = app.waitForEvent("download");
    await app.locator("#recevoir").click();
    assert.equal((await download).suggestedFilename(), "banc-1-Mio.bin");
    await app.locator("#fichier").setInputFiles({ name: "a.txt", mimeType: "text/plain", buffer: Buffer.from("essai") });
    await app.getByText("✓ 5 octets").waitFor();
  }, "banc-proxy");
  await tab(chloe, "grafana-editeur", dashboard("editeur"), "grafana");
  await tab(chloe, "Gitea", (app) => app.getByRole("link", { name: "demo/essai" }).first().waitFor({ timeout: 30_000 }), "gitea");
  await tab(chloe, "Node-RED (mot de passe HTTP)", (app) => app.getByText("Mesure au hasard").first().waitFor({ timeout: 60_000 }), "node-red");
  await tab(chloe, "Grafana (connexion par Ostena, proxy)", dashboard("chloe"), "grafana-sso");
  await tab(chloe, "Grafana (connexion par Ostena, accès direct)", async (app) => {
    await dashboard("chloe")(app);
    assert.match(app.url(), /^https:\/\/grafana\.localhost:8447\//);
  }, "grafana-direct");
  await isolated(chloe, "Banc d'essai (navigateur isolé)", "banc-isole");
  await isolated(chloe, "Node-RED (navigateur isolé)", "node-red-isole");
  await isolated(chloe, "Console ancienne", "console-ancienne");

  // The accounts of the vault: a desktop, then the web console of a server
  // whose password changes once the session is over.
  await isolated(chloe, "Bureau Linux", "bureau-vnc");
  const changed = async () => {
    let when = "";
    await tab(chloe, "Console de srv-test", async (app) => {
      await app.locator("#compte").getByText("operateur").waitFor({ timeout: 30_000 });
      when = await app.locator("#change").textContent();
    }, "console-coffre");
    return when;
  };
  const before = await changed();

  // Chloé signs out, her web sessions end: the vault changes the password.
  const rotation = () =>
    execFileSync("docker", ["compose", "exec", "-T", "vault", "ostena", "vault", "rotation", "status"], { cwd: repo, encoding: "utf8" });
  const last = /en service depuis (\S+)/.exec(rotation())[1];
  await chloe.page.locator("a.avatar").click();
  await chloe.page.getByRole("button", { name: "Se déconnecter" }).click();
  await chloe.page.getByLabel("Identifiant").waitFor();
  // The core tells the vault within a minute. Without a session meanwhile:
  // the vault would wait for its end.
  for (let left = 30; !/ stable /.test(rotation()) || rotation().includes(last); left--) {
    assert.ok(left > 0, "the vault did not change the password");
    await chloe.page.waitForTimeout(3000);
  }
  await chloe.context.close();
  Object.assign(chloe, await person("chloe"));
  assert.notEqual(await changed(), before);
  console.log("ok: the vault changed the password after the session");

  // Chloé asks to see this password, Paul accepts, she sees it once.
  const guard = await person("paul");
  await chloe.page.goto(`${PORTAL}#passwords`);
  await chloe.page.getByRole("button", { name: "Demander le mot de passe de Console de srv-test (mot de passe du coffre)" }).click();
  await chloe.page.locator("#password-reason").fill("Essai de l'affichage d'un mot de passe");
  await chloe.page.getByRole("button", { name: "Envoyer" }).click();
  await chloe.page.getByText("Demande envoyée.").waitFor();
  await guard.page.goto(`${PORTAL}#passwords`);
  await guard.page.getByRole("button", { name: /^Accepter que chloe voie le mot de passe de / }).click();
  await guard.page.getByText("Demande acceptée.").waitFor();
  await guard.context.close();
  await chloe.page.reload();
  await chloe.page.getByRole("button", { name: /^Afficher le mot de passe de / }).click();
  const password = await chloe.page.locator("#mot-de-passe").textContent();
  assert.ok(password.length >= 24, "the password drawn by the vault");
  if (shots) await chloe.page.screenshot({ path: `${shots}/mot-de-passe.png`, mask: [chloe.page.locator("#mot-de-passe")] });
  await chloe.page.getByRole("button", { name: "Masquer maintenant" }).click();
  console.log("ok: Chloé asks for a password of the vault, Paul accepts");

  // Sam must watch before Chloé can act.
  await chloe.page.goto(PORTAL);
  await tile(chloe.page, "sous surveillance").locator("[data-go]").click();
  const banner = chloe.page.locator(".supervisor-zone");
  await banner.getByText("En attente d'un superviseur.").waitFor();
  const sam = await person("sam");
  await administer(sam.page, /^Sessions en cours/);
  await sam.page.getByRole("button", { name: /^Observer la session de chloe sur / }).click();
  const why = sam.page.getByRole("dialog");
  await why.getByLabel("Raison, pour le journal d'audit seulement").fill("Essai de la supervision");
  await why.getByRole("button", { name: "Observer", exact: true }).click();
  await sam.page.locator('[data-state="live"]').waitFor();
  await banner.getByText("En attente d'un superviseur.").waitFor({ state: "detached" });
  if (shots) {
    await sam.page.waitForTimeout(3000);
    await sam.page.screenshot({ path: `${shots}/supervision.png` });
  }
  await sam.page.getByRole("button", { name: "Arrêter d'observer" }).click();
  await banner.getByText("En attente d'un superviseur.").waitFor();
  await sam.context.close();
  console.log("ok: Sam supervises Chloé");
  await chloe.context.close();

  // Read-only: the same page, what writes is refused.
  const david = await person("david");
  assert.equal(await tile(david.page, "accès direct").count(), 0);
  await tab(david, "Banc d'essai (proxy)", async (app) => {
    const tests = await found(app);
    assert.match(tests.lecture, /^✓/);
    assert.match(tests.ecriture, /WPX-E003/);
    assert.match(tests.websocket, /^✗/);
  }, "banc-lecture-seule");
  await david.context.close();

  // Léa: an account of the LDAPS directory, whose group gives the right.
  const lea = await person("lea@ostena.test");
  await tab(lea, "Banc d'essai (proxy)", async (app) => assert.match((await found(app)).ecriture, /^✓/), "banc-annuaire");
  await lea.context.close();

  // No right at all: Emma asks, Paul accepts.
  const emma = await person("emma");
  assert.equal(await emma.page.locator("#destinations li [data-go]").count(), 0);
  await emma.page.goto(`${PORTAL}#request`);
  await emma.page.getByLabel("Machine", { exact: true }).fill("srv-test");
  await emma.page.getByLabel("Compte", { exact: true }).fill("testeur");
  await emma.page.getByLabel("Type d'accès").selectOption("ssh");
  await emma.page.getByLabel("Raison").fill("Essai d'une demande d'accès");
  await emma.page.getByRole("button", { name: "Envoyer" }).click();
  await emma.page.getByText("Demande envoyée.").waitFor();
  const paul = await person("paul");
  await administer(paul.page, /^Demandes à valider/);
  await paul.page.getByRole("button", { name: /^Accepter la demande de emma pour / }).click();
  await paul.page.getByRole("heading", { name: "Tout est décidé" }).waitFor();
  await emma.page.goto(PORTAL);
  await tile(emma.page, "Serveur de test").locator("[data-go]").waitFor();
  console.log("ok: Emma asks, Paul accepts");
} finally {
  await browser.close();
}
