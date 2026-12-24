// The live supervision end to end (ADR-0045): a supervisor finds the
// terminal of someone else, writes to its user, then cuts it; the page of
// the user shows the message, then the end, in less than a second. Zero
// request elsewhere, zero CSP violation, axe in both themes.
import { expect, test } from "@playwright/test";
import { axe, clean, enter, home, login, origin, sessionOpen, setTheme, still, userFor, watch } from "./common";

const resource = process.env.OSTENA_E2E_SSH_RESOURCE ?? "";

test.beforeEach(async ({ context, page }) => {
  await watch(context, page);
});

test("supervision : message à l'utilisateur, puis coupure en moins d'une seconde", async ({ browser, page }, info) => {
  test.skip(resource === "", "pas de cible SSH");
  test.setTimeout(120_000);
  const user = userFor(info, 34);
  const supervisor = userFor(info, 35);

  await page.goto("/");
  await login(page, user);
  await expect(home(page)).toBeVisible();
  // Not a page of theirs.
  await expect(page.getByRole("link", { name: "En cours", exact: true })).toHaveCount(0);
  await enter(page, resource);
  await sessionOpen(page);

  const other = await browser.newContext({ baseURL: origin, ignoreHTTPSErrors: true, locale: "fr-FR" });
  const second = await other.newPage();
  await watch(other, second);
  await second.goto("/");
  await login(second, supervisor);
  await expect(home(second)).toBeVisible();
  await setTheme(second, "Sombre");
  await second.getByRole("link", { name: "En cours", exact: true }).click();
  const line = second.locator("main li").filter({ hasText: user.name });
  await expect(line).toContainText("Terminal");
  await axe(second);
  await setTheme(second, "Clair");
  await second.getByRole("link", { name: "En cours", exact: true }).click();
  await axe(second);

  // A message, shown over the terminal, which keeps the keyboard.
  await line.getByRole("button", { name: `Écrire à ${user.name}, sur ${resource}` }).click();
  const write = second.getByRole("dialog", { name: `Écrire à ${user.name}, sur ${resource}` });
  await expect(write.getByLabel("Message")).toBeFocused();
  await axe(second);
  await expect(write.getByRole("button", { name: "Envoyer" })).toBeDisabled();
  await write.getByLabel("Message").fill("Merci d'enregistrer : coupure à 18 h.");
  await write.getByRole("button", { name: "Envoyer" }).click();
  await expect(second.locator("#live-result")).toContainText(`Message envoyé à ${user.name}`);
  await expect(line.getByRole("button", { name: /^Écrire/ })).toBeFocused();
  const banner = page.locator(".supervisor-zone");
  await expect(banner).toContainText("Message d'un superviseur : Merci d'enregistrer : coupure à 18 h.");
  await expect(page.locator(".terminal-screen textarea")).toBeFocused();
  await axe(page, [".terminal-screen"]);
  await banner.getByRole("button", { name: "Masquer ce message" }).click();
  await expect(banner).toBeEmpty();
  await expect(page.locator(".terminal-screen textarea")).toBeFocused();

  // The cut: a reason, then the end on the page of the user.
  await line.getByRole("button", { name: `Couper la session de ${user.name} sur ${resource}` }).click();
  const dialog = second.getByRole("dialog", { name: `Couper la session de ${user.name} sur ${resource} ?` });
  await expect(dialog).toContainText("La personne garde son droit d'accès");
  await axe(second);
  await dialog.getByLabel("Raison, pour le journal d'audit seulement").fill("Commande inattendue");
  const ended = page
    .getByRole("heading", { name: "Un superviseur a coupé la session" })
    .waitFor({ timeout: 10_000 })
    .then(() => Date.now());
  const asked = Date.now();
  await dialog.getByRole("button", { name: "Couper maintenant" }).click();
  const took = (await ended) - asked;
  console.log(`coupure vue par l'utilisateur en ${took} ms (${info.project.name})`);
  expect(took).toBeLessThan(1000);
  await expect(second.locator("#live-result")).toContainText("coupure envoyée");
  await expect(line).toHaveCount(0, { timeout: 15_000 });
  await still(page);
  await expect(page.locator("main")).not.toContainText("Commande inattendue");
  await axe(page);

  // The person keeps the right: another session opens.
  await page.getByRole("button", { name: "Y retourner" }).click();
  await sessionOpen(page);
  await page.getByRole("button", { name: `Quitter ${resource}` }).click();
  await expect(home(page)).toBeFocused();
  await page.getByRole("link", { name: "Historique", exact: true }).click();
  await expect(page.locator("main li").filter({ hasText: resource })).toContainText(["Terminal", "Coupée par un superviseur."]);

  await clean(second);
  await other.close();
  await clean(page);
});
