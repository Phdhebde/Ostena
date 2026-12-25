// The live supervision end to end (ADR-0045): a supervisor finds the
// terminal of someone else, writes to its user, watches it, then cuts it;
// the page of the user shows the message, that someone watches, then the
// end, in less than a second. A session that needs a supervisor takes nothing
// while nobody watches. Zero request elsewhere, zero CSP violation, axe in both themes.
import { expect, test } from "@playwright/test";
import { axe, clean, enter, home, login, origin, sessionOpen, sessionStatus, setTheme, still, userFor, watch } from "./common";

const resource = process.env.OSTENA_E2E_SSH_RESOURCE ?? "";
const desktop = process.env.OSTENA_E2E_VNC_RESOURCE ?? "";
const watched = process.env.OSTENA_E2E_WATCHED_RESOURCE ?? "";

test.beforeEach(async ({ context, page }) => {
  await watch(context, page);
});

test("supervision : message, observation en direct, puis coupure en moins d'une seconde", async ({ browser, page }, info) => {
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

  // The observation: a reason, then the terminal as it goes, from its
  // start; the user is told for as long as it lasts.
  const observed = page.locator(".pill .observed");
  await expect(observed).toHaveCount(0);
  await line.getByRole("button", { name: `Observer la session de ${user.name} sur ${resource}` }).click();
  const why = second.getByRole("dialog", { name: `Observer la session de ${user.name} sur ${resource} ?` });
  await expect(why).toContainText("La personne en est avertie dans sa session");
  await axe(second);
  await why.getByLabel("Raison, pour le journal d'audit seulement").fill("Dépannage demandé");
  await why.getByRole("button", { name: "Observer", exact: true }).click();
  const view = second.getByRole("dialog", { name: `Observation de la session de ${user.name}` });
  await expect(view.locator('[data-state="live"]')).toContainText(`${user.name} voit que la session est observée.`);
  await expect(observed).toHaveText("Observée en direct");
  await expect(page.getByText("Un superviseur observe cette session en direct.")).toHaveCount(1);
  await axe(page, [".terminal-screen"]);
  await page.locator(".terminal-screen textarea").focus();
  await page.keyboard.type("echo vu-$((40+2))\n");
  await expect(view.locator(".xterm-rows")).toContainText("vu-42");
  await axe(second, [".terminal-screen"]);
  await view.getByRole("button", { name: "Arrêter d'observer" }).click();
  await expect(view).toHaveCount(0);
  await expect(observed).toHaveCount(0);
  await expect(line.getByRole("button", { name: /^Observer/ })).toBeFocused();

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
  await expect(page.locator("main")).not.toContainText("Dépannage demandé");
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

/** Pixels of a canvas that are not black. */
function lit(c: HTMLCanvasElement): number {
  const data = c.getContext("2d")?.getImageData(0, 0, c.width, c.height).data ?? [];
  let count = 0;
  for (let i = 0; i < data.length; i += 4) {
    count += (data[i] ?? 0) + (data[i + 1] ?? 0) + (data[i + 2] ?? 0) > 0 ? 1 : 0;
  }
  return count;
}

test("supervision : un bureau observé en direct, rejoint en moins de deux secondes", async ({ browser, page }, info) => {
  test.skip(desktop === "", "pas de cible VNC");
  test.setTimeout(120_000);
  const user = userFor(info, 36);
  const supervisor = userFor(info, 37);
  await page.goto("/");
  await login(page, user);
  await expect(home(page)).toBeVisible();
  await enter(page, desktop);
  await expect(sessionStatus(page)).toContainText("Session ouverte.", { timeout: 15_000 });
  const own = page.locator(".desktop-screen canvas");
  await expect.poll(() => own.evaluate(lit), { timeout: 30_000 }).toBeGreaterThan(1_000);

  const other = await browser.newContext({ baseURL: origin, ignoreHTTPSErrors: true, locale: "fr-FR" });
  const second = await other.newPage();
  await watch(other, second);
  await second.goto("/");
  await login(second, supervisor);
  await expect(home(second)).toBeVisible();
  await second.getByRole("link", { name: "En cours", exact: true }).click();
  const line = second.locator("main li").filter({ hasText: user.name });
  await line.getByRole("button", { name: `Observer la session de ${user.name} sur ${desktop}` }).click();
  const why = second.getByRole("dialog", { name: `Observer la session de ${user.name} sur ${desktop} ?` });
  await why.getByLabel("Raison, pour le journal d'audit seulement").fill("Contrôle du soir");
  const asked = Date.now();
  await why.getByRole("button", { name: "Observer", exact: true }).click();
  const view = second.getByRole("dialog", { name: `Observation de la session de ${user.name}` });
  await expect(view.locator('[data-state="live"]')).toBeVisible();
  const seen = view.getByLabel(`Écran enregistré de console@${desktop}`);
  const decodes = await second.evaluate(async () =>
    typeof VideoDecoder === "undefined"
      ? false
      : ((await VideoDecoder.isConfigSupported({ codec: "avc1.42C028" })).supported ?? false),
  );
  if (decodes) {
    await expect.poll(() => seen.evaluate(lit), { intervals: [50] }).toBeGreaterThan(1_000);
    const took = Date.now() - asked;
    console.log(`bureau rejoint en ${took} ms (${info.project.name})`);
    expect(took).toBeLessThan(2000);
  }
  await expect(page.locator(".pill .observed")).toHaveText("Observée en direct");
  await axe(second, [".replay-screen"]);

  // The user leaves: the observation ends with the session.
  await page.getByRole("button", { name: `Quitter ${desktop}` }).click();
  await expect(home(page)).toBeFocused();
  await expect(view.locator('[data-state="over"]')).toContainText("La session est terminée.", { timeout: 15_000 });
  await view.getByRole("button", { name: "Arrêter d'observer" }).click();
  await expect(second.getByRole("heading", { name: "En cours", exact: true })).toBeVisible();
  await clean(second);
  await other.close();
  await clean(page);
});

test("supervision : rien n'est transmis sans superviseur", async ({ browser, page }, info) => {
  test.skip(watched === "", "pas de cible SSH");
  test.setTimeout(120_000);
  const user = userFor(info, 38);
  const supervisor = userFor(info, 39);
  await page.goto("/");
  await login(page, user);
  await expect(home(page)).toBeVisible();

  // The usual clients are not offered.
  await page.getByRole("button", { name: `Détails de ${watched}` }).click();
  const details = page.getByRole("dialog", { name: watched });
  await expect(details).toContainText("Un superviseur doit suivre cette session en direct.");
  await expect(details.getByRole("heading", { name: "Avec votre client SSH" })).toHaveCount(0);
  await axe(page);
  await details.getByRole("button", { name: "Fermer" }).click();

  await enter(page, watched);
  await sessionOpen(page);
  const banner = page.locator(".supervisor-zone");
  await expect(banner).toContainText("En attente d'un superviseur.");
  await axe(page, [".terminal-screen"]);
  const rows = page.locator(".terminal-screen .xterm-rows");
  await page.locator(".terminal-screen textarea").focus();
  await page.keyboard.type("echo avant-$((40+2))\n");

  const other = await browser.newContext({ baseURL: origin, ignoreHTTPSErrors: true, locale: "fr-FR" });
  const second = await other.newPage();
  await watch(other, second);
  await second.goto("/");
  await login(second, supervisor);
  await expect(home(second)).toBeVisible();
  // Told without looking for it.
  await expect(second.getByRole("link", { name: /^En cours \d+/ })).toBeVisible();
  await second.getByRole("link", { name: /^En cours/ }).click();
  const line = second.locator("main li").filter({ hasText: user.name });
  await expect(line).toContainText("Attend un superviseur");
  await axe(second);
  await line.getByRole("button", { name: `Observer la session de ${user.name} sur ${watched}` }).click();
  const why = second.getByRole("dialog", { name: `Observer la session de ${user.name} sur ${watched} ?` });
  await why.getByLabel("Raison, pour le journal d'audit seulement").fill("Changement prévu");
  await why.getByRole("button", { name: "Observer", exact: true }).click();
  const view = second.getByRole("dialog", { name: `Observation de la session de ${user.name}` });
  await expect(view.locator('[data-state="live"]')).toBeVisible();

  // What was typed before is gone, not kept for later.
  await expect(banner).toBeEmpty();
  await page.keyboard.type("echo pendant-$((40+2))\n");
  await expect(rows).toContainText("pendant-42");
  await expect(rows).not.toContainText("avant-");

  // The supervisor leaves: nothing more goes through, at once.
  await view.getByRole("button", { name: "Arrêter d'observer" }).click();
  await expect(banner).toContainText("En attente d'un superviseur.");
  await page.keyboard.type("echo apres-$((40+2))\n");
  await expect(line).toContainText("Attend un superviseur", { timeout: 15_000 });
  await expect(rows).not.toContainText("apres-");

  await clean(second);
  await other.close();
  await page.getByRole("button", { name: `Quitter ${watched}` }).click();
  await expect(home(page)).toBeFocused();
  await clean(page);
});
