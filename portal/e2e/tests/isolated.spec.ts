// A web application in the isolated browser of the agent (ADR-0013): the
// tile opens it in the page of the portal, as a desktop. What the person
// types and clicks reaches the application (tests/portal/console.py, whose
// requests are read here); the page of the portal receives images only.
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { expect, test } from "@playwright/test";
import type { Locator } from "@playwright/test";
import { axe, clean, cutAndBack, cuttable, enter, home, login, origin, quit, sessionStatus, tile, userFor, watch } from "./common";

const resource = process.env.OSTENA_E2E_ISOLATED_RESOURCE ?? "";
const sha256 = (bytes: Buffer) => createHash("sha256").update(bytes).digest("hex");
const asked = () => readFileSync(process.env.OSTENA_E2E_CONSOLE_LOG ?? "", "utf8").split("\n");

test.beforeEach(async ({ context, page }) => {
  await watch(context, page);
  await cuttable(context);
});

test("catalogue : une application s'ouvre dans le navigateur isolé", async ({ browser, context, page }, info) => {
  test.skip(resource === "", "pas de navigateur isolé");
  test.setTimeout(180_000);
  const user = userFor(info, 40);
  await page.goto("/");
  await login(page, user);
  await expect(home(page)).toBeVisible();
  await expect(tile(page, resource)).toContainText("Application web");

  const granted = page.waitForResponse((r) => r.url().endsWith("/api/v1/access"));
  await enter(page, resource);
  const response = await granted;
  expect(response.status()).toBe(200);
  const grant = (await response.json()) as { isolated?: boolean; launch?: string };
  expect(grant.isolated).toBe(true);
  expect(grant.launch).toBeUndefined();
  await expect(sessionStatus(page)).toContainText("Session ouverte dans un navigateur isolé.", { timeout: 20_000 });

  // The application takes the room of the page: one pixel for one.
  const canvas = page.locator(".desktop-screen canvas");
  await expect(canvas).toHaveAttribute("data-width", /^[1-9][0-9]*$/);
  /** Whether the coloured part of the application is drawn there. */
  const blueOn = async (canvas: Locator) => {
    const [r = 0, g = 0, b = 0] = await canvas.evaluate((c: HTMLCanvasElement) =>
      Array.from(c.getContext("2d")?.getImageData(20, 180, 1, 1).data ?? []),
    );
    return b > 200 && r < 60 && g < 60;
  };
  const blue = () => blueOn(canvas);
  await expect.poll(blue, { timeout: 15_000 }).toBe(true);
  await axe(page, [".desktop-screen"]);

  /** A click at a point of the application. */
  const click = async (x: number, y: number) => {
    const box = await canvas.boundingBox();
    const width = Number(await canvas.getAttribute("data-width"));
    const scale = (box?.width ?? 0) / width;
    await page.mouse.click((box?.x ?? 0) + x * scale, (box?.y ?? 0) + y * scale);
  };
  const said = (what: string) => asked().filter((line) => line === `GET /open/${what}`).length;
  const clicked = said("clicked");
  await click(100, 150);
  await expect.poll(() => said("clicked")).toBe(clicked + 1);
  await click(100, 30);
  const word = info.project.name;
  await page.keyboard.type(word);
  await expect.poll(() => said(`typed/${word}`)).toBeGreaterThan(0);

  // Files, each way: the field of the application opens a choice here.
  const bytes = Buffer.alloc(300_000, "fichier ");
  await click(100, 240);
  const choice = page.getByRole("dialog", { name: /demande un fichier$/ });
  await expect(choice).toBeVisible();
  await axe(page, [".desktop-screen"]);
  const chooser = page.waitForEvent("filechooser");
  await choice.getByRole("button", { name: "Choisir dans mon poste" }).click();
  await (await chooser).setFiles({ name: "releve.bin", mimeType: "application/octet-stream", buffer: bytes });
  await expect(choice).toBeHidden();
  await expect.poll(() => said(`file/releve.bin/${sha256(bytes)}`)).toBeGreaterThan(0);
  const saved = page.waitForEvent("download");
  await click(100, 300);
  const report = await saved;
  expect(report.suggestedFilename()).toBe("rapport.txt");
  expect(readFileSync(await report.path(), "utf8")).toBe("le rapport");

  // The clipboard, each way: what was just copied is what is pasted. Only
  // Chromium lets a test read and write it.
  if (info.project.name === "chromium") {
    await context.grantPermissions(["clipboard-read", "clipboard-write"]);
    await click(100, 360);
    await expect.poll(() => page.evaluate(() => navigator.clipboard.readText())).toBe("copié là-bas");
    for (const text of ["un", "deux"]) {
      await click(100, 30);
      await page.evaluate((what) => navigator.clipboard.writeText(what), text);
      await page.keyboard.press("Control+a");
      await page.keyboard.press("Control+v");
      await expect.poll(() => said(`typed/${text}`)).toBeGreaterThan(0);
    }
    await page.keyboard.press("Control+a");
    await page.keyboard.type(word);
  }

  // The connection lost, then found again: the application is as it was.
  await cutAndBack(page, ".desktop-screen");
  expect(await blue()).toBe(true);
  await click(100, 30);
  await page.keyboard.type("2");
  await expect.poll(() => said(`typed/${word}2`)).toBeGreaterThan(0);

  // Another size of the page: the application follows, one pixel for one.
  const width = Number(await canvas.getAttribute("data-width"));
  await page.setViewportSize({ width: 900, height: 600 });
  await expect.poll(async () => Number(await canvas.getAttribute("data-width"))).toBeLessThan(width);
  await expect.poll(blue).toBe(true);

  // A supervisor sees the application as the person does, who is told
  // (ADR-0045).
  const other = await browser.newContext({ baseURL: origin, ignoreHTTPSErrors: true, locale: "fr-FR" });
  const second = await other.newPage();
  await watch(other, second);
  await second.goto("/");
  await login(second, userFor(info, 41));
  await second.getByRole("link", { name: "En cours", exact: true }).click();
  const line = second.locator("main li").filter({ hasText: user.name });
  await line.getByRole("button", { name: `Observer la session de ${user.name} sur ${resource}` }).click();
  const why = second.getByRole("dialog", { name: `Observer la session de ${user.name} sur ${resource} ?` });
  await why.getByLabel("Raison, pour le journal d'audit seulement").fill("Contrôle du soir");
  await why.getByRole("button", { name: "Observer", exact: true }).click();
  const view = second.getByRole("dialog", { name: `Observation de la session de ${user.name}` });
  await expect(view.locator('[data-state="live"]')).toBeVisible();
  const recorded = `Écran enregistré de operateur@${resource}`;
  await expect.poll(() => blueOn(view.getByLabel(recorded))).toBe(true);
  await expect(page.locator(".pill .observed")).toHaveText("Observée en direct");
  await axe(second, [".replay-screen"]);

  await quit(page, resource);
  await expect(home(page)).toBeVisible();
  await expect(view.locator('[data-state="over"]')).toContainText("La session est terminée.", { timeout: 15_000 });
  await clean(second);
  await other.close();

  // Replayed from the history, with its requests.
  await page.getByRole("link", { name: "Historique", exact: true }).click();
  const replay = page.getByRole("button", { name: `Revoir ${resource}, operateur@${resource}` }).first();
  await expect(async () => {
    await page.getByRole("button", { name: "Actualiser" }).click();
    await expect(replay).toBeVisible({ timeout: 1_000 });
  }).toPass({ timeout: 20_000 });
  await replay.click();
  const screen = page.getByLabel(recorded);
  await expect.poll(() => blueOn(screen)).toBe(true);
  await page.getByLabel("Vitesse").selectOption("8");
  await expect(page.getByText("Fin de l'enregistrement.")).toBeVisible({ timeout: 30_000 });
  await page.getByText(/requête\(s\) jusqu'ici/).click();
  await expect(page.locator(".transcript-markers")).toContainText(`/open/typed/${word}2`);
  await expect(page.locator(".transcript-markers")).toContainText("Fichier récupéré : rapport.txt (10 octet(s))");
  await expect(page.locator(".transcript-markers")).toContainText("Fichier envoyé : releve.bin (300000 octet(s))");
  await axe(page, [".replay-screen"]);
  await page.getByRole("button", { name: "Revenir à la liste" }).click();

  // A request is found by its text (ADR-0046); the replay opens there.
  await page.getByRole("link", { name: "Chercher dans le contenu" }).click();
  await page.getByLabel("Ce qui s'est affiché").fill("open clicked");
  const moment = page.locator("li.line").filter({ hasText: "/open/clicked" }).first();
  await expect(async () => {
    await page.getByRole("button", { name: "Chercher", exact: true }).click();
    await expect(moment).toBeVisible({ timeout: 2_000 });
  }).toPass({ timeout: 60_000 });
  await moment.getByRole("button", { name: `Revoir ${resource}, operateur@${resource}` }).click();
  await expect.poll(() => blueOn(screen)).toBe(true);
  await page.getByRole("button", { name: "Revenir à la liste" }).click();
  await expect(moment).toBeVisible();
  expect(context.pages()).toHaveLength(1);
  await clean(page, [/WebSocket connection to .*absent/, /wss:.*absent/]);
});
