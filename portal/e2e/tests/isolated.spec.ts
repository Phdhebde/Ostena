// A web application in the isolated browser of the agent (ADR-0013): the
// tile opens it in the page of the portal, as a desktop. What the person
// types and clicks reaches the application (tests/portal/console.py, whose
// requests are read here); the page of the portal receives images only.
import { readFileSync } from "node:fs";
import { expect, test } from "@playwright/test";
import { axe, clean, cutAndBack, cuttable, enter, home, login, quit, sessionStatus, tile, userFor, watch } from "./common";

const resource = process.env.OSTENA_E2E_ISOLATED_RESOURCE ?? "";
const asked = () => readFileSync(process.env.OSTENA_E2E_CONSOLE_LOG ?? "", "utf8").split("\n");

test.beforeEach(async ({ context, page }) => {
  await watch(context, page);
  await cuttable(context);
});

test("catalogue : une application s'ouvre dans le navigateur isolé", async ({ context, page }, info) => {
  test.skip(resource === "", "pas de navigateur isolé");
  test.setTimeout(60_000);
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
  /** The colour at a point of the application. */
  const colour = (x: number, y: number) =>
    canvas.evaluate((c: HTMLCanvasElement, [x, y]) => Array.from(c.getContext("2d")?.getImageData(x, y, 1, 1).data ?? []), [x, y] as const);
  const blue = async () => {
    const [r = 0, g = 0, b = 0] = await colour(20, 180);
    return b > 200 && r < 60 && g < 60;
  };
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

  await quit(page, resource);
  await expect(home(page)).toBeVisible();
  expect(context.pages()).toHaveLength(1);
  await clean(page, [/WebSocket connection to .*absent/, /wss:.*absent/]);
});
