// A VNC desktop from the home page (ADR-0029, section 9): the tile of a
// VNC access, the request of the portal (protocol, no desktop size: the
// target imposes its screen), the grant of the core, then the session
// through the Debian agent to a QEMU VNC server in the network namespace
// of the target (tests/portal/e2e.sh): the size of the screen, the focus
// shortcut and the closing by the user; then the replay of its recording
// (ADR-0029, section 10).
import { expect, test } from "@playwright/test";
import { axe, clean, cutAndBack, cuttable, enter, home, login, quit, sessionStatus, tile, userFor, watch } from "./common";

const resource = process.env.OSTENA_E2E_VNC_RESOURCE ?? "";

/** Pixels of a canvas that are not black. */
function lit(c: HTMLCanvasElement): number {
  const data = c.getContext("2d")?.getImageData(0, 0, c.width, c.height).data ?? [];
  let count = 0;
  for (let i = 0; i < data.length; i += 4) {
    count += (data[i] ?? 0) + (data[i + 1] ?? 0) + (data[i + 2] ?? 0) > 0 ? 1 : 0;
  }
  return count;
}

test.beforeEach(async ({ context, page }) => {
  await watch(context, page);
  await cuttable(context);
});

test("catalogue : un bureau VNC s'ouvre puis se ferme", async ({ page }, info) => {
  test.skip(resource === "", "pas de cible VNC");
  // The session, then its replay: longer than the other tests.
  test.setTimeout(90_000);
  const user = userFor(info, 17);
  await page.goto("/");
  await login(page, user);
  await expect(home(page)).toBeVisible();
  await expect(tile(page, resource)).toContainText("Écran distant");
  await axe(page);

  const asked = page.waitForRequest((r) => r.url().endsWith("/api/v1/access") && r.method() === "POST");
  const granted = page.waitForResponse((r) => r.url().endsWith("/api/v1/access"));
  await enter(page, resource);
  const body = (await asked).postDataJSON() as { protocol: string; desktop?: unknown };
  expect(body.protocol).toBe("vnc");
  expect(body.desktop ?? null).toBeNull();
  const response = await granted;
  expect(response.status()).toBe(200);
  expect(((await response.json()) as { protocol: string }).protocol).toBe("vnc");

  // The session opens; the canvas takes the size of the screen of QEMU.
  await expect(sessionStatus(page)).toContainText(
    "Session ouverte. L'écran est enregistré, ni le clavier ni la souris.",
    { timeout: 15_000 },
  );
  const canvas = page.locator(".desktop-screen canvas");
  await expect(canvas).toHaveAttribute("data-width", /^[1-9][0-9]*$/);
  const width = Number(await canvas.getAttribute("data-width"));
  const height = Number(await canvas.getAttribute("data-height"));
  expect(width).toBeGreaterThanOrEqual(320);
  expect(height).toBeGreaterThanOrEqual(200);
  expect(await canvas.evaluate((c: HTMLCanvasElement) => [c.width, c.height])).toEqual([width, height]);
  await axe(page, [".desktop-screen"]);
  // The BIOS of QEMU writes in grey: the screen, then its recording. A
  // loaded machine may still be booting (a blank screen and its cursor):
  // the test waits for the lines of the BIOS, more than a cursor.
  await expect.poll(() => canvas.evaluate(lit), { timeout: 30_000 }).toBeGreaterThan(1_000);

  // The window made lower than the screen: all of it is still seen, with
  // its proportions and nothing to scroll.
  const size = page.viewportSize();
  await page.setViewportSize({ width: 1000, height: 300 });
  const fit = await page.locator(".desktop-screen").evaluate((zone) => {
    const box = (zone.querySelector("canvas") as HTMLCanvasElement).getBoundingClientRect();
    return {
      scrolls: zone.scrollHeight > zone.clientHeight || zone.scrollWidth > zone.clientWidth,
      inside: box.bottom <= zone.getBoundingClientRect().bottom + 0.5,
      ratio: box.width / box.height,
    };
  });
  expect(fit.scrolls).toBe(false);
  expect(fit.inside).toBe(true);
  expect(fit.ratio).toBeCloseTo(width / height, 1);
  if (size !== null) {
    await page.setViewportSize(size);
  }

  // The connection lost, then found again (ADR-0041, section 9): the screen
  // stays as it was, and takes the keyboard again.
  await canvas.click();
  await cutAndBack(page, ".desktop-screen");
  expect(await canvas.evaluate(lit)).toBeGreaterThan(1_000);
  await expect(canvas).toBeFocused();

  // The focus goes back to the portal with the documented shortcut, then
  // the user closes the session.
  await canvas.click();
  await page.keyboard.press("Control+Alt+Shift+F12");
  await expect(page.getByRole("button", { name: `${resource}, enregistré. Options de la session` })).toBeFocused();
  await quit(page, resource);

  // The recording, sealed by the core, replayed from the sessions: the
  // canvas takes the size of the screen; the pictures are drawn where
  // WebCodecs decodes H.264.
  await page.getByRole("link", { name: "Historique" }).click();
  const replay = page.getByRole("button", { name: `Revoir ${resource}, console@${resource}` });
  await expect(async () => {
    await page.getByRole("button", { name: "Actualiser" }).click();
    await expect(replay.first()).toBeVisible({ timeout: 1_000 });
  }).toPass({ timeout: 20_000 });
  await replay.first().click();
  const screen = page.getByLabel(`Écran enregistré de console@${resource}`);
  // The screen changes while it plays (the BIOS goes on): the most lit
  // picture drawn, sampled at each animation frame.
  await screen.evaluate((c: HTMLCanvasElement) => {
    const w = window as unknown as { __lit: number };
    w.__lit = 0;
    const sample = () => {
      const data = c.getContext("2d")?.getImageData(0, 0, c.width, c.height).data ?? [];
      let count = 0;
      for (let i = 0; i < data.length; i += 4) {
        count += (data[i] ?? 0) + (data[i + 1] ?? 0) + (data[i + 2] ?? 0) > 0 ? 1 : 0;
      }
      w.__lit = Math.max(w.__lit, count);
      requestAnimationFrame(sample);
    };
    requestAnimationFrame(sample);
  });
  await expect(page.getByText("Fin de l'enregistrement.")).toBeVisible({ timeout: 15_000 });
  const shown = await screen.evaluate((c: HTMLCanvasElement) => [c.width, c.height]);
  expect(shown).toEqual([width, height]);
  const decodes = await page.evaluate(async () =>
    typeof VideoDecoder === "undefined"
      ? false
      : ((await VideoDecoder.isConfigSupported({ codec: "avc1.42C028" })).supported ?? false),
  );
  if (decodes) {
    await expect
      .poll(() => page.evaluate(() => (window as unknown as { __lit: number }).__lit), { timeout: 5_000 })
      .toBeGreaterThan(0);
  }
  await clean(page, [/WebSocket connection to .*absent/, /wss:.*absent/]);
});
