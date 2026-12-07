// A VNC desktop from the catalogue (ADR-0029, section 9): the button of a
// VNC access, the request of the portal (protocol, no desktop size: the
// target imposes its screen), the grant of the core, then the session
// through the Debian agent to a QEMU VNC server in the network namespace
// of the target (tests/portal/e2e.sh): the size of the screen, the focus
// shortcut and the closing by the user.
import { expect, test } from "@playwright/test";
import { axe, clean, login, userFor, watch } from "./common";

const resource = process.env.OSTENA_E2E_VNC_RESOURCE ?? "";

test.beforeEach(async ({ context, page }) => {
  await watch(context, page);
});

test("catalogue : un bureau VNC s'ouvre puis se ferme", async ({ page }, info) => {
  test.skip(resource === "", "pas de cible VNC");
  const user = userFor(info, 17);
  await page.goto("/");
  await login(page, user);
  await expect(page.getByRole("heading", { name: "Catalogue" })).toBeVisible();
  const row = page.getByRole("row", { name: new RegExp(resource) });
  await expect(row).toContainText("console");
  await expect(row).toContainText("Bureau VNC");
  await axe(page);

  await expect(page.getByText("Client de session prêt (protocole ostena-frame v2).")).toBeVisible();
  const asked = page.waitForRequest((r) => r.url().endsWith("/api/v1/access") && r.method() === "POST");
  const granted = page.waitForResponse((r) => r.url().endsWith("/api/v1/access"));
  await page.getByRole("button", { name: `Ouvrir un bureau VNC sur console@${resource}` }).click();
  const body = (await asked).postDataJSON() as { protocol: string; desktop?: unknown };
  expect(body.protocol).toBe("vnc");
  expect(body.desktop ?? null).toBeNull();
  const response = await granted;
  expect(response.status()).toBe(200);
  expect(((await response.json()) as { protocol: string }).protocol).toBe("vnc");

  // The session opens; the canvas takes the size of the screen of QEMU.
  await expect(page.getByRole("heading", { name: /Bureau VNC/ })).toBeVisible();
  await expect(page.getByRole("status")).toContainText("Session ouverte.", { timeout: 15_000 });
  const canvas = page.locator(".desktop-screen canvas");
  await expect(canvas).toHaveAttribute("data-width", /^[1-9][0-9]*$/);
  const width = Number(await canvas.getAttribute("data-width"));
  const height = Number(await canvas.getAttribute("data-height"));
  expect(width).toBeGreaterThanOrEqual(320);
  expect(height).toBeGreaterThanOrEqual(200);
  expect(await canvas.evaluate((c: HTMLCanvasElement) => [c.width, c.height])).toEqual([width, height]);
  await axe(page, [".desktop-screen"]);

  // The focus goes back to the portal with the documented shortcut, then
  // the user closes the session.
  await canvas.click();
  await page.keyboard.press("Control+Alt+Shift+F12");
  await expect(page.getByRole("button", { name: "Fermer la session" })).toBeFocused();
  await page.getByRole("button", { name: "Fermer la session" }).click();
  await expect(page.getByRole("status")).toContainText("La session est terminée.", { timeout: 10_000 });
  await clean(page);
  await page.getByRole("button", { name: "Retour" }).click();
  await expect(page.getByRole("heading", { name: "Catalogue" })).toBeVisible();
});
