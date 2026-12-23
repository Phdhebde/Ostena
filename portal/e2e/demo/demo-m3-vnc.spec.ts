// The M3 demonstration (lab/demo-m3.sh), VNC (ADR-0029): the console of a
// machine of a hypervisor (the VNC server of QEMU, VeNCrypt, certificate
// pinned), opened from the portal, the keyboard answered by the machine,
// then the recording replayed.
import { writeFileSync } from "node:fs";
import { join } from "node:path";
import { expect, test } from "@playwright/test";
import { Measures, login, output, painted, screenText, shot, shows, tile, userOf } from "./common";

const [resource = "", account = ""] = (process.env.OSTENA_DEMO_VNC ?? "").split(" ");
const opnsense = process.env.OSTENA_DEMO_FIREWALL === "opnsense";
const m = new Measures("portal-vnc");

test("console VNC de l'hyperviseur", async ({ page }) => {
  await login(page, userOf("OSTENA_DEMO_USER"));
  await expect(tile(page, resource)).toContainText("Écran distant");
  const canvas = page.locator(".desktop-screen canvas");
  const t0 = Date.now();
  await tile(page, resource).click();
  await expect(page.locator(".session .status")).toHaveAttribute("data-state", "open", { timeout: 60_000 });
  m.set("open_ms", Date.now() - t0);
  await expect.poll(() => painted(canvas, 2), { timeout: 30_000, intervals: [100] }).toBe(true);
  m.set("first_image_ms", Date.now() - t0);
  await shot(page, "30-vnc");
  if (opnsense) {
    // The console of the firewall asks for a login: the name typed comes
    // back on the screen, sent by the machine itself. Nobody logs in.
    await page.keyboard.press("Enter");
    await shows(canvas, /login:/i, 60_000);
    await page.keyboard.type("ostena-m3", { delay: 80 });
    await shows(canvas, /ostena.?m3/i, 20_000);
    m.set("typed_text_shown", true);
  }
  writeFileSync(join(output, "vnc-ocr.txt"), await screenText(canvas));
  await shot(page, "31-vnc-texte");
  await page.keyboard.press("Control+Alt+Shift+F12");
  await page.getByRole("button", { name: `Quitter ${resource}` }).click();
  await expect(page.locator("#titre-home")).toBeVisible();

  await page.getByRole("link", { name: "Historique" }).click();
  const replay = page.getByRole("button", { name: `Revoir ${resource}, ${account}@${resource}` }).first();
  await expect(async () => {
    await page.getByRole("button", { name: "Actualiser" }).click();
    await expect(replay).toBeVisible({ timeout: 1000 });
  }).toPass({ timeout: 60_000 });
  await replay.click();
  const player = page.locator("dialog.replay");
  await expect.poll(() => painted(player.locator("canvas"), 2), { timeout: 60_000 }).toBe(true);
  await expect(player.getByText("Fin de l'enregistrement.")).toBeVisible({ timeout: 180_000 });
  await shot(page, "32-vnc-rejeu");
  m.set("replayed", true);
});
