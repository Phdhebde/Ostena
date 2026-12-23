// The M3 demonstration (lab/demo-m3.sh), part 1: a Windows Server 2022
// desktop opened from the portal of ADR-0037 as a user does it. What is
// checked is what the user has: the picture received, the text typed and
// its effect on the target, the window resized, the full screen, the way
// aside and back, the end and the replay. A check of comfort that fails is
// written in the measures and does not stop the journey; the journey fails
// on what makes the desktop unusable.
//
// Environment (set by lab/demo-m3.sh):
//   OSTENA_DEMO_USER     JSON file {name, password, secret}
//   OSTENA_DEMO_RDP      "resource=account" of the desktop
//   OSTENA_DEMO_TYPED    file written on the target by the text typed
//   OSTENA_DEMO_PASTED   file written on the target by the text pasted
//   OSTENA_DEMO_CAPTURE  1: keeps the graphics frames received, in
//                        graphics.bin (length u32 LE, then the frame), to
//                        study a picture drawn wrong
import { writeFileSync } from "node:fs";
import { join } from "node:path";
import { expect, test, type Page } from "@playwright/test";
import { Measures, login, ocr, output, painted, percentile, picture, pixels, screenText, shot, shows, tile, typeKeys, userOf } from "./common";

const user = userOf("OSTENA_DEMO_USER");
const rdp = process.env.OSTENA_DEMO_RDP ?? "";
const resource = rdp.slice(0, rdp.indexOf("="));
const account = rdp.slice(rdp.indexOf("=") + 1);
const typedFile = process.env.OSTENA_DEMO_TYPED ?? "C:\\ostena-m3-portail.txt";
const pastedFile = process.env.OSTENA_DEMO_PASTED ?? "C:\\ostena-m3-colle.txt";
/** The clipboard, one text for each way. */
const PASTED = "colle depuis le poste, 1234";
const COPIED = "copie depuis la cible 5678";
/** Letters, digits and the symbols of a US keyboard, with and without
 *  Shift, but those cmd and PowerShell would read. */
const TYPED = "Ostena M3 {a+b} [c;d] 'e' f_g=h:i,j?k!l@m#n*o~p/q (R) 0123456789";
const capture = process.env.OSTENA_DEMO_CAPTURE === "1";
const m = new Measures("portal-desktop");

/** Frame types (ADR-0006, v2), at byte 1 of the header. */
const KEY = 0x10;
const GRAPHICS_PDU = 0x25;

test.beforeEach(async ({ context }) => {
  await context.addInitScript(
    ([key, graphics, keep]) => {
      const record = {
        keys: [] as number[],
        graphics: [] as number[],
        frames: [] as Uint8Array[],
        sent: 0,
        received: 0,
      };
      (window as unknown as { __rdp: typeof record }).__rdp = record;
      const bytes = (data: unknown): Uint8Array | undefined =>
        data instanceof ArrayBuffer
          ? new Uint8Array(data)
          : ArrayBuffer.isView(data)
            ? new Uint8Array(data.buffer, data.byteOffset, data.byteLength)
            : undefined;
      const Native = window.WebSocket;
      window.WebSocket = class extends Native {
        constructor(url: string | URL, protocols?: string | string[]) {
          super(url, protocols);
          this.addEventListener("message", (event: MessageEvent) => {
            const b = bytes(event.data);
            record.received += b?.length ?? 0;
            if (b?.[1] === graphics) {
              record.graphics.push(performance.now());
              if (keep) {
                record.frames.push(b.slice());
              }
            }
          });
        }
        override send(data: string | ArrayBufferLike | Blob | ArrayBufferView) {
          if (bytes(data)?.[1] === key) {
            record.keys.push(performance.now());
          }
          super.send(data);
        }
      };
    },
    [KEY, GRAPHICS_PDU, capture] as const,
  );
});

interface Recorded {
  keys: number[];
  graphics: number[];
}
const recorded = (page: Page) =>
  page.evaluate(() => (window as unknown as { __rdp: Recorded }).__rdp);

/** Keystroke to the next graphics frame, the whole round trip to the
 *  target and back: not the part of the bastion alone. */
async function keyToImage(page: Page, count: number): Promise<number[]> {
  const samples: number[] = [];
  for (let i = 0; i < count; i += 1) {
    for (const k of ["x", "Backspace"]) {
      const before = await recorded(page);
      await page.keyboard.press(k);
      await page
        .waitForFunction(
          ([n, g]) => {
            const r = (window as unknown as { __rdp: Recorded }).__rdp;
            const sent = r.keys[n];
            return sent !== undefined && r.graphics.slice(g).some((t) => t >= sent);
          },
          [before.keys.length, before.graphics.length] as const,
          { timeout: 5000 },
        )
        .catch(() => undefined);
      const r = await recorded(page);
      const sent = r.keys[before.keys.length];
      const image = sent === undefined ? undefined : r.graphics.slice(before.graphics.length).find((t) => t >= sent);
      if (sent !== undefined && image !== undefined) {
        samples.push(image - sent);
      }
      await page.waitForTimeout(100);
    }
  }
  return samples.sort((a, b) => a - b);
}

/** Writes the graphics frames received so far in graphics.bin. */
async function saveFrames(page: Page) {
  const base64 = await page.evaluate(async () => {
    const { frames } = (window as unknown as { __rdp: { frames: Uint8Array[] } }).__rdp;
    const parts = frames.flatMap((f) => [new Uint8Array(new Uint32Array([f.length]).buffer), f]);
    const reader = new FileReader();
    const url = await new Promise<string>((resolve) => {
      reader.onload = () => resolve(reader.result as string);
      reader.readAsDataURL(new Blob(parts as BlobPart[]));
    });
    return url.slice(url.indexOf(",") + 1);
  });
  writeFileSync(join(output, "graphics.bin"), Buffer.from(base64, "base64"));
}

/** Where the desktop is in the window, and whether all of it is seen. */
async function layout(page: Page) {
  return page.locator(".desktop-screen").evaluate((zone) => {
    const canvas = zone.querySelector("canvas") as HTMLCanvasElement;
    const box = canvas.getBoundingClientRect();
    const around = zone.getBoundingClientRect();
    const pill = document.querySelector(".session.front .pill")?.getBoundingClientRect();
    return {
      desktop: [canvas.width, canvas.height],
      shown: [Math.round(box.width), Math.round(box.height)],
      at: [Math.round(box.left), Math.round(box.top)],
      zone: [Math.round(around.width), Math.round(around.height)],
      scrolls: zone.scrollHeight > zone.clientHeight || zone.scrollWidth > zone.clientWidth,
      ratio: box.width / canvas.width / (box.height / canvas.height),
      covered: pill !== undefined && pill.bottom > box.top + 0.5,
      focused: document.activeElement === canvas,
    };
  });
}

test.afterEach(async ({ page }) => {
  if (capture) {
    await saveFrames(page);
  }
});

test("bureau Windows Server 2022 dans le portail", async ({ page }) => {
  const errors: string[] = [];
  page.on("console", (c) => {
    if (c.type() === "error") {
      errors.push(c.text());
    }
  });
  page.on("pageerror", (e) => errors.push(e.message));
  const status = page.locator(".session .status");
  const canvas = page.locator(".desktop-screen canvas");

  await test.step("connexion et accueil", async () => {
    const t0 = Date.now();
    await login(page, user);
    m.set("login_ms", Date.now() - t0);
    await expect(tile(page, resource)).toContainText("Bureau Windows");
    await shot(page, "10-accueil");
  });

  await test.step("ouverture en un clic, première image", async () => {
    const t0 = Date.now();
    await tile(page, resource).click();
    await expect(page.locator(".passage")).toBeVisible();
    await shot(page, "11-passage");
    await expect(status).toHaveAttribute("data-state", "open", { timeout: 90_000 });
    m.set("open_ms", Date.now() - t0);
    await expect.poll(() => painted(canvas), { timeout: 60_000, intervals: [100] }).toBe(true);
    m.set("first_image_ms", Date.now() - t0);
    await expect(page.locator(".passage")).toHaveCount(0);
    m.set("picture", JSON.stringify(await picture(canvas)));
    const l = await layout(page);
    m.set("layout_open", JSON.stringify(l));
    expect(l.covered, "la pastille recouvre le bureau").toBe(false);
    expect(l.scrolls, "le bureau déborde de la fenêtre à l'ouverture").toBe(false);
    m.set("keyboard_at_open", l.focused);
  });

  await test.step("texte tapé, sans cliquer d'abord dans le bureau", async () => {
    // A Server Core desktop: SConfig (its menu, 15 leaves it for a
    // command line) or a command line.
    await page.waitForTimeout(4000);
    await shot(page, "12-bureau");
    // Not "C:\\" alone: the title of the logon window has it too.
    const ready = /select an option|PS C:\\/i;
    const text = await shows(canvas, ready, 90_000);
    if (!/PS C:\\/i.test(text)) {
      await page.keyboard.type("15");
      await page.keyboard.press("Enter");
      await shows(canvas, /PS C:\\/i, 60_000);
    }
    // A cleared screen: what is read next was typed.
    await page.keyboard.type("cls", { delay: 40 });
    await page.keyboard.press("Enter");
    await page.waitForTimeout(1500);
    await page.keyboard.type("hostname", { delay: 40 });
    await page.keyboard.press("Enter");
    await shows(canvas, new RegExp(resource, "i"));
    await typeKeys(page, `cmd /c "echo ${TYPED}>${typedFile}"`);
    await page.keyboard.press("Enter");
    await page.waitForTimeout(1500);
    writeFileSync(join(output, "typed-expected.txt"), TYPED);
    writeFileSync(join(output, "desktop-ocr.txt"), await screenText(canvas));
    await shot(page, "13-bureau-texte");
    writeFileSync(join(output, "screenshots", "13-bureau-texte-canvas.png"), await pixels(canvas));
  });

  await test.step("presse-papiers, dans les deux sens", async () => {
    // Granted by the rule (clipboard); the browser asks its user.
    await page.context().grantPermissions(["clipboard-read", "clipboard-write"]);
    await page.evaluate((text) => navigator.clipboard.writeText(text), PASTED);
    // The console may paste at once: Escape clears the line.
    await page.keyboard.press("Control+v");
    await page.waitForTimeout(2000);
    await shot(page, "13-presse-papiers");
    await page.keyboard.press("Escape");
    await typeKeys(page, `Get-Clipboard | Set-Content ${pastedFile}`);
    await page.keyboard.press("Enter");
    await page.waitForTimeout(1500);
    writeFileSync(join(output, "pasted-expected.txt"), PASTED);
    await typeKeys(page, `Set-Clipboard '${COPIED}'`);
    await page.keyboard.press("Enter");
    await expect.poll(() => page.evaluate(() => navigator.clipboard.readText())).toBe(COPIED);
    m.set("clipboard_both_ways", true);
  });

  await test.step("frappe → image", async () => {
    const samples = await keyToImage(page, 25);
    m.set("key_to_image_samples", samples.length);
    if (samples.length > 0) {
      m.set("key_to_image_p50_ms", Number(percentile(samples, 50).toFixed(1)));
      m.set("key_to_image_p99_ms", Number(percentile(samples, 99).toFixed(1)));
    }
  });

  await test.step("fenêtre rétrécie, puis agrandie", async () => {
    await page.setViewportSize({ width: 1280, height: 620 });
    await page.waitForTimeout(800);
    m.set("layout_shorter", JSON.stringify(await layout(page)));
    await shot(page, "14-fenetre-basse");
    await page.setViewportSize({ width: 820, height: 900 });
    await page.waitForTimeout(800);
    m.set("layout_narrower", JSON.stringify(await layout(page)));
    await shot(page, "15-fenetre-etroite");
    // The size of a desktop follows the window at its opening only.
    await page.setViewportSize({ width: 1600, height: 1000 });
    await page.waitForTimeout(800);
    m.set("layout_larger", JSON.stringify(await layout(page)));
    await shot(page, "16-fenetre-agrandie");
    await page.keyboard.type("echo apres-redim");
    await page.keyboard.press("Enter");
    await shows(canvas, /apres.?redim/i);
    await page.setViewportSize({ width: 1280, height: 900 });
  });

  await test.step("plein écran, par la pastille", async () => {
    // The keyboard to the portal, as the pill says it.
    await page.keyboard.press("Control+Alt+Shift+F12");
    await expect(page.locator(".pill-name")).toBeFocused();
    await page.keyboard.press("Enter");
    const panel = page.getByRole("group", { name: "Session en cours" });
    await expect(panel).toBeVisible();
    await shot(page, "17-pastille");
    await panel.getByRole("button", { name: "Plein écran, ou en sortir" }).click();
    await expect.poll(() => page.evaluate(() => document.fullscreenElement !== null)).toBe(true);
    await page.waitForTimeout(800);
    const l = await layout(page);
    m.set("layout_full", JSON.stringify(l));
    m.set("keyboard_after_full", l.focused);
    await page.keyboard.type("echo plein-ecran");
    await page.keyboard.press("Enter");
    await shows(canvas, /plein.?ecran/i);
    await shot(page, "18-plein-ecran");
    await page.keyboard.press("Control+Alt+Shift+F12");
    await page.keyboard.press("Enter");
    await panel.getByRole("button", { name: "Plein écran, ou en sortir" }).click();
    await expect.poll(() => page.evaluate(() => document.fullscreenElement === null)).toBe(true);
  });

  await test.step("ailleurs sans quitter, puis retour", async () => {
    await page.keyboard.press("Control+Alt+Shift+F12");
    await page.keyboard.press("Enter");
    await page.getByRole("button", { name: "Aller ailleurs sans quitter" }).click();
    await expect(page.locator("#titre-home")).toBeVisible();
    await page.waitForTimeout(600);
    await shot(page, "19-ailleurs");
    await page.getByRole("button", { name: new RegExp(`En ce moment ${resource}`) }).click();
    await expect(page.locator(".session.front")).toBeVisible();
    await page.keyboard.type("echo de-retour");
    await page.keyboard.press("Enter");
    await shows(canvas, /de.?retour/i);
    m.set("back_from_aside", true);
  });

  await test.step("fin de la session", async () => {
    await expect(status).toHaveAttribute("data-state", "open");
    await page.keyboard.press("Control+Alt+Shift+F12");
    await page.getByRole("button", { name: `Quitter ${resource}` }).click();
    await expect(page.locator("#titre-home")).toBeVisible();
    await expect(page.getByText(`Vous avez quitté ${resource}.`)).toBeVisible();
    await shot(page, "20-quitte");
  });

  await test.step("rejeu", async () => {
    await page.getByRole("link", { name: "Historique" }).click();
    const replay = page.getByRole("button", { name: `Revoir ${resource}, ${account}@${resource}` }).first();
    const t0 = Date.now();
    await expect
      .poll(
        async () => {
          if ((await replay.count()) > 0) {
            return true;
          }
          await page.getByRole("button", { name: "Actualiser" }).click();
          return false;
        },
        { timeout: 120_000, intervals: [1000] },
      )
      .toBe(true);
    m.set("recording_sealed_after_close_ms", Date.now() - t0);
    await shot(page, "21-historique");
    await replay.click();
    const player = page.locator("dialog.replay");
    const film = player.locator("canvas");
    await expect(player.getByRole("button", { name: "Pause" })).toBeVisible({ timeout: 60_000 });
    await expect.poll(() => painted(film), { timeout: 60_000, intervals: [500] }).toBe(true);
    const box = await film.evaluate((c) => {
      const b = c.getBoundingClientRect();
      const n = c as HTMLCanvasElement;
      return { desktop: [n.width, n.height], shown: [Math.round(b.width), Math.round(b.height)], at: [b.left, b.top] };
    });
    m.set("layout_replay", JSON.stringify(box));
    await shot(page, "22-rejeu");
    await player.getByRole("combobox").selectOption("4");
    await expect(player.getByText("Fin de l'enregistrement.")).toBeVisible({ timeout: 300_000 });
    const last = await pixels(film);
    writeFileSync(join(output, "screenshots", "23-rejeu-fin-canvas.png"), last);
    await shot(page, "23-rejeu-fin");
    const text = ocr(last);
    writeFileSync(join(output, "replay-ocr.txt"), text);
    expect(text, "le dernier texte tapé est dans l'enregistrement").toMatch(/de.?retour/i);
    m.set("replay_shows_typed_text", true);
    await player.getByRole("button", { name: "Revenir à la liste" }).click();
  });

  m.set("console_errors", errors.length);
  expect(errors).toEqual([]);
});
