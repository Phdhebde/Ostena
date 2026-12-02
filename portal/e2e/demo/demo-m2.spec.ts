// The M2 demonstration (lab/demo-m2.sh), filmed: from the portal, an SSH
// terminal to a Linux target, then the RDP desktop of each target given
// (Windows Server 2022, member of the domain of the lab), through the Windows agent of the
// isolated zone; then the replay of a recorded RDP session. One page, one
// video. Each step stops the journey at the first failure.
//
// Environment (set by lab/demo-m2.sh):
//   OSTENA_DEMO_ORIGIN   origin of the portal
//   OSTENA_DEMO_USER     JSON file {name, password, secret}
//   OSTENA_DEMO_SSH      resource and account of the terminal, "resource account"
//   OSTENA_DEMO_RDP      RDP accesses, "resource=account" separated by spaces
//   OSTENA_DEMO_OUTPUT   directory of the results (measures, screenshots)
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { expect, test, type Page } from "@playwright/test";
import { totp } from "../tests/totp.mjs";

interface User {
  name: string;
  password: string;
  secret: string;
}

const user = JSON.parse(readFileSync(process.env.OSTENA_DEMO_USER ?? "", "utf8")) as User;
const [sshResource = "", sshAccount = ""] = (process.env.OSTENA_DEMO_SSH ?? "").split(" ");
const rdp = (process.env.OSTENA_DEMO_RDP ?? "")
  .split(" ")
  .filter((a) => a !== "")
  .map((a) => {
    const at = a.indexOf("=");
    return { resource: a.slice(0, at), account: a.slice(at + 1) };
  });
const output = process.env.OSTENA_DEMO_OUTPUT ?? "demo-results";
const shots = join(output, "screenshots");
mkdirSync(shots, { recursive: true });

/** What the journey measured, written at every step. */
const measures: Record<string, number | string> = {};
function measure(name: string, value: number | string) {
  measures[name] = value;
  writeFileSync(join(output, "portal-measures.json"), `${JSON.stringify(measures, null, 2)}\n`);
}

async function shot(page: Page, name: string) {
  await page.screenshot({ path: join(shots, `${name}.png`) });
}

/** A screen showing more than a plain colour: its PNG is not tiny. */
/**
 * Whether the canvas shows a picture: some lit pixels and a few colours.
 * The size of a screenshot is not enough: a Server Core desktop (black
 * background, a console window) compresses into a small PNG.
 */
let lastStats = 0;
async function painted(page: Page, selector: string): Promise<boolean> {
  const stats = await page.locator(selector).evaluate((canvas: HTMLCanvasElement) => {
    const ctx = canvas.getContext("2d");
    if (ctx === null || canvas.width === 0 || canvas.height === 0) {
      return null;
    }
    const { data } = ctx.getImageData(0, 0, canvas.width, canvas.height);
    const colours = new Set<number>();
    let lit = 0;
    let samples = 0;
    for (let i = 0; i < data.length; i += 4 * 7) {
      samples += 1;
      const [r, g, b] = [data[i] ?? 0, data[i + 1] ?? 0, data[i + 2] ?? 0];
      if (r > 40 || g > 40 || b > 40) {
        lit += 1;
      }
      if (colours.size < 64) {
        colours.add(((r >> 4) << 8) | ((g >> 4) << 4) | (b >> 4));
      }
    }
    return { lit: lit / samples, colours: colours.size, w: canvas.width, h: canvas.height };
  });
  if (Date.now() - lastStats > 5_000) {
    lastStats = Date.now();
    console.log(`canvas ${selector} : ${JSON.stringify(stats)}`);
  }
  if (stats === null) {
    const png = await page.locator(selector).screenshot();
    return png.length > 15_000;
  }
  return stats.lit > 0.002 && stats.colours >= 4;
}

/** The text shown by the terminal. */
async function screen(page: Page): Promise<string> {
  return (await page.locator(".xterm-rows").textContent()) ?? "";
}

/** Frame types (ADR-0006, v2), at byte 1 of the header. */
const KEY = 0x10;
const GRAPHICS_PDU = 0x25;

interface Recorded {
  keys: number[];
  graphics: number[];
}

async function recorded(page: Page): Promise<Recorded> {
  return page.evaluate(() => (window as unknown as { __rdp: Recorded }).__rdp);
}

function percentile(sorted: number[], p: number): number {
  return sorted[Math.min(sorted.length - 1, Math.ceil((p / 100) * sorted.length) - 1)] ?? NaN;
}

test.beforeEach(async ({ context }) => {
  // The times of the key frames sent and of the graphics frames received,
  // in the page: keystroke to the next image of the desktop.
  await context.addInitScript(
    ([key, graphics]) => {
      const record = { keys: [] as number[], graphics: [] as number[] };
      (window as unknown as { __rdp: typeof record }).__rdp = record;
      const byte1 = (data: unknown): number | undefined => {
        if (data instanceof ArrayBuffer) {
          return new Uint8Array(data)[1];
        }
        if (ArrayBuffer.isView(data)) {
          return new Uint8Array(data.buffer, data.byteOffset, data.byteLength)[1];
        }
        return undefined;
      };
      const Native = window.WebSocket;
      class Watched extends Native {
        constructor(url: string | URL, protocols?: string | string[]) {
          super(url, protocols);
          this.addEventListener("message", (event: MessageEvent) => {
            if (byte1(event.data) === graphics) {
              record.graphics.push(performance.now());
            }
          });
        }
        override send(data: string | ArrayBufferLike | Blob | ArrayBufferView) {
          if (byte1(data) === key) {
            record.keys.push(performance.now());
          }
          super.send(data);
        }
      }
      window.WebSocket = Watched;
    },
    [KEY, GRAPHICS_PDU],
  );
});

/** Keystroke to the next graphics frame of the desktop, `count` times: a
 *  character typed at the prompt of the target, then erased. The whole
 *  round trip (portal, core, tunnel, agent, target, its encoder and back),
 *  not the latency added by the bastion alone. */
async function keyToImage(page: Page, count: number): Promise<number[]> {
  const samples: number[] = [];
  for (let i = 0; i < count; i += 1) {
    for (const k of ["x", "Backspace"]) {
      const before = await recorded(page);
      const t = before.keys.length;
      await page.keyboard.press(k);
      const ok = await page
        .waitForFunction(
          ([n, g]) => {
            const r = (window as unknown as { __rdp: Recorded }).__rdp;
            return r.keys.length > n && r.graphics.length > g;
          },
          [t, before.graphics.length],
          { timeout: 5000 },
        )
        .then(() => true)
        .catch(() => false);
      if (!ok) {
        continue;
      }
      const r = await recorded(page);
      const sent = r.keys[t] ?? NaN;
      const image = r.graphics.find((g) => g >= sent) ?? NaN;
      if (Number.isFinite(image - sent)) {
        samples.push(image - sent);
      }
      await page.waitForTimeout(100);
    }
  }
  return samples.sort((a, b) => a - b);
}

test("démonstration M2 : terminal SSH, bureau RDP, rejeu", async ({ page }) => {
  page.on("pageerror", (e) => console.log(`page error : ${e.message}`));
  page.on("console", (m) => {
    if (m.type() === "error" || m.text().startsWith("rdpdiag")) {
      console.log(`console : ${m.text()}`);
    }
  });

  await test.step("connexion au portail (mot de passe et TOTP)", async () => {
    const t0 = Date.now();
    await page.goto("/");
    await page.getByLabel("Identifiant").fill(user.name);
    await page.getByLabel("Mot de passe").fill(user.password);
    // The confirmation of the enrolment used the current step.
    await page.getByLabel("Code à usage unique").fill(totp(user.secret, 1));
    await page.getByRole("button", { name: "Se connecter", exact: true }).click();
    await expect(page.getByRole("heading", { name: "Catalogue" })).toBeVisible();
    await expect(page.getByText(/Client de session prêt/)).toBeVisible();
    measure("login_ms", Date.now() - t0);
    await shot(page, "01-catalogue");
  });

  await test.step(`terminal SSH du portail : ${sshAccount}@${sshResource}`, async () => {
    const t0 = Date.now();
    await page.getByRole("button", { name: `Ouvrir un terminal SSH sur ${sshAccount}@${sshResource}` }).click();
    await expect(page.getByRole("status")).toContainText("Session ouverte");
    measure("ssh_web_open_ms", Date.now() - t0);
    await page.keyboard.type("echo ostena-demo-m2-$((6*7)); uname -n");
    await page.keyboard.press("Enter");
    await expect.poll(async () => screen(page)).toContain("ostena-demo-m2-42");
    measure("ssh_web_command_ms", Date.now() - t0);
    await page.waitForTimeout(1500);
    await shot(page, "02-terminal-ssh");
    await page.keyboard.type("exit");
    await page.keyboard.press("Enter");
    await expect(page.getByRole("status")).toContainText("La session est terminée.");
    await page.getByRole("button", { name: "Retour" }).click();
    await expect(page.getByRole("heading", { name: "Catalogue" })).toBeVisible();
  });

  let n = 3;
  for (const { resource, account } of rdp) {
    await test.step(`bureau RDP : ${account}@${resource}`, async () => {
      // EXPERIMENT: what the browser can decode (the portal announces AVC420
      // only when WebCodecs accepts this configuration).
      const avc = await page.evaluate(async () => {
        if (typeof VideoDecoder === "undefined") return "VideoDecoder absent";
        const s = await VideoDecoder.isConfigSupported({ codec: "avc1.42E033", codedWidth: 1232, codedHeight: 740, optimizeForLatency: true });
        return `avc1.42E033 supported=${String(s.supported)} ua=${navigator.userAgent}`;
      });
      console.log(`décodeur du navigateur : ${avc}`);
      const t0 = Date.now();
      await page.getByRole("button", { name: `Ouvrir un bureau RDP sur ${account}@${resource}` }).click();
      await expect(page.getByRole("heading", { name: /Bureau RDP/ })).toBeVisible();
      const status = page.locator("p.status");
      // Opened by the agent: logon at the target, first image.
      await expect(status).toHaveAttribute("data-state", "open", { timeout: 90_000 });
      measure(`rdp_${resource}_open_ms`, Date.now() - t0);
      await expect
        .poll(async () => painted(page, ".desktop-screen canvas"), { timeout: 90_000, intervals: [250] })
        .toBe(true);
      measure(`rdp_${resource}_first_image_ms`, Date.now() - t0);
      // Server Core opens a command prompt: a command typed in the
      // browser, its output on the desktop.
      await page.waitForTimeout(3000);
      await page.locator(".desktop-screen canvas").click();
      await page.keyboard.type("hostname");
      await page.keyboard.press("Enter");
      await page.waitForTimeout(3000);
      await shot(page, `0${n}-bureau-${resource}`);
      const samples = await keyToImage(page, 25);
      if (samples.length > 0) {
        measure(`rdp_${resource}_key_to_image_samples`, samples.length);
        measure(`rdp_${resource}_key_to_image_p50_ms`, Number(percentile(samples, 50).toFixed(1)));
        measure(`rdp_${resource}_key_to_image_p99_ms`, Number(percentile(samples, 99).toFixed(1)));
      }
      await expect(status).toHaveAttribute("data-state", "open");
      await page.keyboard.press("Control+Alt+Shift+F12");
      await page.getByRole("button", { name: "Fermer la session" }).click();
      await expect(status).not.toHaveAttribute("data-state", "open");
      await page.getByRole("button", { name: "Retour" }).click();
      await expect(page.getByRole("heading", { name: "Catalogue" })).toBeVisible();
      n += 1;
    });
  }

  const last = rdp[rdp.length - 1];
  if (last !== undefined) {
    await test.step(`rejeu de la session RDP ${last.account}@${last.resource}`, async () => {
      await page.getByRole("link", { name: "Mes sessions" }).click();
      await expect(page.getByRole("heading", { name: "Mes sessions" })).toBeVisible();
      const replay = page.getByRole("button", { name: `Rejouer la session ${last.account}@${last.resource}` }).first();
      // The recording is sealed by the core once the agent finished it.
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
          { timeout: 120_000, intervals: [2000] },
        )
        .toBe(true);
      measure("recording_sealed_after_close_ms", Date.now() - t0);
      await shot(page, `0${n}-mes-sessions`);
      await replay.click();
      await expect(page.getByRole("heading", { name: /Rejeu/ })).toBeVisible();
      await expect(page.getByRole("button", { name: "Lecture" }).or(page.getByRole("button", { name: "Pause" }))).toBeVisible();
      if ((await page.getByRole("button", { name: "Lecture" }).count()) > 0) {
        await page.getByRole("button", { name: "Lecture" }).click();
      }
      await expect
        .poll(async () => painted(page, ".replay-view canvas"), { timeout: 60_000, intervals: [500] })
        .toBe(true);
      await page.waitForTimeout(2000);
      await shot(page, `0${n + 1}-rejeu`);
      await expect(page.getByText("Fin de l'enregistrement.")).toBeVisible({ timeout: 180_000 });
      await shot(page, `0${n + 2}-rejeu-fin`);
      await page.getByRole("button", { name: "Retour aux sessions" }).click();
    });
  }
});
