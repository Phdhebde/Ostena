// What the filmed demonstrations of the lab share (lab/demo-m2.sh,
// lab/demo-m3.sh): the user files, the measures and screenshots of a run,
// and what a remote screen shows, read from the canvas of the portal
// (pixels, and its text by tesseract, a tool of the lab only).
import { execFileSync } from "node:child_process";
import { existsSync, mkdirSync, readFileSync, rmdirSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { expect, type Locator, type Page } from "@playwright/test";
import { totp } from "../tests/totp.mjs";

export interface User {
  name: string;
  password: string;
  secret: string;
}

export const output = process.env.OSTENA_DEMO_OUTPUT ?? "demo-results";
const shots = join(output, "screenshots");
mkdirSync(shots, { recursive: true });

const files = new WeakMap<User, string>();

/** The user of the JSON file named by the variable `name`. */
export function userOf(name: string): User {
  const file = process.env[name] ?? "";
  const user = JSON.parse(readFileSync(file, "utf8")) as User;
  files.set(user, file);
  return user;
}

/** A TOTP code never given before: a code works once per user, whatever
 *  the journey, and the core admits one step of drift. The steps used are
 *  files next to the one of the user, taken by one journey only. */
async function freshCode(user: User): Promise<string> {
  const file = files.get(user) ?? "";
  for (;;) {
    const now = Math.floor(Date.now() / 30_000);
    for (const offset of [0, 1]) {
      // The core refuses a step before the last one used.
      const later = existsSync(`${file}.step-${now + offset + 1}`);
      if (later) {
        continue;
      }
      try {
        writeFileSync(`${file}.step-${now + offset}`, "", { flag: "wx" });
        return totp(user.secret, offset);
      } catch {
        // Used: the next one.
      }
    }
    await new Promise((resolve) => setTimeout(resolve, 1000));
  }
}

/** What a journey measured, written at every step in `<file>.json`. */
export class Measures {
  private readonly values: Record<string, number | string | boolean> = {};
  constructor(private readonly file: string) {}
  set(name: string, value: number | string | boolean) {
    this.values[name] = value;
    console.log(`mesure ${name} = ${value}`);
    writeFileSync(join(output, `${this.file}.json`), `${JSON.stringify(this.values, null, 2)}\n`);
  }
}

export async function shot(page: Page, name: string) {
  await page.screenshot({ path: join(shots, `${name}.png`) });
}

/** Runs `turn` alone among the journeys of `user`: two of them run at the
 *  same time, and the core refuses a code older than the last one used,
 *  even fresh. The lock is a directory next to the file of the user. */
async function alone(user: User, turn: () => Promise<void>) {
  const lock = `${files.get(user) ?? ""}.login`;
  await expect
    .poll(
      () => {
        try {
          mkdirSync(lock);
          return true;
        } catch {
          return false;
        }
      },
      { message: `connexion de ${user.name} : tour attendu`, timeout: 90_000, intervals: [200] },
    )
    .toBe(true);
  try {
    await turn();
  } finally {
    rmdirSync(lock);
  }
}

/** Logs in with the password and a fresh TOTP code. */
export async function login(page: Page, user: User) {
  await page.goto("/");
  await page.getByLabel("Identifiant").fill(user.name);
  await page.getByLabel("Mot de passe").fill(user.password);
  await alone(user, async () => {
    await page.getByLabel("Code à six chiffres").fill(await freshCode(user));
    await page.getByRole("button", { name: "Entrer", exact: true }).click();
    await expect(page.locator("#titre-home")).toBeVisible();
  });
}

/** The button that opens the destination `name` from its tile. */
export function tile(page: Page, name: string): Locator {
  return page.locator("#destinations li").filter({ hasText: name }).locator("[data-go]");
}

export interface Picture {
  lit: number;
  colours: number;
  width: number;
  height: number;
}

/** The share of lit pixels of a canvas and its number of colours. */
export async function picture(canvas: Locator): Promise<Picture | null> {
  return canvas.evaluate((node) => {
    const c = node as HTMLCanvasElement;
    const ctx = c.getContext("2d");
    if (ctx === null || c.width === 0 || c.height === 0) {
      return null;
    }
    const { data } = ctx.getImageData(0, 0, c.width, c.height);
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
    return { lit: lit / samples, colours: colours.size, width: c.width, height: c.height };
  });
}

/** Whether the canvas shows more than a plain colour. */
export async function painted(canvas: Locator, colours = 4): Promise<boolean> {
  const p = await picture(canvas);
  return p !== null && p.lit > 0.002 && p.colours >= colours;
}

/** The pixels of a canvas as a PNG, at its own size. */
export async function pixels(canvas: Locator): Promise<Buffer> {
  const url = await canvas.evaluate((node) => (node as HTMLCanvasElement).toDataURL("image/png"));
  return Buffer.from(url.slice(url.indexOf(",") + 1), "base64");
}

/** The text of a picture, read by tesseract on a tripled grey copy. */
export function ocr(png: Buffer): string {
  const big = execFileSync("convert", ["png:-", "-colorspace", "Gray", "-resize", "300%", "png:-"], {
    input: png,
    maxBuffer: 64 << 20,
  });
  return execFileSync("tesseract", ["-", "-", "--psm", "6", "-l", "eng"], {
    input: big,
    maxBuffer: 16 << 20,
    stdio: ["pipe", "pipe", "ignore"],
  }).toString();
}

/** The text a remote screen shows now. */
export async function screenText(canvas: Locator): Promise<string> {
  return ocr(await pixels(canvas));
}

/** Waits until the screen shows `wanted`; the last text read otherwise. */
export async function shows(canvas: Locator, wanted: RegExp, timeout = 30_000): Promise<string> {
  let text = "";
  await expect
    .poll(
      async () => {
        text = await screenText(canvas);
        return wanted.test(text);
      },
      { timeout, intervals: [1000], message: `texte attendu à l'écran : ${wanted}` },
    )
    .toBe(true)
    .catch((e: unknown) => {
      console.log(`texte lu à l'écran :\n${text}`);
      throw e;
    });
  return text;
}

export function percentile(sorted: number[], p: number): number {
  return sorted[Math.min(sorted.length - 1, Math.ceil((p / 100) * sorted.length) - 1)] ?? NaN;
}

/** Types `text` as hands do on a US keyboard, Shift held for the
 *  characters that need it: `keyboard.type` gives the character alone, and
 *  a remote desktop receives the keys, not the characters. */
export async function typeKeys(page: Page, text: string, delay = 30): Promise<void> {
  for (const c of text) {
    const shifted = /[A-Z~!@#$%^&*()_+{}|:"<>?]/.test(c);
    if (shifted) {
      await page.keyboard.down("Shift");
    }
    await page.keyboard.press(c, { delay });
    if (shifted) {
      await page.keyboard.up("Shift");
    }
  }
}
