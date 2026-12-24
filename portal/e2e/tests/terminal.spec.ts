// The SSH terminal of the portal end to end (ADR-0020, § 4 and 6): a real
// agent and an SSH target made by tests/portal/e2e.sh. Access request,
// terminal, command, resize, end by the target and by the user, a refused
// access; the keystroke-to-echo time measured in the page. Zero request
// elsewhere, zero CSP violation (the xterm.js shim), axe on the portal
// around the terminal.
import { mkdirSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { expect, test, type Page } from "@playwright/test";
import {
  axe,
  clean,
  cutAndBack,
  cuttable,
  enter,
  home,
  login,
  origin,
  quit,
  sessionOpen,
  sessionStatus,
  userFor,
  watch,
} from "./common";

const resource = process.env.OSTENA_E2E_SSH_RESOURCE ?? "";
const account = process.env.OSTENA_E2E_SSH_ACCOUNT ?? "";
const results = process.env.OSTENA_E2E_RESULTS ?? "";

/** Frame types (ADR-0006, v2), at byte 1 of the header. */
const TERMINAL_INPUT = 0x13;
const TERMINAL_OUTPUT = 0x23;

test.skip(resource === "" || account === "", "pas de cible SSH (OSTENA_E2E_SSH_RESOURCE)");

test.beforeEach(async ({ context, page }) => {
  // The WebSockets are not routed through Playwright (which would relay
  // them and add to the measured time): the page records their URLs and
  // the times of the terminal frames instead.
  await watch(context, page, false);
  await context.addInitScript(
    ([input, output]) => {
      const record = { sockets: [] as string[], sent: [] as number[], received: [] as number[] };
      (window as unknown as { __ws: typeof record }).__ws = record;
      const Native = window.WebSocket;
      class Watched extends Native {
        constructor(url: string | URL, protocols?: string | string[]) {
          super(url, protocols);
          record.sockets.push(String(url));
          this.addEventListener("message", (event: MessageEvent) => {
            if (event.data instanceof ArrayBuffer && new Uint8Array(event.data)[1] === output) {
              record.received.push(performance.now());
            }
          });
        }
        override send(data: string | ArrayBufferLike | Blob | ArrayBufferView) {
          if (data instanceof Uint8Array && data[1] === input) {
            record.sent.push(performance.now());
          }
          super.send(data);
        }
      }
      window.WebSocket = Watched;
    },
    [TERMINAL_INPUT, TERMINAL_OUTPUT],
  );
  await cuttable(context);
});

interface Recorded {
  sockets: string[];
  sent: number[];
  received: number[];
}

async function recorded(page: Page): Promise<Recorded> {
  return page.evaluate(() => (window as unknown as { __ws: Recorded }).__ws);
}

/** WebSockets opened to another origin than the portal's. */
async function externalSockets(page: Page): Promise<string[]> {
  const ws = origin.replace(/^https:/, "wss:");
  return (await recorded(page)).sockets.filter((url) => new URL(url).origin !== ws);
}

/** The text shown by the terminal. */
async function screen(page: Page): Promise<string> {
  return (await page.locator(".xterm-rows").textContent()) ?? "";
}

/** The launch from the home page: the tile. */
async function openTerminal(page: Page) {
  await enter(page, resource);
  await sessionOpen(page);
}

/** The size reported by `stty size` in the terminal: "rows cols". */
async function sttySize(page: Page, mark: string): Promise<string> {
  await page.keyboard.type(`echo ${mark}:$(stty size)`);
  await page.keyboard.press("Enter");
  const pattern = new RegExp(`${mark}:(\\d+ \\d+)`);
  await expect.poll(async () => pattern.test(await screen(page))).toBe(true);
  return pattern.exec(await screen(page))?.[1] ?? "";
}

function percentile(sorted: number[], p: number): number {
  return sorted[Math.min(sorted.length - 1, Math.ceil((p / 100) * sorted.length) - 1)] ?? NaN;
}

test("terminal SSH : commande, redimensionnement, mesure et fin par la cible", async ({ page }, info) => {
  // 200 keystrokes, each waited for: longer than the default 30 s.
  test.setTimeout(90_000);
  const user = userFor(info, 4);
  await page.goto("/");
  await login(page, user);
  await openTerminal(page);
  await axe(page, [".terminal-screen"]);

  // A command, its output (the expression is computed by the shell: the
  // result appears only as output).
  await page.keyboard.type("echo ostena-e2e-$((6*7))");
  await page.keyboard.press("Enter");
  await expect.poll(async () => screen(page)).toContain("ostena-e2e-42");

  // Resize: the pty follows the size of the terminal.
  const before = await sttySize(page, "taille1");
  const viewport = page.viewportSize() ?? { width: 1280, height: 720 };
  await page.setViewportSize({ width: viewport.width - 400, height: viewport.height - 200 });
  await expect.poll(async () => (await sttySize(page, `taille${Date.now()}`)) !== before).toBe(true);
  await page.setViewportSize(viewport);

  // Keystroke to echo: one character at a time at the shell prompt, from
  // the frame sent to the first output frame received, in the page.
  await page.keyboard.press("Control+U");
  await page.waitForTimeout(100);
  const samples: number[] = [];
  for (let i = 0; i < 200; i += 1) {
    const { received } = await recorded(page);
    await page.keyboard.press("x");
    await page.waitForFunction(
      (n) => (window as unknown as { __ws: Recorded }).__ws.received.length > n,
      received.length,
    );
    const r = await recorded(page);
    const sent = r.sent[r.sent.length - 1] ?? NaN;
    const echo = r.received.find((t) => t >= sent) ?? NaN;
    samples.push(echo - sent);
    if (i % 50 === 49) {
      await page.keyboard.press("Control+U");
      await page.waitForTimeout(50);
    }
  }
  await page.keyboard.press("Control+U");
  samples.sort((a, b) => a - b);
  const measure = {
    browser: info.project.name,
    samples: samples.length,
    p50_ms: Number(percentile(samples, 50).toFixed(2)),
    p99_ms: Number(percentile(samples, 99).toFixed(2)),
    max_ms: Number((samples[samples.length - 1] ?? NaN).toFixed(2)),
  };
  console.log(`latence frappe → écho (${measure.browser}) : p50 ${measure.p50_ms} ms, p99 ${measure.p99_ms} ms`);
  if (results !== "") {
    mkdirSync(results, { recursive: true });
    writeFileSync(join(results, `latency-${info.project.name}.json`), JSON.stringify(measure));
  }
  expect(samples.every((s) => Number.isFinite(s) && s >= 0)).toBe(true);

  // The target ends the session: an orderly end, announced.
  await page.keyboard.type("exit");
  await page.keyboard.press("Enter");
  await expect(sessionStatus(page)).toContainText("La session est terminée.");
  await expect(page.getByRole("heading", { name: "C'est terminé" })).toBeFocused();
  await axe(page, [".terminal-screen"]);
  await clean(page, [], await externalSockets(page));
  await page.getByRole("button", { name: "Aller ailleurs" }).click();
  await expect(home(page)).toBeFocused();
});

test("terminal SSH : accès refusé, coupure et reprise, puis fermeture par l'utilisateur", async ({ page }, info) => {
  test.setTimeout(60_000);
  const user = userFor(info, 5);
  await page.goto("/");
  await login(page, user);

  // A resource whose group has no agent connected: listed, its access
  // refused by the core, the passage says why, with the code.
  await enter(page, "srv-off");
  await expect(page.getByRole("alert")).toContainText("GTW-E003");
  await axe(page);
  await page.getByRole("button", { name: "Revenir à l'accueil" }).click();
  await expect(home(page)).toBeFocused();

  await openTerminal(page);
  // The focus goes back to the portal with the documented shortcut.
  await page.keyboard.press("Control+Alt+Shift+F12");
  await expect(page.getByRole("button", { name: `${resource}, enregistré. Options de la session` })).toBeFocused();

  // Elsewhere without leaving: the session goes on behind the portal, and
  // the same terminal comes back.
  await page.keyboard.press("Enter");
  await axe(page, [".terminal-screen"]);
  await page.getByRole("button", { name: "Aller ailleurs sans quitter" }).click();
  await expect(home(page)).toBeFocused();
  const now = page.getByRole("button", { name: new RegExp(`En ce moment ${resource}`) });
  await expect(now).toBeVisible();
  await axe(page, [".session"]);
  await now.click();
  await page.keyboard.type("echo retour-$((40+2))");
  await page.keyboard.press("Enter");
  await expect.poll(async () => screen(page)).toContain("retour-42");
  expect((await recorded(page)).sockets).toHaveLength(1);

  // The connection lost (ADR-0041, section 9): the session goes on at the
  // agent, the page finds it again; the output misses nothing, what is
  // typed meanwhile goes nowhere.
  await page.keyboard.type("clear; for i in $(seq 1 20); do echo suite-$i-; sleep 0.1; done; echo fini-$((40+2))");
  await page.keyboard.press("Enter");
  await expect.poll(async () => screen(page)).toContain("suite-3-");
  await cutAndBack(page, ".terminal-screen", async () => {
    await page.keyboard.type("echo perdu");
    await page.waitForTimeout(1000);
  });
  await expect.poll(async () => screen(page)).toContain("fini-42");
  const shown = await screen(page);
  expect([...shown.matchAll(/suite-(\d+)-/g)].map((m) => Number(m[1]))).toEqual(
    Array.from({ length: 20 }, (_, i) => i + 1),
  );
  // The keyboard is back in the terminal.
  await page.keyboard.type("echo encore-$((40+2))");
  await page.keyboard.press("Enter");
  await expect.poll(async () => screen(page)).toContain("encore-42");
  expect(await screen(page)).not.toContain("perdu");
  await quit(page, resource);
  // The browser reports the refused access request (503) in the console,
  // and the attempts that found nothing.
  await clean(page, [/503/, /WebSocket connection to .*absent/, /wss:.*absent/], await externalSockets(page));
});
