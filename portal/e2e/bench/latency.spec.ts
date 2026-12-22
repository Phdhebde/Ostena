// Latency the bastion adds to the SSH terminal of the portal, and time to
// open it, measured in the page (NF-01, NF-02; docs/bancs.md).
//
// The whole path is real: Chromium, the core (TLS, WebSocket), the tunnel,
// the agent, sshd and a process of the target that echoes each byte. The
// browser itself takes a good part of a round trip, and an uneven one: it
// waits for its next frame before it hands over a message that follows a
// keystroke. So each keystroke through the portal goes with a keystroke
// whose handler, in the same page, sends as many bytes to a WebSocket echo
// on the loopback (tests/bench/ws-echo.mjs): the browser does the same in
// both, and the difference is the bastion and the target.
//
// The samples are written as those of the other benches
// (tests/bench/paired.rs); `cargo xtask bench portal` judges them.
import { appendFileSync } from "node:fs";
import { expect, test, type Page } from "@playwright/test";
import { enter, home, login, quit, sessionOpen, userFor } from "../tests/common";

const resource = process.env.OSTENA_E2E_SSH_RESOURCE ?? "";
const echo = process.env.OSTENA_E2E_BENCH_ECHO ?? "";
const output = process.env.OSTENA_E2E_BENCH ?? "";

const REPETITIONS = 7;
const PAIRS = 500;
const WARM_UP = 50;
const SETUPS = 40;

/** Frame types (ADR-0006), at byte 1 of the header. */
const TERMINAL_INPUT = 0x13;
const TERMINAL_OUTPUT = 0x23;

type Path = "direct" | "through";

interface Bench {
  /** The path of the next keystroke. */
  path: Path;
  /** Milliseconds of the next round trip. */
  next(): Promise<number>;
  /** Milliseconds from the next click to the first output of a terminal. */
  opening(): Promise<number>;
}

type BenchWindow = Window & { __bench: Bench; __measure?: Promise<number> };

test.beforeEach(async ({ context }) => {
  await context.addInitScript(
    ([input, received, url]) => {
      const Native = window.WebSocket;
      let sent: number | undefined;
      let size = 0;
      let done: ((ms: number) => void) | undefined;
      let clicked: number | undefined;
      let opened: ((ms: number) => void) | undefined;
      const start = (bytes: number) => {
        sent = performance.now();
        size = bytes;
      };
      const stop = () => {
        if (sent !== undefined) {
          done?.(performance.now() - sent);
          sent = undefined;
        }
      };
      class Watched extends Native {
        constructor(target: string | URL, protocols?: string | string[]) {
          super(target, protocols);
          this.addEventListener("message", (event: MessageEvent) => {
            if (event.data instanceof ArrayBuffer && new Uint8Array(event.data)[1] === received) {
              stop();
              if (clicked !== undefined) {
                opened?.(performance.now() - clicked);
                clicked = undefined;
              }
            }
          });
        }
        override send(data: string | ArrayBufferLike | Blob | ArrayBufferView) {
          if (data instanceof Uint8Array && data[1] === input) {
            start(data.byteLength);
          }
          super.send(data as ArrayBufferView<ArrayBuffer>);
        }
      }
      window.WebSocket = Watched;

      const bench: Bench = {
        path: "through",
        next: () => new Promise((resolve) => (done = resolve)),
        opening: () => new Promise((resolve) => (opened = resolve)),
      };
      (window as unknown as BenchWindow).__bench = bench;

      let direct: WebSocket | undefined;
      const connect = () => {
        direct = new Native(url);
        direct.binaryType = "arraybuffer";
        direct.addEventListener("message", stop);
      };
      // Before the terminal: its keystrokes of the direct path never reach
      // it. As many bytes as the last frame of the terminal.
      window.addEventListener(
        "keydown",
        (event) => {
          if (bench.path === "direct") {
            event.preventDefault();
            event.stopImmediatePropagation();
            const message = new Uint8Array(size);
            start(size);
            direct?.send(message);
          }
        },
        { capture: true },
      );
      window.addEventListener("click", () => (clicked = performance.now()), { capture: true });
      window.addEventListener("load", connect);
    },
    [TERMINAL_INPUT, TERMINAL_OUTPUT, `ws://127.0.0.1:${echo}/`] as const,
  );
});

async function keystroke(page: Page, path: Path): Promise<number> {
  await page.evaluate((p) => {
    const w = window as unknown as BenchWindow;
    w.__bench.path = p;
    w.__measure = w.__bench.next();
  }, path);
  await page.keyboard.press("x");
  return page.evaluate(() => (window as unknown as BenchWindow).__measure ?? Promise.reject(new Error("not armed")));
}

function write(measure: string, repetition: number, direct: number[], through: number[]) {
  const ns = (samples: number[]) => samples.map((ms) => Math.round(ms * 1e6));
  appendFileSync(
    output,
    `${JSON.stringify({ bench: "portal", case: measure, repetition, direct_ns: ns(direct), through_ns: ns(through) })}\n`,
  );
}

async function openTerminal(page: Page): Promise<number> {
  await page.evaluate(() => {
    const w = window as unknown as BenchWindow;
    w.__measure = w.__bench.opening();
  });
  await enter(page, resource);
  await sessionOpen(page);
  return page.evaluate(() => (window as unknown as BenchWindow).__measure ?? Promise.reject(new Error("not armed")));
}

test("latence ajoutée et ouverture du terminal SSH du portail", async ({ page }, info) => {
  await page.goto("/");
  await login(page, userFor(info, 4));
  await expect(home(page)).toBeVisible();

  const openings: number[] = [];
  for (let i = 0; i < SETUPS; i += 1) {
    // Within what the core allows one login: ten openings at once, then one
    // every six seconds (ACCESS_REQUESTS).
    if (i >= 9) {
      await page.waitForTimeout(6_100);
    }
    openings.push(await openTerminal(page));
    await quit(page, resource);
  }
  write("setup", 0, [], openings);

  await openTerminal(page);
  // One byte in, one byte out: no line editing, no echo of the terminal.
  await page.keyboard.type("stty -icanon -echo min 1 time 0; echo ostena-$((40+2)); exec cat");
  await page.keyboard.press("Enter");
  await expect.poll(async () => page.locator(".xterm-rows").textContent()).toContain("ostena-42");
  await page.waitForTimeout(500);

  // The first one gives its size to the messages of the direct path.
  await keystroke(page, "through");
  for (let i = 0; i < WARM_UP; i += 1) {
    await keystroke(page, "direct");
    await keystroke(page, "through");
  }
  for (let repetition = 0; repetition < REPETITIONS; repetition += 1) {
    const samples: Record<Path, number[]> = { direct: [], through: [] };
    for (let pair = 0; pair < PAIRS; pair += 1) {
      const order: Path[] = pair % 2 === 0 ? ["direct", "through"] : ["through", "direct"];
      for (const path of order) {
        samples[path].push(await keystroke(page, path));
      }
    }
    write("key", repetition, samples.direct, samples.through);
  }
});
