// Paired round trips measured in the page of the portal, shared by the
// benches (docs/bancs.md).
//
// The whole path is real: Chromium, the core (TLS, WebSocket), the tunnel,
// the agent, the target. The browser itself takes a good part of a round
// trip, and an uneven one: it waits for its next frame before it hands over
// a message that follows a keystroke. So each keystroke through the portal
// goes with a keystroke whose handler, in the same page, sends as many
// bytes to a WebSocket echo on the loopback (tests/bench/ws-echo.mjs): the
// browser does the same in both, and the difference is the bastion and the
// target.
//
// - Terminal: from the frame of the key to the message of its echo.
// - Desktop: from the frame of the key to the picture drawn in the canvas
//   (`drawn`), and to the message that carries it (`received`). The direct
//   path has neither decoding nor drawing: in `drawn`, both count as added.
import { appendFileSync } from "node:fs";
import { expect, type BrowserContext, type Page } from "@playwright/test";
import { enter, sessionOpen } from "../tests/common";

export const output = process.env.OSTENA_E2E_BENCH ?? "";
const echo = process.env.OSTENA_E2E_BENCH_ECHO ?? "";

/** Frame types (ADR-0006), at byte 1 of the header. */
const KEY = 0x10;
const TERMINAL_INPUT = 0x13;
const TERMINAL_OUTPUT = 0x23;
const GRAPHICS_PDU = 0x25;

export type Path = "direct" | "through";
export type Kind = "terminal" | "desktop";

/** Milliseconds from the frame of the key: to the message that answers it,
 *  and to its drawing (the same for the terminal and the direct path). */
export interface Sample {
  received: number;
  drawn: number;
}

interface Bench {
  kind: Kind;
  /** The path of the next keystroke. */
  path: Path;
  /** The next round trip. */
  next(): Promise<Sample>;
  /** Milliseconds from the next click to the first output of a session. */
  opening(): Promise<number>;
}

type BenchWindow = Window & { __bench: Bench; __sample?: Promise<Sample>; __opening?: Promise<number> };

/** Installs the measure in every page of `context`. */
export async function instrument(context: BrowserContext) {
  await context.addInitScript(
    ([key, input, outputType, graphics, url]) => {
      const Native = window.WebSocket;
      let armed: ((sample: Sample) => void) | undefined;
      let sent: number | undefined;
      let received: number | undefined;
      let size = 0;
      let clicked: number | undefined;
      let opened: ((ms: number) => void) | undefined;

      // The first frame after `next`: the release of the key is another.
      const start = (bytes: number) => {
        size = bytes;
        if (armed !== undefined && sent === undefined) {
          sent = performance.now();
        }
      };
      const message = () => {
        if (sent !== undefined && received === undefined) {
          received = performance.now();
        }
      };
      const stop = () => {
        if (sent !== undefined && received !== undefined) {
          armed?.({ received: received - sent, drawn: performance.now() - sent });
          armed = sent = received = undefined;
        }
      };
      const firstOutput = () => {
        if (clicked !== undefined) {
          opened?.(performance.now() - clicked);
          clicked = undefined;
        }
      };

      class Watched extends Native {
        constructor(target: string | URL, protocols?: string | string[]) {
          super(target, protocols);
          this.addEventListener("message", (event: MessageEvent) => {
            if (!(event.data instanceof ArrayBuffer)) {
              return;
            }
            const type = new Uint8Array(event.data)[1];
            if (type === outputType) {
              message();
              stop();
              firstOutput();
            } else if (type === graphics) {
              // Drawn later, by the page (the hooks of the canvas).
              message();
            }
          });
        }
        override send(data: string | ArrayBufferLike | Blob | ArrayBufferView) {
          if (data instanceof Uint8Array && (data[1] === input || data[1] === key)) {
            start(data.byteLength);
          }
          super.send(data as ArrayBufferView<ArrayBuffer>);
        }
      }
      window.WebSocket = Watched;

      // The canvas of the desktop: a picture is drawn when the call returns.
      // It then waits for the compositor and the screen, as any picture.
      const canvas = CanvasRenderingContext2D.prototype;
      const drawn = () => {
        if (bench.kind === "desktop") {
          stop();
          firstOutput();
        }
      };
      const put = canvas.putImageData;
      canvas.putImageData = function (this: CanvasRenderingContext2D, ...args: unknown[]) {
        Reflect.apply(put, this, args);
        drawn();
      } as typeof put;
      const draw = canvas.drawImage;
      canvas.drawImage = function (this: CanvasRenderingContext2D, ...args: unknown[]) {
        Reflect.apply(draw, this, args);
        drawn();
      } as typeof draw;

      const bench: Bench = {
        kind: "terminal",
        path: "through",
        next: () => new Promise((resolve) => (armed = resolve)),
        opening: () => new Promise((resolve) => (opened = resolve)),
      };
      (window as unknown as BenchWindow).__bench = bench;

      let direct: WebSocket | undefined;
      const connect = () => {
        direct = new Native(url);
        direct.binaryType = "arraybuffer";
        direct.addEventListener("message", () => {
          message();
          stop();
        });
      };
      // Before the session: its keystrokes of the direct path never reach
      // it. As many bytes as the last frame of the session.
      const intercept = (event: Event) => {
        if (bench.path === "direct") {
          event.preventDefault();
          event.stopImmediatePropagation();
          if (event.type === "keydown") {
            const bytes = new Uint8Array(size);
            start(size);
            direct?.send(bytes);
          }
        }
      };
      window.addEventListener("keydown", intercept, { capture: true });
      window.addEventListener("keyup", intercept, { capture: true });
      window.addEventListener("click", () => (clicked = performance.now()), { capture: true });
      window.addEventListener("load", connect);
    },
    [KEY, TERMINAL_INPUT, TERMINAL_OUTPUT, GRAPHICS_PDU, `ws://127.0.0.1:${echo}/`] as const,
  );
}

/** `promise`, or an error after 20 seconds instead of a bench that waits. */
async function answer<T>(promise: Promise<T>, what: string): Promise<T> {
  let timer: NodeJS.Timeout | undefined;
  const late = new Promise<never>((_, reject) => {
    timer = setTimeout(() => reject(new Error(`no answer: ${what}`)), 20_000);
  });
  try {
    return await Promise.race([promise, late]);
  } finally {
    clearTimeout(timer);
  }
}

async function keystroke(page: Page, path: Path): Promise<Sample> {
  // A desktop starts both paths from a page at rest: Chromium holds the
  // messages that follow a key until the picture it still has to draw, so
  // the direct key that follows a key of the session would pay for the
  // picture of the latter, and hide as much of what the bastion adds. A
  // terminal always waits so, on both paths.
  await page.evaluate(async (p) => {
    const w = window as unknown as BenchWindow;
    if (w.__bench.kind === "desktop") {
      await new Promise((resolve) => requestAnimationFrame(() => setTimeout(resolve, 0)));
    }
    w.__bench.path = p;
    w.__sample = w.__bench.next();
  }, path);
  await page.keyboard.press("x");
  return answer(
    page.evaluate(() => (window as unknown as BenchWindow).__sample ?? Promise.reject(new Error("not armed"))),
    `key, ${path}`,
  );
}

/** One repetition, as the other benches write it (tests/bench/paired.rs):
 *  `cargo xtask bench` computes the percentiles and judges them. */
export function write(bench: string, measure: string, repetition: number, direct: number[], through: number[]) {
  const ns = (samples: number[]) => samples.map((ms) => Math.round(ms * 1e6));
  appendFileSync(
    output,
    `${JSON.stringify({ bench, case: measure, repetition, direct_ns: ns(direct), through_ns: ns(through) })}\n`,
  );
}

/** Opens the session of `resource` from the home page: milliseconds from
 *  the click to its first output. */
export async function open(page: Page, resource: string, kind: Kind): Promise<number> {
  await page.evaluate((k) => {
    const w = window as unknown as BenchWindow;
    w.__bench.kind = k;
    w.__bench.path = "through";
    w.__opening = w.__bench.opening();
  }, kind);
  await enter(page, resource);
  await sessionOpen(page);
  return answer(
    page.evaluate(() => (window as unknown as BenchWindow).__opening ?? Promise.reject(new Error("not armed"))),
    `first output of ${resource}`,
  );
}

/** The terminal echoes each byte: one in, one out, no line editing. */
export async function rawTerminal(page: Page) {
  await page.keyboard.type("stty -icanon -echo min 1 time 0; echo ostena-$((40+2)); exec cat");
  await page.keyboard.press("Enter");
  await expect.poll(async () => page.locator(".xterm-rows").textContent()).toContain("ostena-42");
}

export interface Plan {
  repetitions: number;
  pairs: number;
}

/** 7 × 500 pairs, after a warm-up, in the session open in `page`. The
 *  desktop also writes `<measure>-received`. */
export async function measure(
  page: Page,
  bench: string,
  measure: string,
  plan: Plan = { repetitions: 7, pairs: 500 },
) {
  const kind = await page.evaluate(() => (window as unknown as BenchWindow).__bench.kind);
  if (kind === "desktop") {
    await page.locator(".desktop-screen canvas").focus();
  }
  await page.waitForTimeout(500);
  // The first one gives its size to the messages of the direct path.
  await keystroke(page, "through");
  for (let i = 0; i < 50; i += 1) {
    await keystroke(page, "direct");
    await keystroke(page, "through");
  }
  for (let repetition = 0; repetition < plan.repetitions; repetition += 1) {
    const samples: Record<Path, Sample[]> = { direct: [], through: [] };
    for (let pair = 0; pair < plan.pairs; pair += 1) {
      const order: Path[] = pair % 2 === 0 ? ["direct", "through"] : ["through", "direct"];
      for (const path of order) {
        samples[path].push(await keystroke(page, path));
      }
    }
    const direct = samples.direct.map((s) => s.received);
    write(bench, measure, repetition, direct, samples.through.map((s) => s.drawn));
    if (kind === "desktop") {
      write(bench, `${measure}-received`, repetition, direct, samples.through.map((s) => s.received));
    }
  }
}
