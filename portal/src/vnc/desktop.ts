// A VNC desktop of the portal (ADR-0029, section 9): the WebSocket of the
// gateway, the frames encoded by ostena-web-client, the screen painted from
// the bitmap updates of the agent by the WebAssembly module (RdpScreen, the
// same decoder as the bitmap fallback of RDP). Loaded on demand when a
// desktop opens.
//
// Nothing is decided here: the core grants, the agent joins the target
// with the account's secret (never in the browser), decodes its screen and
// applies the functions of the right (clipboard). The target imposes the
// size of the screen (DisplaySize): the canvas follows it.
import "../rdp/desktop.css";
import { loadClient } from "../client";
import {
  Client,
  RdpScreen,
  clipboardTextType,
  closeType,
  displaySizeType,
  helloAckType,
} from "../wasm/ostena_web_client.js";
import { RdpClipboard } from "../rdp/clipboard";
import { pointerButtons, wheelUnits } from "../rdp/keymap";
import { HeldKeys } from "./keysym";

/** The sub-protocol of the frames (the core selects only this one). */
const FRAME_PROTOCOL = "ostena-frame.v1";
/** Prefix of the sub-protocol carrying the grant (never in the URL). */
const GRANT_PREFIX = "ostena-grant.";
/** Close reason sent when the user closes the desktop. */
const CLOSE_BY_USER = 1;
/** Close reason of a frame refused by the client. */
const CLOSE_REFUSED = 6;
/** How long the agent may take to end the session the user closed. */
const CLOSE_DELAY_MS = 5000;
/** Graphics kind of the bitmap updates. */
const BITMAP = 2;
/** The tile codecs bit of the Hello: the bitmaps are decoded in
 *  WebAssembly. */
const TILES = 4;
/** Local close reason: the WebSocket ended without a Close frame. */
export const LOST = 0;

const CODE = /^[A-Z]{2,5}-E[0-9]{3}$/;

/** How a desktop session ended. */
export interface Ending {
  reason: number;
  code: string | null;
}

export interface VncOptions {
  /** Called on Ctrl+Alt+Shift+F12, which gives the focus back to the
   *  portal (the desktop takes every key, Tab included). */
  escape: () => void;
  onOpen: () => void;
  /** The size of the screen of the target, at the start and when it
   *  changes. */
  onSize: (width: number, height: number) => void;
  onEnd: (ending: Ending) => void;
}

export interface VncHandle {
  close: () => void;
  focus: () => void;
  dispose: () => void;
}

function gatewayUrl(): string {
  const url = new URL("/api/v1/gateway", window.location.href);
  url.protocol = url.protocol === "https:" ? "wss:" : "ws:";
  return url.toString();
}

/** Opens in `canvas` the VNC desktop that `grant` allows. */
export async function openVnc(
  canvas: HTMLCanvasElement,
  grant: string,
  options: VncOptions,
): Promise<VncHandle> {
  await loadClient();
  const ctx = canvas.getContext("2d", { alpha: false, desynchronized: true });
  if (ctx === null) {
    throw new Error("canvas 2D indisponible");
  }
  const client = new Client();
  let screen: RdpScreen | null = null;
  let drawing = 0;
  const clipboard = new RdpClipboard(client);
  const socket = new WebSocket(gatewayUrl(), [FRAME_PROTOCOL, GRANT_PREFIX + grant]);
  socket.binaryType = "arraybuffer";
  let ready = false;
  let ended = false;
  let reason = LOST;
  const held = new HeldKeys();

  function flush() {
    if (ended || socket.readyState !== WebSocket.OPEN) {
      return;
    }
    try {
      for (;;) {
        const frame = client.nextFrame();
        if (frame === undefined) {
          return;
        }
        socket.send(frame as Uint8Array<ArrayBuffer>);
      }
    } catch {
      socket.close();
    }
  }

  function send(action: () => void) {
    if (!ready || ended) {
      return;
    }
    try {
      action();
    } catch {
      socket.close();
      return;
    }
    flush();
  }

  /** The screen, drawn once per animation frame at most. */
  function draw() {
    drawing = 0;
    if (screen === null || ended) {
      return;
    }
    const image = new ImageData(new Uint8ClampedArray(screen.rgba()), canvas.width, canvas.height);
    ctx?.putImageData(image, 0, 0);
  }

  function resize(width: number, height: number) {
    screen?.free();
    screen = new RdpScreen(width, height);
    canvas.width = width;
    canvas.height = height;
    options.onSize(width, height);
  }

  function key(event: KeyboardEvent) {
    if (event.key === "F12" && event.ctrlKey && event.altKey && event.shiftKey) {
      if (event.type === "keydown") {
        options.escape();
      }
      event.preventDefault();
      return;
    }
    event.preventDefault();
    const type = event.type === "keydown" ? "keydown" : "keyup";
    // Ctrl+V or Shift+Insert: the user's clipboard first, then the keys.
    if (
      type === "keydown" &&
      ((event.ctrlKey && event.code === "KeyV") || (event.shiftKey && event.code === "Insert"))
    ) {
      void clipboard.paste().then(() => flush());
    }
    const sym = held.event(type, event.key, event.code);
    if (sym !== undefined) {
      send(() => client.keysym(sym, type === "keydown"));
    }
  }

  /** Releases the keys held when the focus leaves: none stays down. */
  function release() {
    for (const sym of held.releaseAll()) {
      send(() => client.keysym(sym, false));
    }
  }

  function position(event: MouseEvent): [number, number] {
    const box = canvas.getBoundingClientRect();
    const { width, height } = canvas;
    const x = ((event.clientX - box.left) * width) / Math.max(box.width, 1);
    const y = ((event.clientY - box.top) * height) / Math.max(box.height, 1);
    const clamp = (v: number, max: number) => Math.max(0, Math.min(max - 1, Math.round(v)));
    return [clamp(x, width), clamp(y, height)];
  }

  function pointer(event: PointerEvent) {
    const [x, y] = position(event);
    send(() => client.pointer(x, y, pointerButtons(event.buttons), 0, 0));
    if (event.type === "pointerdown") {
      canvas.focus();
      event.preventDefault();
    }
  }

  function wheel(event: WheelEvent) {
    event.preventDefault();
    const [x, y] = position(event);
    const buttons = pointerButtons(event.buttons);
    const dx = wheelUnits(event.deltaX, event.deltaMode);
    const dy = wheelUnits(event.deltaY, event.deltaMode);
    send(() => client.pointer(x, y, buttons, dx, dy));
  }

  const menu = (event: Event) => event.preventDefault();
  const focused = () => void clipboard.flush();
  canvas.tabIndex = 0;
  canvas.addEventListener("keydown", key);
  canvas.addEventListener("keyup", key);
  canvas.addEventListener("blur", release);
  canvas.addEventListener("focus", focused);
  canvas.addEventListener("pointerdown", pointer);
  canvas.addEventListener("pointerup", pointer);
  canvas.addEventListener("pointermove", pointer);
  canvas.addEventListener("wheel", wheel, { passive: false });
  canvas.addEventListener("contextmenu", menu);

  function finish(code: string | null) {
    if (ended) {
      return;
    }
    ended = true;
    canvas.removeEventListener("keydown", key);
    canvas.removeEventListener("keyup", key);
    canvas.removeEventListener("blur", release);
    canvas.removeEventListener("focus", focused);
    canvas.removeEventListener("pointerdown", pointer);
    canvas.removeEventListener("pointerup", pointer);
    canvas.removeEventListener("pointermove", pointer);
    canvas.removeEventListener("wheel", wheel);
    canvas.removeEventListener("contextmenu", menu);
    if (drawing !== 0) {
      cancelAnimationFrame(drawing);
    }
    client.free();
    screen?.free();
    screen = null;
    options.onEnd({ reason, code });
  }

  socket.addEventListener("open", () => {
    try {
      client.helloGraphics(TILES);
    } catch {
      socket.close();
      return;
    }
    flush();
  });
  socket.addEventListener("message", (event: MessageEvent<ArrayBuffer>) => {
    if (ended || !(event.data instanceof ArrayBuffer)) {
      return;
    }
    try {
      const type = client.receive(new Uint8Array(event.data));
      const kind = client.graphicsKind();
      if (kind !== 0) {
        const data = client.takeGraphics();
        if (data !== undefined && kind === BITMAP && screen !== null) {
          screen.apply(data);
          if (drawing === 0) {
            drawing = requestAnimationFrame(draw);
          }
        }
      } else if (type === displaySizeType()) {
        const size = client.lastSize();
        resize(size >>> 16, size & 0xffff);
      } else if (type === helloAckType()) {
        ready = true;
        options.onOpen();
      } else if (type === clipboardTextType()) {
        void clipboard.received();
      } else if (type === closeType()) {
        reason = client.lastCode();
      }
    } catch {
      // A frame refused by the client: the session cannot go on.
      reason = CLOSE_REFUSED;
      socket.close();
      return;
    }
    flush();
  });
  socket.addEventListener("close", (event: CloseEvent) => {
    finish(CODE.test(event.reason) ? event.reason : null);
  });

  return {
    close: () => {
      if (ended) {
        return;
      }
      if (ready) {
        try {
          client.close(CLOSE_BY_USER);
          flush();
          reason = CLOSE_BY_USER;
          window.setTimeout(() => socket.close(), CLOSE_DELAY_MS);
        } catch {
          socket.close();
        }
      } else {
        socket.close();
      }
    },
    focus: () => canvas.focus(),
    dispose: () => {
      if (!ended) {
        socket.close();
      }
      finish(null);
    },
  };
}
