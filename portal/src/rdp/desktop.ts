// An RDP desktop of the portal (ADR-0019, section 5 and 12): the WebSocket
// of the gateway, the frames encoded by ostena-web-client, the graphics
// drawn by the viewer. Loaded on demand when a desktop opens.
//
// Nothing is decided here: the core grants, the Windows agent connects the
// target with the account's secret (never in the browser), relays the
// graphics pipeline and applies the functions of the right (clipboard).
import "./desktop.css";
import { loadClient } from "../client";
import {
  Client,
  EgfxScreen,
  RdpScreen,
  clipboardTextType,
  closeType,
  helloAckType,
} from "../wasm/ostena_web_client.js";
import { RdpClipboard } from "./clipboard";
import { pointerButtons, scancode, wheelUnits } from "./keymap";
import { RdpViewer, decoderCapabilities } from "./viewer";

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
/** Graphics kinds of ostena-frame. */
const EGFX = 1;
const BITMAP = 2;
/** Local close reason: the WebSocket ended without a Close frame. */
export const LOST = 0;

const CODE = /^[A-Z]{2,5}-E[0-9]{3}$/;

/** How a desktop session ended. */
export interface Ending {
  reason: number;
  code: string | null;
}

export interface DesktopOptions {
  /** The keyboard layout to announce to the target (layouts.ts). */
  layout: number;
  /** Called on Ctrl+Alt+Shift+F12, which gives the focus back to the
   *  portal (the desktop takes every key, Tab included). */
  escape: () => void;
  onOpen: () => void;
  onEnd: (ending: Ending) => void;
}

export interface DesktopHandle {
  close: () => void;
  focus: () => void;
  dispose: () => void;
}

function gatewayUrl(): string {
  const url = new URL("/api/v1/gateway", window.location.href);
  url.protocol = url.protocol === "https:" ? "wss:" : "ws:";
  return url.toString();
}

/** Opens in `canvas` the desktop that `grant` allows, of the size the core
 *  granted (the canvas has it already). */
export async function openDesktop(
  canvas: HTMLCanvasElement,
  grant: string,
  options: DesktopOptions,
): Promise<DesktopHandle> {
  await loadClient();
  const { width, height } = canvas;
  const capabilities = await decoderCapabilities(width, height);
  const client = new Client();
  const screen = new RdpScreen(width, height);
  const surfaces = new EgfxScreen();
  const viewer = new RdpViewer(
    canvas,
    {
      ackFrame: (id, total) => {
        try {
          client.ackFrame(id, total);
          flush();
        } catch {
          socket.close();
        }
      },
    },
    screen,
    surfaces,
  );
  const clipboard = new RdpClipboard(client);
  const socket = new WebSocket(gatewayUrl(), [FRAME_PROTOCOL, GRANT_PREFIX + grant]);
  socket.binaryType = "arraybuffer";
  let ready = false;
  let ended = false;
  let reason = LOST;
  const held = new Set<string>();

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

  function key(event: KeyboardEvent) {
    if (event.key === "F12" && event.ctrlKey && event.altKey && event.shiftKey) {
      if (event.type === "keydown") {
        options.escape();
      }
      event.preventDefault();
      return;
    }
    const code = scancode(event.code);
    event.preventDefault();
    if (code === undefined) {
      return;
    }
    const pressed = event.type === "keydown";
    if (pressed) {
      held.add(event.code);
      // Ctrl+V or Shift+Insert: the user's clipboard first, then the keys.
      if ((event.ctrlKey && event.code === "KeyV") || (event.shiftKey && event.code === "Insert")) {
        void clipboard.paste().then(() => flush());
      }
    } else {
      held.delete(event.code);
    }
    send(() => client.key(code, pressed));
  }

  /** Releases the keys held when the focus leaves: none stays down. */
  function release() {
    for (const code of held) {
      const value = scancode(code);
      if (value !== undefined) {
        send(() => client.key(value, false));
      }
    }
    held.clear();
  }

  function position(event: MouseEvent): [number, number] {
    const box = canvas.getBoundingClientRect();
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
    viewer.close();
    client.free();
    screen.free();
    surfaces.free();
    options.onEnd({ reason, code });
  }

  socket.addEventListener("open", () => {
    try {
      client.helloGraphics(capabilities);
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
        if (data !== undefined) {
          if (kind === EGFX) {
            viewer.egfx(data);
          } else if (kind === BITMAP) {
            viewer.bitmap(data);
          }
        }
      } else if (type === helloAckType()) {
        // First after the negotiation: the agent waits for it before it
        // joins the target.
        client.keyboardLayout(options.layout);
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
