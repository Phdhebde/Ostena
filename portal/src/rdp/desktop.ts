// An RDP desktop of the portal (ADR-0019, section 5 and 12): the WebSocket
// of the gateway, the frames encoded by ostena-web-client, the graphics
// drawn by the viewer. Loaded on demand when a desktop opens.
//
// Nothing is decided here: the core grants, the Windows agent connects the
// target with the account's secret (never in the browser), relays the
// graphics pipeline and applies the functions of the right (clipboard).
import "./desktop.css";
import { loadClient } from "../client";
import { GatewayLink } from "../gateway";
import type { Ending } from "../gateway";
import {
  Client,
  EgfxScreen,
  RdpScreen,
  clipboardTextType,
  closeType,
  helloAckType,
  noticeType,
  observerPresenceType,
  resumeType,
  signInType,
} from "../wasm/ostena_web_client.js";
import { RdpClipboard } from "./clipboard";
import { pointerButtons, scancode, wheelUnits } from "./keymap";
import { KeysAfterPaste } from "./paste";
import { RdpViewer, decoderCapabilities } from "./viewer";

/** Graphics kinds of ostena-frame. */
const EGFX = 1;
const BITMAP = 2;

export interface DesktopOptions {
  /** The keyboard layout to announce to the target (layouts.ts). */
  layout: number;
  /** Called on Ctrl+Alt+Shift+F12, which gives the focus back to the
   *  portal (the desktop takes every key, Tab included). */
  escape: () => void;
  onOpen: () => void;
  /** The connection is lost, the session goes on: no input until it is
   *  back. */
  onAway: () => void;
  onBack: () => void;
  /** A message of a supervisor to the user (ADR-0045). */
  onNotice: (text: string) => void;
  /** How many supervisors observe the session (ADR-0045). */
  onObserved: (observers: number) => void;
  /** The user has to sign in at `address` before the target is joined;
   *  `answer` sends what came back. */
  onSignIn: (address: string, answer: (text: string) => void) => void;
  /** The target drew its first image. */
  onDrawn: () => void;
  onEnd: (ending: Ending) => void;
}

export interface DesktopHandle {
  close: () => void;
  focus: () => void;
  dispose: () => void;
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
      ackFrame: (id, total) => link.queue(() => client.ackFrame(id, total)),
    },
    screen,
    surfaces,
  );
  const clipboard = new RdpClipboard(client);
  const keys = new KeysAfterPaste({
    canPaste: () => clipboard.canPaste,
    paste: async () => {
      if (await clipboard.paste()) {
        link.flush();
      }
    },
    isLeaving: () => link.live && client.isPasting(),
  });
  const held = new Set<string>();
  let drawn = false;

  const send = (action: () => void) => link.send(action);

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
    if (code === undefined || !link.live) {
      return;
    }
    const pressed = event.type === "keydown";
    if (pressed) {
      held.add(event.code);
      // Ctrl+V or Shift+Insert: the user's clipboard first, then the keys.
      if ((event.ctrlKey && event.code === "KeyV") || (event.shiftKey && event.code === "Insert")) {
        void keys.paste();
      }
    } else {
      held.delete(event.code);
    }
    keys.run(() => send(() => client.key(code, pressed)));
  }

  /** Releases the keys held when the focus leaves, or the connection:
   *  none stays down. */
  function release() {
    for (const code of held) {
      const value = scancode(code);
      if (value !== undefined) {
        keys.run(() => link.queue(() => client.key(value, false)));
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

  function ended(ending: Ending) {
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
    options.onEnd(ending);
  }

  const link = new GatewayLink(
    client,
    { helloAck: helloAckType(), close: closeType(), resume: resumeType() },
    grant,
    {
      hello: () => client.helloGraphics(capabilities),
      open: () => {
        // First after the negotiation: the agent waits for it before it
        // joins the target.
        client.keyboardLayout(options.layout);
        options.onOpen();
      },
      frame: (type) => {
        const kind = client.graphicsKind();
        if (kind !== 0) {
          if (!drawn) {
            drawn = true;
            options.onDrawn();
          }
          const data = client.takeGraphics();
          if (data !== undefined) {
            if (kind === EGFX) {
              viewer.egfx(data);
            } else if (kind === BITMAP) {
              viewer.bitmap(data);
            }
          }
        } else if (type === clipboardTextType()) {
          void clipboard.received();
        } else if (type === noticeType()) {
          options.onNotice(new TextDecoder().decode(client.takeData()));
        } else if (type === signInType()) {
          const address = new TextDecoder().decode(client.takeData());
          options.onSignIn(address, (text) => link.queue(() => client.signInAnswer(text)));
        } else if (type === observerPresenceType()) {
          options.onObserved(client.lastCode());
        }
      },
      away: () => {
        release();
        options.onAway();
      },
      back: options.onBack,
      end: ended,
    },
  );

  return {
    close: () => link.close(),
    focus: () => canvas.focus(),
    dispose: () => link.finish(null),
  };
}
