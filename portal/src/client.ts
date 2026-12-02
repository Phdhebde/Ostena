// The protocol core of the gateway sessions, in WebAssembly (ADR-0020, § 4):
// ostena-web-client, the same Rust code as the gateway. Loaded on demand,
// after the login: the login page never downloads it.
import init, {
  Client,
  EgfxScreen,
  RdpScreen,
  Replay,
  frameVersion,
} from "./wasm/ostena_web_client.js";
import wasmUrl from "./wasm/ostena_web_client_bg.wasm?url";

/** Loads the module and checks that it encodes a Hello; returns the
 *  version of ostena-frame it speaks. */
export async function loadClient(): Promise<number> {
  await init({ module_or_path: wasmUrl });
  const client = new Client();
  try {
    client.hello();
    const hello = client.nextFrame();
    if (hello === undefined || hello.length === 0) {
      throw new Error("Hello absent");
    }
  } finally {
    client.free();
  }
  return frameVersion();
}

/** The player of the RDP recordings, the bitmap screen and the EGFX
 *  surfaces, from the same module (ADR-0023, § 7). */
export async function loadPlayer(): Promise<{
  Replay: typeof Replay;
  RdpScreen: typeof RdpScreen;
  EgfxScreen: typeof EgfxScreen;
}> {
  await init({ module_or_path: wasmUrl });
  return { Replay, RdpScreen, EgfxScreen };
}
