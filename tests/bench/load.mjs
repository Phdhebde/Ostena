// The load of the benches (docs/bancs.md): sessions of the portal and of
// the native SSH client, held open and typed in at once, without a browser.
// Never part of the product.
//
//   node tests/bench/load.mjs <load.json> <sessions> [windows.jsonl]
//
// load.json is written by tests/bench/portal-setup.sh. The sessions are of
// each kind in turn (VNC desktop, RDP desktop, terminal of the portal,
// native SSH), as far as the file has targets for them, spread over its
// users and resources. In each, a key every 200 ms, sent once the previous
// one is answered; one key in 25 asks for much more: a paste of 2,000 bytes
// echoed by the terminal, a quarter of the screen of a VNC desktop, a whole
// row of an RDP one.
//
// Prints `ready` once every session answers, then, when its standard input
// ends, one line of JSON: what was typed and answered, and how late this
// process itself ran (its event loop), which tells its own saturation from
// that of Ostena. Exits 1 if a session ended before that. With a third
// argument, also writes there, every ten minutes, what was typed and answered
// since the last time: a drift does not hide in the figures of the whole.
import { spawn } from "node:child_process";
import { appendFileSync, readFileSync } from "node:fs";
import { monitorEventLoopDelay } from "node:perf_hooks";
import { totp } from "../../portal/e2e/tests/totp.mjs";

const PERIOD_MS = 200;
const LARGE_EVERY = 25;
const PASTE = "p".repeat(2_000);
/** A key without an answer for this long: the session is lost. */
const LOST_MS = 20_000;
const WINDOW_MS = 10 * 60_000;

const [file = "", wanted = "0", windows] = process.argv.slice(2);
const config = JSON.parse(readFileSync(file, "utf8"));
const count = Number(wanted);

// ostena-frame (ADR-0006).
const HELLO = 0x01;
const HELLO_ACK = 0x02;
const CLOSE = 0x03;
const ERROR = 0x04;
const KEY = 0x10;
const TERMINAL_INPUT = 0x13;
const GRAPHICS_ACK = 0x14;
const KEYBOARD_LAYOUT = 0x15;
const TERMINAL_OUTPUT = 0x23;
const TERMINAL_SIZE = 0x24;
const GRAPHICS_PDU = 0x25;
const VERSIONS = 0b111;
const AVC420 = 1;
const TILES = 4;

const SCANCODE = 1;
const KEYSYM = 2;
/** What a key is, by kind: a character, then the one of the large answer. */
const CODES = { vnc: [KEYSYM, 0x78, 0x62], rdp: [SCANCODE, 0x2d, 0x30] };

let failed;
function fail(name, why) {
  if (failed === undefined && !stopping) {
    failed = `${name} : ${why}`;
    console.error(`charge : ${failed}`);
  }
}
let stopping = false;

/** What every session has: one key at a time, timed. */
class Session {
  constructor(name, kind) {
    this.name = name;
    this.kind = kind;
    this.keys = 0;
    this.late = 0;
    this.samples = [];
    this.sent = undefined;
  }

  start() {
    // Each at its own moment of the period.
    setTimeout(() => {
      this.timer = setInterval(() => this.tick(), PERIOD_MS);
    }, Math.random() * PERIOD_MS);
  }

  tick() {
    if (this.sent !== undefined) {
      this.late += 1;
      if (performance.now() - this.sent > LOST_MS) {
        fail(this.name, "frappe sans réponse");
        clearInterval(this.timer);
      }
      return;
    }
    this.keys += 1;
    this.sent = performance.now();
    this.key(this.keys % LARGE_EVERY === 0);
  }

  answered() {
    if (this.sent !== undefined) {
      this.samples.push(performance.now() - this.sent);
      this.sent = undefined;
    }
  }
}

/** The cookie of a login session of the portal. The native client took a code
 *  of this user (portal-setup.sh): only a later one is accepted. */
async function login(user) {
  const wait = (user.used_step + 1) * 30_000 - Date.now();
  if (wait > 0) await new Promise((r) => setTimeout(r, wait));
  const response = await fetch(`${config.origin}/api/v1/session`, {
    method: "POST",
    headers: { "Content-Type": "application/json", Origin: config.origin },
    body: JSON.stringify({ username: user.name, password: user.password, totp: totp(user.secret, 0) }),
  });
  if (!response.ok) {
    throw new Error(`connexion de ${user.name} : ${response.status} ${await response.text()}`);
  }
  return response.headers.getSetCookie().map((c) => c.split(";")[0]).join("; ");
}

class PortalSession extends Session {
  sequence = 0n;
  version = 0;
  expected = 0;
  decoded = 0;

  async open(user, resource, account) {
    const response = await fetch(`${config.origin}/api/v1/access`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Origin: config.origin, Cookie: await user.cookie },
      body: JSON.stringify({
        resource,
        account,
        protocol: this.kind,
        desktop: this.kind === "rdp" ? { width: 1280, height: 720 } : null,
      }),
    });
    if (!response.ok) {
      throw new Error(`${this.name} : accès refusé, ${response.status} ${await response.text()}`);
    }
    const { grant } = await response.json();
    this.socket = new WebSocket(`${config.origin.replace("https:", "wss:")}/api/v1/gateway`, {
      protocols: ["ostena-frame.v1", `ostena-grant.${grant}`],
      headers: { Origin: config.origin, Cookie: await user.cookie },
    });
    this.socket.binaryType = "arraybuffer";
    await new Promise((resolve, reject) => {
      this.ready = resolve;
      this.socket.addEventListener("error", (e) => reject(new Error(`${this.name} : ${e.message ?? "WebSocket"}`)));
      this.socket.addEventListener("close", (e) => {
        fail(this.name, `session fermée (${e.code} ${e.reason})`);
        clearInterval(this.timer);
        reject(new Error(`${this.name} : fermée à l'ouverture (${e.code} ${e.reason})`));
      });
      this.socket.addEventListener("message", (e) => this.receive(Buffer.from(e.data)));
      this.socket.addEventListener("open", () => {
        const hello = Buffer.alloc(8);
        hello.writeUInt32BE(VERSIONS, 0);
        hello.writeUInt32BE({ ssh: 0, vnc: TILES, rdp: AVC420 | TILES }[this.kind], 4);
        this.frame(HELLO, hello);
      });
    });
  }

  frame(type, payload) {
    const out = Buffer.alloc(16 + payload.length);
    out[0] = this.version;
    out[1] = type;
    out.writeUInt16BE(payload.length, 6);
    out.writeBigUInt64BE(this.sequence, 8);
    this.sequence += 1n;
    payload.copy(out, 16);
    this.socket.send(out);
  }

  input(text) {
    for (let at = 0; at < text.length; at += 1_024) {
      const part = Buffer.from(text.slice(at, at + 1_024));
      this.frame(TERMINAL_INPUT, part);
    }
  }

  receive(data) {
    const type = data[1];
    const last = (data[2] & 1) === 0;
    const payload = data.subarray(16);
    if (type === HELLO_ACK) {
      this.version = payload[0];
      if (this.kind === "ssh") {
        this.frame(TERMINAL_SIZE, Buffer.from([0, 80, 0, 24]));
        this.text = "";
        this.input("stty raw -echo; echo ostena-$((40+2)); exec cat\r");
      } else if (this.kind === "rdp") {
        this.frame(KEYBOARD_LAYOUT, Buffer.from([0, 0, 4, 0x0c]));
      }
    } else if (type === TERMINAL_OUTPUT) {
      if (this.text !== undefined) {
        this.text += payload.toString("latin1");
        if (this.text.includes("ostena-42")) {
          this.text = undefined;
          // What is left of the line of the shell.
          setTimeout(this.ready, 300);
        }
      } else if (this.sent !== undefined) {
        this.expected -= payload.length;
        if (this.expected <= 0) {
          this.answered();
        }
      }
    } else if (type === GRAPHICS_PDU) {
      if (this.kind === "rdp") {
        this.acknowledge(payload, last);
      }
      if (last) {
        this.ready();
        this.answered();
      }
    } else if (type === CLOSE || type === ERROR) {
      fail(this.name, `fin par l'agent (type ${type}, ${payload.toString("hex")})`);
    }
  }

  /** RDPGFX_END_FRAME: the target paces itself on the acknowledgements. */
  acknowledge(payload, last) {
    this.pieces = [...(this.pieces ?? []), payload.subarray(1)];
    if (!last) {
      return;
    }
    const pdus = Buffer.concat(this.pieces);
    this.pieces = undefined;
    for (let at = 0; at + 8 <= pdus.length; at += Math.max(8, pdus.readUInt32LE(at + 4))) {
      if (pdus.readUInt16LE(at) === 0x000c) {
        this.decoded += 1;
        this.frame(GRAPHICS_ACK, graphicsAck(pdus.readUInt32LE(at + 8), this.decoded));
      }
    }
  }

  key(large) {
    if (this.kind === "ssh") {
      const text = large ? PASTE : "x";
      this.expected = text.length;
      this.input(text);
      return;
    }
    const [kind, character, page] = CODES[this.kind];
    for (const pressed of [1, 0]) {
      const key = Buffer.alloc(8);
      key.writeUInt32BE(large ? page : character, 0);
      key[4] = kind;
      key[5] = pressed;
      this.frame(KEY, key);
    }
  }

  stop() {
    clearInterval(this.timer);
    this.socket.close();
  }
}

function graphicsAck(frame, decoded) {
  const ack = Buffer.alloc(16);
  ack[0] = 1;
  ack.writeUInt32BE(frame, 4);
  ack.writeUInt32BE(decoded, 12);
  return ack;
}

class NativeSsh extends Session {
  async open(user, resource, account) {
    this.child = spawn("ssh", ["-F", user.ssh_config, "-tt", `${account}@${resource}@bastion.e2e`,
      "stty raw -echo; echo ostena-$((40+2)); exec cat"],
    // OpenSSH names no terminal without TERM, which the gateway refuses.
    { stdio: ["pipe", "pipe", "inherit"], env: { ...process.env, TERM: "xterm" } });
    let text = "";
    await new Promise((resolve, reject) => {
      this.child.on("exit", (code) => {
        fail(this.name, `ssh terminé (${code})`);
        clearInterval(this.timer);
        reject(new Error(`${this.name} : ssh, code ${code}`));
      });
      this.child.stdout.on("data", (data) => {
        if (text !== undefined) {
          text += data.toString("latin1");
          if (text.includes("ostena-42")) {
            text = undefined;
            setTimeout(resolve, 300);
          }
        } else if (this.sent !== undefined) {
          this.expected -= data.length;
          if (this.expected <= 0) {
            this.answered();
          }
        }
      });
    });
  }

  key(large) {
    const text = large ? PASTE : "x";
    this.expected = text.length;
    this.child.stdin.write(text);
  }

  stop() {
    clearInterval(this.timer);
    this.child.kill();
  }
}

const kinds = [
  ...(config.vnc.length > 0 ? ["vnc"] : []),
  ...(config.rdp.length > 0 ? ["rdp"] : []),
  ...(config.ssh.length > 0 ? ["ssh", "native"] : []),
];
for (const user of config.users) {
  // Logged in when first used, once.
  let cookie;
  Object.defineProperty(user, "cookie", { get: () => (cookie ??= login(user)) });
}

const next = { vnc: 0, rdp: 0, ssh: 0 };
const sessions = [];
async function openOne(i) {
  const kind = kinds[i % kinds.length];
  const targets = kind === "native" ? "ssh" : kind;
  const resource = config[targets][next[targets]++ % config[targets].length];
  const user = config.users[i % config.users.length];
  const name = `${kind} ${user.name}@${resource}`;
  const session = kind === "native" ? new NativeSsh(name, kind) : new PortalSession(name, kind);
  sessions.push(session);
  const account = { vnc: "console", rdp: config.rdp_account }[kind] ?? config.account;
  await session.open(user, resource, account);
  session.start();
}

try {
  // Four at a time: an administrator does not open sixty at once.
  let i = 0;
  await Promise.all(
    [0, 1, 2, 3].map(async () => {
      while (i < count) {
        await openOne(i++);
      }
    }),
  );
} catch (error) {
  console.error(`charge : ${error.message}`);
  process.exit(1);
}
const lag = monitorEventLoopDelay({ resolution: 1 });
lag.enable();
for (const s of sessions) {
  s.samples.length = s.keys = s.late = 0;
}
const since = performance.now();
console.log("ready");

const quantile = (sorted, p) => sorted[Math.max(0, Math.ceil(sorted.length * p) - 1)] ?? 0;
if (windows !== undefined) {
  const seen = new Map(sessions.map((s) => [s, 0]));
  setInterval(() => {
    const samples = sessions.flatMap((s) => s.samples.slice(seen.get(s))).sort((a, b) => a - b);
    for (const s of sessions) {
      seen.set(s, s.samples.length);
    }
    appendFileSync(windows, `${JSON.stringify({
      seconds: Math.round((performance.now() - since) / 1_000),
      answers: samples.length,
      p50_us: Math.round(quantile(samples, 0.5) * 1_000),
      p99_us: Math.round(quantile(samples, 0.99) * 1_000),
    })}\n`);
  }, WINDOW_MS).unref();
}
process.stdin.resume();
process.stdin.on("end", () => {
  const seconds = (performance.now() - since) / 1_000;
  stopping = true;
  const report = { sessions: sessions.length, seconds: Math.round(seconds), lag_p99_us: Math.round(lag.percentile(99) / 1e3), kinds: {} };
  for (const kind of kinds) {
    const mine = sessions.filter((s) => s.kind === kind);
    const samples = mine.flatMap((s) => s.samples).sort((a, b) => a - b);
    report.kinds[kind] = {
      sessions: mine.length,
      keys: mine.reduce((n, s) => n + s.keys, 0),
      answers: samples.length,
      late: mine.reduce((n, s) => n + s.late, 0),
      p50_us: Math.round(quantile(samples, 0.5) * 1_000),
      p99_us: Math.round(quantile(samples, 0.99) * 1_000),
    };
  }
  for (const s of sessions) {
    s.stop();
  }
  if (failed !== undefined) {
    console.error(`charge : ${failed}`);
    process.exitCode = 1;
  }
  console.log(JSON.stringify(report));
  setTimeout(() => process.exit(), 500);
});
