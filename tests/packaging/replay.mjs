// Replays through the portal the session whose output holds a text.
//
//   node replay.mjs <admin.json> <root.pem> <address of the node> <text>
//
// Logs in with password and TOTP, as a browser does, then reads the sealed
// recordings of the user until one holds the text. Exit code 1 otherwise.
// Node, and the pinned version: the portal only accepts post-quantum key
// exchanges.
import { readFileSync } from "node:fs";
import { request } from "node:https";
import { setTimeout as sleep } from "node:timers/promises";
import { totp } from "../../portal/e2e/tests/totp.mjs";

const HOST = "bastion.exemple.lan";
const PORT = 8446;
const [accountFile, rootFile, address, wanted] = process.argv.slice(2);
const account = JSON.parse(readFileSync(accountFile, "utf8"));
const ca = readFileSync(rootFile);

/** One request to the node at its address, under the name of its certificate. */
function call(method, path, { body, cookie } = {}) {
  return new Promise((resolve, reject) => {
    const headers = { Host: `${HOST}:${PORT}`, Origin: `https://${HOST}:${PORT}`, Accept: "application/json" };
    if (cookie) {
      headers.Cookie = cookie;
    }
    if (body) {
      headers["Content-Type"] = "application/json";
    }
    const sent = request(
      { host: address, port: PORT, servername: HOST, ca, method, path, headers, timeout: 20_000, agent: false },
      (response) => {
        const parts = [];
        response.on("data", (part) => parts.push(part));
        response.on("error", reject);
        response.on("end", () =>
          resolve({
            status: response.statusCode,
            data: Buffer.concat(parts),
            next: response.headers["ostena-recording-next"],
            cookie: (response.headers["set-cookie"] ?? []).map((c) => c.split(";")[0]).join("; "),
          }),
        );
      },
    );
    sent.on("timeout", () => sent.destroy(new Error("timeout")));
    sent.on("error", reject);
    sent.end(body && JSON.stringify(body));
  });
}

function refuse(what, { status, data }) {
  console.error(`${what}: ${status} ${data.toString("utf8", 0, 200)}`);
  process.exit(1);
}

// A TOTP step is accepted once: the next one if this one was used.
let session;
for (let attempt = 0; attempt < 4; attempt += 1) {
  const { name: username, password, secret } = account;
  session = await call("POST", "/api/v1/session", { body: { username, password, totp: totp(secret) } });
  if (session.status === 200) {
    break;
  }
  await sleep(31_000);
}
if (session.status !== 200) {
  refuse("login", session);
}
const { cookie } = session;
const list = await call("GET", "/api/v1/access-sessions", { cookie });
if (list.status !== 200) {
  refuse("access-sessions", list);
}
const { sessions } = JSON.parse(list.data.toString("utf8"));
for (const { id } of sessions.filter((s) => s.recording === "sealed")) {
  const path = `/api/v1/access-sessions/${id}/recording`;
  const parts = [];
  let window = "0.0";
  while (window !== undefined) {
    let answer = await call("GET", `${path}?from=${window}`, { cookie });
    if (answer.status === 400 && parts.length === 0) {
      // A version that serves the recording whole, without windows.
      answer = await call("GET", path, { cookie });
    }
    if (answer.status !== 200) {
      refuse(`recording ${id}`, answer);
    }
    parts.push(answer.data);
    window = answer.next;
  }
  const content = Buffer.concat(parts);
  if (content.includes(wanted)) {
    console.log(`recording ${id}: ${content.length} bytes, holds the text`);
    process.exit(0);
  }
}
console.error(`${sessions.length} sessions, none holds the text`);
process.exit(1);
