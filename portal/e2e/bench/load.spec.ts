// Latency the bastion adds while it serves many sessions (NF-01;
// docs/bancs.md): the sessions of tests/bench/load.mjs are open and typed
// in, and one more is measured as in latency.spec.ts, in turn the terminal
// and the VNC desktop of the portal in Chromium, then the native SSH client.
//
// 32 sessions is half of what an agent accepts by default
// (`max_sessions` = 64); 64 is all of it, shown without being judged: here
// one machine of 4 processors runs the bastion, its database, its targets,
// the load and the browser.
import { spawn } from "node:child_process";
import { expect, test, type Page } from "@playwright/test";
import { readFileSync } from "node:fs";
import { home, login, quit, userFor } from "../tests/common";
import { load } from "./load";
import { instrument, measure, open, rawTerminal, write } from "./probe";
import { follow } from "./usage";

const config = process.env.OSTENA_E2E_BENCH_LOAD ?? "";
const terminal = process.env.OSTENA_E2E_SSH_RESOURCE ?? "";
const desktop = process.env.OSTENA_E2E_BENCH_VNC ?? "";
const servers = {
  core: [Number(process.env.OSTENA_E2E_BENCH_CORE_PID)],
  agent: [Number(process.env.OSTENA_E2E_BENCH_AGENT_PID)],
};

const { account, direct_config, users, ssh } = JSON.parse(readFileSync(config, "utf8")) as {
  account: string;
  direct_config: string;
  users: Array<{ ssh_config: string }>;
  ssh: string[];
};

/** An OpenSSH client whose remote process echoes each byte. */
async function echoClient(args: string[]) {
  const child = spawn("ssh", ["-tt", ...args, "stty raw -echo; echo ostena-$((40+2)); exec cat"], {
    stdio: ["pipe", "pipe", "inherit"],
    // OpenSSH names no terminal without it, which the gateway refuses.
    env: { ...process.env, TERM: "xterm" },
  });
  let ended: ((e: Error) => void) | undefined;
  const lost = new Promise<never>((_, reject) => (ended = reject));
  lost.catch(() => undefined);
  child.once("exit", (code) => ended?.(new Error(`ssh ended, code ${code}`)));
  let resolve: (() => void) | undefined;
  let banner: string | undefined = "";
  const ready = new Promise<void>((r) => (resolve = r));
  child.stdout.on("data", (data: Buffer) => {
    if (banner !== undefined) {
      banner += data.toString("latin1");
      if (!banner.includes("ostena-42")) {
        return;
      }
      banner = undefined;
    }
    resolve?.();
  });
  await Promise.race([ready, lost]);
  await new Promise((r) => setTimeout(r, 300));
  return {
    key: () => {
      const answered = new Promise<void>((r) => (resolve = r));
      const sent = performance.now();
      child.stdin.write("x");
      return Promise.race([answered.then(() => performance.now() - sent), lost]);
    },
    close: () => child.kill(),
  };
}

/** The native client through the bastion against the same client straight
 *  to the target: 7 × 1,000 pairs. */
async function native(bench: string) {
  const through = await echoClient(["-F", users[0]?.ssh_config ?? "", `${account}@${ssh[0]}@bastion.e2e`]);
  const direct = await echoClient(["-F", direct_config, "direct"]);
  for (let i = 0; i < 200; i += 1) {
    await direct.key();
    await through.key();
  }
  for (let repetition = 0; repetition < 7; repetition += 1) {
    const samples = { direct: [] as number[], through: [] as number[] };
    for (let pair = 0; pair < 1_000; pair += 1) {
      if (pair % 2 === 0) {
        samples.direct.push(await direct.key());
        samples.through.push(await through.key());
      } else {
        samples.through.push(await through.key());
        samples.direct.push(await direct.key());
      }
    }
    write(bench, "native", repetition, samples.direct, samples.through);
  }
  through.close();
  direct.close();
}

async function connected(page: Page, info: Parameters<typeof userFor>[0]) {
  // Its own user: the load holds the sessions of the others.
  await page.goto("/");
  await login(page, userFor(info, 17));
  await expect(home(page)).toBeVisible();
}

test.beforeEach(async ({ context }) => instrument(context));

test("latence ajoutée et ressources, de 0 à 63 autres sessions", async ({ page }, info) => {
  test.setTimeout(45 * 60_000);
  await connected(page, info);
  for (const sessions of [1, 32, 64]) {
    const bench = `load-${sessions}`;
    // One session is the measured one.
    const others = sessions > 1 ? await load(bench, config, sessions - 1) : undefined;
    const usage = follow(bench, sessions, { ...servers, ...(others ? { charge: [others.pid] } : {}) });
    await open(page, terminal, "terminal");
    await rawTerminal(page);
    await measure(page, bench, "terminal");
    await quit(page, terminal);
    await open(page, desktop, "desktop");
    await measure(page, bench, "vnc");
    usage();
    await quit(page, desktop);
    await native(bench);
    await others?.stop();
  }
});
