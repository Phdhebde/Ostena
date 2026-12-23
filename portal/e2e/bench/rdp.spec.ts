// Latency the bastion adds to the RDP desktop of the portal and time to
// open it (NF-01, NF-02; docs/bancs.md), in the laboratory: the agent runs
// on Windows Server 2022 in a virtual machine, the core, the scripted RDP
// target of the benches (crates/ostena-rdp/examples/bench_target.rs, H.264)
// and Chromium on its host (lab/bench-rdp.sh). One session, then with
// others of tests/bench/load.mjs. `cargo xtask bench rdp` judges the
// samples.
import { execFile } from "node:child_process";
import { appendFileSync } from "node:fs";
import { promisify } from "node:util";
import { expect, test } from "@playwright/test";
import { home, login, quit, userFor } from "../tests/common";
import { load } from "./load";
import { instrument, measure, open, output, write } from "./probe";
import { follow } from "./usage";

const desktop = process.env.OSTENA_E2E_BENCH_RDP ?? "";
const config = process.env.OSTENA_E2E_BENCH_LOAD ?? "";
/** Prints the CPU (ms), the memory (KiB) and the clock (ms) of the agent. */
const agentUsage = process.env.OSTENA_E2E_BENCH_AGENT_USAGE ?? "";
const core = [Number(process.env.OSTENA_E2E_BENCH_CORE_PID)];
const SETUPS = Number(process.env.OSTENA_E2E_BENCH_SETUPS ?? 40);

async function windowsAgent(): Promise<[cpu: number, rss: number, at: number]> {
  const { stdout } = await promisify(execFile)("bash", [agentUsage], { encoding: "utf8" });
  const [cpu, rss, at] = stdout.trim().split(/\s+/).map(Number);
  if (cpu === undefined || rss === undefined || at === undefined || Number.isNaN(at)) {
    throw new Error(`mesure de l'agent Windows illisible : ${stdout}`);
  }
  return [cpu, rss, at];
}

/** Follows the core, the load and the agent in its virtual machine. */
async function followAll(bench: string, sessions: number, charge?: number) {
  const before = await windowsAgent();
  const local = follow(bench, sessions, { core, ...(charge ? { charge: [charge] } : {}) });
  return async () => {
    local();
    const after = await windowsAgent();
    const milli = Math.round(((after[0] - before[0]) / (after[2] - before[2])) * 1_000);
    appendFileSync(
      output,
      `${JSON.stringify({ usage: bench, process: "agent Windows", sessions, cpu_milli: milli, rss_kib: after[1] })}\n`,
    );
  };
}

test.beforeEach(async ({ context }) => instrument(context));

test("bureau RDP du portail par l'agent Windows : ouverture, latence, charge", async ({ page }, info) => {
  test.setTimeout(60 * 60_000);
  await page.goto("/");
  await login(page, userFor(info, 14));
  await expect(home(page)).toBeVisible();
  const samples: number[] = [];
  for (let i = 0; i < SETUPS; i += 1) {
    // Ten accesses at once, then one every six seconds (ACCESS_REQUESTS).
    if (i >= 9) {
      await page.waitForTimeout(6_100);
    }
    samples.push(await open(page, desktop, "desktop"));
    await quit(page, desktop);
  }
  write("portal-rdp", "setup", 0, [], samples);
  for (const sessions of [1, 16, 32]) {
    const bench = sessions === 1 ? "portal-rdp" : `load-rdp-${sessions}`;
    const others = sessions > 1 ? await load(bench, config, sessions - 1) : undefined;
    await page.waitForTimeout(6_100);
    await open(page, desktop, "desktop");
    const usage = await followAll(bench, sessions, others?.pid);
    await measure(page, bench, "key");
    await usage();
    await quit(page, desktop);
    await others?.stop();
  }
});
