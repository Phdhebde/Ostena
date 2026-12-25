// Hours of mixed sessions on the machine of an all-in-one node (NF-05;
// docs/bancs.md): 50 sessions of tests/bench/load.mjs, VNC desktops and
// terminals of the portal and native SSH, on the core, the agent and
// PostgreSQL held to 2 processors and 3 GiB (tests/bench/portal-setup.sh).
//
// Fails if a session ends or a key has no answer, if the node ran out of
// memory, or if Ostena still grows once warm: a leak, small in an hour,
// takes a node down in a month.
import { expect, test } from "@playwright/test";
import { appendFileSync, readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { load } from "./load";
import { output } from "./probe";
import { follow, kib } from "./usage";

const SESSIONS = 50;
const SAMPLE_MS = 60_000;
/** Growth of the core and of the agent allowed over the second half. */
const GROWTH = 1.1;
const GROWTH_KIB = 32 * 1_024;

const seconds = Number(process.env.OSTENA_E2E_BENCH_ENDURANCE ?? 0);
const config = process.env.OSTENA_E2E_BENCH_LOAD ?? "";
const node = process.env.OSTENA_E2E_BENCH_NODE ?? "";
const core = Number(process.env.OSTENA_E2E_BENCH_CORE_PID);
const agent = Number(process.env.OSTENA_E2E_BENCH_AGENT_PID);

const field = (file: string, name: string) =>
  Number(new RegExp(`^${name} (\\d+)`, "m").exec(readFileSync(join(node, file), "utf8"))?.[1]);

const median = (values: number[]) => values.toSorted((a, b) => a - b)[Math.floor(values.length / 2)] ?? 0;

test("sessions mixtes sur un nœud tout-en-un", async () => {
  test.setTimeout((seconds + 1_800) * 1_000);
  const samples = join(dirname(output), "endurance.jsonl");
  const others = await load("endurance", config, SESSIONS, join(dirname(output), "endurance-latency.jsonl"));
  const usage = follow("endurance", SESSIONS, { core: [core], agent: [agent], charge: [others.pid] });
  const started = performance.now();
  const memory = { core: [] as number[], agent: [] as number[] };
  while (performance.now() - started < seconds * 1_000) {
    await new Promise((r) => setTimeout(r, SAMPLE_MS));
    expect(others.running(), "la charge tourne encore").toBe(true);
    const now = { core: kib(core, "VmRSS"), agent: kib(agent, "VmRSS") };
    memory.core.push(now.core);
    memory.agent.push(now.agent);
    appendFileSync(
      samples,
      `${JSON.stringify({
        seconds: Math.round((performance.now() - started) / 1_000),
        core_kib: now.core,
        agent_kib: now.agent,
        node_anon_kib: field("memory.stat", "anon") / 1_024,
        node_cpu_us: field("cpu.stat", "usage_usec"),
        node_throttled_us: field("cpu.stat", "throttled_usec"),
      })}\n`,
    );
  }
  usage();
  await others.stop();
  expect(field("memory.events", "oom_kill"), "processus arrêtés faute de mémoire").toBe(0);
  for (const [name, values] of Object.entries(memory)) {
    // The first half is the warming up; then its start against its end.
    const warm = values.slice(Math.floor(values.length / 2));
    const quarter = Math.max(1, Math.floor(warm.length / 4));
    const [before, after] = [median(warm.slice(0, quarter)), median(warm.slice(-quarter))];
    console.log(`mémoire, ${name} : ${before} puis ${after} Kio`);
    expect(after, `mémoire du processus ${name}`).toBeLessThan(Math.max(before * GROWTH, before + GROWTH_KIB));
  }
});
