// CPU and memory of the processes of a bench, from /proc (docs/bancs.md).
// Written beside the samples, for the table of `cargo xtask bench`; nothing
// is judged on them.
import { execFileSync } from "node:child_process";
import { appendFileSync, readFileSync } from "node:fs";
import { cpus } from "node:os";
import { output } from "./probe";

const TICKS = Number(execFileSync("getconf", ["CLK_TCK"], { encoding: "utf8" }));

/** Clock ticks a process used, itself and the children it waited for. */
function ticks(pid: number): number {
  // After the name, which may hold spaces: state is field 3.
  const fields = readFileSync(`/proc/${pid}/stat`, "utf8").replace(/^.*\) /s, "").split(" ");
  return [11, 12].reduce((sum, i) => sum + Number(fields[i]), 0);
}

/** A field of the status of a process, in KiB. */
export function kib(pid: number, field: string): number {
  return Number(new RegExp(`^${field}:\\s+(\\d+) kB`, "m").exec(readFileSync(`/proc/${pid}/status`, "utf8"))?.[1]);
}

/** Busy and total ticks of the machine, all processors. */
function machine(): [busy: number, total: number] {
  const fields = (readFileSync("/proc/stat", "utf8").split("\n")[0] ?? "").split(/\s+/).slice(1, 9).map(Number);
  const total = fields.reduce((a, b) => a + b, 0);
  return [total - (fields[3] ?? 0) - (fields[4] ?? 0), total];
}

export type Processes = Record<string, number[]>;

/** Follows `processes` (names and identifiers) and the machine until the
 *  returned function is called, which writes one line for each. */
export function follow(bench: string, sessions: number, processes: Processes): () => void {
  const started = performance.now();
  const before = Object.entries(processes).map(([name, pids]) => ({ name, pids, at: pids.map(ticks) }));
  const [busy, total] = machine();
  return () => {
    const seconds = (performance.now() - started) / 1_000;
    const line = (process: string, cpuMilli: number, rssKib: number) =>
      appendFileSync(
        output,
        `${JSON.stringify({ usage: bench, process, sessions, cpu_milli: Math.round(cpuMilli), rss_kib: Math.round(rssKib) })}\n`,
      );
    for (const { name, pids, at } of before) {
      const used = pids.reduce((sum, pid, i) => sum + ticks(pid) - (at[i] ?? 0), 0);
      line(name, (used / TICKS / seconds) * 1_000, pids.reduce((sum, pid) => sum + kib(pid, "VmRSS"), 0));
    }
    const [busyNow, totalNow] = machine();
    line("machine", ((busyNow - busy) / (totalNow - total)) * cpus().length * 1_000, 0);
  };
}
