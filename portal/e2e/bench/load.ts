// The load of a bench (tests/bench/load.mjs), as a process of its own.
import { spawn } from "node:child_process";
import { createInterface } from "node:readline";
import { appendFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { output } from "./probe";

const script = fileURLToPath(new URL("../../../tests/bench/load.mjs", import.meta.url));

interface KindReport {
  sessions: number;
  keys: number;
  answers: number;
  late: number;
  p50_us: number;
  p99_us: number;
}

interface Report {
  sessions: number;
  seconds: number;
  lag_p99_us: number;
  kinds: Record<string, KindReport>;
}

export interface Load {
  pid: number;
  /** Whether it still runs. */
  running(): boolean;
  /** Ends the sessions, writes what they saw; refuses a load that was not
   *  held to the end. */
  stop(): Promise<Report>;
}

/** Opens `sessions` sessions described by `config` and has them type; what
 *  they see is also written to `windows` as it goes, if given. */
export async function load(bench: string, config: string, sessions: number, windows?: string): Promise<Load> {
  const args = [script, config, String(sessions), ...(windows === undefined ? [] : [windows])];
  const child = spawn(process.execPath, args, { stdio: ["pipe", "pipe", "inherit"] });
  const ended = new Promise<number | null>((resolve) => child.on("exit", resolve));
  const lines = createInterface({ input: child.stdout })[Symbol.asyncIterator]();
  const first = await lines.next();
  if (first.value !== "ready" || child.pid === undefined) {
    throw new Error(`la charge de ${sessions} sessions ne s'est pas établie`);
  }
  return {
    pid: child.pid,
    running: () => child.exitCode === null,
    stop: async () => {
      child.stdin.end();
      const line = await lines.next();
      const code = await ended;
      const report = JSON.parse(String(line.value)) as Report;
      for (const [kind, k] of Object.entries(report.kinds)) {
        appendFileSync(output, `${JSON.stringify({ load: bench, kind, lag_p99_us: report.lag_p99_us, ...k })}\n`);
        console.log(`charge ${bench}, ${kind} : ${JSON.stringify(k)}`);
        // One key per session may be waiting for its answer at the end.
        if (k.answers < k.keys - k.sessions || k.keys === 0) {
          throw new Error(`charge ${bench}, ${kind} : ${k.answers} réponses pour ${k.keys} frappes`);
        }
      }
      if (code !== 0) {
        throw new Error(`charge ${bench} : une session s'est terminée avant la fin`);
      }
      return report;
    },
  };
}
