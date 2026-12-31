// The terms of an access: when, until when, what a session allows. The same
// for one access that changes and for many that are given at once.
import { rights } from "./api";
import type { NetworkItem, NewRight, Protocol, RightItem, ScheduleItem } from "./api";
import { DAYS, PROTOCOLS, dateField, endOfDay, functionsOf, meaningful, networkOf, windowOf } from "./rights";
import type { Day, Range } from "./rights";
import type { Line } from "./terms-words";

const DAY = 86_400;
export type Until = "0" | "30" | "90" | "365" | "date" | "none";

/** The choice "another network": never the name of one (no name holds a "?"). */
export const OTHER_NETWORK = "?";

export class Terms {
  allow = $state(true);
  /** The name of the hours; empty for any time, `other` for new ones. */
  when = $state("");
  days = $state<Day[]>(["mon", "tue", "wed", "thu", "fri"]);
  from = $state("08:00");
  to = $state("19:00");
  /** The name of the network it opens from; empty for anywhere, `OTHER_NETWORK` for
   *  a new one, whose name and addresses are typed. */
  network = $state("");
  networkName = $state("");
  addresses = $state("");
  /** Days from now, `0` for tonight. */
  until = $state<Until>("90");
  date = $state(dateField(Date.now() / 1000 + 90 * DAY));
  functions = $state<string[]>(functionsOf("usual"));
  /** The functions are chosen one by one. */
  oneByOne = $state(false);
  onRequest = $state(false);
  longest = $state(28_800);
  /** The protocols left out. */
  without = $state<Protocol[]>([]);
  schedules = $state.raw<ScheduleItem[]>([]);
  networks = $state.raw<NetworkItem[]>([]);
  /** The end of the right that changes: kept to the second. */
  #end: number | undefined;

  /** Those of a right in place. */
  fill(r: RightItem): void {
    this.allow = r.effect === "allow";
    this.when = r.schedule ?? "";
    this.network = r.network ?? "";
    this.functions = r.functions;
    this.onRequest = r.on_request;
    this.longest = r.max_session_secs ?? this.longest;
    this.until = r.valid_until === undefined ? "none" : "date";
    this.#end = r.valid_until;
    this.date = dateField(r.valid_until ?? Date.now() / 1000 + 90 * DAY);
    this.without = PROTOCOLS.filter((p) => !r.protocols.includes(p));
  }

  protocolsOf(offered: readonly Protocol[]): Protocol[] {
    return PROTOCOLS.filter((p) => offered.includes(p) && !this.without.includes(p));
  }

  end(): number | undefined {
    switch (this.until) {
      case "none":
        return undefined;
      case "0":
        return endOfDay(dateField(Date.now() / 1000));
      case "date":
        return this.#end !== undefined && dateField(this.#end) === this.date ? this.#end : endOfDay(this.date);
      default:
        return Math.floor(Date.now() / 1000) + Number(this.until) * DAY;
    }
  }

  /** The network being typed. */
  get typed(): ReturnType<typeof networkOf> {
    return networkOf(this.networkName, this.addresses);
  }

  /** The hours being chosen. */
  get own(): { name: string; range: Range } {
    return { name: windowOf(this.days, this.from, this.to).name, range: { days: DAYS.filter((d) => this.days.includes(d)), from: this.from, to: this.to } };
  }

  /** The lines that still miss something: no day or no time for the hours of
   *  its own, no name or no address for its own network, no date. */
  get unfinished(): Line[] {
    const missing: Line[] = [];
    if (this.allow && !this.onRequest && this.when === "other" && (this.days.length === 0 || this.from === "" || this.to <= this.from)) {
      missing.push("when");
    }
    const { name, prefixes, wrong } = this.typed;
    if (this.allow && this.network === OTHER_NETWORK && (name === "" || prefixes.length === 0 || wrong.length > 0)) {
      missing.push("where");
    }
    if (this.until === "date" && this.date === "") {
      missing.push("until");
    }
    return missing;
  }
  get incomplete(): boolean {
    return this.unfinished.length > 0;
  }

  /** Creates the hours and the network of its own, unless the core has them
   *  already. */
  async prepare(): Promise<void> {
    if (this.allow && this.network === OTHER_NETWORK) {
      const { name, prefixes } = this.typed;
      await rights.addNetwork({ name, prefixes });
      // Refused after that: it is there, and chosen.
      this.networks = await rights.networks();
      this.network = name;
    }
    if (!this.allow || this.onRequest || this.when !== "other") {
      return;
    }
    const wanted = windowOf(this.days, this.from, this.to);
    if (!this.schedules.some((s) => s.name === wanted.name)) {
      await rights.addSchedule({
        name: wanted.name,
        time_zone: Intl.DateTimeFormat().resolvedOptions().timeZone,
        target_zone: false,
        slots: [wanted.slot],
      });
      this.schedules = await rights.schedules();
    }
  }

  /** What to ask of the core, for a destination that answers `offered`. */
  toRight(offered: readonly Protocol[]): Omit<NewRight, "user" | "user_group" | "account" | "account_group"> {
    const protocols = this.protocolsOf(offered);
    const end = this.end();
    const schedule = this.when === "other" ? windowOf(this.days, this.from, this.to).name : this.when;
    const network = this.network === OTHER_NETWORK ? this.typed.name : this.network;
    return {
      protocols,
      effect: this.allow ? "allow" : "deny",
      ...(end === undefined ? {} : { valid_until: end }),
      ...(this.allow
        ? {
            functions: meaningful(this.functions, protocols),
            max_session_secs: this.longest,
            ...(network === "" ? {} : { network }),
            ...(this.onRequest ? { on_request: true } : schedule === "" ? {} : { schedule }),
          }
        : {}),
    };
  }
}
