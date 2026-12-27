// What the home page of the administration computes (ADR-0055): from the
// lists of the other pages, what asks for someone. Apart from the page, so
// that it is tested without a browser.
import { choiceOf } from "./administration.ts";
import type { Destination, GatewayGroup, PersonItem, ReviewItem, RightItem, SuspendedRights, VaultAccountList } from "./api";
import { toHandle } from "./checkouts.ts";

const DAY = 86_400;
/** A review that ends within this many days is announced. */
export const SOON_DAYS = 7;

/** Things that the core found: how many, and the first ones. */
export interface Found<T> {
  total: number;
  first: readonly T[];
}

/** What the pages know; `null` for what could not be read or is not for
 *  the roles of the person: nothing is said of it. */
export interface Known {
  gateways: { version: string; groups: GatewayGroup[] } | null;
  destinations: {
    total: number;
    /** In service, without an account to use. */
    bare: Found<Destination>;
    /** With an account whose password the vault keeps. */
    vault: Found<Destination>;
  } | null;
  people: {
    total: number;
    /** Invited too long ago. */
    expired: Found<PersonItem>;
    /** Those who administer something. */
    roles: readonly PersonItem[];
  } | null;
  /** The person who reads may give what is missing (`roles.give`). */
  gives: boolean;
  rights: { total: number; soon: Found<RightItem> } | null;
  vault: VaultAccountList | null;
  reviews: ReviewItem[] | null;
  suspended: SuspendedRights | null;
}

/** `bad`: something does not work; `wait`: something is to be done. */
export type Tone = "bad" | "wait";
export interface Task {
  /** Its texts: `overview.<kind>`. */
  kind: string;
  tone: Tone;
  count: number;
  /** What it is about, by name; a few. */
  names: string[];
  href: string;
}

export type Step = "gateway" | "destination" | "person" | "right";

/** The first steps still to take, in order; empty once each was taken. */
export function stepsOf(k: Known): { step: Step; done: boolean }[] {
  const steps: { step: Step; done: boolean }[] = [];
  const add = (step: Step, count: number | undefined, least = 1) => {
    if (count !== undefined) {
      steps.push({ step, done: count >= least });
    }
  };
  // A gateway with a machine: a group alone reaches nothing.
  add("gateway", k.gateways?.groups.filter((g) => g.machines.length > 0).length);
  add("destination", k.destinations?.total);
  // The one who installs is the first.
  add("person", k.people?.total, 2);
  add("right", k.rights?.total);
  return steps.every((s) => s.done) ? [] : steps;
}

const SHOWN = 3;

/** What asks for someone, what does not work first. */
export function tasksOf(k: Known, now: number): Task[] {
  const tasks: Task[] = [];
  /** One thing: its own page; several: the page that lists them. */
  function some<T>(kind: string, tone: Tone, found: Found<T>, name: (one: T) => string, list: string, page?: (one: T) => string) {
    const [first] = found.first;
    if (first !== undefined) {
      const href = found.total === 1 && page !== undefined ? page(first) : list;
      tasks.push({ kind, tone, count: found.total, names: found.first.slice(0, SHOWN).map(name), href });
    }
  }
  const add = <T>(kind: string, tone: Tone, found: readonly T[], name: (one: T) => string, list: string, page?: (one: T) => string) =>
    some(kind, tone, { total: found.length, first: found }, name, list, page);
  const none = { total: 0, first: [] };

  const groups = k.gateways?.groups ?? [];
  const version = k.gateways?.version;
  const nameOfGroup = (g: GatewayGroup) => g.name;
  const pageOfGroup = (g: GatewayGroup) => `#gateways/${g.id}`;
  const down = groups.filter((g) => g.machines.length > 0 && g.machines.every((m) => m.link === undefined));
  add("gatewayDown", "bad", down, nameOfGroup, "#gateways", pageOfGroup);
  add(
    "gatewayPart",
    "wait",
    groups.filter((g) => !down.includes(g) && g.machines.some((m) => m.link === undefined)),
    nameOfGroup,
    "#gateways",
    pageOfGroup,
  );
  // Destinations wait behind it: the others are gateways being prepared.
  add("gatewayEmpty", "bad", groups.filter((g) => g.machines.length === 0 && g.destinations > 0), nameOfGroup, "#gateways", pageOfGroup);
  add(
    "gatewayOld",
    "wait",
    groups.filter((g) => g.machines.some((m) => m.version !== undefined && m.version !== version)),
    nameOfGroup,
    "#gateways",
    pageOfGroup,
  );

  const nameOfDestination = (d: Destination) => d.settings.display_name ?? d.name;
  const pageOfDestination = (d: Destination) => `#admin/${d.id}`;
  some("destinationNoAccount", "wait", k.destinations?.bare ?? none, nameOfDestination, "#admin/bare", pageOfDestination);

  if (k.vault !== null) {
    if (!k.vault.configured) {
      some("vaultMissing", "bad", k.destinations?.vault ?? none, nameOfDestination, "#admin/vault", pageOfDestination);
    } else if (k.vault.unavailable !== undefined) {
      tasks.push({ kind: "vaultDown", tone: "bad", count: 1, names: [], href: "#vault" });
    } else {
      const count = toHandle(k.vault.accounts);
      if (count > 0) {
        tasks.push({ kind: "vaultAccounts", tone: "bad", count, names: [], href: "#vault" });
      }
    }
  }

  const active = (k.people?.roles ?? []).filter((p) => p.state === "active");
  const nameOfPerson = (p: PersonItem) => p.display_name;
  const pageOfPerson = (p: PersonItem) => `#people/${p.id}`;
  some("invitationOver", "wait", k.people?.expired ?? none, nameOfPerson, "#people/expired", pageOfPerson);
  // Told to who can do something about it.
  if (k.people !== null && k.gives) {
    for (const [permission, kind, preset] of [
      ["accesses.give", "noPolicy", "accesses"],
      ["journal.read", "noAudit", "auditor"],
    ] as const) {
      if (!active.some((p) => choiceOf(p.administration ?? []).held.has(permission))) {
        tasks.push({ kind, tone: "wait", count: 1, names: [], href: `#administrators/new:${preset}` });
      }
    }
  }

  some("rightEnding", "wait", k.rights?.soon ?? none, (r) => r.subject.display_name, "#rights/soon");
  const open = (k.reviews ?? []).filter((r) => r.state === "open" || r.state === "expiring");
  add(
    "reviewEnding",
    "wait",
    open.filter((r) => r.undecided > 0 && r.deadline_at <= now + SOON_DAYS * DAY),
    (r) => r.account_group ?? r.user_group ?? "",
    "#campaigns",
  );
  if ((k.suspended?.suspended_total ?? 0) > 0) {
    tasks.push({ kind: "suspended", tone: "wait", count: k.suspended?.suspended_total ?? 0, names: [], href: "#suspended" });
  }
  return [...tasks.filter((x) => x.tone === "bad"), ...tasks.filter((x) => x.tone === "wait")].map((x) => ({
    ...x,
    names: x.names.filter((n) => n !== ""),
  }));
}
