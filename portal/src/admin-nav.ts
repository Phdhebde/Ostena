// The menu of the administration: what each entry is for, in the order one
// meets it (who, which access, which machine, what happened). An entry is
// shown to the people who may open it, or who may give themselves the right to
// (ADR-0057); the core decides anyway.
import type { IconName } from "./Icon.svelte";
import type { Permission, SessionInfo } from "./api";

/** Every page of the administration, with the entry it belongs to. */
const HOME_OF = {
  overview: "overview",
  people: "people",
  teams: "teams",
  administrators: "administrators",
  rights: "rights",
  suspended: "rights",
  approvals: "approvals",
  requirements: "requirements",
  reviews: "reviews",
  campaigns: "reviews",
  admin: "admin",
  groups: "admin",
  gateways: "gateways",
  vault: "vault",
  security: "security",
  alerts: "alerts",
  live: "live",
  emergencies: "emergencies",
  audit: "audit",
  journal: "journal",
} as const;
export type AdminView = keyof typeof HOME_OF;

export const ADMIN_VIEWS: ReadonlySet<string> = new Set(Object.keys(HOME_OF));

/** The entry of the menu a page belongs to, among `entries`. */
export function entryOf(view: string, entries: readonly { view: string }[]): string {
  const home = HOME_OF[view as AdminView] ?? view;
  return entries.some((e) => e.view === home) ? home : view;
}

/** What opens each page: one of these permissions. */
const OPENS: Readonly<Record<AdminView, readonly [Permission, ...Permission[]]>> = {
  overview: ["people.view", "machines.view"],
  people: ["people.view"],
  teams: ["people.view"],
  administrators: ["roles.give"],
  rights: ["accesses.view"],
  suspended: ["reviews.launch"],
  approvals: ["requests.answer"],
  requirements: ["requirements.manage"],
  reviews: ["reviews.answer"],
  campaigns: ["reviews.launch"],
  admin: ["machines.view"],
  groups: ["machines.view"],
  gateways: ["gateways.manage"],
  vault: ["vault.view"],
  security: ["journal.read"],
  alerts: ["alerts.manage"],
  live: ["sessions.view"],
  emergencies: ["emergency.review"],
  audit: ["sessions.replay"],
  journal: ["journal.read"],
};
/** The permission that opens a page, first of all. */
export const keyOf = (view: AdminView): Permission => OPENS[view][0];

type Holder = Pick<SessionInfo, "permissions" | "limited">;
/** Whether the session holds `permission`, on something at least. */
export const may = (session: Holder | null, permission: Permission): boolean => session?.permissions.includes(permission) ?? false;
/** Whether it holds it on everything. */
export const mayAll = (session: Holder | null, permission: Permission): boolean =>
  may(session, permission) && !(session?.limited?.includes(permission) ?? false);

/** Whether the page opens; the groups are not limited to a group. */
export const opens = (session: Holder | null, view: AdminView): boolean =>
  view === "teams" ? mayAll(session, "people.view") : OPENS[view].some((p) => may(session, p));

export type Part = "people" | "access" | "machines" | "follow" | "settings";
export const PARTS: readonly Part[] = ["people", "access", "machines", "follow", "settings"];
export interface Entry {
  view: AdminView;
  icon: IconName;
  /** The part of the menu it is in; the first entry stands alone. */
  part: Part | null;
}

const ENTRIES: readonly Entry[] = [
  { view: "overview", icon: "chart", part: null },
  { view: "people", icon: "user", part: "people" },
  { view: "teams", icon: "users", part: "people" },
  { view: "administrators", icon: "key", part: "people" },
  { view: "rights", icon: "path", part: "access" },
  { view: "approvals", icon: "inbox", part: "access" },
  { view: "reviews", icon: "check", part: "access" },
  { view: "admin", icon: "server", part: "machines" },
  { view: "gateways", icon: "gate", part: "machines" },
  { view: "vault", icon: "lock", part: "machines" },
  { view: "security", icon: "shield", part: "follow" },
  { view: "live", icon: "eye", part: "follow" },
  { view: "emergencies", icon: "alert", part: "follow" },
  { view: "audit", icon: "play", part: "follow" },
  { view: "journal", icon: "list", part: "follow" },
  { view: "requirements", icon: "shield", part: "settings" },
  { view: "alerts", icon: "mail", part: "settings" },
];

/** The entries of this person: those that open, and all of them for who may
 *  give themselves what is missing. Who starts the reviews without answering
 *  them goes straight to where they are started. */
export const entriesOf = (session: Holder | null): Entry[] =>
  ENTRIES.map((e) => (e.view === "reviews" && !opens(session, "reviews") && opens(session, "campaigns") ? { ...e, view: "campaigns" as const } : e)).filter(
    (e) => opens(session, e.view) || may(session, "roles.give"),
  );

/** The part of the menu a page belongs to; none for the dashboard. */
export const partOf = (view: AdminView): Part | null => ENTRIES.find((e) => e.view === HOME_OF[view])?.part ?? null;

/** From this many entries, the menu shows one part at a time. */
const LONG = 8;
export const folds = (entries: readonly Entry[]): boolean => entries.length >= LONG;

/** The pages above `view`, from the top, itself last: an entry of the menu,
 *  then what opens from it. */
export function pathOf(view: AdminView, entries: readonly Entry[]): AdminView[] {
  const home = HOME_OF[view];
  return home !== view && entries.some((e) => e.view === home) ? [home, view] : [view];
}

/** The words that name a page, in the menu and in the breadcrumb. */
export const nameKey = (view: string): string => (view === "admin" ? "admin.resources" : `title.${view}`);
