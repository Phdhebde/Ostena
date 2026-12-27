// The menu of the administration: what each entry is for, in the order one
// meets it (who, which access, which machine, what happened). An entry is
// shown to the people who may open it; the core decides anyway (ADR-0022).
import type { IconName } from "./Icon.svelte";

/** Every page of the administration, with the entry it belongs to. */
const HOME_OF = {
  overview: "overview",
  people: "people",
  teams: "teams",
  rights: "rights",
  suspended: "rights",
  approvals: "approvals",
  reviews: "reviews",
  campaigns: "reviews",
  admin: "admin",
  groups: "admin",
  gateways: "gateways",
  vault: "vault",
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

export type Part = "people" | "access" | "machines" | "follow";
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
  { view: "rights", icon: "path", part: "access" },
  { view: "approvals", icon: "inbox", part: "access" },
  { view: "reviews", icon: "check", part: "access" },
  { view: "admin", icon: "server", part: "machines" },
  { view: "gateways", icon: "gate", part: "machines" },
  { view: "vault", icon: "lock", part: "machines" },
  { view: "live", icon: "eye", part: "follow" },
  { view: "emergencies", icon: "alert", part: "follow" },
  { view: "audit", icon: "play", part: "follow" },
  { view: "journal", icon: "list", part: "follow" },
];

/** The entries this person may open. Who starts the reviews without
 *  answering them goes straight to where they are started. */
export const entriesOf = (allowed: (view: AdminView) => boolean): Entry[] =>
  ENTRIES.map((e) => (e.view === "reviews" && !allowed("reviews") ? { ...e, view: "campaigns" as const } : e)).filter((e) =>
    allowed(e.view),
  );
