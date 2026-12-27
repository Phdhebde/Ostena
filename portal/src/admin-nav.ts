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
  campaigns: "campaigns",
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

/** The entry of the menu a page belongs to. */
export const entryOf = (view: string): string => HOME_OF[view as AdminView] ?? view;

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
  { view: "campaigns", icon: "clock", part: "access" },
  { view: "admin", icon: "server", part: "machines" },
  { view: "gateways", icon: "gate", part: "machines" },
  { view: "vault", icon: "lock", part: "machines" },
  { view: "live", icon: "eye", part: "follow" },
  { view: "emergencies", icon: "alert", part: "follow" },
  { view: "audit", icon: "play", part: "follow" },
  { view: "journal", icon: "list", part: "follow" },
];

/** The entries this person may open. */
export const entriesOf = (allowed: (view: AdminView) => boolean): Entry[] => ENTRIES.filter((e) => allowed(e.view));
