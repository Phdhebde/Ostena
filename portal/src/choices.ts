// What a field finds among many, asked to the core (ADR-0058).
import { admin, destinations, people, rights } from "./api";
import type { AccountChoice, NamedChoice, Protocol, RightChoices, UserGroupItem } from "./api";
import type { IconName } from "./Icon.svelte";
import { t } from "./i18n.svelte";
import { wayOf } from "./rights-words";

/** One thing to choose. */
export interface Choice {
  id: string;
  name: string;
  hint: string;
  /** Drawn before it: an icon, or the initials of a person. */
  icon: IconName | null;
}
export interface Found<T extends Choice = Choice> {
  choices: T[];
  /** More than what is given answer to the search. */
  more: boolean;
}
export type Find<T extends Choice = Choice> = (search: string) => Promise<Found<T>>;

/** More would not be read: the search is made longer. */
const MOST = 40;
const ICONS: Readonly<Record<Protocol, IconName>> = { ssh: "terminal", rdp: "screen", vnc: "screen", web: "globe" };

export const personChoice = (p: NamedChoice): Choice => ({ id: p.id, name: p.display_name, hint: p.name, icon: null });
export const teamChoice = (g: Pick<UserGroupItem, "id" | "display_name">): Choice => ({
  id: g.id,
  name: g.display_name,
  hint: t("give.group"),
  icon: "users",
});

/** Active people. */
export const findPeople: Find = async (search) => {
  const found = await rights.choices("who", { search, limit: MOST });
  return { choices: found.people.map(personChoice), more: found.people.length === MOST };
};
/** The destinations in service, each once. */
export const findPlaces: Find = async (search) => {
  const found = await rights.choices("where", { search, limit: MOST });
  return { choices: placesOf(found.accounts), more: found.accounts.length === MOST };
};
export const placesOf = (accounts: readonly AccountChoice[]): Choice[] => [
  ...new Map(
    accounts.map((a) => [
      a.resource,
      { id: a.resource, name: a.display_name ?? a.resource, hint: a.resource, icon: ICONS[a.protocols[0] ?? "ssh"] },
    ]),
  ).values(),
];

/** Every destination, by its identifier. */
export const findDestinations: Find = async (search) => {
  const found = await destinations.list({ search, limit: MOST });
  return {
    choices: found.destinations.map((d) => ({ id: d.id, name: d.settings.display_name ?? d.name, hint: d.name, icon: "server" as const })),
    more: found.total > MOST,
  };
};

/** The groups of people, their name as identifier for the reviews. */
export const findTeams =
  (local: boolean): Find<Choice & { login: string }> =>
  async (search) => {
    const { groups, total } = await people.groups({ search, limit: MOST }, local);
    return { choices: groups.map((g) => ({ ...teamChoice(g), login: g.name })), more: total > MOST };
  };
export const findAccountGroups: Find = async (search) => {
  const { groups, total } = await admin.accountGroups({ search, limit: MOST });
  return {
    choices: groups.map((g) => ({ id: g.id, name: g.name, hint: t("give.accountGroup"), icon: "server" as const })),
    more: total > MOST,
  };
};

/** Who may receive an access: what it is sent as goes with it. */
export interface Who extends Choice {
  part: { user: string } | { user_group: string };
}
/** Where an access may lead. */
export interface Where extends Choice {
  part: { account: string } | { account_group: string };
  protocols: readonly Protocol[] | null;
  /** What makes an approval advised: the account or the group. */
  privileged: string | null;
}
export const whoOf = (c: RightChoices): Who[] => [
  ...c.groups.map((g) => ({ ...teamChoice(g), part: { user_group: g.id } })),
  ...c.people.map((p) => ({ ...personChoice(p), part: { user: p.id } })),
];
export const whereOf = (c: RightChoices): Where[] => [
  ...c.account_groups.map((g) => ({
    id: g.id,
    name: g.name,
    hint: t("give.accountGroup"),
    icon: "server" as const,
    part: { account_group: g.id },
    protocols: null,
    privileged: g.privileged ? g.name : null,
  })),
  ...c.accounts.map((a) => ({
    id: a.id,
    name: a.display_name ?? a.resource,
    hint: t("give.account", { way: a.protocols.map(wayOf).join(", "), account: a.account }),
    icon: ICONS[a.protocols[0] ?? "ssh"],
    part: { account: a.id },
    protocols: a.protocols,
    privileged: a.privileged ? a.account : null,
  })),
];
const full = (...lists: readonly unknown[][]) => lists.some((l) => l.length === MOST);
export const findWho: Find<Who> = async (search) => {
  const c = await rights.choices("who", { search, limit: MOST });
  return { choices: whoOf(c), more: full(c.people, c.groups) };
};
export const findWhere: Find<Where> = async (search) => {
  const c = await rights.choices("where", { search, limit: MOST });
  return { choices: whereOf(c), more: full(c.accounts, c.account_groups) };
};
