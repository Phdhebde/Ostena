// What someone administers, in words: for the lists, the page of a person
// and the page that changes it.
import type { AdminGrant, Permission } from "./api";
import { besides, choiceOf, presetsOf, spoken } from "./administration";
import type { Held } from "./administration";
import { t } from "./i18n.svelte";
import type { Key } from "./i18n.svelte";
import { endOf } from "./rights-words";

export const permissionName = (p: Permission): string => t(`can.${p}` as Key);

const lower = (text: string): string => text.charAt(0).toLowerCase() + text.slice(1);

/** Several things in a sentence: a, b and c. */
export function listed(items: readonly string[]): string {
  const last = items.at(-1) ?? "";
  return items.length < 2 ? last : t("words.and", { some: items.slice(0, -1).join(", "), last });
}

/** The ready-made roles held, then what is held besides; at most `most`. */
export function namesOf(grants: readonly AdminGrant[], most = 3): string {
  const { held } = choiceOf(grants);
  const names = [...presetsOf(held).map((p) => t(`preset.${p}`)), ...besides(held).map(permissionName)];
  const shown = names.slice(0, most).map((n, i) => (i === 0 ? n : lower(n)));
  return names.length > most ? t("administer.more", { some: shown.join(", "), count: names.length - most }) : shown.join(", ");
}

/** Each thing held, for a sentence. */
export const actionsOf = (held: Held): string => listed(spoken(held).map((p) => lower(permissionName(p))));

/** The groups it is limited to, or everything. */
export function placesOf(grants: readonly AdminGrant[]): string {
  const names = grants.map((g) =>
    g.scope === undefined ? t("administer.everything") : t(g.role === "admin" ? "administer.onPeople" : "administer.onMachines", { group: g.scope_name ?? "" }),
  );
  return [...new Set(names)].join(", ");
}

/** Its end; the soonest, if they differ. */
export function untilOf(grants: readonly AdminGrant[]): string {
  const ends = grants.map((g) => g.valid_until).filter((e) => e !== undefined);
  return endOf(ends.length === 0 ? undefined : Math.min(...ends));
}
