// What someone may administer (ADR-0057), as the pages show it: ready-made
// roles, then action by action, limited to a group, until a day. Apart from
// the pages, so that it is tested without a browser. The core decides.
import type { AdminGrant, AdminRole, Permission } from "./api";

export type Area = "accesses" | "people" | "machines" | "sessions" | "journal" | "rights";

/** Every permission, by what it is about, in the order of the page. */
export const AREAS: readonly { area: Area; permissions: readonly Permission[] }[] = [
  {
    area: "accesses",
    permissions: ["accesses.view", "accesses.give", "accesses.withdraw", "requests.answer", "reviews.answer", "reviews.launch", "emergency.review", "requirements.manage"],
  },
  { area: "people", permissions: ["people.view", "people.invite", "people.unlock", "people.disable", "groups.change"] },
  {
    area: "machines",
    permissions: ["machines.view", "machines.change", "machines.accounts", "gateways.manage", "vault.view", "passwords.approve"],
  },
  { area: "sessions", permissions: ["sessions.view", "sessions.observe", "sessions.message", "sessions.cut", "sessions.replay"] },
  { area: "journal", permissions: ["journal.read", "alerts.manage"] },
  { area: "rights", permissions: ["roles.give"] },
];
const ALL = AREAS.flatMap((a) => a.permissions);

/** The role each permission is a part of. */
const ROLE_OF: Readonly<Record<Permission, AdminRole>> = {
  "people.view": "admin",
  "people.invite": "admin",
  "people.unlock": "admin",
  "people.disable": "admin",
  "groups.change": "admin",
  "roles.give": "admin",
  "machines.view": "admin",
  "machines.change": "admin",
  "machines.accounts": "admin",
  "gateways.manage": "admin",
  "requirements.manage": "admin",
  "alerts.manage": "admin",
  "vault.view": "admin",
  "reviews.launch": "admin",
  "accesses.view": "policy",
  "accesses.give": "policy",
  "accesses.withdraw": "policy",
  "requests.answer": "policy",
  "passwords.approve": "policy",
  "emergency.review": "policy",
  "reviews.answer": "policy",
  "journal.read": "audit",
  "sessions.replay": "audit",
  "sessions.view": "supervisor",
  "sessions.observe": "supervisor",
  "sessions.message": "supervisor",
  "sessions.cut": "supervisor",
};
const ROLES: readonly AdminRole[] = ["admin", "policy", "audit", "supervisor"];
const ofRole = (role: AdminRole): Permission[] => ALL.filter((p) => ROLE_OF[p] === role);

/** The permission to read that goes with one. */
const READ: Partial<Record<Permission, Permission>> = {
  "people.invite": "people.view",
  "people.unlock": "people.view",
  "people.disable": "people.view",
  "groups.change": "people.view",
  "roles.give": "people.view",
  "machines.change": "machines.view",
  "machines.accounts": "machines.view",
  "requirements.manage": "machines.view",
  "accesses.give": "accesses.view",
  "accesses.withdraw": "accesses.view",
  "sessions.observe": "sessions.view",
  "sessions.message": "sessions.view",
  "sessions.cut": "sessions.view",
};

export type ScopeKind = "people" | "machines";
/** What a group may limit; the others always bear on everything. */
const LIMITED: Readonly<Record<ScopeKind, readonly Permission[]>> = {
  people: ["people.view", "people.invite", "people.unlock", "people.disable"],
  machines: [
    "accesses.view",
    "accesses.give",
    "accesses.withdraw",
    "requests.answer",
    "sessions.view",
    "sessions.observe",
    "sessions.message",
    "sessions.cut",
  ],
};
const LIMITS: Readonly<Record<ScopeKind, readonly AdminRole[]>> = { people: ["admin"], machines: ["policy", "supervisor"] };

export type Preset = "full" | "admin" | "accesses" | "machines" | "support" | "auditor" | "supervisor";
/** The ready-made roles: a start, that one then changes; and `admin`, the
 *  role of before, named but not offered. */
export const PRESETS: Readonly<Record<Preset, readonly Permission[]>> = {
  full: [...ofRole("admin"), ...ofRole("policy")],
  admin: ofRole("admin"),
  accesses: ofRole("policy"),
  machines: ["machines.view", "machines.change", "machines.accounts", "gateways.manage", "vault.view"],
  support: ["people.view", "people.invite", "people.unlock"],
  auditor: ofRole("audit"),
  supervisor: ofRole("supervisor"),
};
export type Offered = Exclude<Preset, "admin">;
export const PRESET_NAMES: readonly Offered[] = ["full", "accesses", "machines", "support", "auditor", "supervisor"];
export const isPreset = (name: string): name is Offered => PRESET_NAMES.some((p) => p === name);

export type Held = ReadonlySet<Permission>;

/** The role whose name the pages give to `permission`. */
export const presetWith = (permission: Permission): Preset =>
  (["accesses", "auditor", "supervisor"] as const).find((p) => PRESETS[p].includes(permission)) ?? "admin";

/** Whether all of a ready-made role is held. */
export const whole = (held: Held, preset: Preset): boolean => PRESETS[preset].every((p) => held.has(p));

/** The ready-made roles held in full; none that another one contains. */
export function presetsOf(held: Held): Preset[] {
  const found = (Object.keys(PRESETS) as Preset[]).filter((p) => whole(held, p));
  const inside = (p: Preset, q: Preset) => p !== q && PRESETS[p].every((x) => PRESETS[q].includes(x));
  return found.filter((p) => !found.some((q) => inside(p, q)));
}

/** What is held beyond the ready-made roles; what is only read goes without
 *  saying when something may be done with it. */
export function besides(held: Held): Permission[] {
  const said = new Set(presetsOf(held).flatMap((p) => PRESETS[p]));
  return spoken(held).filter((p) => !said.has(p));
}

/** What is held, less what goes with something else held. */
export function spoken(held: Held): Permission[] {
  const implied = new Set([...held].map((p) => READ[p]));
  return ALL.filter((p) => held.has(p) && !implied.has(p));
}

/** `some` given or taken: reading goes with acting, both ways. */
export function changed(held: Held, some: readonly Permission[], on: boolean): Set<Permission> {
  const next = new Set(held);
  for (const p of some) {
    if (on) {
      next.add(p);
      const read = READ[p];
      if (read !== undefined) {
        next.add(read);
      }
    } else {
      next.delete(p);
    }
  }
  for (const p of on ? [] : [...next]) {
    const read = READ[p];
    if (read !== undefined && !next.has(read)) {
      next.delete(p);
    }
  }
  return next;
}

/** A ready-made role ticked, or not: what another one ticked holds stays. */
export function withPreset(held: Held, preset: Preset, on: boolean): Set<Permission> {
  const next = changed(held, PRESETS[preset], on);
  const kept = on || preset === "full" ? [] : presetsOf(held).filter((p) => p !== preset && p !== "admin" && p !== "full");
  return changed(next, kept.flatMap((p) => PRESETS[p]), true);
}

/** What of `held` cannot be limited to a group of `kind`. */
export const boundless = (held: Held, kind: ScopeKind): Permission[] =>
  ALL.filter((p) => held.has(p) && LIMITS[kind].includes(ROLE_OF[p]) && !LIMITED[kind].includes(p));
/** Whether a group of `kind` may limit something of `held`. */
export const limitable = (held: Held, kind: ScopeKind): boolean => LIMITED[kind].some((p) => held.has(p));

/** What the page holds: everything someone may administer. */
export interface Choice {
  held: Set<Permission>;
  /** The group that limits each role, "" for none. */
  scopes: Record<AdminRole, string>;
  /** The end of each role, absent for none. */
  until: Partial<Record<AdminRole, number>>;
}

export function choiceOf(grants: readonly AdminGrant[]): Choice {
  const choice: Choice = { held: new Set(), scopes: { admin: "", policy: "", audit: "", supervisor: "" }, until: {} };
  for (const g of grants) {
    for (const p of g.permissions ?? ofRole(g.role)) {
      choice.held.add(p);
    }
    choice.scopes[g.role] = g.scope ?? "";
    if (g.valid_until !== undefined) {
      choice.until[g.role] = g.valid_until;
    }
  }
  return choice;
}

/** What the core takes: a role with all its permissions is a whole role,
 *  what it will hold later included. */
export function grantsOf({ held, scopes, until }: Choice): AdminGrant[] {
  return ROLES.flatMap((role) => {
    const permissions = ofRole(role).filter((p) => held.has(p));
    if (permissions.length === 0) {
      return [];
    }
    const grant: AdminGrant = { role };
    if (scopes[role] !== "") {
      grant.scope = scopes[role];
    }
    if (grant.scope !== undefined || permissions.length < ofRole(role).length) {
      grant.permissions = permissions;
    }
    const end = until[role];
    if (end !== undefined) {
      grant.valid_until = end;
    }
    return [grant];
  });
}

/** `choice` limited to `group` ("" for everything), and what had to go:
 *  a role is limited as a whole. */
export function limited(choice: Choice, kind: ScopeKind, group: string): { choice: Choice; gone: Permission[] } {
  const gone = group === "" ? [] : boundless(choice.held, kind);
  const scopes = { ...choice.scopes };
  for (const role of LIMITS[kind]) {
    scopes[role] = group;
  }
  return { choice: { ...choice, held: changed(choice.held, gone, false), scopes }, gone };
}

/** Something ticked that no group limits: its role holds everywhere again.
 *  Returns the kinds that changed. */
export function freed(choice: Choice): { choice: Choice; kinds: ScopeKind[] } {
  const kinds = (["people", "machines"] as const).filter(
    (kind) => LIMITS[kind].some((r) => choice.scopes[r] !== "") && boundless(choice.held, kind).length > 0,
  );
  const next = kinds.reduce((c, kind) => limited(c, kind, "").choice, choice);
  return { choice: next, kinds };
}

/** The group that limits `kind`: "" for none, `null` when its roles differ. */
export function scopeOf({ held, scopes }: Choice, kind: ScopeKind): string | null {
  const used = new Set(LIMITS[kind].filter((r) => ofRole(r).some((p) => held.has(p))).map((r) => scopes[r]));
  return used.size > 1 ? null : ([...used][0] ?? "");
}

/** `grants` with the whole role of `permission` until `end`; a role held in
 *  part keeps its own end. */
export function completed(grants: readonly AdminGrant[], permission: Permission, end: number | undefined): AdminGrant[] {
  const role = ROLE_OF[permission];
  const own = grants.find((g) => g.role === role);
  const last = own === undefined ? end : own.valid_until;
  const grant: AdminGrant = last === undefined ? { role } : { role, valid_until: last };
  return [...grants.filter((g) => g.role !== role).map(sent), grant];
}
export const holdsPart = (grants: readonly AdminGrant[], permission: Permission): boolean =>
  grants.some((g) => g.role === ROLE_OF[permission]);

/** A grant read, as it is sent: without the name of its group. */
export function sent({ scope_name: _name, ...grant }: AdminGrant): AdminGrant {
  return grant;
}

/** A ready-made role that another one, held too, contains. */
export const contained = (held: Held, preset: Preset): boolean =>
  preset !== "full" && whole(held, "full") && PRESETS[preset].every((p) => PRESETS.full.includes(p));
