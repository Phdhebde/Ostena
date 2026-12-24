// What the pages of the reviews compute (ADR-0040, section 10): apart from
// them, so that it is tested without a browser.
import type { ReviewItem, ReviewedRight, RightRef } from "./api";

/** The key of a right and its holder. */
export const keyOf = (r: RightRef): string => `${r.user_id}.${r.right}`;

/** What the core is told of a right: its two identifiers, nothing else. */
export const refOf = (r: RightRef): RightRef => ({ user_id: r.user_id, right: r.right });

/** A person and their rights to decide on. */
export interface Person {
  id: string;
  name: string;
  login: string;
  rights: ReviewedRight[];
}

/** The rights by person, in the order received; a person the pages cut in
 *  two is whole again, and a right received twice is shown once. */
export function byPerson(rights: readonly ReviewedRight[]): Person[] {
  const people = new Map<string, Person>();
  const seen = new Set<string>();
  for (const r of rights) {
    if (seen.has(keyOf(r))) {
      continue;
    }
    seen.add(keyOf(r));
    const person = people.get(r.user_id);
    if (person === undefined) {
      people.set(r.user_id, { id: r.user_id, name: r.display_name, login: r.user, rights: [r] });
    } else {
      person.rights.push(r);
    }
  }
  return [...people.values()];
}

/** `items` by groups of `size` at most: one decision of the core each. */
export function batches<T>(items: readonly T[], size: number): T[][] {
  const out: T[][] = [];
  for (let i = 0; i < items.length; i += size) {
    out.push(items.slice(i, i + size));
  }
  return out;
}

/** Whole days left before `deadline`, 0 on the last one or after. */
export function daysLeft(deadline: number, now: number): number {
  return Math.max(0, Math.floor((deadline - now) / 86_400));
}

/** How much of a campaign is decided, in percent; 100 only when all is. */
export function progress(r: Pick<ReviewItem, "rights" | "undecided">): number {
  if (r.rights === 0 || r.undecided === 0) {
    return 100;
  }
  return Math.min(99, Math.floor(((r.rights - r.undecided) / r.rights) * 100));
}

/** The rights still to decide on, over every campaign. */
export function remaining(reviews: readonly Pick<ReviewItem, "undecided">[]): number {
  return reviews.reduce((sum, r) => sum + r.undecided, 0);
}
