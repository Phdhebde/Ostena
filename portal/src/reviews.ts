// What the pages of the reviews compute (ADR-0040, section 10): apart from
// them, so that it is tested without a browser.
import type { ReviewItem, ReviewedRight, RightRef } from "./api";

/** The key of a right and its holder. */
export const keyOf = (r: RightRef): string => `${r.user_id}.${r.right}`;

/** What the core is told of a right: its two identifiers, nothing else. */
export const refOf = (r: RightRef): RightRef => ({ user_id: r.user_id, right: r.right });

/** What a reviewer answers about an access. */
export type Answer = "keep" | "take";

const DAY = 86_400;
/** Used within this many days: still needed, most likely. */
export const RECENT_DAYS = 30;

export const usedLately = (r: ReviewedRight, now: number): boolean =>
  r.last_used_at !== null && r.last_used_at > now - RECENT_DAYS * DAY;

/** Those nobody uses first, then the least recently used: where the answer
 *  matters. A right received twice is shown once. */
export function inOrder(rights: readonly ReviewedRight[]): ReviewedRight[] {
  const once = [...new Map(rights.map((r) => [keyOf(r), r])).values()];
  return once.sort((a, b) => Number(b.dormant) - Number(a.dormant) || (a.last_used_at ?? 0) - (b.last_used_at ?? 0));
}

/** `items` by groups of `size` at most: one decision of the core each. */
export function batches<T>(items: readonly T[], size: number): T[][] {
  const out: T[][] = [];
  for (let i = 0; i < items.length; i += size) {
    out.push(items.slice(i, i + size));
  }
  return out;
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
