// The pages of a long list: which one, and the numbers to show.

/** Lengths of a page to choose from. */
export const SIZES: readonly number[] = [25, 50, 100];

/** How many pages `total` things take; at least one. */
export const pagesIn = (total: number, size: number): number => Math.max(1, Math.ceil(total / size));

/** The numbers around the page `at` (from 1), with the first and the last;
 *  `null` where some are left out. */
export function numbersAround(at: number, pages: number): (number | null)[] {
  const shown = [1, at - 1, at, at + 1, pages].filter((n, i, all) => n >= 1 && n <= pages && all.indexOf(n) === i);
  shown.sort((a, b) => a - b);
  const numbers: (number | null)[] = [];
  let before = 0;
  for (const n of shown) {
    // One left out takes the room of its own number.
    if (n - before === 2) {
      numbers.push(n - 1);
    } else if (n - before > 2) {
      numbers.push(null);
    }
    numbers.push(n);
    before = n;
  }
  return numbers;
}

/** The part of a list that is all here. */
export const pageOf = <T>(list: readonly T[], at: number, size: number): T[] => list.slice((at - 1) * size, at * size);
