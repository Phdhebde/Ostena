// A QR code (ISO/IEC 18004) of a short text, for the application of the
// second factor (ADR-0052): bytes, error correction M, versions 1 to 20.
// Written here rather than taken from a package: it is small, it holds a
// secret, and it never leaves the page.

/** Error correction M, by version: codewords of correction per block, and
 *  blocks. */
const EC_PER_BLOCK = [10, 16, 26, 18, 24, 16, 18, 22, 22, 26, 30, 22, 22, 24, 24, 28, 28, 26, 26, 26];
const BLOCKS = [1, 1, 1, 2, 2, 4, 4, 4, 5, 5, 5, 8, 9, 9, 10, 10, 11, 13, 14, 16];

/** Modules of `version` left to the codewords. */
function rawModules(version: number): number {
  let modules = (16 * version + 128) * version + 64;
  if (version >= 2) {
    const alignments = Math.floor(version / 7) + 2;
    modules -= (25 * alignments - 10) * alignments - 55;
    if (version >= 7) {
      modules -= 36;
    }
  }
  return modules;
}

const at = (list: ArrayLike<number>, i: number): number => list[i] ?? 0;

/** Codewords of data of `version`. */
function dataCodewords(version: number): number {
  return (rawModules(version) >> 3) - at(EC_PER_BLOCK, version - 1) * at(BLOCKS, version - 1);
}

/** The product in GF(256), modulo x^8 + x^4 + x^3 + x^2 + 1. */
function times(a: number, b: number): number {
  let product = 0;
  for (let bit = 7; bit >= 0; bit -= 1) {
    product = (product << 1) ^ ((product >> 7) * 0x11d);
    product ^= ((b >> bit) & 1) * a;
  }
  return product & 0xff;
}

/** The generator of Reed-Solomon of `degree`, without its leading 1. */
function generator(degree: number): number[] {
  const out = new Array<number>(degree).fill(0);
  out[degree - 1] = 1;
  let root = 1;
  for (let i = 0; i < degree; i += 1) {
    for (let j = 0; j < degree; j += 1) {
      out[j] = times(at(out, j), root) ^ at(out, j + 1);
    }
    root = times(root, 2);
  }
  return out;
}

function correction(data: readonly number[], divisor: readonly number[]): number[] {
  const rest = divisor.map(() => 0);
  for (const byte of data) {
    const factor = byte ^ (rest.shift() ?? 0);
    rest.push(0);
    divisor.forEach((d, i) => {
      rest[i] = at(rest, i) ^ times(d, factor);
    });
  }
  return rest;
}

/** The codewords of `bytes`, their correction interleaved. */
function codewords(bytes: Uint8Array, version: number): number[] {
  const bits: number[] = [];
  const push = (value: number, length: number) => {
    for (let i = length - 1; i >= 0; i -= 1) {
      bits.push((value >> i) & 1);
    }
  };
  const capacity = dataCodewords(version) * 8;
  push(0b0100, 4);
  push(bytes.length, version < 10 ? 8 : 16);
  bytes.forEach((b) => push(b, 8));
  push(0, Math.min(4, capacity - bits.length));
  push(0, (8 - (bits.length % 8)) % 8);
  for (let pad = 0xec; bits.length < capacity; pad ^= 0xec ^ 0x11) {
    push(pad, 8);
  }
  const data: number[] = [];
  for (let i = 0; i < bits.length; i += 8) {
    data.push(bits.slice(i, i + 8).reduce((byte, bit) => (byte << 1) | bit, 0));
  }

  // The first blocks are one codeword shorter than the last ones.
  const count = at(BLOCKS, version - 1);
  const ec = at(EC_PER_BLOCK, version - 1);
  const total = rawModules(version) >> 3;
  const short = count - (total % count);
  const size = Math.floor(total / count) - ec;
  const divisor = generator(ec);
  const blocks: number[][] = [];
  const corrections: number[][] = [];
  let from = 0;
  for (let i = 0; i < count; i += 1) {
    const block = data.slice(from, from + size + (i < short ? 0 : 1));
    from += block.length;
    blocks.push(block);
    corrections.push(correction(block, divisor));
  }
  const out: number[] = [];
  for (const [list, length] of [
    [blocks, size + 1],
    [corrections, ec],
  ] as const) {
    for (let i = 0; i < length; i += 1) {
      for (const block of list) {
        const word = block[i];
        if (word !== undefined) {
          out.push(word);
        }
      }
    }
  }
  return out;
}

const MASKS: readonly ((x: number, y: number) => boolean)[] = [
  (x, y) => (x + y) % 2 === 0,
  (_, y) => y % 2 === 0,
  (x) => x % 3 === 0,
  (x, y) => (x + y) % 3 === 0,
  (x, y) => (Math.floor(x / 3) + Math.floor(y / 2)) % 2 === 0,
  (x, y) => ((x * y) % 2) + ((x * y) % 3) === 0,
  (x, y) => (((x * y) % 2) + ((x * y) % 3)) % 2 === 0,
  (x, y) => (((x + y) % 2) + ((x * y) % 3)) % 2 === 0,
];

/** `value` followed by its BCH remainder of `length` bits. */
function bch(value: number, polynomial: number, length: number): number {
  let rest = value;
  for (let i = 0; i < length; i += 1) {
    rest = (rest << 1) ^ ((rest >> (length - 1)) * polynomial);
  }
  return (value << length) | rest;
}

/** The centres of the alignment patterns. */
function alignments(version: number): number[] {
  if (version === 1) {
    return [];
  }
  const count = Math.floor(version / 7) + 2;
  const step = Math.floor((version * 8 + count * 3 + 5) / (count * 4 - 4)) * 2;
  const out = [6];
  for (let i = count - 2; i >= 0; i -= 1) {
    out.push(version * 4 + 10 - i * step);
  }
  return out;
}

/** The penalty of the standard: the lower, the easier to read. */
function penalty(dark: readonly boolean[][]): number {
  const size = dark.length;
  const cell = (x: number, y: number) => dark[y]?.[x] === true;
  let score = 0;
  let total = 0;
  for (const across of [true, false]) {
    for (let a = 0; a < size; a += 1) {
      let line = "";
      for (let b = 0; b < size; b += 1) {
        line += (across ? cell(b, a) : cell(a, b)) ? "1" : "0";
      }
      for (const run of line.match(/0{5,}|1{5,}/g) ?? []) {
        score += run.length - 2;
      }
      // What looks like a corner, with its light side.
      score += 40 * (line.match(/(?=00001011101|10111010000)/g) ?? []).length;
    }
  }
  for (let y = 0; y < size; y += 1) {
    for (let x = 0; x < size; x += 1) {
      const here = cell(x, y);
      total += here ? 1 : 0;
      if (x + 1 < size && y + 1 < size && here === cell(x + 1, y) && here === cell(x, y + 1) && here === cell(x + 1, y + 1)) {
        score += 3;
      }
    }
  }
  return score + Math.floor(Math.abs((total * 100) / (size * size) - 50) / 5) * 10;
}

/** The modules of the QR code of `text`, dark ones true, row by row; null
 *  if it is too long. */
export function qr(text: string): boolean[][] | null {
  const bytes = new TextEncoder().encode(text);
  let version = 1;
  while (version <= BLOCKS.length && dataCodewords(version) * 8 < 4 + (version < 10 ? 8 : 16) + bytes.length * 8) {
    version += 1;
  }
  if (version > BLOCKS.length) {
    return null;
  }
  const size = version * 4 + 17;
  const dark = Array.from({ length: size }, () => new Array<boolean>(size).fill(false));
  const fixed = Array.from({ length: size }, () => new Array<boolean>(size).fill(false));
  const set = (x: number, y: number, on: boolean) => {
    const row = dark[y];
    const kept = fixed[y];
    if (row !== undefined && kept !== undefined && x >= 0 && x < size) {
      row[x] = on;
      kept[x] = true;
    }
  };

  for (let i = 0; i < size; i += 1) {
    set(6, i, i % 2 === 0);
    set(i, 6, i % 2 === 0);
  }
  const square = (cx: number, cy: number, radius: number, light: readonly number[]) => {
    for (let dy = -radius; dy <= radius; dy += 1) {
      for (let dx = -radius; dx <= radius; dx += 1) {
        set(cx + dx, cy + dy, !light.includes(Math.max(Math.abs(dx), Math.abs(dy))));
      }
    }
  };
  const centres = alignments(version);
  const last = centres.length - 1;
  centres.forEach((y, j) =>
    centres.forEach((x, i) => {
      const corner = (i === 0 && j === 0) || (i === 0 && j === last) || (i === last && j === 0);
      if (!corner) {
        square(x, y, 2, [1]);
      }
    }),
  );
  square(3, 3, 4, [2, 4]);
  square(size - 4, 3, 4, [2, 4]);
  square(3, size - 4, 4, [2, 4]);
  if (version >= 7) {
    const bits = bch(version, 0x1f25, 12);
    for (let i = 0; i < 18; i += 1) {
      const on = ((bits >> i) & 1) === 1;
      const a = size - 11 + (i % 3);
      const b = Math.floor(i / 3);
      set(a, b, on);
      set(b, a, on);
    }
  }
  const format = (mask: number) => {
    // Correction M is 00.
    const bits = bch(mask, 0x537, 10) ^ 0x5412;
    const bit = (i: number) => ((bits >> i) & 1) === 1;
    for (let i = 0; i < 15; i += 1) {
      const near = i < 6 ? i : i < 8 ? i + 1 : 14 - i;
      if (i < 8) {
        set(8, near, bit(i));
        set(size - 1 - i, 8, bit(i));
      } else {
        set(i === 8 ? 7 : near, 8, bit(i));
        set(8, size - 15 + i, bit(i));
      }
    }
    set(8, size - 8, true);
  };
  format(0);

  // Two columns at a time from the right, up then down.
  const words = codewords(bytes, version);
  let i = 0;
  let up = true;
  for (let right = size - 1; right > 0; right -= 2) {
    if (right === 6) {
      right = 5;
    }
    for (let step = 0; step < size; step += 1) {
      const y = up ? size - 1 - step : step;
      for (const x of [right, right - 1]) {
        const row = dark[y];
        if (row !== undefined && fixed[y]?.[x] === false) {
          row[x] = ((at(words, i >> 3) >> (7 - (i & 7))) & 1) === 1;
          i += 1;
        }
      }
    }
    up = !up;
  }

  const apply = (mask: number) => {
    const flips = MASKS[mask];
    dark.forEach((row, y) =>
      row.forEach((on, x) => {
        if (fixed[y]?.[x] === false && flips?.(x, y) === true) {
          row[x] = !on;
        }
      }),
    );
  };
  let best = 0;
  let lowest = Infinity;
  for (let mask = 0; mask < MASKS.length; mask += 1) {
    apply(mask);
    format(mask);
    const score = penalty(dark);
    if (score < lowest) {
      best = mask;
      lowest = score;
    }
    apply(mask);
  }
  apply(best);
  format(best);
  return dark;
}

/** The dark modules as one SVG path, a module being one unit. */
export function pathOf(modules: readonly (readonly boolean[])[]): string {
  let path = "";
  modules.forEach((row, y) => {
    for (let x = 0; x < row.length; x += 1) {
      const from = x;
      while (row[x] === true) {
        x += 1;
      }
      if (x > from) {
        path += `M${from} ${y}h${x - from}v1h${from - x}z`;
      }
    }
  });
  return path;
}
