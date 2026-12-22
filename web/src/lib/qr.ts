// A small QR code encoder (ISO/IEC 18004): byte mode, error correction level M, versions 1 to 10. That is enough for
// an otpauth:// address, and the MFA secret never leaves the browser for it.

/** Per version: error correction codewords per block, then the data codewords of each block. */
const BLOCKS: readonly { ec: number; data: readonly number[] }[] = [
  { ec: 10, data: [16] },
  { ec: 16, data: [28] },
  { ec: 26, data: [44] },
  { ec: 18, data: [32, 32] },
  { ec: 24, data: [43, 43] },
  { ec: 16, data: [27, 27, 27, 27] },
  { ec: 18, data: [31, 31, 31, 31] },
  { ec: 22, data: [38, 38, 39, 39] },
  { ec: 22, data: [36, 36, 36, 37, 37] },
  { ec: 26, data: [43, 43, 43, 43, 44] },
];
const ALIGN: readonly (readonly number[])[] = [[], [6, 18], [6, 22], [6, 26], [6, 30], [6, 34], [6, 22, 38], [6, 24, 42], [6, 26, 46], [6, 28, 50]];

/** Multiplication in GF(2^8) modulo x^8+x^4+x^3+x^2+1. */
function mul(a: number, b: number): number {
  let r = 0;
  for (let i = 7; i >= 0; i--) {
    r = (r << 1) ^ ((r >>> 7) * 0x11d);
    r ^= ((b >>> i) & 1) * a;
  }
  return r;
}

/** Reed-Solomon error correction codewords of `data`. */
export function errorCorrection(data: readonly number[], count: number): number[] {
  const gen = new Array<number>(count).fill(0);
  gen[count - 1] = 1;
  let root = 1;
  for (let i = 0; i < count; i++) {
    for (let j = 0; j < count; j++) gen[j] = mul(gen[j]!, root) ^ (gen[j + 1] ?? 0);
    root = mul(root, 2);
  }
  const rem = new Array<number>(count).fill(0);
  for (const b of data) {
    const f = b ^ rem.shift()!;
    rem.push(0);
    gen.forEach((g, i) => (rem[i]! ^= mul(g, f)));
  }
  return rem;
}

/** The 15 format bits for level M and a mask. */
export function formatBits(mask: number): number {
  let rem = mask; // level M is 00
  for (let i = 0; i < 10; i++) rem = (rem << 1) ^ ((rem >>> 9) * 0x537);
  return ((mask << 10) | rem) ^ 0x5412;
}

/** The 18 version bits (drawn from version 7 on). */
export function versionBits(version: number): number {
  let rem = version;
  for (let i = 0; i < 12; i++) rem = (rem << 1) ^ ((rem >>> 11) * 0x1f25);
  return (version << 12) | rem;
}

export function maskAt(mask: number, x: number, y: number): boolean {
  switch (mask) {
    case 0: return (x + y) % 2 === 0;
    case 1: return y % 2 === 0;
    case 2: return x % 3 === 0;
    case 3: return (x + y) % 3 === 0;
    case 4: return (Math.floor(x / 3) + Math.floor(y / 2)) % 2 === 0;
    case 5: return ((x * y) % 2) + ((x * y) % 3) === 0;
    case 6: return (((x * y) % 2) + ((x * y) % 3)) % 2 === 0;
    default: return (((x + y) % 2) + ((x * y) % 3)) % 2 === 0;
  }
}

/** How hard a pattern is to read; the mask with the lowest value is used. */
function penalty(m: readonly (readonly boolean[])[]): number {
  const n = m.length;
  let p = 0;
  const line = (at: (i: number) => boolean) => {
    let run = 1;
    let bits = '';
    for (let i = 0; i < n; i++) {
      bits += at(i) ? '1' : '0';
      if (i > 0 && at(i) === at(i - 1)) {
        run++;
        if (run === 5) p += 3;
        else if (run > 5) p++;
      } else run = 1;
    }
    for (let i = 0; i + 11 <= n; i++) {
      const s = bits.slice(i, i + 11);
      if (s === '10111010000' || s === '00001011101') p += 40;
    }
  };
  let dark = 0;
  for (let k = 0; k < n; k++) {
    line((i) => m[k]![i]!);
    line((i) => m[i]![k]!);
  }
  for (let y = 0; y < n; y++)
    for (let x = 0; x < n; x++) {
      const c = m[y]![x]!;
      if (c) dark++;
      if (x + 1 < n && y + 1 < n && c === m[y]![x + 1] && c === m[y + 1]![x] && c === m[y + 1]![x + 1]) p += 3;
    }
  return p + Math.floor(Math.abs((dark * 100) / (n * n) - 50) / 5) * 10;
}

/** The modules of the code (`[row][column]`, true = dark), or null when the text is too long. */
export function qrMatrix(text: string): boolean[][] | null {
  const bytes = [...new TextEncoder().encode(text)];
  const index = BLOCKS.findIndex((b, i) => bytes.length + (i < 9 ? 2 : 3) <= b.data.reduce((s, d) => s + d, 0));
  if (index < 0) return null;
  const version = index + 1;
  const { ec, data: sizes } = BLOCKS[index]!;

  // mode (4 bits), length, the bytes, a terminator, padding
  const bits: number[] = [];
  const put = (v: number, len: number) => {
    for (let i = len - 1; i >= 0; i--) bits.push((v >>> i) & 1);
  };
  put(4, 4);
  put(bytes.length, version < 10 ? 8 : 16);
  bytes.forEach((b) => put(b, 8));
  put(0, 4);
  const words: number[] = [];
  for (let i = 0; i < bits.length; i += 8) words.push(parseInt(bits.slice(i, i + 8).join('').padEnd(8, '0'), 2));
  const capacity = sizes.reduce((s, d) => s + d, 0);
  for (let pad = 0xec; words.length < capacity; pad ^= 0xec ^ 0x11) words.push(pad);

  // split into blocks and interleave them
  let at = 0;
  const blocks = sizes.map((s) => words.slice(at, (at += s)));
  const checks = blocks.map((b) => errorCorrection(b, ec));
  const stream: number[] = [];
  for (let i = 0; i < Math.max(...sizes); i++) for (const b of blocks) if (i < b.length) stream.push(b[i]!);
  for (let i = 0; i < ec; i++) for (const c of checks) stream.push(c[i]!);

  const n = version * 4 + 17;
  const m = Array.from({ length: n }, () => new Array<boolean>(n).fill(false));
  const fixed = Array.from({ length: n }, () => new Array<boolean>(n).fill(false));
  const set = (x: number, y: number, dark: boolean) => {
    if (x < 0 || y < 0 || x >= n || y >= n) return;
    m[y]![x] = dark;
    fixed[y]![x] = true;
  };
  for (let i = 0; i < n; i++) {
    set(6, i, i % 2 === 0);
    set(i, 6, i % 2 === 0);
  }
  for (const [cx, cy] of [[3, 3], [n - 4, 3], [3, n - 4]] as const)
    for (let dy = -4; dy <= 4; dy++)
      for (let dx = -4; dx <= 4; dx++) {
        const d = Math.max(Math.abs(dx), Math.abs(dy));
        set(cx + dx, cy + dy, d !== 2 && d !== 4);
      }
  const centres = ALIGN[index]!;
  const last = centres.length - 1;
  centres.forEach((cx, i) =>
    centres.forEach((cy, j) => {
      if ((i === 0 && j === 0) || (i === 0 && j === last) || (i === last && j === 0)) return; // the finder patterns
      for (let dy = -2; dy <= 2; dy++) for (let dx = -2; dx <= 2; dx++) set(cx + dx, cy + dy, Math.max(Math.abs(dx), Math.abs(dy)) !== 1);
    }),
  );
  const drawFormat = (mask: number) => {
    const f = formatBits(mask);
    const bit = (i: number) => ((f >>> i) & 1) === 1;
    for (let i = 0; i <= 5; i++) set(8, i, bit(i));
    set(8, 7, bit(6));
    set(8, 8, bit(7));
    set(7, 8, bit(8));
    for (let i = 9; i < 15; i++) set(14 - i, 8, bit(i));
    for (let i = 0; i < 8; i++) set(n - 1 - i, 8, bit(i));
    for (let i = 8; i < 15; i++) set(8, n - 15 + i, bit(i));
    set(8, n - 8, true);
  };
  drawFormat(0); // reserves the modules
  if (version >= 7) {
    const v = versionBits(version);
    for (let i = 0; i < 18; i++) {
      const dark = ((v >>> i) & 1) === 1;
      set(n - 11 + (i % 3), Math.floor(i / 3), dark);
      set(Math.floor(i / 3), n - 11 + (i % 3), dark);
    }
  }

  let k = 0;
  for (let right = n - 1; right >= 1; right -= 2) {
    if (right === 6) right = 5;
    for (let step = 0; step < n; step++)
      for (const x of [right, right - 1]) {
        const y = ((right + 1) & 2) === 0 ? n - 1 - step : step;
        if (fixed[y]![x]) continue;
        m[y]![x] = k < stream.length * 8 && ((stream[k >>> 3]! >>> (7 - (k & 7))) & 1) === 1;
        k++;
      }
  }

  const flip = (mask: number) => {
    for (let y = 0; y < n; y++) for (let x = 0; x < n; x++) if (!fixed[y]![x] && maskAt(mask, x, y)) m[y]![x] = !m[y]![x];
  };
  let best = 0;
  let lowest = Infinity;
  for (let mask = 0; mask < 8; mask++) {
    flip(mask);
    drawFormat(mask);
    const p = penalty(m);
    if (p < lowest) [lowest, best] = [p, mask];
    flip(mask);
  }
  flip(best);
  drawFormat(best);
  return m;
}
