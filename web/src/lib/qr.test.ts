import { describe, expect, it } from 'vitest';
import { errorCorrection, formatBits, maskAt, qrMatrix, versionBits } from './qr';

/** Reads a matrix back the way a scanner does (without error correction), written apart from the encoder. */
function read(m: boolean[][]): string {
  const n = m.length;
  const version = (n - 17) / 4;
  let f = 0;
  const around: [number, number][] = [[0, 8], [1, 8], [2, 8], [3, 8], [4, 8], [5, 8], [7, 8], [8, 8], [8, 7], [8, 5], [8, 4], [8, 3], [8, 2], [8, 1], [8, 0]];
  for (const [x, y] of around) f = f * 2 + (m[y]![x] ? 1 : 0);
  f ^= 0b101010000010010;
  expect(f >> 13).toBe(0); // level M
  const mask = (f >> 10) & 7;

  const centres = [[], [18], [22], [26], [30], [34], [22, 38], [24, 42], [26, 46], [28, 50]][version - 1]!;
  const isFixed = (x: number, y: number) => {
    if (x === 6 || y === 6) return true;
    if ((x < 9 && y < 9) || (x < 9 && y >= n - 8) || (x >= n - 8 && y < 9)) return true;
    if (version >= 7 && ((x < 6 && y >= n - 11) || (y < 6 && x >= n - 11))) return true;
    const near = (a: number, c: number) => Math.abs(a - c) <= 2;
    const all = centres.length ? [6, ...centres] : [];
    return all.some((cx) => all.some((cy) => near(x, cx) && near(y, cy) && !(cx === 6 && cy === 6) && !(cx === 6 && cy === all.at(-1)) && !(cy === 6 && cx === all.at(-1))));
  };
  let bits = '';
  let up = true;
  for (let col = n - 1; col > 0; col -= 2) {
    if (col === 6) col--;
    for (let i = 0; i < n; i++) {
      const y = up ? n - 1 - i : i;
      for (const x of [col, col - 1]) if (!isFixed(x, y)) bits += m[y]![x] !== maskAt(mask, x, y) ? '1' : '0';
    }
    up = !up;
  }
  const words = (bits.match(/.{8}/g) ?? []).map((b) => parseInt(b, 2));
  const sizes = [[16], [28], [44], [32, 32], [43, 43], [27, 27, 27, 27], [31, 31, 31, 31], [38, 38, 39, 39], [36, 36, 36, 37, 37], [43, 43, 43, 43, 44]][version - 1]!;
  const total = [26, 44, 70, 100, 134, 172, 196, 242, 292, 346][version - 1]!;
  expect(words.length).toBe(total);
  const blocks: number[][] = sizes.map(() => []);
  let at = 0;
  for (let i = 0; i < Math.max(...sizes); i++) sizes.forEach((s, b) => i < s && blocks[b]!.push(words[at++]!));
  const ec = (total - at) / sizes.length;
  const checks: number[][] = sizes.map(() => []);
  for (let i = 0; i < ec; i++) sizes.forEach((_, b) => checks[b]!.push(words[at++]!));
  blocks.forEach((b, i) => expect(errorCorrection(b, ec)).toEqual(checks[i]));
  const data = blocks.flat().map((w) => w.toString(2).padStart(8, '0')).join('');
  expect(data.slice(0, 4)).toBe('0100');
  const lenBits = version < 10 ? 8 : 16;
  const len = parseInt(data.slice(4, 4 + lenBits), 2);
  const out = Array.from({ length: len }, (_, i) => parseInt(data.slice(4 + lenBits + i * 8, 12 + lenBits + i * 8), 2));
  return new TextDecoder().decode(new Uint8Array(out));
}

describe('QR code', () => {
  it('matches published values: Reed-Solomon of HELLO WORLD (1-M), format and version information', () => {
    expect(errorCorrection([32, 91, 11, 120, 209, 114, 220, 77, 67, 64, 236, 17, 236, 17, 236, 17], 10)).toEqual([196, 35, 39, 119, 235, 215, 231, 226, 93, 23]);
    expect(formatBits(0).toString(2).padStart(15, '0')).toBe('101010000010010');
    expect(formatBits(5).toString(2).padStart(15, '0')).toBe('100000011001110');
    expect(versionBits(7).toString(2).padStart(18, '0')).toBe('000111110010010100');
  });

  it.each([1, 14, 15, 26, 27, 42, 43, 62, 63, 84, 85, 106, 107, 122, 123, 152, 153, 180, 181, 213])('reads back a text of %i characters', (len) => {
    const text = 'otpauth://totp/ILIOS:alice?secret='.repeat(8).slice(0, len);
    expect(read(qrMatrix(text)!)).toBe(text);
  });

  it('takes any text as UTF-8 and refuses one that is too long', () => {
    expect(read(qrMatrix('zażółć gęślą jaźń')!)).toBe('zażółć gęślą jaźń');
    expect(qrMatrix('x'.repeat(214))).toBeNull();
  });
});
