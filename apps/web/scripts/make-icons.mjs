// Generates PWA icons into public/ using only node built-ins. Run: node scripts/make-icons.mjs
// Glyph: white ring with a centre dot on the brand blue (a "sync target").
import { deflateSync } from "node:zlib";
import { writeFileSync, mkdirSync } from "node:fs";
import { fileURLToPath } from "node:url";

const out = fileURLToPath(new URL("../public/", import.meta.url));
mkdirSync(out, { recursive: true });
const BG = [0x2b, 0x4a, 0xcb], FG = [0xff, 0xff, 0xff];

const crcTable = Array.from({ length: 256 }, (_, n) => { let c = n; for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1; return c >>> 0; });
const crc = (b) => { let c = 0xffffffff; for (const x of b) c = crcTable[(c ^ x) & 255] ^ (c >>> 8); return (c ^ 0xffffffff) >>> 0; };
const chunk = (t, d) => { const l = Buffer.alloc(4); l.writeUInt32BE(d.length); const td = Buffer.concat([Buffer.from(t), d]); const c = Buffer.alloc(4); c.writeUInt32BE(crc(td)); return Buffer.concat([l, td, c]); };

/** @param size px  @param scale glyph scale (1 = fills ~70% of the icon; maskable uses less)  @param round corner radius fraction (0 = full bleed) */
function png(size, scale, round) {
  const raw = Buffer.alloc((size * 4 + 1) * size);
  const c = size / 2, R = size * 0.3 * scale, T = size * 0.09 * scale, dot = size * 0.1 * scale, S = 3;
  for (let y = 0; y < size; y++) {
    raw[y * (size * 4 + 1)] = 0;
    for (let x = 0; x < size; x++) {
      let bgA = 0, fgA = 0;
      for (let sy = 0; sy < S; sy++) for (let sx = 0; sx < S; sx++) {
        const px = x + (sx + 0.5) / S, py = y + (sy + 0.5) / S, dx = px - c, dy = py - c, d = Math.hypot(dx, dy);
        const rr = size * round, ax = Math.abs(dx) - (c - rr), ay = Math.abs(dy) - (c - rr);
        const inside = round === 0 || (ax <= 0 || ay <= 0 ? true : Math.hypot(ax, ay) <= rr);
        if (!inside) continue;
        bgA++;
        if (Math.abs(d - R) <= T / 2 || d <= dot) fgA++;
      }
      const o = y * (size * 4 + 1) + 1 + x * 4, n = S * S;
      const a = bgA / n, f = bgA ? fgA / bgA : 0;
      for (let i = 0; i < 3; i++) raw[o + i] = Math.round(BG[i] * (1 - f) + FG[i] * f);
      raw[o + 3] = Math.round(a * 255);
    }
  }
  const ih = Buffer.alloc(13); ih.writeUInt32BE(size, 0); ih.writeUInt32BE(size, 4); ih[8] = 8; ih[9] = 6;
  return Buffer.concat([Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]), chunk("IHDR", ih), chunk("IDAT", deflateSync(raw)), chunk("IEND", Buffer.alloc(0))]);
}

const files = {
  "icon-192.png": png(192, 1, 0.18),
  "icon-512.png": png(512, 1, 0.18),
  "icon-maskable-512.png": png(512, 0.8, 0), // full bleed, glyph inside the 80% safe zone
  "apple-touch-icon.png": png(180, 1, 0), // iOS applies its own rounding
};
for (const [n, b] of Object.entries(files)) writeFileSync(out + n, b);
console.log("wrote", Object.keys(files).join(", "));
