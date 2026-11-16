#!/usr/bin/env node
// Prints the current 6-digit TOTP code (RFC 6238, SHA-1, 30 s) for a base32 seed.
// TOTP_STEP_OFFSET=1 prints the next step's code (tests only).
// usage: node scripts/totp.mjs [BASE32_SEED]   (falls back to $TOTP_SECRET)
import { createHmac } from "node:crypto";

const seed = process.argv[2] ?? process.env.TOTP_SECRET;
if (!seed) {
  console.error("usage: totp.mjs BASE32_SEED  (or set TOTP_SECRET)");
  process.exit(2);
}
const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
let bits = 0, value = 0;
const bytes = [];
for (const ch of seed.replace(/[\s=-]/g, "").toUpperCase()) {
  const i = alphabet.indexOf(ch);
  if (i < 0) { console.error("invalid base32 seed"); process.exit(2); }
  value = (value << 5) | i;
  bits += 5;
  if (bits >= 8) { bytes.push((value >>> (bits - 8)) & 0xff); bits -= 8; }
}
const counter = Buffer.alloc(8);
counter.writeBigUInt64BE(BigInt(Math.floor(Date.now() / 1000 / 30) + Number(process.env.TOTP_STEP_OFFSET ?? 0)));
const h = createHmac("sha1", Buffer.from(bytes)).update(counter).digest();
const o = h[19] & 0x0f;
const n = h.readUInt32BE(o) & 0x7fffffff;
console.log(String(n % 1_000_000).padStart(6, "0"));
