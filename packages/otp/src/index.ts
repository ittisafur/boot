const enc = new TextEncoder();

// ---- TOTP (RFC 6238, HMAC-SHA1, 30 s, 6 digits) ----

export const TOTP_STEP_S = 30;
export const TOTP_WINDOW_STEPS = [-1, 0]; // accepted step offsets relative to the server's current step
export const TOTP_MIN_SEED_BYTES = 10; // 80 bits; anything shorter is treated as unset

export function base32Decode(s: string): Uint8Array | null {
  const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
  const clean = s.replace(/[\s=-]/g, "").toUpperCase();
  const out: number[] = [];
  let bits = 0;
  let value = 0;
  for (const ch of clean) {
    const i = alphabet.indexOf(ch);
    if (i < 0) return null;
    value = (value << 5) | i;
    bits += 5;
    if (bits >= 8) {
      out.push((value >>> (bits - 8)) & 0xff);
      bits -= 8;
    }
  }
  return new Uint8Array(out);
}

export async function hotp(key: CryptoKey, counter: number): Promise<string> {
  const msg = new ArrayBuffer(8);
  const dv = new DataView(msg);
  dv.setUint32(0, Math.floor(counter / 0x100000000));
  dv.setUint32(4, counter >>> 0);
  const h = new Uint8Array(await crypto.subtle.sign("HMAC", key, msg));
  const o = h[19] & 0x0f;
  const n = ((h[o] & 0x7f) << 24) | (h[o + 1] << 16) | (h[o + 2] << 8) | h[o + 3];
  return String(n % 1_000_000).padStart(6, "0");
}

/**
 * Returns the time-step the code matches, or null. Only the current and the
 * previous step are accepted (a code is at most 60 s old); a future step is
 * rejected because the server clock is the authority. Compares against both
 * steps without early exit; a missing or short seed never matches (fail closed).
 */
export async function totpMatch(code: string, seedB32: string | undefined, nowMs = Date.now()): Promise<number | null> {
  const seed = seedB32 ? base32Decode(seedB32) : null;
  if (!seed || seed.length < TOTP_MIN_SEED_BYTES || !/^\d{6}$/.test(code)) return null;
  const key = await crypto.subtle.importKey("raw", seed, { name: "HMAC", hash: "SHA-1" }, false, ["sign"]);
  const now = Math.floor(nowMs / 1000 / TOTP_STEP_S);
  let matched: number | null = null;
  for (const step of TOTP_WINDOW_STEPS.map((d) => now + d)) {
    const want = enc.encode(await hotp(key, step));
    const got = enc.encode(code);
    let diff = 0;
    for (let i = 0; i < want.length; i++) diff |= want[i] ^ got[i];
    if (diff === 0) matched = step;
  }
  return matched;
}

// ---- backup phrases (single-use alternative to the TOTP code) ----

/** trim, lower-case, collapse runs of space/underscore/hyphen to one "-". */
export function normalizePhrase(s: string): string {
  return s.trim().toLowerCase().replace(/[ _-]+/g, "-");
}
/** Normalised phrase if it is exactly 6 words of [a-z]{2,12}, else null. */
export function parsePhrase(s: string): string | null {
  const p = normalizePhrase(s);
  return /^[a-z]{2,12}(-[a-z]{2,12}){5}$/.test(p) ? p : null;
}
const toHex = (b: ArrayBuffer) => [...new Uint8Array(b)].map((x) => x.toString(16).padStart(2, "0")).join("");
/** lower-case hex SHA-256 of UTF-8 `saltHex + ":" + normalizedPhrase` */
export async function phraseHash(saltHex: string, phrase: string): Promise<string> {
  return toHex(await crypto.subtle.digest("SHA-256", enc.encode(`${saltHex}:${phrase}`)));
}
export function ctEqualStr(a: string, b: string): boolean {
  if (a.length !== b.length) return false;
  let d = 0;
  for (let i = 0; i < a.length; i++) d |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return d === 0;
}

export { clientKey } from "./clientkey";
export { pbkdf2Hash, pbkdf2Verify, PBKDF2_MAX_ITERATIONS } from "./pbkdf2";
